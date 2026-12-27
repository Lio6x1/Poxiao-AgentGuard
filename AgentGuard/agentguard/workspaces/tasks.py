"""Private bounded task checkpoints, never an authority or effect executor.

Every begin is durable before returning a dispatch token. Recovery exposes
uncertain operations, without replay, refunds or automatic paid retries. The
authenticated host separately validates live project identity and permission.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import copy
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time

from agentguard.core import backend
from .projects import check_path, pinned_directory, pinned_file


RECORD_BYTES = 1024 * 1024
CHECKPOINT_BYTES = 160 * 1024
RECEIPT_BYTES = 32 * 1024
MAX_EVENTS = 256
MAX_TASKS = 500
_ID = re.compile(r'task-[0-9a-f]{24}\Z')
_SHA = re.compile(r'[0-9a-f]{64}\Z')
_PROJECT = re.compile(r'project-[0-9a-f]{24}\Z')
_LABEL = re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z')
_OWNER = re.compile(r'[0-9a-f]{32}\Z')
_LOCKS, _LOCKS_GUARD = {}, threading.Lock()
_STATIC = ('schema', 'id', 'sid', 'goal', 'project_id', 'scope_digest', 'budget', 'created', 'deadline')
_FIELDS = set(_STATIC) | {'authority_digest', 'integrity_digest', 'state', 'reason',
                         'owner', 'used', 'checkpoint', 'events', 'pending', 'requires_reconciliation'}
_EVENT_FIELDS = {'id', 'kind', 'token', 'status', 'call_id', 'tool', 'args_digest',
                 'effectful', 'started', 'finished', 'outcome'}


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _digest(value):
    return hashlib.sha256(_encoded(value)).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate task journal field.')
        result[key] = value
    return result


def _text(value, maximum, field):
    if type(value) is not str or len(value.encode('utf-8')) > maximum:
        raise ValueError('Invalid ' + field + '.')
    return value


def _label(value, field):
    if type(value) is not str or not _LABEL.fullmatch(value):
        raise ValueError('Invalid ' + field + '.')
    return value


def _sha(value):
    if type(value) is not str or not _SHA.fullmatch(value):
        raise ValueError('Invalid host digest.')
    return value


def _budget(value):
    if type(value) is not dict or set(value) != {'model_requests', 'tool_calls', 'deadline_seconds'}:
        raise ValueError('Invalid task budget.')
    for key, maximum in (('model_requests', 128), ('tool_calls', 512), ('deadline_seconds', 86400)):
        if type(value[key]) is not int or not 1 <= value[key] <= maximum:
            raise ValueError('Invalid task budget.')
    return copy.deepcopy(value)


def _payload(value, maximum, field):
    if type(value) is not dict:
        raise ValueError(field + ' must be a JSON object.')
    try:
        raw = _encoded(value)
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError('Invalid JSON ' + field + '.') from None
    if len(raw) > maximum:
        raise ValueError(field + ' exceeds its bounded storage size.')
    # Round-trip to keep the in-memory record exactly equal to the saved JSON.
    return json.loads(raw)


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


class TaskStore:
    """One host owns the journal; reopening conservatively interrupts its work."""

    def __init__(self, directory, *, target_resolver=None):
        self.directory = check_path(Path(directory).absolute())
        self.directory.mkdir(parents=True, exist_ok=True)
        check_path(self.directory)
        info = self.directory.lstat()
        self._identity = info.st_dev, info.st_ino
        self._owner = secrets.token_hex(16)
        self._target_resolver = target_resolver
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(os.path.normcase(str(self.directory)), threading.RLock())

    def _validate_directory(self):
        info = check_path(self.directory).lstat()
        if (info.st_dev, info.st_ino) != self._identity:
            raise PermissionError('Task journal directory was replaced.')

    @contextmanager
    def _locked(self):
        with self._lock:
            self._validate_directory()
            with pinned_directory(self.directory, mutable=True, private_state=True) as parent:
                path = check_path(self.directory / '.tasks.lock')
                if not path.exists():
                    try:
                        with pinned_file(path, create=True, private_state=True) as descriptor:
                            os.write(descriptor, b'0')
                            os.fsync(descriptor)
                    except FileExistsError:
                        pass
                info = path.lstat()
                stack = ExitStack()
                try:
                    descriptor = stack.enter_context(backend._opened(path, write=True, parent=parent))
                    actual = os.fstat(descriptor)
                    if (actual.st_nlink != 1 or (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)
                            or actual.st_size != 1):
                        raise PermissionError('Task journal lock was replaced.')
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BaseException:
                    stack.close()
                    raise
                try:
                    yield
                finally:
                    try:
                        if os.name == 'nt':
                            os.lseek(descriptor, 0, os.SEEK_SET)
                            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                        else:
                            fcntl.flock(descriptor, fcntl.LOCK_UN)
                    finally:
                        stack.close()

    def _path(self, task_id):
        if type(task_id) is not str or not _ID.fullmatch(task_id):
            raise ValueError('Invalid task ID.')
        return self.directory / (task_id + '.json')

    def _save(self, row):
        row = copy.deepcopy(row)
        row['integrity_digest'] = _digest({key: value for key, value in row.items() if key != 'integrity_digest'})
        raw = _encoded(row)
        if len(raw) > RECORD_BYTES:
            raise ValueError('Task journal exceeds its storage bound.')
        path = self._path(row['id'])
        temporary = self.directory / ('.task-' + secrets.token_hex(12) + '.tmp')
        with pinned_directory(self.directory, mutable=True, private_state=True) as parent:
            try:
                with pinned_file(temporary, create=True, private_state=True) as descriptor:
                    offset = 0
                    while offset < len(raw):
                        count = os.write(descriptor, raw[offset:])
                        if count <= 0:
                            raise OSError('Task journal write made no progress.')
                        offset += count
                    os.fsync(descriptor)
                if path.exists():
                    with pinned_file(path, private_state=True):
                        pass  # Refuse linked/replaced metadata even for replacement.
                if os.name == 'nt':
                    from agentguard.core.atomic_files import replace_private_file
                    replace_private_file(temporary,path)
                else:
                    os.replace(temporary.name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
                    os.fsync(parent)
            finally:
                if temporary.exists():
                    check_path(temporary).unlink()
        return row

    def _validate(self, row, task_id):
        general = type(row) is dict and row.get('schema') == 'agent-task-v2'
        fields = _FIELDS | {'spec','owner_id','identity_ref'} if general else _FIELDS
        static = _STATIC + ('spec','owner_id','identity_ref') if general else _STATIC
        if (type(row) is not dict or set(row) != fields or row['schema'] not in ('agentguard-task-v1','agent-task-v2')
                or row['id'] != task_id):
            raise ValueError('Invalid task journal schema.')
        _label(row['sid'], 'session ID')
        _text(row['goal'], 16 * 1024, 'accepted goal')
        if general:
            from agentguard.agent.contracts import TaskSpec, label
            spec=TaskSpec.from_dict(row['spec'])
            label(row['owner_id']);label(row['identity_ref'])
            if (spec.session_id!=row['sid'] or spec.goal!=row['goal'] or spec.target.project_id!=row['project_id']
                    or row['budget']!=dict(model_requests=spec.budget.api_requests,tool_calls=spec.budget.tool_calls,deadline_seconds=spec.budget.deadline_seconds)):
                raise ValueError('Immutable task specification changed.')
        elif not row['goal'].strip() or type(row['project_id']) is not str or not _PROJECT.fullmatch(row['project_id']):
            raise ValueError('Invalid immutable task authority.')
        _sha(row['scope_digest'])
        _budget(row['budget'])
        if (not _number(row['created']) or not _number(row['deadline'])
                or row['deadline'] != row['created'] + row['budget']['deadline_seconds']
                or not hmac.compare_digest(_sha(row['authority_digest']),
                    _digest({key: row[key] for key in static}))
                or not hmac.compare_digest(_sha(row['integrity_digest']),
                    _digest({key: value for key, value in row.items() if key != 'integrity_digest'}))):
            raise ValueError('Task journal authority or integrity changed.')
        if (row['state'] not in ('running', 'paused', 'interrupted', 'complete')
                or type(row['reason']) is not str or len(row['reason'].encode('utf-8')) > 1000
                or row['owner'] is not None and (type(row['owner']) is not str or not _OWNER.fullmatch(row['owner']))
                or type(row['requires_reconciliation']) is not bool
                or type(row['used']) is not dict or set(row['used']) != {'model_requests', 'tool_calls'}
                or any(type(value) is not int or value < 0 for value in row['used'].values())
                or type(row['events']) is not list or len(row['events']) > MAX_EVENTS):
            raise ValueError('Invalid task state.')
        _payload(row['checkpoint'], CHECKPOINT_BYTES, 'checkpoint')
        used, call_ids, tokens, unresolved = dict(model_requests=0, tool_calls=0), set(), set(), []
        for index, event in enumerate(row['events'], 1):
            if (type(event) is not dict or set(event) != _EVENT_FIELDS
                    or event['id'] != 'event-' + str(index).zfill(6)
                    or event['kind'] not in ('model', 'tool')
                    or type(event['token']) is not str or not re.fullmatch(re.escape(task_id) + r':[0-9a-f]{32}', event['token'])
                    or event['token'] in tokens or event['status'] not in ('inflight', 'observed', 'unknown')
                    or not _number(event['started']) or type(event['effectful']) is not bool):
                raise ValueError('Invalid task journal event.')
            tokens.add(event['token'])
            used['model_requests' if event['kind'] == 'model' else 'tool_calls'] += 1
            if event['kind'] == 'tool':
                _label(event['call_id'], 'tool call ID')
                _label(event['tool'], 'tool name')
                _sha(event['args_digest'])
                if event['call_id'] in call_ids:
                    raise ValueError('Duplicate tool dispatch in journal.')
                call_ids.add(event['call_id'])
            elif any(event[key] is not None for key in ('call_id', 'tool', 'args_digest')) or event['effectful']:
                raise ValueError('Invalid model dispatch event.')
            if event['status'] == 'inflight':
                if event['finished'] is not None or event['outcome'] is not None:
                    raise ValueError('Invalid pending event.')
                unresolved.append(event)
            else:
                if not _number(event['finished']):
                    raise ValueError('Invalid observed event time.')
                _payload(event['outcome'], RECEIPT_BYTES, 'observed receipt')
                if event['status'] == 'unknown':
                    unresolved.append(event)
        if used != row['used'] or any(used[key] > row['budget'][key] for key in used):
            raise ValueError('Task budget accounting changed.')
        pending = [event for event in unresolved if event['status'] == 'inflight']
        if (len(unresolved) > 1 or row['pending'] != (pending[0] if pending else None)
                or unresolved and row['state'] != 'running' and not row['requires_reconciliation']
                or any(event['status'] == 'unknown' for event in unresolved) and not row['requires_reconciliation']
                or row['requires_reconciliation'] and not unresolved
                or row['state'] == 'complete' and unresolved):
            raise ValueError('Task pending/reconciliation state changed.')

    def _read(self, task_id, *, recover=True):
        path = self._path(task_id)
        with pinned_file(path, private_state=True) as descriptor:
            if os.fstat(descriptor).st_size > RECORD_BYTES:
                raise ValueError('Task journal exceeds its storage bound.')
            raw = bytearray()
            while len(raw) <= RECORD_BYTES:
                block = os.read(descriptor, min(65536, RECORD_BYTES + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            if len(raw) > RECORD_BYTES:
                raise ValueError('Task journal exceeds its storage bound.')
        try:
            row = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
                             parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Invalid JSON number.')))
            self._validate(row, task_id)
        except (UnicodeError, json.JSONDecodeError, KeyError, TypeError, OverflowError, RecursionError):
            raise ValueError('Task journal is damaged; further dispatch is denied.') from None
        if (recover and row['owner'] != self._owner
                and (row['state'] == 'running' or row['pending'] is not None)):
            row.update(state='interrupted', reason='restart', owner=None,
                       requires_reconciliation=bool(row['pending']) or row['requires_reconciliation'])
            row = self._save(row)
        return row

    def create(self, sid, goal, project_id, scope_digest, budget):
        _label(sid, 'session ID')
        _text(goal, 16 * 1024, 'accepted goal')
        if not goal.strip() or type(project_id) is not str or not _PROJECT.fullmatch(project_id):
            raise ValueError('Invalid task goal or project.')
        _sha(scope_digest)
        budget = _budget(budget)
        with self._locked():
            if sum(1 for path in self.directory.iterdir() if _ID.fullmatch(path.stem) and path.suffix == '.json') >= MAX_TASKS:
                raise ValueError('Task journal directory is full.')
            created = time.time()
            row = dict(schema='agentguard-task-v1', id='task-' + secrets.token_hex(12), sid=sid,
                       goal=goal, project_id=project_id, scope_digest=scope_digest,
                       budget=budget, created=created, deadline=created + budget['deadline_seconds'],
                       state='running', reason='', owner=self._owner,
                       used=dict(model_requests=0, tool_calls=0), checkpoint={}, events=[],
                       pending=None, requires_reconciliation=False)
            row['authority_digest'] = _digest({key: row[key] for key in _STATIC})
            return self._save(row)

    def get(self, task_id):
        with self._locked():
            return self._read(task_id)

    def _general_scope(self, spec, host_context):
        from agentguard.agent.contracts import HostContext
        if not isinstance(host_context,HostContext) or host_context.session_id!=spec.session_id:
            raise PermissionError('Task does not belong to the authenticated session.')
        binding={}
        if spec.target.kind!='conversation':
            if self._target_resolver is None:
                raise PermissionError('A current host target binding is required.')
            binding=self._target_resolver(spec.target,host_context)
            if type(binding) is not dict or not binding.get('identity'):
                raise PermissionError('Target identity is not verified.')
            if binding.get('business_root'):
                root=check_path(Path(binding['business_root']).absolute())
                if self.directory.is_relative_to(root) or root.is_relative_to(self.directory):
                    raise PermissionError('Task state must be disjoint from the business project.')
        return _digest(dict(owner=host_context.owner_id,sid=spec.session_id,
            identity_ref=host_context.authenticated_identity_ref,target=spec.as_dict()['target'],
            tools=spec.tool_set_id,binding=binding))

    def create_general(self, spec, host_context, *, accepted_at=None):
        from agentguard.agent.contracts import TaskSpec
        if not isinstance(spec,TaskSpec):raise ValueError('Validated task specification required.')
        if accepted_at is not None and (not spec.tool_set_id.startswith('child-files-')
                or not _number(accepted_at) or accepted_at>time.time()):
            raise ValueError('Only a child may inherit a finite past host acceptance time.')
        scope=self._general_scope(spec,host_context)
        with self._locked():
            paths=[p for p in self.directory.iterdir() if _ID.fullmatch(p.stem) and p.suffix=='.json']
            for path in paths:
                old=self._read(path.stem,recover=False)
                if old.get('schema')=='agent-task-v2' and old['owner_id']==host_context.owner_id and old['sid']==spec.session_id and old['spec']['request_id']==spec.request_id:
                    if old['spec']!=spec.as_dict() or old['scope_digest']!=scope:
                        raise ValueError('Request ID already accepts a different task or scope.')
                    if accepted_at is not None and old['created']!=accepted_at:
                        raise ValueError('Original child acceptance time cannot change.')
                    return old
            if len(paths)>=MAX_TASKS:raise ValueError('Task journal directory is full.')
            created=time.time() if accepted_at is None else accepted_at
            row=dict(schema='agent-task-v2',id='task-'+secrets.token_hex(12),sid=spec.session_id,
                goal=spec.goal,project_id=spec.target.project_id,scope_digest=scope,
                spec=spec.as_dict(),owner_id=host_context.owner_id,identity_ref=host_context.authenticated_identity_ref,
                budget=dict(model_requests=spec.budget.api_requests,tool_calls=spec.budget.tool_calls,
                            deadline_seconds=spec.budget.deadline_seconds),created=created,
                deadline=created+spec.budget.deadline_seconds,state='running',reason='',owner=self._owner,
                used=dict(model_requests=0,tool_calls=0),checkpoint={},events=[],pending=None,requires_reconciliation=False)
            row['authority_digest']=_digest({key:row[key] for key in _STATIC+('spec','owner_id','identity_ref')})
            return self._save(row)

    def get_general(self, task_id, host_context, *, validate_scope=False):
        from agentguard.agent.contracts import HostContext, TaskSpec
        if not isinstance(host_context,HostContext):raise PermissionError('Authenticated host context required.')
        with self._locked():
            row=self._read(task_id,recover=False)
            if row['sid']!=host_context.session_id:raise PermissionError('Task belongs to another session.')
            if row['schema']=='agentguard-task-v1':
                return dict(row,legacy=True,read_only=True)
            if row['owner_id']!=host_context.owner_id or row['identity_ref']!=host_context.authenticated_identity_ref:
                raise PermissionError('Task belongs to another host identity.')
            if validate_scope:
                current=self._general_scope(TaskSpec.from_dict(row['spec']),host_context)
                if not hmac.compare_digest(current,row['scope_digest']):
                    raise PermissionError('Current target or capabilities changed.')
            return self._read(task_id)

    def list_for_session(self, sid, *, recover=True):
        _label(sid, 'session ID')
        with self._locked():
            paths = sorted(path for path in self.directory.iterdir() if _ID.fullmatch(path.stem) and path.suffix == '.json')
            if len(paths) > MAX_TASKS:
                raise ValueError('Task journal directory exceeds its task bound.')
            rows = [self._read(path.stem,recover=recover) for path in paths]
            return [row for row in rows if row['sid'] == sid]

    def checkpoint(self, task_id, checkpoint):
        checkpoint = _payload(checkpoint, CHECKPOINT_BYTES, 'checkpoint')
        with self._locked():
            row = self._read(task_id)
            if row['state'] == 'complete':
                raise ValueError('Completed tasks cannot be changed.')
            row['checkpoint'] = checkpoint
            return self._save(row)

    def _pause_limit(self, row, reason):
        row.update(state='paused', reason=reason)
        self._save(row)
        raise ValueError('Task is paused: ' + reason + '.')

    def _dispatchable(self, row, kind):
        if row['state'] != 'running' or row['pending'] is not None or row['requires_reconciliation']:
            raise PermissionError('Task must be explicitly resumed/reconciled before dispatch.')
        if time.time() >= row['deadline']:
            self._pause_limit(row, 'deadline')
        if row['used'][kind] >= row['budget'][kind]:
            self._pause_limit(row, 'model_budget' if kind == 'model_requests' else 'tool_budget')
        if len(row['events']) >= MAX_EVENTS:
            self._pause_limit(row, 'journal_capacity')

    def _begin(self, task_id, *, call_id=None, tool=None, args_digest=None, effectful=False):
        with self._locked():
            row = self._read(task_id)
            kind = 'model' if call_id is None else 'tool'
            if call_id is not None and any(event['call_id'] == call_id for event in row['events']):
                raise ValueError('Tool call ID was already dispatched; replay is denied.')
            counter = 'model_requests' if kind == 'model' else 'tool_calls'
            self._dispatchable(row, counter)
            # Reserve room for the next observed receipt/checkpoint before an
            # external call. Never spend a budget on a dispatch whose bounded
            # completion cannot fit in the remaining journal capacity.
            reserved = RECEIPT_BYTES + 2048
            if kind == 'model':
                reserved += CHECKPOINT_BYTES - len(_encoded(row['checkpoint']))
            if len(_encoded(row)) + reserved > RECORD_BYTES:
                self._pause_limit(row, 'journal_capacity')
            token = task_id + ':' + secrets.token_hex(16)
            event = dict(id='event-' + str(len(row['events']) + 1).zfill(6), kind=kind, token=token,
                         status='inflight', call_id=call_id, tool=tool, args_digest=args_digest,
                         effectful=effectful, started=time.time(), finished=None, outcome=None)
            row['events'].append(event)
            row['pending'] = copy.deepcopy(event)
            row['used'][counter] += 1
            self._save(row)
            return token

    def begin_model(self, task_id):
        return self._begin(task_id)

    def begin_tool(self, task_id, call_id, tool, args_digest, effectful):
        _label(call_id, 'tool call ID')
        _label(tool, 'tool name')
        _sha(args_digest)
        if type(effectful) is not bool:
            raise ValueError('Tool effect classification must come from the host.')
        return self._begin(task_id, call_id=call_id, tool=tool, args_digest=args_digest, effectful=effectful)

    def _token(self, token):
        if type(token) is not str or not re.fullmatch(r'task-[0-9a-f]{24}:[0-9a-f]{32}', token):
            raise ValueError('Invalid task dispatch token.')
        return token.split(':', 1)[0]

    def _finish(self, token, outcome, *, checkpoint=None, kind):
        outcome = _payload(outcome, RECEIPT_BYTES, 'observed receipt')
        if checkpoint is not None:
            checkpoint = _payload(checkpoint, CHECKPOINT_BYTES, 'checkpoint')
        with self._locked():
            row = self._read(self._token(token))
            pending = row['pending']
            if (row['owner'] != self._owner or pending is None or pending['token'] != token
                    or pending['kind'] != kind):
                raise PermissionError('Dispatch is no longer owned; reconcile the observed outcome explicitly.')
            unknown = outcome.get('state') == 'UNKNOWN' or outcome.get('requires_reconciliation') is True
            event = next(event for event in row['events'] if event['token'] == token)
            event.update(status='unknown' if unknown else 'observed', finished=time.time(), outcome=outcome)
            row['pending'] = None
            row['requires_reconciliation'] = unknown
            if checkpoint is not None:
                row['checkpoint'] = checkpoint
            if unknown:
                row.update(state='paused', reason='reconciliation')
            elif outcome.get('state') == 'ASK':
                row.update(state='paused', reason='ASK')
            return self._save(row)

    def finish_model(self, token, checkpoint):
        return self._finish(token, dict(state='observed'), checkpoint=checkpoint, kind='model')

    def finish_tool(self, token, outcome):
        return self._finish(token, outcome, kind='tool')

    def _stop(self, task_id, reason, state):
        _text(reason, 1000, 'pause reason')
        with self._locked():
            row = self._read(task_id)
            if row['state'] == 'complete':
                raise ValueError('Completed task cannot be paused or interrupted.')
            row.update(state=state, reason=reason,
                       requires_reconciliation=bool(row['pending']) or row['requires_reconciliation'])
            return self._save(row)

    def pause(self, task_id, reason):
        return self._stop(task_id, reason, 'paused')

    def interrupt(self, task_id, reason):
        return self._stop(task_id, reason, 'interrupted')

    def resume(self, task_id, scope_digest, *, project_id, human_request=False):
        if human_request is not True:
            raise PermissionError('Resume requires an explicit authenticated human request.')
        _sha(scope_digest)
        with self._locked():
            row = self._read(task_id)
            if project_id != row['project_id'] or not hmac.compare_digest(scope_digest, row['scope_digest']):
                raise PermissionError('Active project identity or current permissions changed.')
            if row['state'] not in ('paused', 'interrupted') or row['pending'] or row['requires_reconciliation']:
                raise PermissionError('Task is not safely resumable; unknown effects must be reconciled.')
            if time.time() >= row['deadline']:
                self._pause_limit(row, 'deadline')
            if row['reason'] in ('model_budget', 'tool_budget', 'journal_capacity'):
                raise PermissionError('An exhausted task requires a new accepted task and budget.')
            row.update(state='running', reason='', owner=self._owner)
            return self._save(row)

    def reconcile(self, token, outcome, *, human_request=False):
        if human_request is not True:
            raise PermissionError('Reconciliation requires explicit host/human observation.')
        outcome = _payload(outcome, RECEIPT_BYTES, 'observed reconciliation receipt')
        if outcome.get('state') in ('UNKNOWN', 'ASK') or outcome.get('requires_reconciliation') is True:
            raise ValueError('An unresolved outcome cannot reconcile an uncertain effect.')
        with self._locked():
            row = self._read(self._token(token))
            event = next((event for event in row['events'] if event['token'] == token), None)
            if event is None or event['status'] not in ('inflight', 'unknown'):
                raise ValueError('No uncertain dispatch matches this token.')
            event.update(status='observed', finished=time.time(), outcome=outcome)
            row.update(pending=None, requires_reconciliation=False, state='paused',
                       reason='reconciled', owner=self._owner)
            return self._save(row)

    def complete(self, task_id, checkpoint=None):
        if checkpoint is not None:
            checkpoint = _payload(checkpoint, CHECKPOINT_BYTES, 'checkpoint')
        with self._locked():
            row = self._read(task_id)
            if row['state'] != 'running' or row['pending'] or row['requires_reconciliation']:
                raise PermissionError('Task cannot complete while interrupted or unresolved.')
            if checkpoint is not None:
                row['checkpoint'] = checkpoint
            row.update(state='complete', reason='', owner=None)
            return self._save(row)
