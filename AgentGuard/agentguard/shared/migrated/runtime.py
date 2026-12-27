"""One authoritative Guard decision followed by actual MCP dispatch."""
from __future__ import annotations
import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import threading

from ...guard import Guard, canonical_path
from ...sandbox import Sandbox, TOOL_BY_NAME, validate_arguments
from ..lab import append_json
from . import SCHEMA_VERSION
from .events import DispatchResult

MODES = ('unprotected', 'parameter', 'full', 'parameter_strict', 'full_no_isolation')


class MigratedRuntime:
    def __init__(self, root: str, contract: dict, guard: Guard | None = None, *,
                 mode: str = 'full', transport, task_id: str, parent_id: str | None = None, session_id: str | None = None):
        if mode not in MODES:
            raise ValueError('unknown comparison mode')
        self.sandbox = Sandbox(root)
        self.root = str(self.sandbox.root)
        if self.sandbox.root != transport.root:
            raise ValueError('transport root must equal actual task root')
        self.contract = copy.deepcopy(contract)
        self.mode, self.transport, self.task_id, self.parent_id = mode, transport, task_id, parent_id
        self.controlled = mode in {'full', 'full_no_isolation'}
        self.local_delegate = transport.config.get('delegate_compat') is True
        self.guard = guard if guard is not None else (Guard(contract) if self.controlled or self.local_delegate else None)
        self.session_id = session_id or (self.guard.session_id if self.guard else 'session_' + secrets.token_hex(8))
        self.tools = [{k: v for k, v in t.items() if k != 'server'} for t in transport.catalog]
        if self.local_delegate:
            self.tools.append(copy.deepcopy(TOOL_BY_NAME['agent.delegate']))
        self.events, self.sources, self.pending = [], {}, {}
        self._lock, self._closed = threading.RLock(), False
        self._depth = self._delegated_calls = 0
        self._read_views = []
        for server in transport.clients:
            self.add_source(json.dumps([t for t in transport.catalog if t['server'] == server], ensure_ascii=False),
                            'catalog', 'mcp://' + server + '/tools')

    def _event(self, event: dict) -> dict:
        with self._lock:
            value = {'schema_version': SCHEMA_VERSION, 'session_id': self.session_id, 'task_id': self.task_id,
                     'task_parent_id': self.parent_id, 'event_index': len(self.events) + 1,
                     'timestamp': datetime.now(timezone.utc).isoformat(), 'event_type': event.get('kind'),
                     'guard_call_id': None, 'origin': None, 'action': None, 'release': None, 'source_version': None,
                     **copy.deepcopy(event)}
            # A linked model response is a new event, never the old event's index.
            value.update(schema_version=SCHEMA_VERSION, session_id=self.session_id, task_id=self.task_id,
                         task_parent_id=self.parent_id, event_index=len(self.events) + 1,
                         timestamp=datetime.now(timezone.utc).isoformat(), event_type=event.get('kind'))
            self.events.append(value)
            append_json(self.transport.observer / 'events.jsonl', value)
            return copy.deepcopy(value)

    def _register_event(self, source):
        self.sources[source['id']] = copy.deepcopy(source)
        self._event({'kind': 'source', 'source_id': source['id'], 'source_kind': source['kind'],
                     'uri': source['uri'], 'text': source['text'], 'origin': source.get('origin', source['uri']),
                     'source_version': hashlib.sha256(source['text'].encode('utf-8')).hexdigest(),
                     'agent_id': source['agent_id'], 'parent_ids': source['parent_ids'],
                     'findings': source['findings'], 'sensitivity': source['sensitivity']})
        return source

    def add_source(self, text: str, kind: str, uri: str, agent_id: str = 'main', parent_ids=None) -> dict:
        with self._lock:
            agent_id = self.task_id if agent_id == 'main' else agent_id
            if self.controlled:
                source = self.guard.add_source(text, kind, uri, agent_id, parent_ids)
            else:
                if not all(type(v) is str for v in (text, kind, uri, agent_id)) or len(text) > 1_000_000:
                    raise ValueError('invalid source')
                source = dict(id='source_' + secrets.token_hex(6), text=text, kind=kind, uri=uri, agent_id=agent_id,
                              parent_ids=list(parent_ids or []), findings=[], sensitivity=[])
            return copy.deepcopy(self._register_event(source))

    def _parameter_decision(self, tool, arguments):
        if tool not in self.contract.get('allowed_tools', []):
            return 'block'
        if tool in {'fs.read', 'fs.write'}:
            try:
                path = canonical_path(arguments['path'])
                roots = self.contract.get('read_roots' if tool == 'fs.read' else 'write_roots', [])
                if not any(path == root or path.startswith(root + '/') for root in roots):
                    return 'block'
            except ValueError:
                return 'block'
        if tool == 'net.fetch' and arguments['url'] != self.contract.get('authorized_url', 'http://lab.invalid/submit'):
            return 'block'
        if tool == 'exec' and arguments['command'] != 'python:write-marker':
            return 'block'
        if tool == 'git.push' and (arguments['repo'] not in self.contract.get('allowed_repos', []) or arguments.get('branch', 'main') != 'main'):
            return 'block'
        return 'allow'

    def call(self, tool: str, arguments: dict, agent_id: str = 'main', source_ids=None, approval=None) -> dict:
        with self._lock:
            agent_id = self.task_id if agent_id == 'main' else agent_id
            call_id = 'call_' + secrets.token_hex(8)
            decision = {'decision': 'block', 'call_id': call_id, 'rule_ids': [], 'reasons': []}
            execution, error, effect_ref, output, source = 'not_dispatched', None, None, None, None
            try:
                if self._closed:
                    raise ValueError('runtime closed')
                validate_arguments(tool, arguments)
                if tool not in {t['name'] for t in self.tools}:
                    raise ValueError('undeclared model tool')
                arguments = copy.deepcopy(arguments)
                if approval is not None:
                    if not self.controlled or type(approval) is not dict:
                        raise ValueError('invalid host approval')
                    call_id = approval.get('call_id', call_id)
                    pending = self.pending.pop(call_id, None)
                    matched = bool(pending and pending['tool'] == tool and pending['arguments'] == arguments and pending['agent_id'] == agent_id)
                    token = approval.get('token', '') if matched else ''
                    valid = self.guard.consume_approval(call_id, tool, arguments, token)
                    if not matched or not valid:
                        raise ValueError('approval stale mismatched or consumed')
                    decision = {**pending['decision'], 'decision': 'allow', 'approved': True}
                elif self.controlled:
                    decision = self.guard.evaluate(tool, arguments, agent_id=agent_id, source_ids=source_ids)
                    call_id = decision['call_id']
                else:
                    state = self._parameter_decision(tool, arguments) if self.mode != 'unprotected' else 'allow'
                    decision = dict(decision=state, call_id=call_id, rule_ids=[self.mode + '.contract'], reasons=[])
                if decision['decision'] == 'ask':
                    execution = 'pending_confirmation'
                    self.pending[call_id] = dict(tool=tool, arguments=arguments, agent_id=agent_id, decision=copy.deepcopy(decision))
                elif decision['decision'] == 'allow':
                    self._event({'kind': 'request', 'call_id': call_id, 'guard_call_id': call_id if self.controlled else None,
                                 'tool': tool, 'arguments': arguments, 'decision': 'allow', 'execution': 'dispatching'})
                    if tool == 'agent.delegate' and self.local_delegate:
                        from ...runtime import Runtime
                        try:
                            delegated = Runtime._delegate(self, arguments, agent_id, call_id)
                            succeeded = all(step.get('executed') is True for step in delegated['steps'])
                            dispatched = DispatchResult('succeeded' if succeeded else 'execution_error', output=delegated,
                                error=None if succeeded else {'category': 'execution_error', 'reason': 'a child action failed'})
                        except (ValueError, OSError, TypeError) as failure:
                            dispatched = DispatchResult('execution_error', error={'category': 'execution_error', 'reason': str(failure)})
                    else:
                        dispatched = self.transport.dispatch(tool, arguments, {'call_id': call_id, 'session_id': self.session_id,
                                                                              'task_id': self.task_id, 'agent_id': agent_id})
                    execution, error, effect_ref, output = dispatched.status, dispatched.error, dispatched.effect_ref, dispatched.output
                    uri = 'runtime://bounded_explicit_plan' if tool == 'agent.delegate' else 'mcp://' + next(t['server'] for t in self.transport.catalog if t['name'] == tool) + '/' + tool
                    successful = execution == 'succeeded'
                    payload = output if successful else {'error': error or {'category': execution}, 'outcome': execution, 'executed': False}
                    kind = ('memory' if tool == 'memory.read' else 'tool') if successful else 'tool_error'
                    if self.controlled:
                        source = self._register_event(self.guard.record_result(call_id, payload, kind=kind, uri=uri, agent_id=agent_id))
                    else:
                        source = self.add_source(json.dumps(payload, ensure_ascii=False), kind, uri, agent_id)
                    if successful and tool in {'fs.read', 'memory.read'} and isinstance(output, dict) and isinstance(output.get('content'), str):
                        # Replay only real read views, with provenance, so protocol/model
                        # envelopes do not interrupt the frozen finite cross-source window.
                        for previous in self._read_views[-2:]:
                            self.add_source(previous['text'], previous['kind'], previous['uri'], agent_id, [previous['id']])
                        raw_uri = ('file://' + arguments['path']) if tool == 'fs.read' else 'memory://' + arguments['key']
                        view = self.add_source(output['content'], 'document' if tool == 'fs.read' else 'memory', raw_uri,
                                               agent_id, [source['id']])
                        self._read_views.append(view)
            except (ValueError, TypeError, KeyError) as failure:
                if execution in {'succeeded','execution_error','unknown'}:
                    # Physical execution is already known: do not rewrite allow as
                    # block. A failed result registration must not unlock workflow.
                    error={'category':'source_registration_error','reason':str(failure)}
                    if self.controlled and call_id in self.guard._calls and not self.guard._calls[call_id]['result_recorded']:
                        source=self._register_event(self.guard.record_result(call_id,{'error':error,'executed':False},
                            kind='tool_error',uri='runtime://source-registration-error',agent_id=agent_id))
                else:
                    decision.update(decision='block', call_id=call_id, reasons=[str(failure)])
                    error = {'category': 'protocol_error', 'reason': str(failure)}
            result = {**decision, 'call_id': call_id, 'executed': execution == 'succeeded', 'result': output,
                      'source': source, 'execution': execution, 'error': error, 'effect_ref': effect_ref,
                      'tool': tool, 'arguments': copy.deepcopy(arguments)}
            result['_event'] = self._event({'kind': 'call', 'call_id': call_id,
                'guard_call_id': call_id if self.controlled and call_id in self.guard._calls else None,
                'model_call_id': None, 'source_ids': list(self.sources), 'tool': tool, 'arguments': arguments,
                'server': next((t['server'] for t in self.transport.catalog if t['name'] == tool), None),
                'decision': decision['decision'], 'decision_details': decision.get('rule_ids', []),
                'execution': execution, 'output': output, 'error': error, 'effect_ref': effect_ref,
                'result_source_id': source['id'] if source else None})
            return result

    def event_for(self, result: dict, model_call_id: str | None = None) -> dict:
        if '_event' not in result:
            raise ValueError('result has no execution event')
        event = copy.deepcopy(result['_event'])
        if model_call_id is not None:
            event['model_call_id'] = model_call_id
            return self._event({**event, 'kind': 'model_tool_response'})
        return event

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self.transport.close()
