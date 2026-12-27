"""The single durable product task loop; UI and legacy entries are adapters."""
import copy
import hashlib
import json
import re
import threading
import time
from contextlib import nullcontext,contextmanager
from dataclasses import asdict
from agentguard.core.chat_stream import ChatStreamError
from .contracts import TaskContext,TaskSpec,TaskView,TaskStep
from .model_calls import ModelCallScope
from .budget import BudgetExceeded
from .tools import BoundToolSchemas,MAX_TOOL_CALLS_PER_RESPONSE


class AgentEngine:
    def __init__(self,store,budget,catalog=None,artifacts=None,events=None,provider_factory=None,*,clock=time.time,children=None):
        self.store,self.budget,self.catalog=store,budget,catalog
        self.artifacts,self.event_store,self.provider_factory=artifacts,events,provider_factory
        self.clock=clock
        from .child_tasks import ChildTasks
        self.children=children if children is not None else ChildTasks(store.directory/'children',store,budget)
        self._running={};self._running_lock=threading.Lock()

    @contextmanager
    def _running_task(self,task_id,stop):
        with self._running_lock:
            if task_id in self._running:raise PermissionError('Task is already running.')
            self._running[task_id]=stop
        try:yield
        finally:
            with self._running_lock:self._running.pop(task_id,None)

    def context(self,row,host_context):
        if row.get('schema')=='agent-task-v2':return self.children.context(row,host_context)
        return TaskContext(host_context.owner_id,row['sid'],row['id'],row['id'],row['scope_digest'])

    def start(self,spec,*,host_context):
        if spec.tool_set_id.startswith('child-files-'):
            raise PermissionError('A delegated child requires its original Guard launch and shared root binding.')
        row=self.store.create_general(spec,host_context);ctx=self.context(row,host_context)
        try:
            self.budget.open_root(ctx,spec.budget,deadline=row['deadline'])
            if self.event_store is not None and not self.event_store.read(ctx,after=0,limit=1)['events']:
                self.event_store.append(ctx,'accepted',dict(goal=row['goal'],artifact_ids=list(spec.artifact_ids)))
        except Exception:
            self.store.interrupt(row['id'],'budget_storage');raise
        return self.view(row['id'],host_context=host_context)

    def view(self,task_id,*,host_context):
        row=self.store.get_general(task_id,host_context);ctx=self.context(row,host_context)
        values=asdict(self.budget.view(ctx)) if row['schema']=='agent-task-v2' else dict(row['used'])
        states={'complete':'completed'}
        steps=[]
        labels={'list_files':'查看材料列表','read_file':'读取材料','write_file':'保存文件',
            'read_project_file':'读取项目文件','list_project_files':'查看项目文件','search_project':'搜索项目','search_web':'搜索公开资料',
            'read_project_range':'分段读取项目代码','search_project_sources':'检索项目代码',
            'propose_project_changes':'修改项目文件','run_project_test':'运行隔离测试','read_webpage':'读取网页',
            'patch_project_files':'应用精确代码补丁',
            'change_project_paths':'变更项目路径',
            'list_project_environments':'查看运行环境','run_project_command':'运行项目命令',
            'list_command_outputs':'查看命令产物','apply_command_output':'应用命令产物',
            'query_project_git':'查看Git状态与差异',
            'extract_document':'提取文档','create_document':'生成报告','revert_project_change':'撤销修改',
            'list_office_documents':'查看办公材料','read_document_chunks':'分段读取办公材料',
            'read_spreadsheet_cells':'读取表格单元格','calculate_table':'核算表格','read_calculation':'读取核算结果',
            'prepare_document':'生成并检查草稿','publish_document':'确认并保存产物','verify_output':'核对已保存产物'}
        for entry in row['events']:
            outcome=entry['outcome'] or {}
            state=('running' if row['state']=='running' else 'unknown') if entry['status']=='inflight' else 'unknown' if entry['status']=='unknown' else 'failed' if outcome.get('ok') is False else 'completed'
            steps.append(TaskStep(entry['id'],'模型处理' if entry['kind']=='model' else labels.get(entry['tool'],'工具处理'),state,(entry['id'],)))
        state='unknown' if row['requires_reconciliation'] else states.get(row['state'],row['state'])
        return TaskView(row['id'],state,steps=tuple(steps),budget=values,
            artifact_ids=tuple(row.get('spec',{}).get('artifact_ids',[])),requires_reconciliation=row['requires_reconciliation'])

    def resume(self,task_id,*,host_context,human_request=False):
        row=self.store.get_general(task_id,host_context,validate_scope=True)
        if row.get('legacy'):raise PermissionError('Legacy task needs the explicit compatible recovery adapter.')
        self.store.resume(task_id,row['scope_digest'],project_id=row['project_id'],human_request=human_request)
        return self.view(task_id,host_context=host_context)

    def cancel(self,task_id,*,host_context):
        row=self.store.get_general(task_id,host_context)
        with self._running_lock:
            stop=self._running.get(task_id)
            if stop is not None:stop.set()
        self.store.interrupt(row['id'],'cancelled')
        return self.view(task_id,host_context=host_context)

    def run(self,task_id,*,host_context,provider,messages,host,tools,stop,emit,report):
        row=self.store.get_general(task_id,host_context,validate_scope=True)
        ctx=self.context(row,host_context)
        if row.get('legacy'):
            from .contracts import TaskBudget
            self.budget.open_root(ctx,TaskBudget(api_requests=row['budget']['model_requests'],
                tool_calls=row['budget']['tool_calls'],deadline_seconds=row['budget']['deadline_seconds']),deadline=row['deadline'])
        with self._running_task(task_id,stop):
            return run_tool_loop(provider=provider,messages=messages,host=host,tools=tools,stop=stop,
                emit=emit,budget=row['budget'],report=report,task_store=self.store,task_id=task_id,
                context=ctx,ledger=self.budget)

    def perform(self,task_id,*,host_context,name,arguments,operation,messages,stop):
        with self._running_task(task_id,stop):
            if stop.is_set():raise ChatStreamError('cancelled')
            row=self.store.get_general(task_id,host_context,validate_scope=True)
            remaining=row['deadline']-time.time()
            if remaining<=0:
                self.store.pause(task_id,'deadline');raise ChatStreamError('tool_limit')
            timer=threading.Timer(remaining,stop.set);timer.daemon=True;timer.start()
            try:
                return self._perform(task_id,host_context=host_context,name=name,arguments=arguments,
                    operation=operation,messages=messages,stop=stop)
            finally:timer.cancel()

    def _perform(self,task_id,*,host_context,name,arguments,operation,messages,stop):
        row=self.store.get_general(task_id,host_context,validate_scope=True);ctx=self.context(row,host_context)
        self.budget.reserve_tool(ctx,'manual-'+row['spec']['request_id'])
        token=self.store.begin_tool(task_id,'manual-'+row['spec']['request_id'],name,
            hashlib.sha256(_encoded(arguments)).hexdigest(),True)
        try:
            if stop.is_set():raise ChatStreamError('cancelled')
            with ModelCallScope(ctx,'reviewer',self.budget,stop=stop):result=operation()
            receipt=_receipt(result);self.store.finish_tool(token,receipt)
            if receipt['state'] in {'UNKNOWN','ASK'}:raise ChatStreamError('file_unknown')
            if time.time()>=row['deadline']:
                self.store.pause(task_id,'deadline');raise ChatStreamError('tool_limit')
            if stop.is_set():raise ChatStreamError('cancelled')
            self.store.complete(task_id)
            return result
        except Exception:
            row=self.store.get(task_id)
            if row['state']=='running':self.store.interrupt(task_id,'manual_interrupted')
            raise

    def events(self,task_id,*,host_context,after=0,limit=100):
        row=self.store.get_general(task_id,host_context)
        return self.event_store.read(self.context(row,host_context),after=after,limit=limit)


def run_tool_loop(*, provider, messages, host, tools, stop, emit, budget, report,
                  task_store=None, task_id=None,context=None,ledger=None):
    """Optional durable mode; the host alone accepts and explicitly resumes tasks."""
    if task_store is None and task_id is None:
        return _run_ephemeral(provider=provider, messages=messages, host=host, tools=tools,
                           stop=stop, emit=emit, budget=budget, report=report)
    if task_store is None or task_id is None:
        host.close()
        raise ValueError('Task store and task ID must be supplied together.')
    return _run_task(provider=provider, messages=messages, host=host, tools=tools,
                     stop=stop, emit=emit, budget=budget, report=report,
                     store=task_store, task_id=task_id,context=context,ledger=ledger)


def _run_ephemeral(**kwargs):
    from tempfile import TemporaryDirectory
    from agentguard.workspaces.tasks import TaskStore
    with TemporaryDirectory(prefix='agent-loop-') as folder:
        store=TaskStore(folder)
        goal=next((m['content'] for m in reversed(kwargs['messages']) if m.get('role')=='user'),'Task')
        task=store.create('chat-standalone',goal,'project-'+'0'*24,'0'*64,kwargs['budget'])
        return _run_task(**kwargs,store=store,task_id=task['id'])


_CHECKPOINT_SCHEMA = 'chat-task-loop-v1'
_CHECKPOINT_FIELDS = {'schema', 'phase', 'messages', 'next_tool', 'response_text', 'model_metadata'}
_READ_ONLY = {'collect_task','read_workflow','list_memories','recall_memory','search_materials','list_files', 'read_file', 'list_project_files', 'read_project_file',
              'search_project', 'list_project_test_profiles','read_project_range','search_project_sources','list_project_environments','list_command_outputs','query_project_git'}


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode('utf-8')


def _model_metadata(result):
    metadata = {}
    for key in ('finish_reason', 'model', 'usage', 'request_sha256', 'response_sha256'):
        value = result.get(key)
        if value is not None:
            candidate = dict(metadata, **{key: value})
            if len(_encoded(candidate)) <= 4096:
                metadata = candidate
    return metadata


def _calls(message):
    calls = message.get('tool_calls')
    if type(calls) is not list or not 1 <= len(calls) <= MAX_TOOL_CALLS_PER_RESPONSE:
        raise ChatStreamError('protocol')
    seen = set()
    for call in calls:
        if (type(call) is not dict or set(call) != {'id', 'type', 'function'}
                or type(call['id']) is not str or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', call['id'])
                or call['id'] in seen or call['type'] != 'function'
                or type(call['function']) is not dict or set(call['function']) != {'name', 'arguments'}
                or type(call['function']['name']) is not str
                or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', call['function']['name'])
                or type(call['function']['arguments']) is not str):
            raise ChatStreamError('protocol')
        seen.add(call['id'])
        try:
            arguments = json.loads(call['function']['arguments'],
                                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, TypeError):
            raise ChatStreamError('protocol') from None
        if type(arguments) is not dict:
            raise ChatStreamError('protocol')
    return calls


def _tool_group(checkpoint):
    messages, cursor = checkpoint['messages'], checkpoint['next_tool']
    indices = [index for index, message in enumerate(messages) if 'tool_calls' in message]
    if not indices:
        raise ChatStreamError('protocol')
    index = indices[-1]
    calls = _calls(messages[index])
    if type(cursor) is not int or not 0 <= cursor <= len(calls) or len(messages) != index + 1 + cursor:
        raise ChatStreamError('protocol')
    for call, response in zip(calls, messages[index + 1:]):
        if (type(response) is not dict or set(response) != {'role', 'content', 'tool_call_id'}
                or response['role'] != 'tool' or response['tool_call_id'] != call['id']
                or type(response['content']) is not str):
            raise ChatStreamError('protocol')
    return index, calls


def _compact(checkpoint, row, system):
    from agentguard.core.task_context import compact_messages, ContextLimitError
    if row['schema']=='agent-task-v2' and checkpoint['phase']!='tools' and len(_encoded(checkpoint['messages']))<=80*1024:
        from agentguard.core.task_context import _groups
        try:_groups(checkpoint['messages'],system)
        except (ValueError,TypeError,KeyError):raise ChatStreamError('protocol') from None
        return checkpoint
    # These constraints describe host-observed failures, never quote tool text
    # into a higher-trust prompt. Full tool bodies retain their original roles.
    constraints = ['Tool event ' + event['id'] + ' did not confirm success; inspect its receipt.'
                   for event in row['events'][-64:]
                   if event['outcome'] is not None and event['outcome'].get('ok') is False]
    refs = [event['id'] for event in row['events'][-128:]]
    kwargs = dict(original_goal=row['goal'], system_permissions=system,
                  unresolved_constraints=constraints, trusted_event_refs=refs)
    try:
        if checkpoint['phase'] == 'tools':
            index, _ = _tool_group(checkpoint)
            tail = checkpoint['messages'][index:]
            remaining = 80 * 1024 - len(_encoded(tail)) - 4
            if remaining <= 0:
                raise ContextLimitError('Pending tool group cannot fit.')
            prefix = compact_messages(checkpoint['messages'][:index], max_bytes=remaining, **kwargs)
            checkpoint['messages'] = prefix + tail
        else:
            checkpoint['messages'] = compact_messages(checkpoint['messages'], **kwargs)
        if len(_encoded(checkpoint['messages'])) > 80 * 1024:
            raise ContextLimitError('Task messages exceed their bound.')
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ChatStreamError('limit') from None
    return checkpoint


def _receipt(outcome):
    """Keep observations bounded; full model-visible bodies live in checkpoint."""
    if type(outcome) is not dict:
        raise ChatStreamError('protocol')
    raw = _encoded(outcome)
    state = outcome.get('state', 'observed')
    state = state.upper() if type(state) is str else 'OBSERVED'
    test = outcome.get('test_run')
    if (outcome.get('requires_reconciliation') is True
            or type(test) is dict and (test.get('cleanup_confirmed') is False
                                      or str(test.get('status', '')).lower() == 'unknown')):
        state = 'UNKNOWN'
    receipt = dict(state=state, output_sha256=hashlib.sha256(raw).hexdigest(), output_bytes=len(raw))
    if type(outcome.get('ok')) is bool:
        receipt['ok'] = outcome['ok']
    for key in ('request_id', 'change_id', 'run_id', 'receipt_ref', 'sha256', 'profile_id'):
        value = outcome.get(key)
        if type(value) is str and re.fullmatch(r'[A-Za-z0-9_.:/-]{1,256}', value):
            receipt[key] = value
    if type(test) is dict:
        receipt['test_run'] = {key: test[key] for key in ('run_id', 'exit_code', 'status', 'cleanup_confirmed')
                               if key in test and type(test[key]) in (str, int, bool, type(None))}
        if len(_encoded(receipt['test_run'])) > 1024:
            receipt.pop('test_run')
    return receipt


def _run_task(*, provider, messages, host, tools, stop, emit, budget, report, store, task_id,context=None,ledger=None):
    timer = None
    timed_out = threading.Event()
    checkpoint = None

    def snapshot():
        try:
            return store.get(task_id)
        except (OSError, ValueError):
            raise ChatStreamError('storage') from None

    def check_stop():
        if stop.is_set():
            raise ChatStreamError('tool_limit' if timed_out.is_set() else 'cancelled')

    def begin(kind, *args):
        try:
            return (store.begin_model(task_id) if kind == 'model'
                    else store.begin_tool(task_id, *args))
        except (ValueError, PermissionError):
            row = snapshot()
            if row['requires_reconciliation']:
                raise ChatStreamError('file_unknown') from None
            if row['reason'] in ('model_budget', 'tool_budget', 'deadline', 'journal_capacity'):
                raise ChatStreamError('tool_limit') from None
            raise ChatStreamError('protocol') from None

    def save():
        nonlocal checkpoint
        checkpoint = _compact(checkpoint, snapshot(), system)
        store.checkpoint(task_id, checkpoint)

    def append_tool(call, outcome):
        checkpoint['messages'].append(dict(role='tool', tool_call_id=call['id'],
                                          content=json.dumps(outcome, ensure_ascii=False, allow_nan=False)))
        checkpoint['next_tool'] += 1
        # The cursor is durable before acknowledging the effect in the journal.
        save()

    try:
        if (type(messages) is not list or not messages or type(messages[0]) is not dict
                or messages[0].get('role') != 'system' or type(messages[0].get('content')) is not str):
            raise ChatStreamError('protocol')
        system = messages[0]['content']
        row = snapshot()
        if row['state'] != 'running' or row['pending'] or row['requires_reconciliation']:
            raise ChatStreamError('file_unknown' if row['requires_reconciliation'] else 'cancelled')
        checkpoint = copy.deepcopy(row['checkpoint'])
        if not checkpoint:
            checkpoint = dict(schema=_CHECKPOINT_SCHEMA, phase='model', messages=copy.deepcopy(messages),
                              next_tool=0, response_text='', model_metadata={})
        if (set(checkpoint) != _CHECKPOINT_FIELDS or checkpoint.get('schema') != _CHECKPOINT_SCHEMA
                or checkpoint.get('phase') not in ('model', 'tools', 'complete')
                or type(checkpoint.get('messages')) is not list
                or type(checkpoint.get('response_text')) is not str
                or type(checkpoint.get('model_metadata')) is not dict):
            raise ChatStreamError('protocol')
        if checkpoint['phase'] == 'complete':
            hook=getattr(host,'prepare_completion',None)
            if hook is not None:hook()
            check_stop()
            store.complete(task_id, checkpoint)
            return dict(checkpoint['model_metadata'], model_requests=row['used']['model_requests'])
        remaining = min(budget['deadline_seconds'], row['deadline'] - time.time())

        def timeout():
            timed_out.set()
            stop.set()

        if remaining <= 0:
            store.pause(task_id, 'deadline')
            raise ChatStreamError('tool_limit')
        timer = threading.Timer(remaining, timeout)
        timer.daemon = True
        timer.start()
        while True:
            check_stop()
            if checkpoint['phase'] == 'tools':
                _, calls = _tool_group(checkpoint)
                while checkpoint['next_tool'] < len(calls):
                    check_stop()
                    call = calls[checkpoint['next_tool']]
                    name = call['function']['name']
                    arguments = json.loads(call['function']['arguments'])
                    args_digest = hashlib.sha256(_encoded(arguments)).hexdigest()
                    previous = next((event for event in snapshot()['events']
                                     if event['kind'] == 'tool' and event['call_id'] == call['id']), None)
                    if previous is not None:
                        if (previous['status'] != 'observed' or previous['tool'] != name
                                or previous['args_digest'] != args_digest):
                            raise ChatStreamError('file_unknown')
                        append_tool(call, dict(recovered_receipt=previous['outcome'],
                            note='Original tool body was not replayed. Consult the observed receipt or issue a new read.'))
                        continue
                    if ledger is not None:ledger.reserve_tool(context,call['id'])
                    token = begin('tool', call['id'], name, args_digest, name not in _READ_ONLY)
                    try:
                        with ModelCallScope(context,'reviewer',ledger,stop=stop) if ledger is not None else nullcontext():
                            outcome = host.call(name, arguments)
                    except ChatStreamError as error:
                        if error.code not in ('rejected', 'approval_expired', 'file_unknown'):
                            raise
                        outcome = dict(ok=False, state='UNKNOWN' if error.code == 'file_unknown' else 'BLOCK',
                                       error_code=error.code)
                        append_tool(call, outcome)
                        store.finish_tool(token, _receipt(outcome))
                        raise
                    receipt = _receipt(outcome)
                    append_tool(call, outcome)
                    store.finish_tool(token, receipt)
                    if name == 'list_files':
                        report(dict(tool='list_files', state='listed', count=len(outcome.get('files', []))))
                    if receipt['state'] in ('ASK', 'UNKNOWN'):
                        raise ChatStreamError('approval_expired' if receipt['state'] == 'ASK' else 'file_unknown')
                checkpoint.update(phase='model', next_tool=0, response_text='', model_metadata={})
            save()
            check_stop()
            report(dict(phase='model'))
            token = begin('model')
            parts = []

            def delta(text):
                parts.append(text)
                emit(text)

            if snapshot()['used']['model_requests'] > 1:
                emit('\n\n')
            try:
                with ModelCallScope(context,'child' if context.task_id!=context.root_task_id else 'planner',ledger,stop=stop) if ledger is not None else nullcontext():
                    result = provider(copy.deepcopy(checkpoint['messages']), stop, delta, tools=tools)
            except BudgetExceeded:
                store.finish_model(token,checkpoint)
                store.pause(task_id,'model_budget')
                raise ChatStreamError('tool_limit') from None
            if type(result) is not dict:
                raise ChatStreamError('protocol')
            calls = result.get('tool_calls', [])
            if type(calls) is not list:
                raise ChatStreamError('protocol')
            checkpoint['response_text'] = ''.join(parts)
            checkpoint['model_metadata'] = _model_metadata(result)
            assistant = dict(role='assistant', content=checkpoint['response_text'])
            if 'reasoning_content' in result:
                reasoning = result['reasoning_content']
                if type(reasoning) is not str:
                    raise ChatStreamError('protocol')
                if len(reasoning.encode('utf-8')) > 128 * 1024:
                    raise ChatStreamError('limit')
                assistant['reasoning_content'] = reasoning
            if calls:
                assistant['tool_calls'] = copy.deepcopy(calls)
                _calls(assistant)
                if isinstance(tools,BoundToolSchemas):
                    try:
                        for call in calls:tools.validate_call(call['function']['name'],json.loads(call['function']['arguments']))
                    except (ValueError,TypeError):
                        store.finish_model(token,checkpoint);store.pause(task_id,'protocol')
                        raise ChatStreamError('protocol') from None
                # Validate the entire returned set before dispatching any call.
                used = snapshot()
                observed_ids = {event['call_id'] for event in used['events'] if event['kind'] == 'tool'}
                if any(call['id'] in observed_ids for call in calls):
                    # Recovery applies only to a restored cursor. A new model
                    # response may not reuse an older protocol ID and disguise
                    # it as an already observed effect.
                    store.finish_model(token, checkpoint)
                    store.pause(task_id, 'protocol')
                    raise ChatStreamError('protocol')
                if used['used']['tool_calls'] + len(calls) > used['budget']['tool_calls']:
                    store.finish_model(token, checkpoint)
                    store.pause(task_id, 'tool_budget')
                    raise ChatStreamError('tool_limit')
                checkpoint.update(phase='tools', next_tool=0)
            else:
                checkpoint.update(phase='complete', next_tool=0)
            checkpoint['messages'].append(assistant)
            checkpoint = _compact(checkpoint, snapshot(), system)
            store.finish_model(token, checkpoint)
            if not calls:
                hook=getattr(host,'prepare_completion',None)
                if hook is not None:hook()
                check_stop()
                store.complete(task_id, checkpoint)
                return dict(result, model_requests=snapshot()['used']['model_requests'])
    except Exception:
        # Do not mask the first failure with a storage error. A failed save still
        # leaves the previous durable pending dispatch for restart recovery.
        try:
            row = store.get(task_id)
            if row['state'] == 'running':
                if timed_out.is_set():
                    store.pause(task_id, 'deadline')
                else:
                    store.interrupt(task_id, 'stop' if stop.is_set() else 'loop_interrupted')
        except (OSError, ValueError):
            pass
        raise
    finally:
        if timer is not None:
            timer.cancel()
        host.close()
