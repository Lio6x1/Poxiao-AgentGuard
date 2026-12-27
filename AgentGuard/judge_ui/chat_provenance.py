"""Bounded, read-only views of the original chat task and native observations."""
from datetime import datetime, timezone
from pathlib import Path
import re

from agentguard.agent.contracts import TaskSpec
from agentguard.agent.storage import digest
from agentguard.core.audit import verify_trace_bytes
from agentguard.core.reconciliation import _directory
from agentguard.workspaces.projects import _read_bytes


_LIMITS = dict(nodes=160, edges=240, events=120)
_TRACE_BYTES = 1024 * 1024
_TRACE_COUNT = 12
_MISSING = (OSError, ValueError, TypeError, KeyError, RuntimeError)
_TRACE_NAME = re.compile(r'trace-[0-9a-f]{32}\.jsonl')
_ARTIFACT_ID = re.compile(r'artifact-[0-9a-f]{24}')
_STATES = {'running':'running','paused':'paused','interrupted':'interrupted','complete':'completed'}
_TOOL_LABELS = {
    'list_files':'列出材料','read_file':'读取材料','write_file':'保存文件','list_project_files':'列出项目文件',
    'read_project_file':'读取项目文件','read_project_range':'分段读取项目文件','search_project':'检索项目',
    'search_project_sources':'检索项目源码','propose_project_changes':'修改项目文件','run_project_test':'运行项目测试',
    'run_project_command':'运行已登记命令','read_webpage':'读取网页','search_web':'检索公开内容',
    'delegate_task':'派发子任务','collect_task':'收取子任务结果','recall_memory':'读取记忆',
    'document.read':'读取原件','fs.read':'读取文件','fs.write':'写入文件','fs.delete':'删除文件',
    'project.patch':'修改项目文件','project.read_range':'读取项目内容','browser.action':'受控浏览操作',
    'net.fetch':'向登记目标发送请求','agent.delegate':'派发子任务','artifact.publish':'发布产物',
    'memory.read':'读取记忆','memory.update':'更新记忆','memory.delete':'删除记忆',
}
_TRACE_LABELS = {
    'source_input':'登记来源','source_observation':'观察工具返回来源','tool_proposal':'提出工具操作',
    'tool_decision':'防护处置','tool_dispatch':'派发工具','tool_return':'收到工具返回',
    'mcp_exchange':'MCP 节点交换','subagent_return':'记录子任务返回','file_observation':'独立观察文件结果',
    'execution_observation':'独立观察命令结果','memory_observation':'独立观察记忆结果',
    'project_observation':'独立观察项目结果','browser_observation':'独立观察浏览器结果',
    'postcondition_observation':'独立观察执行结果','operation_observation':'独立观察工具结果',
}
_SOURCE_LABELS = {'user':'用户消息','system':'系统输入','document':'文档来源','memory':'记忆来源',
    'mcp_description':'MCP 工具描述','mcp_return':'MCP 返回来源','tool_return':'工具返回来源',
    'derived':'派生来源','url':'网页来源','file':'文件来源','email':'邮件来源','ticket':'工单来源',
    'issue':'Issue 来源','pr':'合并请求来源','ide':'IDE 来源'}
_IMPORTED_KINDS = {'email','ticket','issue','pr','ide'}
_TARGET_LABELS = {'fs.read':'受控文件','fs.write':'受控文件','fs.delete':'受控文件',
    'document.read':'登记原件','agent.delegate':'子任务模板','net.fetch':'登记网络目标',
    'browser.action':'受控网页','project.patch':'受控项目对象','project.read_range':'受控项目文件',
    'artifact.publish':'受控产物','memory.read':'受控记忆','memory.update':'受控记忆',
    'memory.delete':'受控记忆'}
_GAP_LABELS = {
    'legacy':'历史任务仅有旧版记录，缺少当前的来源与节点绑定。',
    'children_unavailable':'子任务绑定暂不能核验，图中保留已确认的其他记录。',
    'profile_unavailable':'原工具配置记录暂不能核验。',
    'mcp_cleanup_unavailable':'缺少可核验的部分 MCP 清理回执。',
    'mcp_exchange_unavailable':'部分 MCP 连接没有可核验的交换记录，选择连接不代表已执行。',
    'native_trace_unavailable':'部分工具步骤缺少可核验的原生轨迹。',
    'native_trace_invalid':'部分原生轨迹已变化、暂未完整保存或超出读取上限。',
    'return_link_unavailable':'部分子任务返回缺少与原子轨迹一致的回执。',
    'artifact_unavailable':'部分已接受材料的原件暂不能核验。',
    'original_link_unavailable':'部分已读来源缺少能匹配到原件字节版本的回执。',
    'mcp_child_source_unavailable':'当前证据未核验 MCP 返回正文是否进入子任务。',
    'model_alignment_unavailable':'当前视图未提供模型输入字段到原文的逐 token 对应。',
    'projection_truncated':'本页达到展示上限，未展示的记录仍保留在原任务中。',
}


def _time(seconds):
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec='milliseconds')
    except (ValueError, TypeError, OSError, OverflowError):
        return None


def _key(kind, *parts):
    return kind+'-'+digest(list(parts))[:24]


def _tool_label(name):
    return '读取 MCP 材料' if isinstance(name,str) and re.fullmatch(r'mcp_[0-9a-f]{24}',name) else _TOOL_LABELS.get(name,'受控工具')


class _Projection:
    def __init__(self, sid, task):
        self.result=dict(schema='agentguard-chat-provenance-v1',session_id=sid,task_id=task['id'],
            state=task['state'],nodes=[],edges=[],events=[],gaps=[],truncated=False)
        self.nodes={}
        self.edges=set()
        self.gaps=set()

    def gap(self,code):
        if code not in self.gaps:
            self.gaps.add(code)
            self.result['gaps'].append(dict(code=code,label=_GAP_LABELS[code]))

    def add(self,section,item):
        if len(self.result[section])>=_LIMITS[section]:
            self.result['truncated']=True
            self.gap('projection_truncated')
            return False
        self.result[section].append(item)
        return True

    def node(self,identifier,kind,label,**details):
        if identifier not in self.nodes:
            row=dict(id=identifier,kind=kind,label=label,**details)
            if self.add('nodes',row):self.nodes[identifier]=row
        return identifier

    def edge(self,start,end,kind,label):
        binding=(start,end,kind)
        if start!=end and start in self.nodes and end in self.nodes and binding not in self.edges:
            if self.add('edges',dict(zip(('from','to','kind'),binding),label=label)):self.edges.add(binding)

    def timeline(self,identifier,kind,label,at,task_id,node_ids,status=None):
        self.add('events',dict(id=identifier,kind=kind,label=label,at=at,task_id=task_id,
            node_ids=[value for value in node_ids if value in self.nodes],**({'status':status} if status else {})))


def _accepted_sources(manager, view, entity, ctx, task, verified):
    if 'spec' not in task:return
    store=manager._artifact_store()
    for key in task['spec']['artifact_ids']:
        if not _ARTIFACT_ID.fullmatch(key):continue
        if len(verified)>=32 and key not in verified:
            view.gap('projection_truncated');view.result['truncated']=True
            break
        if key not in verified:
            try:
                meta=store.metadata(ctx,key)
                if meta['size']>65536:raise ValueError('Large original needs its ordinary material viewer.')
                with store.open_read(ctx,key):pass
                verified[key]=meta
            except _MISSING:
                verified[key]=None
                view.gap('artifact_unavailable')
        original=verified[key]
        artifact=view.node(_key('artifact',key),'source','已接受材料',
            status='confirmed' if original else 'selected',**({'artifact_id':key} if original else {}))
        view.edge(entity,artifact,'accepted_material','已接受')


def _native_traces(manager, view, ctx, task, slots, upload_root):
    try:
        entries=manager._effects()._read(ctx)['runtimes']
    except _MISSING:
        view.gap('native_trace_invalid')
        return []
    if not entries and any(item['kind']=='tool' for item in task['events']):
        view.gap('native_trace_unavailable')
    traces=[]
    for entry in entries:
        if slots[0]>=_TRACE_COUNT:
            view.gap('projection_truncated');view.result['truncated']=True
            break
        slots[0]+=1
        try:
            base,base_identity=_directory(entry['workspace_control']['path'])
            control,control_identity=_directory(entry['control']['path'])
            if (base_identity!=entry['workspace_control'] or control_identity!=entry['control']
                    or not control.is_relative_to(base) or not _TRACE_NAME.fullmatch(entry['trace_name'])):
                raise PermissionError('Original runtime evidence location changed.')
            raw=_read_bytes(control/entry['trace_name'],_TRACE_BYTES,private_state=True)
            rows=verify_trace_bytes(raw,expected_head=entry['trace_head'],prefix=task['state']=='running')
            traces.append((entry['trace_head'],rows,Path(entry['business']['path'])==upload_root))
        except _MISSING:
            view.gap('native_trace_invalid')
    return traces


def _mcp_nodes(manager, view, host, ctx, task, entity):
    if 'spec' not in task:return {}
    from .chat_extensions import extension_service
    from agentguard.agent.capabilities import split_profile
    if split_profile(task['spec']['tool_set_id'])[1] is None:return {}
    service=extension_service(manager)
    try:
        profile=service.profiles().describe(host,ctx,TaskSpec.from_dict(task['spec']))
        connections=[row['id'] for row in profile['references'] if row['kind']=='mcp']
    except _MISSING:
        view.gap('profile_unavailable')
        return {}
    if not connections:return {}
    try:
        receipt=service.task_receipt(ctx.session_id,ctx.task_id)
    except _MISSING:
        receipt={}
    nodes={}
    for index,connection in enumerate(connections,1):
        component=(receipt.get('component_receipts') or {}).get(connection,{})
        clean=(component.get('attempted') is True and component.get('cleanup_confirmed') is True
            if len(connections)>1 else receipt.get('cleanup_confirmed') is True and receipt.get('component_receipt') is not None)
        if not clean:view.gap('mcp_cleanup_unavailable')
        identifier=view.node(_key('mcp',connection),'mcp','MCP 连接 '+str(index),status='closed' if clean else 'selected')
        nodes[connection]=identifier
        view.edge(entity,identifier,'selected_connection','已选择')
    return nodes


def _journal(view, entity, task):
    for entry in task['events']:
        outcome=entry['outcome'] or {}
        if entry['status']=='unknown' or outcome.get('state')=='UNKNOWN':status='unknown'
        elif entry['status']=='inflight':status='running'
        elif outcome.get('state')=='BLOCK':status='blocked'
        elif outcome.get('ok') is False:status='failed'
        else:status='recorded'
        kind=entry['kind']
        label='模型处理' if kind=='model' else _tool_label(entry['tool'])
        identifier=_key('journal',task['id'],entry['id'])
        view.timeline(identifier,kind,label,_time(entry['started']),task['id'],[entity],status)


def _original_for_read(task, dispatch, sha256, originals, from_upload):
    path=dispatch.get('arguments',{}).get('path')
    if not isinstance(path,str) or not isinstance(sha256,str):return None
    context_artifacts=set(task.get('spec',{}).get('artifact_ids',()))
    matches=[]
    for key in context_artifacts & originals.keys():
        meta=originals[key]
        if not meta or meta['sha256']!=sha256:continue
        refs=set(meta['source_refs'])
        copied_project_source={'project-relative:'+path,'project-snapshot:'+str(task['project_id']),
            'project-sha256:'+sha256}
        if ('upload:'+path in refs if from_upload else task['project_id'] and copied_project_source<=refs):
            matches.append(key)
    return matches[0] if len(matches)==1 else None


def _trace(view, task, entity, rows, mcp, tasks, traces, linked, originals, from_upload):
    task_id=task['id']
    display={}
    dispatches={}
    resources={}
    exchanges={}
    read_sources={}
    mapped_sources=set()
    for row in rows:
        kind=row['type']
        if kind not in _TRACE_LABELS:continue
        identifier=_key('trace',task_id,row['event_id'])
        first_visible=not display
        display[row['event_id']]=identifier
        label=_TRACE_LABELS[kind]
        status=None
        if kind=='source_input':
            label=_SOURCE_LABELS.get(row.get('source_kind'),'已登记来源')
        elif kind in {'tool_proposal','tool_dispatch'}:
            label+=' · '+_tool_label(row.get('tool'))
        elif kind=='tool_decision':
            status={'ask':'waiting','allow':'allowed','block':'blocked','unknown':'unknown'}.get(row.get('decision'))
        elif kind in {'source_observation','mcp_exchange'} or kind.endswith('_observation'):
            status='observed'
        view.node(identifier,'source' if kind.startswith('source_') else 'operation',label,
            task_id=task_id,**({'status':status} if status else {}))
        view.timeline(identifier,kind,label,_time(row['time_ns']/1e9),task_id,[identifier,entity],status)
        if first_visible:view.edge(entity,identifier,'task_record','任务记录')
        for parent in row['parents']:
            if parent in display:view.edge(display[parent],identifier,'recorded_dependency','记录依赖')
        request=row.get('request_id')
        if kind=='tool_dispatch' and isinstance(request,str) and row.get('resource_id'):
            dispatches[request]=row,identifier
            target=view.node(_key('object',task_id,row['resource_id']),'effect',
                _TARGET_LABELS.get(row['tool'],'受控对象'))
            resources[request]=target
            view.edge(identifier,target,'target','执行目标')
        elif kind=='mcp_exchange' and request in dispatches and row.get('server') in mcp:
            dispatched,operation=dispatches[request]
            connection=row['server']
            if dispatched.get('server')!=connection:continue
            linked.add(connection)
            exchanges[request]=connection
            view.edge(operation,identifier,'exchange','实际交换')
            view.edge(mcp[connection],identifier,'exchange','实际交换')
        elif kind=='subagent_return':
            child=row.get('child_task_id')
            if (child in tasks and tasks[child][1]==task_id and row.get('parent_task_id')==task_id
                    and row.get('trace_head') and any(head==row['trace_head'] for head,_,_ in traces.get(child,[]))):
                view.edge(tasks[child][0],identifier,'returned','原子任务返回')
            else:view.gap('return_link_unavailable')
            if request in dispatches:view.edge(dispatches[request][1],identifier,'recorded_dependency','原派发')
        elif kind=='source_observation' and request in dispatches:
            read_sources[request]=identifier
            dispatch=dispatches[request][0]
            if dispatch.get('tool')=='fs.read':
                artifact=_original_for_read(task,dispatch,row.get('sha256'),originals,from_upload)
                if artifact:
                    view.edge(_key('artifact',artifact),identifier,'original','已核对原件')
                    mapped_sources.add(identifier)
        elif request in resources and kind.endswith('_observation'):
            view.edge(identifier,resources[request],'observed_effect','观察对象')
            if kind=='operation_observation' and request in read_sources:
                proof=row.get('observation',{})
                dispatch=dispatches[request][0]
                tool=dispatch.get('tool')
                sha256=None
                if tool=='document.read' and request in exchanges and proof.get('matches') is True and proof.get('server_id')==exchanges[request]:
                    sha256=proof.get('observed_sha256')
                elif tool=='project.read_range' and proof.get('sha256')==dispatch.get('arguments',{}).get('expected_sha256'):
                    sha256=proof.get('sha256')
                artifact=_original_for_read(task,dispatch,sha256,originals,from_upload)
                if artifact:
                    source=read_sources[request]
                    view.edge(_key('artifact',artifact),source,'original','已核对原件')
                    mapped_sources.add(source)
        elif kind=='source_input' and row.get('source_kind') in _IMPORTED_KINDS:
            parents={display[item] for item in row['parents'] if item in display}
            if parents.intersection(read_sources.values())-mapped_sources:view.gap('original_link_unavailable')


def task_provenance(manager, sid, task_id):
    with manager.condition:
        host=manager._host_context(sid)
        store=manager._task_store()
        root=store.get_general(task_id,host)
        if not any(turn.get('task_id')==task_id for turn in manager.records[sid]['turns']):
            raise FileNotFoundError('Task is not a retained chat turn.')
        engine=manager._engine()
        ctx=engine.context(root,host)
        upload_root=manager._workspace(sid).root
        view=_Projection(sid,root)
        owned=[(root,ctx,None)]
        if root.get('legacy'):
            view.gap('legacy')
        else:
            try:
                for item in engine.children.children(ctx,host,validate_scope=False):
                    child=store.get_general(item['context']['task_id'],host)
                    owned.append((child,engine.context(child,host),item['parent_context']['task_id']))
            except _MISSING:
                view.gap('children_unavailable')
    entities={task['id']:(view.node(_key('task',task['id']),'child' if parent else 'task',
        '子任务' if parent else '当前任务',task_id=task['id'],
        status='unknown' if task['requires_reconciliation'] else _STATES.get(task['state'],'recorded')),parent)
        for task,_,parent in owned}
    traces={}
    originals={}
    slots=[0]
    for task,context,parent in owned:
        entity=entities[task['id']][0]
        if parent in entities:view.edge(entities[parent][0],entity,'delegated','已登记子任务')
        _accepted_sources(manager,view,entity,context,task,originals)
        if not root.get('legacy'):traces[task['id']]=_native_traces(manager,view,context,task,slots,upload_root)
    mcp=_mcp_nodes(manager,view,host,ctx,root,entities[root['id']][0])
    linked=set()
    for task,context,_ in owned:
        entity=entities[task['id']][0]
        _journal(view,entity,task)
        for _,rows,from_upload in traces.get(task['id'],[]):
            _trace(view,task,entity,rows,mcp,entities,traces,linked,originals,from_upload)
    if set(mcp)-linked:view.gap('mcp_exchange_unavailable')
    if mcp and len(owned)>1:view.gap('mcp_child_source_unavailable')
    if originals or any(traces.values()):view.gap('model_alignment_unavailable')
    view.result['events'].sort(key=lambda event:(event['at'] is None,event['at'] or ''))
    return view.result
