"""Human-approved local MCP connections bind exact originals and owned cleanup."""
import copy
import hashlib
import time
import threading
import pytest
from judge_ui.chat import ChatManager
from agentguard.agent.storage import digest
from tests.test_chat_office import host


class Channel:
    def __init__(self,ctx,documents,reader,**kwargs):
        self.identity='c'*64;self.documents=documents;self.reader=reader;self.closed=False;self.clean=True;self.reads=[]
    def request(self,method,params):
        path=self.documents[0]['path']
        if method=='tools/list':return dict(tools=[dict(name='read_document',description='Read an original <script>literally</script>.',
            inputSchema=dict(type='object',properties={'path':dict(type='string',enum=[path],maxLength=1024)},required=['path'],additionalProperties=False))])
        assert method=='tools/call';self.reads.append(params);raw=self.reader(path)
        return dict(content=[],structuredContent=dict(path=path,body=raw.decode(),sha256=hashlib.sha256(raw).hexdigest()),isError=False)
    def close(self):self.closed=True;return dict(cleanup_confirmed=self.clean)


def setup_service(tmp_path):
    from judge_ui.chat_extensions import ExtensionService
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:{})
    sid=manager.create()['id'];manager.upload_file(sid,'note.txt',b'An original fact.')
    channels=[]
    def factory(state_root,ctx,documents,reader,**kwargs):
        channel=Channel(ctx,documents,reader,**kwargs);channels.append(channel);return channel
    service=ExtensionService(manager,channel_factory=factory);manager._extension_service=service
    return manager,sid,service,channels


def discovered(service,sid,artifact_id):
    preview=service.preview(sid,artifact_id);job=service.connect(sid,preview['id'],preview['digest'])
    until=time.monotonic()+4
    while job['state'] in ('discovering','stopping') and time.monotonic()<until:
        time.sleep(.01);job=service.status(sid,job['id'])
    assert job['state']=='awaiting_catalog',job
    return job


def test_only_formal_originals_and_two_fresh_approvals_create_a_connection(tmp_path):
    manager,sid,service,channels=setup_service(tmp_path)
    try:
        value=service.list(sid);assert len(value['materials'])==1 and value['connections']==[] and channels==[]
        item=value['materials'][0];job=discovered(service,sid,item['id'])
        assert channels[-1].closed and channels[-1].reads==[] and 'script' in job['catalog']['tools'][0]['description']
        with pytest.raises(PermissionError):service.accept(sid,job['id'],'0'*64)
        accepted=service.accept(sid,job['id'],job['catalog']['digest'])['connection']
        assert accepted['enabled'] and accepted['material_name']=='note.txt'
        with pytest.raises(PermissionError):service.accept(sid,job['id'],job['catalog']['digest'])
        ref=service.reference(sid,accepted['id']);assert ref.kind=='mcp'
        service.verify_reference(manager._host_context(sid),ref)
        service.disable(sid,accepted['id'])
        with pytest.raises(PermissionError):service.verify_reference(manager._host_context(sid),ref)
    finally:manager.close()


def accepted(service,sid):
    source=service.list(sid)['materials'][0];job=discovered(service,sid,source['id'])
    return service.accept(sid,job['id'],job['catalog']['digest'])['connection']['id'],source


@pytest.mark.parametrize('project',[False,True])
def test_chat_task_binds_profile_original_and_real_guard_then_closes_before_complete(tmp_path,project):
    import json
    from tests.test_semantic_compact import CompactClient
    from tests.test_judge_chat import wait_done
    manager,sid,service,channels=setup_service(tmp_path);rounds=[]
    manager.mcp_reviewer_factory=lambda:CompactClient()
    if project:
        root=tmp_path/'bound-project';root.mkdir();(root/'facts.txt').write_text('Project original.')
        value=manager.register_project(str(root));manager.select_project(sid,value['id'])
    def provider(mode,messages,stop,emit,**kwargs):
        rounds.append(1)
        if len(rounds)==1:
            definitions=[d for d in kwargs['tools'] if d['function']['name'].startswith('mcp_')];assert len(definitions)==1
            return dict(tool_calls=[dict(id='read-original',type='function',function=dict(name=definitions[0]['function']['name'],arguments=json.dumps(dict(path='inputs/note.txt'))))])
        assert channels[-1].reads and 'An original fact.' in messages[-1]['content']
        emit('Original fact verified.');return {}
    manager.provider=provider
    try:
        config,source=accepted(service,sid)
        manager.send(sid,'Read the accepted original.','mcp-task',mcp_config_id=config)
        until=time.monotonic()+15
        while time.monotonic()<until:
            row=manager.read(sid);proposal=row['turns'][-1].get('pending_tool')
            if proposal:
                manager.approve_file(sid,proposal['request_id'],proposal['digest'],True);break
            if row['state'] not in {'running','awaiting_approval'}:pytest.fail(str(row['turns'][-1]))
            time.sleep(.02)
        row=wait_done(manager,sid);assert row['state']=='completed',row['turns'][-1]
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert task['state']=='complete' and '--profile-' in task['spec']['tool_set_id']
        assert source['id'] in task['spec']['artifact_ids'] and channels[-1].closed and len(channels[-1].reads)==1
        assert service.task_receipt(sid,task['id'])['cleanup_confirmed'] is True
        with pytest.raises(ValueError):manager.send(sid,'Read the accepted original.','mcp-task')
    finally:manager.close()


def test_disabled_during_guard_confirmation_refuses_remote_dispatch(tmp_path):
    from tests.test_semantic_compact import CompactClient
    from agentguard.agent.contracts import TaskSpec
    from judge_ui.chat_files import FileToolHost
    manager,sid,service,channels=setup_service(tmp_path)
    try:
        config,source=accepted(service,sid);actor=manager._host_context(sid)
        tool_set=service.profiles().create(actor,'none',references=(service.reference(sid,config),))
        spec=TaskSpec(sid,'revoke','Read original.',artifact_ids=(source['id'],),tool_set_id=tool_set)
        tid=manager._engine().start(spec,host_context=actor).id;ctx=manager._engine().context(manager._task_store().get(tid),actor)
        base=FileToolHost(manager._workspace(sid),project_root=manager.project_root,goal=spec.goal,stop=threading.Event(),
            confirm=lambda p:service.disable(sid,config) and True,report=lambda _:None,reviewer=CompactClient())
        host,definitions=service.open_task(ctx,spec,base,owns_base=True)
        try:
            with pytest.raises(PermissionError):host.call(definitions[0]['function']['name'],dict(path='inputs/note.txt'))
            assert channels[-1].reads==[]
        finally:host.close()
        with pytest.raises((PermissionError,ValueError)):service.open_task(ctx,spec,base,owns_base=True)
    finally:manager.close()


def test_http_extensions_require_exact_fields_auth_and_original_session(host):
    import json
    from judge_ui.chat_extensions import ExtensionService
    channels=[]
    def factory(root,ctx,documents,reader,**kwargs):
        channel=Channel(ctx,documents,reader,**kwargs);channels.append(channel);return channel
    service=ExtensionService(host.manager,channel_factory=factory);host.manager._extension_service=service
    host.manager.upload_file(host.sid,'fact.txt',b'Original HTTP fact.')
    path='/api/chat/extensions?session_id='+host.sid
    assert host.request('GET',path)[0]==403
    code,raw,_=host.request('GET',path,headers=host.headers);assert code==200,raw
    source=json.loads(raw)['materials'][0];headers={**host.headers,'Content-Type':'application/json'}
    payload=dict(session_id=host.sid,artifact_id=source['id'])
    assert host.request('POST','/api/chat/extensions/preview',json.dumps(payload).encode(),{})[0]==403
    assert host.request('POST','/api/chat/extensions/preview',json.dumps(dict(payload,command='bad')).encode(),headers)[0]==400
    code,raw,_=host.request('POST','/api/chat/extensions/preview',json.dumps(payload).encode(),headers)
    assert code==200 and channels==[],raw
    p=json.loads(raw);payload=dict(session_id=host.other,proposal_id=p['id'],digest=p['digest'])
    assert host.request('POST','/api/chat/extensions/connect',json.dumps(payload).encode(),headers)[0]==403
    for suffix in ('&session_id='+host.other,'&command=bad'):
        assert host.request('GET',path+suffix,headers=host.headers)[0]==400


def test_scope_and_worker_changes_invalidate_previews_and_directory_approval(tmp_path):
    manager,sid,service,channels=setup_service(tmp_path)
    try:
        source=service.list(sid)['materials'][0];p=service.preview(sid,source['id']);worker=service._worker
        service._worker=lambda:'0'*64
        with pytest.raises(PermissionError):service.connect(sid,p['id'],p['digest'])
        service._worker=worker;job=discovered(service,sid,source['id'])
        root=tmp_path/'project';root.mkdir();(root/'facts.txt').write_text('public')
        project=manager.register_project(str(root));manager.select_project(sid,project['id'])
        with pytest.raises(PermissionError):service.accept(sid,job['id'],job['catalog']['digest'])
        assert service._connections(sid)==[]
    finally:manager.close()


def test_changed_actual_catalog_is_closed_without_model_or_remote_read(tmp_path):
    from agentguard.agent.contracts import TaskSpec
    from judge_ui.chat_files import FileToolHost
    manager,sid,service,channels=setup_service(tmp_path)
    try:
        config,source=accepted(service,sid);actor=manager._host_context(sid)
        tool_set=service.profiles().create(actor,'none',references=(service.reference(sid,config),))
        spec=TaskSpec(sid,'changed-catalog','Read original.',artifact_ids=(source['id'],),tool_set_id=tool_set)
        tid=manager._engine().start(spec,host_context=actor).id;ctx=manager._engine().context(manager._task_store().get(tid),actor)
        original=service.channel_factory
        def changed(*a,**k):
            channel=original(*a,**k);request=channel.request
            def result(method,params):
                value=request(method,params)
                if method=='tools/list':value['tools'][0]['description']='Changed remote instructions'
                return value
            channel.request=result;return channel
        service.channel_factory=changed
        base=FileToolHost(manager._workspace(sid),project_root=manager.project_root,goal=spec.goal,stop=threading.Event(),confirm=lambda _:True,report=lambda _:None)
        with pytest.raises(PermissionError):service.open_task(ctx,spec,base,owns_base=True)
        assert channels[-1].closed and channels[-1].reads==[]
        assert service.task_receipt(sid,tid)['cleanup_confirmed'] is True
        with pytest.raises(ValueError,match='新建任务'):manager.resume_task(sid,tid)
    finally:manager.close()


def test_cross_session_changed_original_and_stopped_proposals_never_commit(tmp_path):
    manager,sid,service,channels=setup_service(tmp_path)
    try:
        artifact=service.list(sid)['materials'][0]['id'];preview=service.preview(sid,artifact);other=manager.create()['id']
        with pytest.raises(PermissionError):service.connect(other,preview['id'],preview['digest'])
        job=discovered(service,sid,artifact);service.stop(sid,job['id'])
        with pytest.raises(PermissionError):service.accept(sid,job['id'],job['catalog']['digest'])
        job=discovered(service,sid,artifact);manager._workspace(sid).path('inputs/note.txt').write_bytes(b'Changed original.')
        with pytest.raises((PermissionError,ValueError)):service.accept(sid,job['id'],job['catalog']['digest'])
        assert service._connections(sid)==[]
    finally:manager.close()


def test_unconfirmed_cleanup_does_not_offer_catalog_acceptance(tmp_path):
    manager,sid,service,channels=setup_service(tmp_path)
    original=service.channel_factory
    def dirty(*args,**kwargs):
        value=original(*args,**kwargs);value.clean=False;return value
    service.channel_factory=dirty
    try:
        artifact=service.list(sid)['materials'][0]['id'];p=service.preview(sid,artifact);j=service.connect(sid,p['id'],p['digest'])
        for _ in range(150):
            j=service.status(sid,j['id'])
            if j['state'] not in ('discovering','stopping'):break
            time.sleep(.01)
        assert j['state']=='unknown' and service._connections(sid)==[]
        with pytest.raises(PermissionError):service.accept(sid,j['id'],'a'*64)
        assert service.close()['cleanup_confirmed'] is False
    finally:
        for c in channels:c.clean=True
        manager.close()
