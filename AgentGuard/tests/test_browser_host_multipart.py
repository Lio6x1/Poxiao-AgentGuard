"""Synthetic worker/network peers, actual original host guard and gateway."""
import base64
import copy
import hashlib
from io import BytesIO
import time
import pytest
from tests.test_project_ranges import project,context
from tests.test_project_guarded_ranges import make_host
from tests.test_browser_authority import form_controller
from tests.test_browser_supervisor import Docker,Transport,IMAGE
from tests.test_browser_forms import multipart


@pytest.mark.parametrize('threaded',[False,True])
@pytest.mark.parametrize('extra_part',[False,True])
def test_actual_guard_supervisor_gateway_checks_wire_multipart_before_dns(project,extra_part,threaded,monkeypatch):
    from agentguard.agent.browser_sessions import BrowserSessions
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from agentguard.workspaces.execution import ExecutionCapacity
    from agentguard.tools.browser_network import BrowserNetworkGateway
    from agentguard.core.chat_stream import ChatStreamError
    from judge_ui.chat_browser import BrowserToolHost
    from tests.test_browser_contracts import scope
    ctx=context();root=project.registry.state_root
    sessions=BrowserSessions(root/'actual-sessions');original_scope=scope(ctx,methods=('GET','HEAD','POST'))
    session=sessions.prepare(ctx,original_scope)['id'];page=sessions.reserve_page(ctx,session,'https://example.com')['id']
    fixture=form_controller(root/'view-fixture',upload=True,encoding='multipart/form-data')
    view=copy.deepcopy(fixture.view);view['page_id']=page
    base=make_host(project);source=base.ledger.register('original file','user','user://accepted-file');base.sources.append(source.source_id)
    artifacts=ArtifactStore(root/'multipart-artifacts')
    ref=artifacts.ingest(ctx,BytesIO(b'original file'),name='material.txt',mime='text/plain',source_refs=(source.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'multipart-case','Send the accepted attachment and the exact message.',artifact_ids=(ref.id,))
    rows=[dict(name='message',kind='text',text='hello\nworld'),dict(name='attachment',kind='file',
        artifact_id=ref.id,mime_type=ref.mime,body=b'original file',sha256=ref.sha256,size=ref.size)]
    sent_rows=rows+[dict(name='extra',kind='text',text='unapproved')] if extra_part else rows
    body,ctype=multipart(sent_rows);docker=Docker()
    class Worker(Transport):
        def __init__(self,docker):super().__init__(docker);self.actions=0
        def request(self,operation,arguments,**options):
            if operation=='hello':return super().request(operation,arguments,**options)
            if operation=='snapshot':return copy.deepcopy(view)
            assert operation=='action';self.actions+=1;call='call-'+format(self.actions,'024x');options['on_dispatch'](call)
            if arguments['action']=='submit':
                request=dict(page_id=page,url='https://example.com/submit',method='POST',resource_type='document',
                    body_base64=base64.b64encode(body).decode(),request_id='net-'+'7'*24,scope_digest=ctx.scope_digest,
                    cause_call_id=call,request_version=2,content_type=ctype)
                if threaded:
                    import threading
                    errors=[]
                    def perform():
                        try:list(options['network_handler'](request))
                        except Exception as error:errors.append(error)
                    thread=threading.Thread(target=perform);thread.start();thread.join(10)
                    assert not thread.is_alive()
                    if errors:raise errors[0]
                else:list(options['network_handler'](request))
            view['revision']=('b' if self.actions==1 else 'c')*64
            return dict(page_id=page,before_revision=arguments['revision'],node_id=arguments['node_id'],action=arguments['action'],
                approval_digest=arguments['approval_digest'],action_status='observed',observed_at=int(time.time()),
                network_complete=True,blocked_resources=0)
    capacity=ExecutionCapacity(root/'multipart-capacity',available=lambda:16*1024**3)
    supervisor=BrowserSupervisor(root/'multipart-runtime',sessions,cli=docker,capacity=capacity,transport_factory=lambda *a,**k:Worker(docker))
    docker.get_record=lambda:supervisor._row['container']
    class HTTP:
        def __init__(self):self.calls=[]
        def fetch(self,url,**options):
            self.calls.append((url,options));options['account_bytes'](2)
            return dict(url=url,status=200,headers={'content-type':'text/plain'},body=b'ok',sha256=hashlib.sha256(b'ok').hexdigest())
    client=HTTP();host=BrowserToolHost(base,context=ctx,supervisor=supervisor,session_id=session,task_spec=spec,artifacts=artifacts)
    supervisor.start(ctx,session,IMAGE);supervisor._gateway=BrowserNetworkGateway(original_scope,session,client=client)
    runtime=host._ensure();original_active=runtime.effect_reconciler.require_active_dispatch
    def active(*args,**kwargs):
        from agentguard.core.api_capacity import limit,PROFILE
        assert limit('trace_record_bytes',256*1024)==PROFILE['trace_record_bytes']
        return original_active(*args,**kwargs)
    monkeypatch.setattr(runtime.effect_reconciler,'require_active_dispatch',active)
    try:
        host.snapshot(page)
        assert host.act(page_id=page,revision='a'*64,node_id='node-'+'3'*24,action='upload',values={'artifact_id':ref.id})['ok']
        args=dict(page_id=page,revision='b'*64,node_id='node-'+'2'*24,action='submit',values={
            'fields':[dict(node_id='node-'+'1'*24,text='hello\nworld')],'uploads':[dict(node_id='node-'+'3'*24,artifact_id=ref.id)]})
        if extra_part:
            with pytest.raises(ChatStreamError):host.act(**args)
            assert not client.calls
            with pytest.raises(RuntimeError):base.runtime.effect_reconciler.require_resolved()
        else:
            result=host.act(**args)
            assert result['ok'] and result['business_status']=='unverified' and len(client.calls)==1
            assert client.calls[0][1]['body']==body and client.calls[0][1]['content_type']==ctype
            receipt=result['network_receipts'][0]
            assert receipt['request']['body_sha256']==hashlib.sha256(body).hexdigest()
            assert receipt['request']['content_type']==ctype
            base.runtime.effect_reconciler.require_resolved()
    finally:supervisor.close(ctx,session);base.close()
