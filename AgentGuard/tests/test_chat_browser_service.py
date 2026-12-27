"""Optional browser chat wiring uses the original task; no native components."""
import importlib
from pathlib import Path
import threading

import pytest

IMAGE='sha256:'+'b'*64
ROOT=Path(__file__).resolve().parents[1]


def module():return importlib.import_module('judge_ui.chat_browser_service')


def test_browser_named_toolset_suffix_preserves_existing_project_general_search():
    from judge_ui.chat_projects import project_tool_definitions,has_general_tools
    from judge_ui.chat_search import has_search_tools
    browser=module()
    assert browser.has_browser_tools('browser') and browser.has_browser_tools('project-git-general-search-browser')
    assert not browser.has_browser_tools('general-search')
    assert has_general_tools('project-git-general-search-browser')
    assert has_search_tools('project-git-general-search-browser')
    assert project_tool_definitions('project-git-general-search-browser') == project_tool_definitions('project-git')
    names={d['function']['name'] for d in browser.BROWSER_TOOLS}
    assert names == {'browser_open','browser_snapshot','browser_act','browser_screenshot','browser_download','verify_browser_citations'}
    open_schema=next(d['function']['parameters'] for d in browser.BROWSER_TOOLS if d['function']['name']=='browser_open')
    assert 'owner_id' not in open_schema['properties'] and 'image_id' not in open_schema['properties']


@pytest.mark.parametrize('enabled,expected',[(False,'none'),(True,'browser')])
def test_browser_only_turn_freezes_scope_without_file_tools_or_native_start(tmp_path,monkeypatch,enabled,expected):
    from judge_ui.chat import ChatManager
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    monkeypatch.setattr(BrowserSupervisor,'start',lambda *a,**k:pytest.fail('Unused browser must not start'))
    observed=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        observed.append({row['function']['name'] for row in tools or []})
        emit('Based on available tools.');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chat',provider=provider,project_state_root=tmp_path/'state',browser_image=IMAGE)
    try:
        sid=manager.create()['id']
        module().configure_browser(manager,sid,['example.com'],allow_post=True)
        manager.send(sid,'Read approved public sources.','request-one',browser=enabled)
        with manager.condition:assert manager.condition.wait_for(lambda:manager.active is None,timeout=10)
        row=manager.read(sid);turn=row['turns'][-1];task=manager._task_store().get(turn['task_id'])
        assert row['state']=='completed',row
        assert task['spec']['tool_set_id']==expected and task['used']=={'model_requests':1,'tool_calls':0}
        assert 'write_file' not in observed[0] and ('browser_open' in observed[0]) is enabled
        if enabled:assert turn['browser_configuration']=={'image_id':IMAGE,'origins':['https://example.com'],'methods':['GET','HEAD','POST']}
    finally:manager.close()


def test_missing_browser_image_does_not_disable_plain_chat_and_explicit_browser_refuses(tmp_path):
    from judge_ui.chat import ChatManager
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:{},project_state_root=tmp_path/'state',browser_image='')
    try:
        sid=manager.create()['id'];module().configure_browser(manager,sid,['example.com'],allow_post=False)
        assert module().browser_settings(manager,sid)['available'] is False
        with pytest.raises(ValueError):manager.send(sid,'Open browser.','request-one',browser=True)
        assert manager.active is None and manager.read(sid)['turns']==[]
    finally:manager.close()


def test_browser_configuration_http_uses_existing_local_token_boundary(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_http import ChatHTTP
    class Handler:
        headers={}
        def reply(self,status,body):return status,body
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',browser_image=IMAGE)
    try:
        sid=manager.create()['id'];http=ChatHTTP(manager,'host-token');handler=Handler()
        assert http.get(handler,'/api/chat/browser','session_id='+sid)[0]==403
        handler.headers={'X-Judge-Token':'host-token'}
        assert http.post(handler,'/api/chat/browser',{'session_id':sid,'allowed_hosts':['example.com'],'allow_post':False})[0]==200
        value=http.get(handler,'/api/chat/browser','session_id='+sid)
        assert value[0]==200 and value[1]['origins']==['https://example.com']
        assert http.post(handler,'/api/chat/browser',{'session_id':sid,'allowed_hosts':['example.com'],'image_id':'model-choice'})[0]==400
    finally:manager.close()


def test_browser_adapter_installs_binding_before_any_base_effect_and_stays_lazy(tmp_path):
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_files import Workspace
    from agentguard.agent.contracts import TaskContext,TaskSpec
    from agentguard.agent.artifacts import ArtifactStore
    sid='chat-'+'a'*24;ctx=TaskContext('owner-test',sid,'task-'+'a'*24,'task-'+'a'*24,'c'*64)
    base=GeneralToolHost(Workspace(tmp_path/'chat',sid),project_root=ROOT,goal='Read.',
        stop=threading.Event(),confirm=lambda p:True,report=lambda e:None)
    original=base.configure_runtime;calls=[]
    class Supervisor:
        def __init__(self,path,sessions):self.sessions=sessions
        def bind_action_authorizer(self,callback):self.authorizer=callback
        def start(self,*args,**kwargs):calls.append('start')
        def close(self,*args):calls.append('close');return {'cleanup_confirmed':True}
    adapter=module().BrowserServiceHost(base,context=ctx,task_spec=TaskSpec(sid,'original','Read.',tool_set_id='browser'),
        artifacts=ArtifactStore(tmp_path/'artifacts'),state_root=tmp_path/'state',
        configuration={'image_id':IMAGE,'origins':['https://example.com'],'methods':['GET','HEAD']},supervisor_factory=Supervisor)
    try:
        assert base.configure_runtime != original and adapter.ledger is base.ledger
        assert base.runtime is None and calls==[]
    finally:adapter.close();base.close()
    assert calls==[]


def test_browser_frontend_is_in_explicit_asset_allowlist_and_defaults_off():
    from judge_ui.server import ASSET_TYPES,ASSETS
    assert ASSET_TYPES.get('chat_browser.js')=='text/javascript'
    assert (ASSETS/'chat_browser.js').is_file()
    html=(ASSETS/'chat.html').read_text(encoding='utf-8')
    assert '/assets/chat_browser.js' in html and 'id="browser-mode"' in html
    assert 'id="browser-mode" type="checkbox" checked' not in html


def test_browser_panel_discards_stale_session_response_and_renders_literal_settings():
    import os,shutil,subprocess
    binary=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:pytest.skip('Node is required for this offline frontend check.')
    result=subprocess.run([binary,'tests/chat_browser_frontend.cjs'],cwd=ROOT,capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr


def test_browser_only_open_exposes_only_accepted_artifact_metadata_for_upload(tmp_path):
    from io import BytesIO
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_files import Workspace
    from agentguard.agent.contracts import TaskContext,TaskSpec
    from agentguard.agent.artifacts import ArtifactStore
    sid='chat-'+'a'*24;ctx=TaskContext('owner-test',sid,'task-'+'a'*24,'task-'+'a'*24,'c'*64)
    base=GeneralToolHost(Workspace(tmp_path/'chat',sid),project_root=ROOT,goal='Upload accepted facts.',
        stop=threading.Event(),confirm=lambda p:True,report=lambda e:None)
    store=ArtifactStore(tmp_path/'artifacts')
    accepted=store.ingest(ctx,BytesIO(b'Accepted facts'),name='facts.txt',mime='text/plain',source_refs=('upload:inputs/facts.txt',),intake=True)
    unaccepted=store.ingest(ctx,BytesIO(b'Other conversation material'),name='other.txt',mime='text/plain',source_refs=('upload:inputs/other.txt',),intake=True)
    class Supervisor:
        def __init__(self,path,sessions):self.sessions=sessions
        def bind_action_authorizer(self,callback):pass
    adapter=module().BrowserServiceHost(base,context=ctx,
        task_spec=TaskSpec(sid,'original','Upload facts.',artifact_ids=(accepted.id,),tool_set_id='browser'),
        artifacts=store,state_root=tmp_path/'state',configuration={'image_id':IMAGE,'origins':['https://example.com'],'methods':['GET','HEAD']},
        supervisor_factory=Supervisor)
    source=base.ledger.register('Public page.','url','https://example.com/form')
    view={'page_id':'page-'+'a'*24,'source_ref':source.source_id}
    adapter.bound._retained_snapshots[source.source_id]={'source_ref':source.source_id,'url':'https://example.com/form','revision':'d'*64,'observed_at':1}
    adapter._start=lambda:None
    adapter.bound.open=lambda **options:{'ok':True,'snapshot':view,'network_receipts':[]}
    try:
        result=adapter.call('browser_open',{'url':'https://example.com/form'})
        assert result['accepted_artifacts']==[{'id':accepted.id,'name':'facts.txt','mime':'text/plain','size':accepted.size,'sha256':accepted.sha256}]
        assert unaccepted.id not in str(result) and 'inputs/facts.txt' not in str(result)
        assert 'write_file' not in {row['function']['name'] for row in module().BROWSER_TOOLS}
    finally:adapter.close();base.close()


def test_service_cross_origin_download_uses_original_private_receipt_and_rejects_forgery(tmp_path):
    """Integration baseline added after core typed-proof RED, not live proof."""
    import copy,hashlib
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_files import Workspace
    from agentguard.agent.contracts import TaskContext,TaskSpec
    from agentguard.agent.artifacts import ArtifactStore
    sid='chat-'+'a'*24;ctx=TaskContext('owner-test',sid,'task-'+'a'*24,'task-'+'a'*24,'c'*64)
    base=GeneralToolHost(Workspace(tmp_path/'chat',sid),project_root=ROOT,goal='Download approved file.',
        stop=threading.Event(),confirm=lambda p:True,report=lambda e:None)
    body=b'Original file.'
    receipt={'proposal_id':'proposal-'+'b'*24,'request_id':'net-'+'c'*24,'call_id':'call-'+'d'*24,
        'request':{'url':'https://files.example.com/facts.txt?private=TOKEN','method':'GET'},
        'response_sha256':hashlib.sha256(body).hexdigest(),'response_size':len(body),'observed_at':2,'status':200,'complete':True}
    class Supervisor:
        def __init__(self,path,sessions):self.sessions=sessions;self.reply={'receipt':copy.deepcopy(receipt),'body':body,'headers':{'content-type':'text/plain'}}
        def bind_action_authorizer(self,callback):pass
        def response_receipt(self,context,session,proposal,request):
            assert context==ctx and proposal==receipt['proposal_id'] and request==receipt['request_id']
            return copy.deepcopy(self.reply)
    store=ArtifactStore(tmp_path/'artifacts')
    adapter=module().BrowserServiceHost(base,context=ctx,task_spec=TaskSpec(sid,'original','Download.',tool_set_id='browser'),
        artifacts=store,state_root=tmp_path/'state',configuration={'image_id':IMAGE,'origins':['https://example.com','https://files.example.com'],'methods':['GET','HEAD']},
        supervisor_factory=Supervisor)
    page=adapter.sessions.reserve_page(ctx,adapter.session_id,'https://example.com')
    sources=[]
    for text,revision,observed in [('Original page.','e'*64,1),('Post action page.','f'*64,3)]:
        source=base.ledger.register(text,'url','https://example.com/page');sources.append(source.source_id)
        adapter.bound._retained_snapshots[source.source_id]={'source_ref':source.source_id,'url':'https://example.com/page','revision':revision,'observed_at':observed}
    adapter.citations.register_snapshot(ctx,sources[0]);adapter._start=lambda:None
    try:
        result=adapter._result({'ok':True,'action':{'action_status':'observed','approval_digest':'a'*64},
            'snapshot':{'page_id':page['id'],'source_ref':sources[1]},'network_receipts':[receipt]},sources[0])
        assert 'TOKEN' not in str(result)
        identifier=result['download_receipts'][0]['receipt_ref']
        output=adapter.call('browser_download',{'receipt_ref':identifier,'name':'facts.txt'})
        assert output['ok'] and output['executed'] is False
        with store.open_read(ctx,output['artifact']['id']) as stream:assert stream.read()==body
        row=adapter._download_receipt(ctx,identifier)
        with pytest.raises(PermissionError):adapter._download_destination(ctx,row|{'url':'https://evil.example/facts.txt'})
        adapter.supervisor.reply['receipt']['proposal_id']='proposal-'+'0'*24
        with pytest.raises(PermissionError):adapter._download_destination(ctx,row)
    finally:adapter.close();base.close()


def test_combined_catalog_enrolls_only_original_lazy_search_hits_without_native_browser(tmp_path):
    from types import SimpleNamespace
    from tests.test_chat_search import hosts
    from judge_ui.chat_general import GENERAL_TOOLS,_tool
    from judge_ui.chat_search import SEARCH_TOOLS
    from agentguard.agent.tools import ToolCatalog
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.core.provenance import SourceLedger
    base,search,client,_=hosts(tmp_path)
    ledger=SourceLedger();parent=ledger.register('Project source facts.','ide','fixture://project').source_id
    project=SimpleNamespace(ledger=ledger,sources=[parent],runtime=None,call=lambda *a:{'ok':True},close=lambda:None)
    catalog=ToolCatalog(search.context)
    catalog.register(_tool('project_fixture','Read fixture.',{}),project)
    for definition in GENERAL_TOOLS:catalog.register(definition,base)
    for definition in SEARCH_TOOLS:catalog.register(definition,search)
    class Supervisor:
        def __init__(self,path,sessions):self.sessions=sessions
        def bind_action_authorizer(self,callback):pass
        def start(self,*a,**k):pytest.fail('Citation checks must not start a native browser')
    try:
        assert search.provider is None and base.ledger is ledger
        service=module().BrowserServiceHost(base,context=search.context,
            task_spec=TaskSpec(search.context.session_id,'original','Find sources.',tool_set_id='general-search-browser'),
            artifacts=ArtifactStore(tmp_path/'artifacts'),state_root=tmp_path/'state',
            configuration={'image_id':IMAGE,'origins':['https://example.com'],'methods':['GET','HEAD']},
            supervisor_factory=Supervisor,search_host=search)
        for definition in module().BROWSER_TOOLS:catalog.register(definition,service)
        found=catalog.call('search_web',{'query':'public facts'})
        hit=found['hits'][0];text=hit['snippet']+' [source:'+hit['source_ref']+']'
        result=catalog.call('verify_browser_citations',{'text':text,'quotes':{hit['source_ref']:hit['snippet']}})
        assert result['ok'] and result['quoted_spans_verified'] and result['semantic_claim_verified'] is False
        assert service.citations.search_provider is search.provider and search.provider.ledger is ledger
        fake='src-'+'0'*32
        refused=catalog.call('verify_browser_citations',{'text':'Fabricated [source:'+fake+']','quotes':{fake:'Fabricated'}})
        assert refused['ok'] is False and len(client.calls)==1
    finally:catalog.close()


def test_browser_cleanup_exception_has_explicit_unknown_message_and_keeps_fence(tmp_path):
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_files import Workspace
    from agentguard.agent.contracts import TaskContext,TaskSpec
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.core.chat_stream import ChatStreamError
    sid='chat-'+'a'*24;ctx=TaskContext('owner-test',sid,'task-'+'a'*24,'task-'+'a'*24,'c'*64)
    base=GeneralToolHost(Workspace(tmp_path/'chat',sid),project_root=ROOT,goal='Read.',stop=threading.Event(),confirm=lambda p:True,report=lambda e:None)
    class Supervisor:
        def __init__(self,path,sessions):self.sessions=sessions;self.fence=True
        def bind_action_authorizer(self,callback):pass
        def close(self,*a):raise RuntimeError('physical cleanup unknown')
    service=module().BrowserServiceHost(base,context=ctx,task_spec=TaskSpec(sid,'original','Read.',tool_set_id='browser'),
        artifacts=ArtifactStore(tmp_path/'artifacts'),state_root=tmp_path/'state',
        configuration={'image_id':IMAGE,'origins':['https://example.com'],'methods':['GET','HEAD']},supervisor_factory=Supervisor)
    try:
        service._attempted=True
        with pytest.raises(ChatStreamError) as error:service.close()
        assert error.value.code=='browser_unknown' and service.supervisor.fence is True
    finally:base.close()


def test_browser_confirmation_names_original_target_and_fields_as_literal_text():
    import os,shutil,subprocess
    binary=os.environ.get('AGENTGUARD_TEST_NODE') or shutil.which('node')
    if not binary:pytest.skip('Node is required for this offline frontend check.')
    result=subprocess.run([binary,'tests/chat_browser_approval_frontend.cjs'],cwd=ROOT,capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr
