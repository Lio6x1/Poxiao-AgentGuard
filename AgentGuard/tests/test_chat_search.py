"""Optional search uses the existing task, source ledger and exact approval.

Synthetic OpenSearch receipts only: no external network, model or credentials.
"""
import hashlib
import importlib
import json
from pathlib import Path
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]
SID = 'chat-' + 'b' * 24
ENDPOINT = 'https://search.example.org/suggest'


def module():
    return importlib.import_module('judge_ui.chat_search')


class Client:
    def __init__(self):
        self.calls = []

    def fetch(self, url, **options):
        from urllib.parse import parse_qs, urlsplit
        self.calls.append((url, options))
        query = parse_qs(urlsplit(url).query)['q'][0]
        raw = json.dumps([query, ['Result'], ['Public summary'], ['https://unapproved.example.net/article']]).encode()
        return dict(url=url, status=200, headers={'content-type':'application/json'}, body=raw,
                    sha256=hashlib.sha256(raw).hexdigest())


def hosts(tmp_path, *, confirm=lambda _:True, stop=None):
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_files import Workspace
    from agentguard.agent.contracts import TaskContext
    from test_semantic_compact import CompactClient
    base = GeneralToolHost(Workspace(tmp_path, SID), project_root=ROOT, goal='Find public sources.',
        stop=stop or threading.Event(), confirm=confirm, report=lambda event:events.append(event), reviewer=CompactClient())
    context = TaskContext('owner-test', SID, 'task-'+'a'*24, 'task-'+'a'*24, 'b'*64)
    client = Client()
    events = []
    adapter = module().SearchToolHost(base, context, endpoint=ENDPOINT, client=client)
    return base, adapter, client, events


def test_named_search_toolset_preserves_old_general_and_project_contracts():
    from judge_ui.chat_general import GENERAL_TOOLS
    from judge_ui.chat_projects import project_tool_definitions, has_general_tools
    search = module()
    assert 'search_web' not in {row['function']['name'] for row in GENERAL_TOOLS}
    assert {row['function']['name'] for row in search.SEARCH_TOOLS} == {'search_web'}
    schema = search.SEARCH_TOOLS[0]['function']['parameters']
    assert set(schema['properties']) == {'query'} and schema['properties']['query']['maxLength'] == 512
    assert has_general_tools('general-search') and has_general_tools('project-git-general-search')
    assert project_tool_definitions('project-git-general-search') == project_tool_definitions('project-git-general')


def test_search_approval_sources_share_existing_ledger_and_do_not_grant_browsing(tmp_path):
    proposals = []
    base, search, client, events = hosts(tmp_path, confirm=lambda p:proposals.append(p) or True)
    parent = base.ledger.register('Uploaded facts.', 'document', 'fixture://input').source_id
    base.sources.append(parent)
    try:
        result = search.call('search_web', {'query':'public facts & references'})
        assert result['ok'] is True and len(client.calls) == 1
        assert proposals[0]['query'] == 'public facts & references'
        assert proposals[0]['url'] == ENDPOINT+'?q=public+facts+%26+references'
        assert search.ledger is base.ledger and search.sources is base.sources
        assert base.ledger.get(result['source_ref']).parent_ids == (parent,)
        assert {result['source_ref'], result['hits'][0]['source_ref']} <= set(base.sources)
        assert base.web_scope.allowed_hosts == set()
        assert any(e.get('phase') == 'tool_review' for e in events)
        assert any(e.get('tool') == 'search_web' and e.get('state') == 'searched' for e in events)
    finally:
        search.close(); base.close()


@pytest.mark.parametrize('decision', ['reject','cancel'])
def test_reject_or_stop_in_exact_confirmation_never_fetches(tmp_path, decision):
    from agentguard.core.chat_stream import ChatStreamError
    stop = threading.Event()
    def confirm(proposal):
        if decision == 'cancel': stop.set()
        return decision != 'reject'
    base, search, client, _ = hosts(tmp_path, confirm=confirm, stop=stop)
    try:
        with pytest.raises(ChatStreamError) as captured:
            search.call('search_web', {'query':'public facts'})
        assert captured.value.code == ('cancelled' if decision == 'cancel' else 'rejected')
        assert client.calls == []
    finally:
        base.close()


def test_unconfigured_search_status_never_loads_network_and_bad_settings_do_not_disable_chat(tmp_path, monkeypatch):
    from judge_ui.chat import ChatManager
    monkeypatch.delenv('AGENTGUARD_SEARCH_ENDPOINT', raising=False)
    manager = ChatManager(tmp_path/'chats', provider=lambda *a,**kw:dict(finish_reason='stop'), project_state_root=tmp_path/'state')
    try:
        assert module().search_settings(manager) == dict(available=False, reason='not_configured', endpoint=None)
    finally:
        manager.close()
    manager = ChatManager(tmp_path/'other', search_endpoint='https://name:secret@search.example.org/',
        provider=lambda *a,**kw:dict(finish_reason='stop'), project_state_root=tmp_path/'other-state')
    try:
        settings = module().search_settings(manager)
        assert settings == dict(available=False, reason='invalid_configuration', endpoint=None)
        assert manager.create()['state'] == 'idle'
    finally:
        manager.close()


@pytest.mark.parametrize('configured,files,expected', [(False,True,'general'),(True,False,'none'),(True,True,'general-search')])
def test_manager_freezes_optional_toolset_and_uses_existing_task_budget(tmp_path, configured, files, expected):
    from judge_ui.chat import ChatManager
    seen = []
    def provider(mode, messages, stop, emit, *, tools=None):
        seen.append({row['function']['name'] for row in tools or []})
        emit('Done from actual tool availability.')
        return dict(finish_reason='stop')
    manager = ChatManager(tmp_path/'chats', provider=provider, project_state_root=tmp_path/'state',
        search_endpoint=ENDPOINT if configured else None)
    try:
        sid = manager.create()['id']
        manager.send(sid, 'Find public information.', 'request1', files=files)
        with manager.condition:
            assert manager.condition.wait_for(lambda:manager.active is None, timeout=10)
        row = manager.read(sid); task = manager._task_store().get(row['turns'][-1]['task_id'])
        assert row['state'] == 'completed'
        assert task['spec']['tool_set_id'] == expected
        assert ('search_web' in seen[0]) is (configured and files)
        assert task['used'] == dict(model_requests=1, tool_calls=0)
    finally:
        manager.close()


def test_search_http_status_requires_token_and_never_accepts_model_endpoint(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_http import ChatHTTP
    class Handler:
        headers = {}
        def reply(self, status, body): return status, body
    manager = ChatManager(tmp_path/'chats', search_endpoint=ENDPOINT, project_state_root=tmp_path/'state')
    handler = Handler(); http = ChatHTTP(manager, 'host-token')
    try:
        assert http.get(handler, '/api/chat/search', '')[0] == 403
        handler.headers = {'X-Judge-Token':'host-token'}
        assert http.get(handler, '/api/chat/search', '') == (200, dict(available=True, reason=None, endpoint=ENDPOINT))
        assert http.post(handler, '/api/chat/search', {'endpoint':'https://model.invalid'})[0] == 404
    finally:
        manager.close()


def test_search_frontend_asset_is_served_by_the_existing_explicit_allowlist():
    from judge_ui.server import ASSET_TYPES, ASSETS
    assert ASSET_TYPES.get('chat_search.js') == 'text/javascript'
    assert (ASSETS/'chat_search.js').is_file()
    assert '/assets/chat_search.js' in (ASSETS/'chat.html').read_text(encoding='utf-8')


@pytest.mark.parametrize('decision', ['approve','reject','cancel'])
def test_real_manager_search_waits_for_exact_approval_and_uses_one_task(tmp_path, monkeypatch, decision):
    from judge_ui.chat import ChatManager
    from agentguard.tools.search import PublicHTTPSClient
    client = Client(); observed = []
    monkeypatch.setattr(PublicHTTPSClient, 'fetch', lambda self, url, **options:client.fetch(url, **options))
    def provider(mode, messages, stop, emit, *, tools=None):
        observed.append(messages)
        if len(observed) == 1:
            return dict(tool_calls=[dict(id='search-1',type='function',function=dict(name='search_web',
                arguments=json.dumps({'query':'public facts & references'})))])
        tool_result = json.loads(next(m['content'] for m in reversed(messages) if m['role']=='tool'))
        assert tool_result['ok'] and tool_result['hits'][0]['source_ref'].startswith('src-')
        emit('Actual search response contains one source.')
        return dict(finish_reason='stop')
    manager = ChatManager(tmp_path/'chats', provider=provider, search_endpoint=ENDPOINT, project_state_root=tmp_path/'state')
    try:
        sid = manager.create()['id']; manager.send(sid, 'Find public facts.', 'request1', files=True)
        with manager.condition:
            assert manager.condition.wait_for(lambda:manager.records[sid]['state']=='awaiting_approval'
                or manager.active is None, timeout=10)
        row = manager.read(sid)
        assert row['state'] == 'awaiting_approval', row
        proposal = row['turns'][-1]['pending_tool']
        task_id = row['turns'][-1]['task_id']
        assert proposal['tool']=='search_web' and proposal['query']=='public facts & references'
        assert proposal['url']==ENDPOINT+'?q=public+facts+%26+references'
        assert client.calls == []
        with pytest.raises(ValueError):manager.approve_file(sid,proposal['request_id'],'0'*64,True)
        if decision == 'cancel':manager.stop(sid)
        else:manager.approve_file(sid,proposal['request_id'],proposal['digest'],decision=='approve')
        with manager.condition:
            assert manager.condition.wait_for(lambda:manager.active is None,timeout=10)
        row = manager.read(sid); task = manager._task_store().get(task_id)
        assert row['state'] == ('completed' if decision=='approve' else 'cancelled'), row
        assert len(client.calls) == (1 if decision=='approve' else 0)
        assert len(manager.list_tasks(sid)) == 1 and task['used']['tool_calls'] == 1
        assert task['used']['model_requests'] == (2 if decision=='approve' else 1)
        assert row['turns'][-1]['pending_tool'] is None
        if decision == 'approve':
            assert any(op.get('tool')=='search_web' and op.get('count')==1 for op in row['turns'][-1]['operations'])
    finally:
        manager.close()


def test_search_resume_rejects_endpoint_drift_before_model_dispatch(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.agent.contracts import ExecutionTarget, TaskSpec
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**kw:pytest.fail('configuration drift dispatched model'),
        search_endpoint=ENDPOINT,project_state_root=tmp_path/'state')
    try:
        sid=manager.create()['id'];host=manager._host_context(sid)
        task=manager._engine().start(TaskSpec(sid,'original','Find facts.',ExecutionTarget(),(), 'general-search'),host_context=host)
        manager._task_store().interrupt(task.id,'restart')
        row=manager.records[sid]
        row['turns'].append(dict(id='original',user='Find facts.',assistant='',status='interrupted',file_mode=True,
            task_id=task.id,search_endpoint='https://different.example.org/search',context_images=[]))
        manager._save(row)
        with pytest.raises(ValueError,match='搜索服务配置已变化'):manager.resume_task(sid,task.id)
        assert manager.active is None
    finally:
        manager.close()


def test_old_general_task_resume_does_not_acquire_new_search_tools(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.agent.contracts import TaskSpec
    seen=[]
    def provider(mode,messages,stop,emit,*,tools=None):
        seen.append({tool['function']['name'] for tool in tools})
        emit('Original toolset preserved.');return dict(finish_reason='stop')
    manager=ChatManager(tmp_path/'chats',provider=provider,search_endpoint=ENDPOINT,project_state_root=tmp_path/'state')
    try:
        sid=manager.create()['id'];host=manager._host_context(sid)
        task=manager._engine().start(TaskSpec(sid,'original','Read files.',tool_set_id='general'),host_context=host)
        # Simulate a genuinely accepted old catalog, rather than inventing a
        # toolful checkpoint with no original directory proof after E recovery.
        from agentguard.agent.recovery import CatalogBinding
        from agentguard.agent.tools import ToolCatalog
        from judge_ui.chat_general import GENERAL_TOOLS
        from types import SimpleNamespace
        ctx=manager._engine().context(manager._task_store().get(task.id),host);catalog=ToolCatalog(ctx)
        adapter=SimpleNamespace(call=lambda *a:pytest.fail('Only the planner runs in this fixture'),close=lambda:None)
        for definition in GENERAL_TOOLS:catalog.register(definition,adapter)
        CatalogBinding(manager.project_state_root/'agent'/'catalogs').bind(ctx,catalog,new_task=True);catalog.close()
        manager._task_store().interrupt(task.id,'restart')
        row=manager.records[sid]
        row['turns'].append(dict(id='original',user='Read files.',assistant='',status='interrupted',file_mode=True,
            task_id=task.id,context_images=[]))
        manager._save(row);manager.resume_task(sid,task.id)
        with manager.condition:assert manager.condition.wait_for(lambda:manager.active is None,timeout=10)
        assert manager.read(sid)['state']=='completed'
        assert seen and 'search_web' not in seen[0]
        assert manager.read(sid)['turns'][-1]['task_id']==task.id
    finally:manager.close()


def test_search_provider_uses_catalog_merged_project_ledger(tmp_path):
    from types import SimpleNamespace
    from agentguard.agent.tools import ToolCatalog
    from agentguard.core.provenance import SourceLedger
    from judge_ui.chat_general import GENERAL_TOOLS, _tool
    base, search, client, _=hosts(tmp_path)
    original=base.ledger;project_ledger=SourceLedger()
    parent=project_ledger.register('Project source facts.','ide','fixture://project').source_id
    project=SimpleNamespace(ledger=project_ledger,sources=[parent],runtime=None,call=lambda *args:dict(ok=True),close=lambda:None)
    catalog=ToolCatalog(search.context)
    catalog.register(_tool('project_fixture','Read fixture.',{}),project)
    for definition in GENERAL_TOOLS:catalog.register(definition,base)
    for definition in module().SEARCH_TOOLS:catalog.register(definition,search)
    try:
        assert base.ledger is project_ledger and base.ledger is not original
        assert search.provider is None
        result=catalog.call('search_web',{'query':'public project facts'})
        assert result['ok'] and search.provider.ledger is project_ledger
        assert project_ledger.get(result['source_ref']).parent_ids==(parent,)
        assert result['hits'][0]['source_ref'] in project.sources
    finally:catalog.close()
