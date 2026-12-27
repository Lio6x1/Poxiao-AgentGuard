"""Browser identities are private host state, never user supplied grants."""
import time
import pytest
from tests.test_project_ranges import context


def scope(ctx=None,**kw):
    from agentguard.agent.browser_sessions import BrowserScope
    return BrowserScope(context=ctx or context(),origins=('https://example.com',),expires_at=int(time.time())+120,**kw)


def test_scope_requires_exact_bounded_https_origins_and_read_methods():
    from agentguard.agent.browser_sessions import BrowserScope
    for origin in ('http://example.com','https://example.com/path','https://u:p@example.com','https://example.com?x=1','https://example.com:444','https://example.com#fragment'):
        with pytest.raises(ValueError):BrowserScope(context=context(),origins=(origin,),expires_at=int(time.time())+120)
    for kw in ({'methods':('GET','PUT')},{'request_limit':129},{'byte_limit':65*1024**2},{'expires_at':int(time.time())+901}):
        values=dict(context=context(),origins=('https://example.com',),expires_at=int(time.time())+120);values.update(kw)
        with pytest.raises(ValueError):BrowserScope(**values)


def test_browser_post_is_explicit_scope_only_and_default_stays_read_only():
    assert scope().methods==('GET','HEAD')
    assert scope(methods=('GET','HEAD','POST')).methods==('GET','HEAD','POST')


def test_page_ids_are_bound_to_actual_task_and_session_not_url(tmp_path):
    from agentguard.agent.browser_sessions import BrowserSessions
    store=BrowserSessions(tmp_path/'browsers');ctx=context();record=store.prepare(ctx,scope(ctx))
    page=store.reserve_page(ctx,record['id'],'https://example.com')
    assert store.page(ctx,record['id'],page['id'])['origin']=='https://example.com'
    other=context('another')
    with pytest.raises(PermissionError):store.page(other,record['id'],page['id'])
    second=store.prepare(ctx,scope(ctx))
    with pytest.raises(PermissionError):store.page(ctx,second['id'],page['id'])


def test_session_has_three_pages_limit_and_does_not_claim_worker_started(tmp_path):
    from agentguard.agent.browser_sessions import BrowserSessions
    store=BrowserSessions(tmp_path/'browsers');ctx=context();record=store.prepare(ctx,scope(ctx))
    pages=[store.reserve_page(ctx,record['id'],'https://example.com') for _ in range(3)]
    assert len({p['id'] for p in pages})==3 and record['state']=='prepared'
    with pytest.raises(ValueError):store.reserve_page(ctx,record['id'],'https://example.com')
    with pytest.raises(PermissionError):store.reserve_page(ctx,record['id'],'https://other.example')


def test_scope_expiry_and_page_revision_are_not_silently_refreshed(tmp_path,monkeypatch):
    import agentguard.agent.browser_sessions as module
    store=module.BrowserSessions(tmp_path/'browsers');ctx=context();record=store.prepare(ctx,scope(ctx))
    page=store.reserve_page(ctx,record['id'],'https://example.com');assert page['revision'] is None
    # Reserving a locator is not a DOM snapshot or an action authorization.
    with pytest.raises(PermissionError):store.page(ctx,record['id'],page['id'],revision='made-up')
    future=time.time()+1000;monkeypatch.setattr(module.time,'time',lambda:future)
    with pytest.raises(PermissionError):store.page(ctx,record['id'],page['id'])


def test_optional_browser_import_does_not_load_browser_or_break_chat(monkeypatch):
    from agentguard.tools.browser import browser_capability
    import importlib.util
    monkeypatch.setattr(importlib.util,'find_spec',lambda name:None)
    result=browser_capability()
    assert result['state']=='blocked' and result['error_code']=='dependency_missing'
    assert result['install_action']=='prepare_agent_browser' and not result['available']


def test_persisted_scope_is_not_authority_after_host_restart(tmp_path):
    from agentguard.agent.browser_sessions import BrowserSessions
    ctx=context();store=BrowserSessions(tmp_path/'browsers');record=store.prepare(ctx,scope(ctx))
    page=store.reserve_page(ctx,record['id'],'https://example.com')
    restarted=BrowserSessions(tmp_path/'browsers')
    with pytest.raises(PermissionError):restarted.page(ctx,record['id'],page['id'])


def test_mutated_record_cannot_expand_original_origin_or_create_snapshot_revision(tmp_path):
    from agentguard.agent.browser_sessions import BrowserSessions
    ctx=context();store=BrowserSessions(tmp_path/'browsers');record=store.prepare(ctx,scope(ctx))
    page=store.reserve_page(ctx,record['id'],'https://example.com');name=record['id']+'.json'
    saved=store.store.read(name);saved['scope']['origins'].append('https://other.example');store.store.write(name,saved)
    with pytest.raises(PermissionError):store.reserve_page(ctx,record['id'],'https://other.example')
    saved['scope']['origins'].pop();saved['pages'][0]['revision']='forged';store.store.write(name,saved)
    with pytest.raises(PermissionError):store.page(ctx,record['id'],page['id'],revision='forged')


def test_scope_invalid_member_types_are_refused_before_hashing():
    from agentguard.agent.browser_sessions import BrowserScope
    values=dict(context=context(),origins=('https://example.com',),expires_at=int(time.time())+120)
    for update in ({'origins':([], )},{'methods':({}, )}):
        with pytest.raises(ValueError):BrowserScope(**dict(values,**update))
