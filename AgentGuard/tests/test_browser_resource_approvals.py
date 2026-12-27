"""Exact compound approvals, original policy, and recoverable resource refusal."""
import copy
import json
import time
import pytest
from tests.test_project_ranges import project,context
from tests.test_project_guarded_ranges import make_host
from tests.test_browser_authority import setup_host,Controller

EXTRA='https://example.com/application.js?version=exact'


def test_open_existing_page_reviews_every_exact_resource_in_one_original_contract(project):
    base,host,controller=setup_host(project);previews=[];base.confirm=lambda p:previews.append(p) or True
    try:
        result=host.open('https://example.com/',page_id=controller.page,network_requests=[dict(url=EXTRA,method='GET')])
        assert result['ok'] and len(controller.calls)==1 and len(previews)==1
        assert [row['url'] for row in controller.calls[0][0]['requests']]==['https://example.com/',EXTRA]
        assert previews[0]['contract']==controller.calls[0][0]
    finally:base.close()


def test_secondary_actual_recipient_runs_original_policy_not_same_origin_permission(project):
    from agentguard.core.chat_stream import ChatStreamError
    base,host,controller=setup_host(project)
    try:
        runtime=host._ensure();main='https://example.com/'
        runtime.authority.objects.register_endpoint(main,owner='user',recipient=main,trusted=True)
        source=base.ledger.register('restricted material','user','user://restricted',labels=('confidential',),
            purposes=('chat-files',),recipients=(main,))
        base.sources.append(source.source_id);runtime.add_source(source.source_id)
        host.snapshot(controller.page)
        with pytest.raises((ChatStreamError,PermissionError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'restricted material'},
                network_requests=[dict(url=EXTRA,method='GET')])
        assert not controller.calls
    finally:base.close()


def test_secondary_resource_requires_original_extra_scope_even_with_reviewed_json(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    base,host,controller=setup_host(project)
    try:
        runtime=host._ensure();original=runtime.authority._grant_indices
        monkeypatch.setattr(runtime.authority,'_grant_indices',lambda resource,operation:None if resource.locator==EXTRA else original(resource,operation))
        host.snapshot(controller.page)
        with pytest.raises((ChatStreamError,PermissionError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'public'},
                network_requests=[dict(url=EXTRA,method='GET')])
        assert not controller.calls
    finally:base.close()


def test_secondary_assessment_keeps_original_reviewed_compound_request_and_source_ids(project,monkeypatch):
    base,host,controller=setup_host(project);seen=[]
    try:
        runtime=host._ensure();original=runtime.authority._assess
        def assess(request,source_ids,**options):
            scope=options.get('_scope')
            if scope is not None and getattr(scope.resource,'locator',None)==EXTRA:
                seen.append((request,tuple(source_ids),scope.resource.recipient_id))
            return original(request,source_ids,**options)
        monkeypatch.setattr(runtime.authority,'_assess',assess)
        host.snapshot(controller.page)
        result=host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'public'},
            network_requests=[dict(url=EXTRA,method='GET')])
        assert result['ok'] and seen
        actual=next(r for r in runtime._call_records.values() if r.request.tool=='browser.action')
        assert all(request==actual.request and source_ids and recipient==EXTRA for request,source_ids,recipient in seen)
        assert EXTRA in seen[-1][0].arguments()['action_contract']
    finally:base.close()


def test_secondary_receiver_identity_cannot_change_between_preview_and_dispatch(project):
    from agentguard.core.chat_stream import ChatStreamError
    base,host,controller=setup_host(project)
    def confirm(proposal):
        host.runtime.authority.objects.register_endpoint(EXTRA,owner='user',recipient='changed-recipient',trusted=True)
        return True
    base.confirm=confirm
    try:
        host.snapshot(controller.page)
        with pytest.raises((ChatStreamError,PermissionError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'public'},
                network_requests=[dict(url=EXTRA,method='GET')])
        assert not controller.calls
    finally:base.close()


def test_unapproved_subresource_is_host_policy_refusal_without_dns_or_whole_browser_unknown(project):
    from agentguard.agent.browser_sessions import BrowserSessions
    from agentguard.agent.browser_supervisor import BrowserSupervisor
    from agentguard.workspaces.execution import ExecutionCapacity
    from agentguard.tools.browser_network import BrowserNetworkGateway
    from judge_ui.chat_browser import BrowserToolHost
    from tests.test_browser_contracts import scope
    from tests.test_browser_supervisor import Docker,Transport,IMAGE
    ctx=context();root=project.registry.state_root;sessions=BrowserSessions(root/'policy-sessions');original_scope=scope(ctx)
    session=sessions.prepare(ctx,original_scope)['id'];page=sessions.reserve_page(ctx,session,'https://example.com')['id']
    controller=Controller(root/'policy-view');view=copy.deepcopy(controller.view);view['page_id']=page
    docker=Docker();responses=[];identifier='net-'+'8'*24;private_url='https://example.com/data?token=private-value'
    class Worker(Transport):
        def request(self,operation,arguments,**options):
            if operation=='hello':return super().request(operation,arguments,**options)
            if operation=='snapshot':return copy.deepcopy(view)
            assert operation=='action';call='call-'+'9'*24;options['on_dispatch'](call)
            request=dict(page_id=page,url=private_url,method='GET',resource_type='fetch',body_base64='',request_id=identifier,
                scope_digest=ctx.scope_digest,cause_call_id=call)
            response=list(options['network_handler'](request))[0]['payload'];responses.append(response)
            assert response['status']==599 and response['headers']['x-agentguard-policy-blocked']=='1'
            assert response['headers']['x-agentguard-policy-request-id']==identifier
            view.update(revision='b'*64,network_complete=False,blocked_resources=1,
                blocked_requests=[dict(request_id=identifier,url='https://example.com/data',method='GET')])
            return dict(page_id=page,before_revision=arguments['revision'],node_id=arguments['node_id'],action='fill',
                approval_digest=arguments['approval_digest'],action_status='observed',observed_at=int(time.time()),
                network_complete=False,blocked_resources=1)
    capacity=ExecutionCapacity(root/'policy-capacity',available=lambda:16*1024**3)
    supervisor=BrowserSupervisor(root/'policy-runtime',sessions,cli=docker,capacity=capacity,transport_factory=lambda *a,**k:Worker(docker))
    docker.get_record=lambda:supervisor._row['container']
    class HTTP:
        def fetch(self,*args,**kwargs):pytest.fail('Denied resource must not reach DNS or HTTP.')
    base=make_host(project);host=BrowserToolHost(base,context=ctx,supervisor=supervisor,session_id=session)
    supervisor.start(ctx,session,IMAGE);supervisor._gateway=BrowserNetworkGateway(original_scope,session,client=HTTP())
    try:
        host.snapshot(page)
        result=host.act(page_id=page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'ordinary'})
        assert result['ok'] and result['business_status']=='unverified' and responses
        assert 'private-value' not in json.dumps(result)
        assert host.resolve_blocked_request(ctx,identifier)['url']==private_url
        with pytest.raises(PermissionError):host.resolve_blocked_request(context('other'),identifier)
        base.runtime.effect_reconciler.require_resolved()
        assert supervisor.status(ctx,session)['state']=='running'
    finally:supervisor.close(ctx,session);base.close()
