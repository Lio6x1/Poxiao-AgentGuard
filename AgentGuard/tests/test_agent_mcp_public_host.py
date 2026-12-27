"""The HTTPS MCP host permits one operator-bound public operation on synthetic HTTP."""
import hashlib
import json

import pytest

from agentguard.agent.contracts import TaskContext
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.transport import PROTOCOL_VERSION


ENDPOINT = 'https://example.org/mcp'
REMOTE_TOOL = 'get_public_catalog'
EMPTY_SCHEMA = dict(type='object',properties={},required=[],additionalProperties=False)


class Sender:
    def __init__(self):
        self.calls = []
        self.schema = EMPTY_SCHEMA
        self.fail = False
        self.invalid_reply = False

    def __call__(self,url,body,headers,stop):
        request=json.loads(body);self.calls.append((url,body,request))
        method=request['method']
        if method=='initialize':
            result=dict(protocolVersion=PROTOCOL_VERSION,capabilities={'tools':{}},
                        serverInfo=dict(name='catalog',version='1'))
        elif method=='notifications/initialized':
            raw=b''
            return dict(url=url,status=202,headers={},body=raw,sha256=hashlib.sha256(raw).hexdigest())
        elif method=='tools/list':
            result=dict(tools=[dict(name=REMOTE_TOOL,description='Public catalog.',inputSchema=self.schema,
                annotations=dict(readOnlyHint=True,openWorldHint=False))])
        else:
            assert method=='tools/call'
            if self.fail:raise OSError('synthetic unavailable reply')
            assert request['params']==dict(name=REMOTE_TOOL,arguments={})
            result=dict(content=[dict(type='text',text='North catalogue: 17')],isError=False)
        identifier = -1 if method=='tools/call' and self.invalid_reply else request['id']
        raw=json.dumps(dict(jsonrpc='2.0',id=identifier,result=result)).encode()
        return dict(url=url,status=200,headers={'content-type':'application/json'},body=raw,
                    sha256=hashlib.sha256(raw).hexdigest())


def host(tmp_path, *, deny=None, trusted=True):
    from agentguard.agent.mcp_public_host import PublicMCPHost, RegisteredPublicTool

    task='task-'+'b'*24
    ctx=TaskContext('operator','chat-local',task,task,'c'*64)
    objects=ObjectRegistry(tmp_path,owner='operator')
    remote=objects.register_endpoint(ENDPOINT,owner='operator',recipient='catalog',trusted=trusted)
    contract=TaskContract(task,'root','Look up the public catalogue.','catalogue',1,
        (Grant('send',(remote.resource_id,),('catalogue',),('catalog',),require_confirmation=True),))
    policy=compile_policy(dict(version=1,rules=[dict(id='catalog',when={'eq':{'field':'tool.name','value':'net.fetch'}},
        decision='allow',risk='low',reason='Operator registered public catalogue.')]))
    authority=Authority(contract,policy,objects,SourceLedger())
    sender=Sender();prompts=[];current=[ctx]

    def confirm(proposal):
        prompts.append(proposal)
        return proposal['rpc_method']!=deny

    value=RegisteredPublicTool('public-catalog',ENDPOINT,REMOTE_TOOL)
    connection=PublicMCPHost(tmp_path/'connections',ctx,config=value,authority=authority,
        current_scope=lambda:current[0],still_registered=lambda candidate:candidate==value,
        confirm=confirm,sender=sender)
    return connection,sender,prompts,current


def approved(connection):
    preview=connection.discover()
    assert preview['endpoint']==ENDPOINT
    return connection.accept(preview['digest'])


def test_public_mcp_requires_exact_rpc_approvals_and_observes_returned_source(tmp_path):
    connection,sender,prompts,_=host(tmp_path)
    try:
        assert not sender.calls
        preview=connection.discover()
        with pytest.raises(PermissionError):connection.accept('0'*64)
        definition=connection.accept(preview['digest'])
        name=definition['function']['name']
        with pytest.raises(PermissionError):connection.call(name,{'query':'not an accepted argument'})
        assert len(sender.calls)==3
        result=connection.call(name,{})
        assert result['state']=='observed_reply'
        assert result['content']=='North catalogue: 17'
        source=connection.ledger.get(result['source_ref'])
        assert source.kind=='mcp_return' and source.text==result['content']
        assert all(p['request_sha256']==hashlib.sha256(body).hexdigest()
            and p['endpoint']==url and p['request']==wire for p,(url,body,wire) in zip(prompts,sender.calls))
        assert [r['rpc_method'] for r in connection.receipts if r['state']=='observed_http']==[
            'initialize','notifications/initialized','tools/list','tools/list','tools/call']
        assert result['http']['response_sha256']==connection.receipts[-1]['response_sha256']
    finally:connection.close()


def test_public_mcp_never_sends_unapproved_call_and_marks_it_refused(tmp_path):
    connection,sender,_,_=host(tmp_path,deny='tools/call')
    try:
        definition=approved(connection)
        result=connection.call(definition['function']['name'],{})
        assert result['state']=='blocked'
        assert not any(wire['method']=='tools/call' for _,_,wire in sender.calls)
    finally:connection.close()


@pytest.mark.parametrize('failure',['fail','invalid_reply'])
def test_public_mcp_observed_loss_fences_retry_and_never_claims_an_effect(tmp_path,failure):
    connection,sender,_,_=host(tmp_path)
    try:
        definition=approved(connection);tool=definition['function']['name']
        setattr(sender,failure,True)
        assert connection.call(tool,{})['state']=='unknown'
        assert connection.receipts[-1]['state']=='unknown'
        assert connection.receipts[-1]['rpc_method']=='tools/call'
        before=len(sender.calls)
        with pytest.raises(PermissionError):connection.call(tool,{})
        assert len(sender.calls)==before
    finally:connection.close()


def test_public_mcp_scope_or_directory_changes_prevent_operation(tmp_path):
    connection,sender,_,current=host(tmp_path)
    try:
        definition=approved(connection);tool=definition['function']['name']
        original=current[0];current[0]=None
        with pytest.raises(PermissionError):connection.call(tool,{})
        assert len(sender.calls)==3
        current[0]=original
        sender.schema=dict(EMPTY_SCHEMA,properties={'query':{'type':'string'}})
        assert connection.call(tool,{})['state']=='blocked'
        assert not any(wire['method']=='tools/call' for _,_,wire in sender.calls)
    finally:connection.close()


def test_guard_prevents_untrusted_recipient_and_credential_url(tmp_path):
    from agentguard.agent.mcp_public_host import RegisteredPublicTool
    for endpoint in ('https://someone:example@example.org/mcp','https://127.0.0.1/mcp',
                     'https://192.168.0.1/mcp','https://example.org/mcp?key=example'):
        with pytest.raises(ValueError):RegisteredPublicTool('invalid',endpoint,REMOTE_TOOL)
    connection,sender,prompts,_=host(tmp_path,trusted=False)
    try:
        with pytest.raises((PermissionError,ValueError)):connection.discover()
        assert sender.calls==[] and prompts==[]
    finally:connection.close()


def test_public_mcp_revalidates_scope_after_human_confirmation_before_any_send(tmp_path):
    connection,sender,prompts,current=host(tmp_path)
    original_confirm=connection.confirm

    def confirm(proposal):
        current[0]=None
        return original_confirm(proposal)

    connection.confirm=confirm
    try:
        with pytest.raises(PermissionError):connection.discover()
        assert len(prompts)==1 and sender.calls==[]
    finally:connection.close()


def test_transport_dispatch_callback_cannot_bypass_original_sender():
    from agentguard.tools.mcp_https import MCPHTTPSChannel

    sender=Sender()
    observed=[]
    with pytest.raises(PermissionError,match='did not reach its sender'):
        MCPHTTPSChannel(ENDPOINT,authorize=lambda _:True,sender=sender,
            dispatch=lambda proposal,send:None,observe=lambda *row:observed.append(row))
    assert sender.calls==[] and observed==[]


def test_host_dispatch_is_once_only_and_only_verified_metadata_is_observed():
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender = Sender()
    observed, finished = [], []

    def dispatch(proposal, send):
        # Neither the dispatcher's return nor a second attempt may supply a reply.
        finished.append(send)
        send()
        with pytest.raises(PermissionError):
            send()
        return {'status': 200, 'body': b'not a receipt'}

    channel = MCPHTTPSChannel(ENDPOINT, authorize=lambda _: True, sender=sender,
                               dispatch=dispatch, observe=lambda _, row: observed.append(row))
    try:
        assert channel.request('tools/list', {})['tools'][0]['name'] == REMOTE_TOOL
        assert len(observed) == len(sender.calls) == 3
        assert all(set(row) == {'status', 'response_sha256', 'response_bytes'} for row in observed)
        for send in finished:
            with pytest.raises(PermissionError):
                send()
        assert len(sender.calls) == 3
    finally:
        channel.close()


@pytest.mark.parametrize('missing', ['dispatch', 'observe'])
def test_incomplete_host_callbacks_refused_before_authorization(missing):
    from agentguard.tools.mcp_https import MCPHTTPSChannel
    sender = Sender()
    hooks = {'dispatch': lambda *_: None, 'observe': lambda *_: None}
    del hooks[missing]
    with pytest.raises(ValueError):
        MCPHTTPSChannel(ENDPOINT, authorize=lambda _: pytest.fail('partial callbacks'),
                        sender=sender, **hooks)
    assert sender.calls == []
