"""Run one operator-registered public HTTPS MCP capability in a chat task."""
from dataclasses import asdict
import json
import os
import secrets
import time

from agentguard.agent.mcp_public_host import PublicMCPHost, RegisteredPublicTool
from agentguard.agent.storage import _unique, digest
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger


_ENV = 'AGENTGUARD_PUBLIC_MCP'
_PURPOSE = 'chat-public-mcp'


def operator_config():
    """Read only the exact public descriptor. An invalid option stays unavailable."""
    raw=os.environ.get(_ENV,'')
    if not raw or len(raw)>2048:return None
    try:
        fields=json.loads(raw,object_pairs_hook=_unique)
        if type(fields) is not dict or set(fields)!={'id','endpoint','remote_tool'}:return None
        return RegisteredPublicTool(**fields)
    except (TypeError,ValueError,RecursionError):
        return None


def config_row(config,scope):
    registered=asdict(config)
    identifier='config-'+digest(dict(schema=_PURPOSE,registered=registered))[:24]
    descriptor=dict(schema=_PURPOSE,scope=scope,registered=registered)
    return dict(id=identifier,descriptor=descriptor,sha256=digest(descriptor),enabled=True)


def config_view(row):
    value=row['descriptor']['registered']
    return dict(id=row['id'],name='公开 HTTPS MCP · '+value['id'],
        operator_managed=True,transport='public-https',endpoint=value['endpoint'],enabled=True,
        sha256=row['sha256'],capabilities=[value['remote_tool']+'（无参数，只接收已核验回复）'])


class ChatPublicMCPTool:
    """Import validated reply text into the chat ledger, outside egress authority."""

    def __init__(self,base,context,spec,*,root,config,current_scope,deadline,sender=None):
        self.base=base
        self.workspace=base.workspace
        self.runtime=None
        self.ledger=base.ledger
        self.sources=base.sources
        self.config=config
        self.context=context
        self.current_scope=current_scope
        self.deadline=deadline
        base.workspace.prepare()
        objects=ObjectRegistry(base.workspace.root,owner=context.owner_id)
        recipient=objects.register_endpoint(config.endpoint,owner=context.owner_id,
            recipient=config.id,trusted=True)
        grant=Grant('send',(recipient.resource_id,),(_PURPOSE,),(config.id,),require_confirmation=True)
        contract=TaskContract(context.task_id,'main',spec.goal,_PURPOSE,1,(grant,))
        policy=compile_policy(dict(version=1,rules=[dict(id='pinned-public-mcp',
            when={'eq':{'field':'tool.name','value':'net.fetch'}},decision='allow',risk='low',
            reason='The original registered public MCP exact POST still requires confirmation.')]))
        # The outbound ledger is intentionally separate. Only fixed protocol
        # requests reach it and the model cannot add a request argument.
        authority=Authority(contract,policy,objects,SourceLedger())
        self.connection=PublicMCPHost(root,context,config=config,authority=authority,
            current_scope=current_scope,still_registered=lambda value:operator_config()==value,
            confirm=base.confirm,sender=sender,stop=self._stopped)

    def _stopped(self):return self.base.stop.is_set() or time.time()>=self.deadline

    def open(self):
        preview=self.connection.discover()
        approval=dict(tool='mcp_public_directory',request_id='mcp-catalog-'+secrets.token_hex(12),
            endpoint=preview['endpoint'],remote_tool=preview['tool'],
            remote_definition=preview['remote_definition'],directory_sha256=preview['directory_sha256'],
            scope_digest=self.context.scope_digest,
            reason='核对本轮公开连接发现的无参数工具。接受目录后，每次实际请求仍须确认。')
        approval['digest']=digest(approval)
        if self.base.confirm(approval) is not True:
            raise PermissionError('公开 MCP 工具目录未获确认。')
        return self.connection.accept(preview['digest'])

    def call(self,name,arguments):
        self.workspace.require_resolved()
        outcome=self.connection.call(name,arguments)
        if not outcome['ok']:return outcome
        ref=self.ledger.register(outcome['content'],'mcp_return',self.config.endpoint)
        if ref.source_id not in self.sources:self.sources.append(ref.source_id)
        outcome['source_ref']=ref.source_id
        self.base.report(dict(tool=name,state='observed_reply',sha256=outcome['http']['response_sha256']))
        return outcome

    def close(self):
        self.connection.close()
        return dict(cleanup_confirmed=True,http_handles_closed=True,
            remote_session_cleanup='server_managed',
            trace_receipt=self.connection.record_name if self.connection.receipts else None)
