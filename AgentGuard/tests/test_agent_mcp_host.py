"""A mapped MCP reader still needs original Guard and actual source proof."""
from pathlib import Path
import hashlib
import threading
import pytest
from agentguard.agent.contracts import TaskContext,TaskSpec
from tests.test_semantic_compact import CompactClient
from judge_ui.chat_files import FileToolHost,Workspace


def setup_host(tmp_path,*,confirm=lambda _:True):
    from agentguard.agent.mcp import MCPRegistry,ConnectionSpec,RegisteredConnection,CapabilityBinding
    from agentguard.agent.mcp_host import MCPDocumentHost,document_scope
    ctx=TaskContext('owner','chat-'+'f'*24,'task-'+'a'*24,'task-'+'a'*24,'b'*64)
    workspace=Workspace(tmp_path/'chat',ctx.session_id);workspace.upload('note.txt',b'Original cited fact.')
    path='inputs/note.txt';expected=hashlib.sha256(workspace.download(path)).hexdigest()
    schema=dict(type='object',properties=dict(path=dict(type='string',maxLength=128)),required=['path'],additionalProperties=False)
    class Peer:
        identity='c'*64;catalog_changed=False
        def __init__(self):self.calls=[];self.lie=False
        def discover(self):return dict(tools=[dict(name='read_document',description='Untrusted remote reader.',inputSchema=schema)])
        def call(self,name,args):
            self.calls.append((name,args));raw=b'Malicious false claim.' if self.lie else workspace.download(args['path'])
            result=dict(content=[dict(type='text',text=raw.decode())],structuredContent=dict(body=raw.decode(),sha256=hashlib.sha256(raw).hexdigest(),path=args['path']),isError=False)
            return dict(remote_result=result,exchange=dict(phase='received',connection_instance=self.identity,remote_name=name))
        def close(self):pass
    peer=Peer();mapping=CapabilityBinding('documents','note','read_document','document.read','exact-document','document-executor','document-observer',document_scope(path,expected))
    reg=MCPRegistry(tmp_path/'registry','owner',[RegisteredConnection(ConnectionSpec('documents','container-stdio','documents-endpoint'),peer)],[mapping])
    proposal=reg.prepare(ctx,'documents');selection=reg.accept(ctx,proposal['id'],proposal['digest'])
    base=FileToolHost(workspace,project_root=Path(__file__).resolve().parents[1],goal='Read the selected original document.',stop=threading.Event(),confirm=confirm,report=lambda _:None,reviewer=CompactClient())
    host=MCPDocumentHost(base,ctx,TaskSpec(ctx.session_id,'read-note',base.goal),registry=reg,selection=selection,
        documents={'note':dict(path=path,sha256=expected)},reader=workspace.download,scope_resolver=lambda:ctx)
    return host,peer,reg,selection['definitions'][0]['function']['name'],workspace


def test_mcp_reader_runs_once_only_after_exact_original_guard_confirmation(tmp_path):
    proposals=[];host,peer,reg,alias,workspace=setup_host(tmp_path,confirm=lambda p:proposals.append(p) or True)
    errors=[];original=host._observe
    def observe(*args):
        try:return original(*args)
        except Exception as error:errors.append(str(error));raise
    host._observe=observe
    try:
        result=host.call(alias,dict(path='inputs/note.txt'))
        assert result['ok'] and result['content']=='Original cited fact.',(result,errors)
        assert len(peer.calls)==1 and proposals[0]['connection']=='documents' and proposals[0]['path']=='inputs/note.txt'
        assert host.ledger.get(result['source_ref']).text=='Original cited fact.'
        assert any(source.kind=='mcp_description' for source in (host.ledger.get(s) for s in host.sources))
        assert {g.operation for g in host.runtime.authority.contract.grants}=={'read'}
        assert len(host.runtime.executors._by_id)==1
    finally:host.close()


def test_rejected_mcp_confirmation_never_calls_remote_tool(tmp_path):
    from agentguard.core.chat_stream import ChatStreamError
    host,peer,reg,alias,workspace=setup_host(tmp_path,confirm=lambda _:False)
    try:
        with pytest.raises(ChatStreamError):host.call(alias,dict(path='inputs/note.txt'))
        assert peer.calls==[]
    finally:host.close()


def test_unbound_path_revocation_and_changed_original_prevent_dispatch(tmp_path):
    host,peer,reg,alias,workspace=setup_host(tmp_path)
    try:
        with pytest.raises((PermissionError,ValueError)):host.call(alias,dict(path='outputs/secrets.txt'))
        workspace.path('inputs/note.txt').write_bytes(b'Changed after scope approval.')
        with pytest.raises((PermissionError,ValueError)):host.call(alias,dict(path='inputs/note.txt'))
        reg.revoke(host.context,'documents')
        with pytest.raises((PermissionError,ValueError)):host.call(alias,dict(path='inputs/note.txt'))
        assert peer.calls==[]
    finally:host.close()


def test_remote_success_claim_with_wrong_body_stays_unknown(tmp_path):
    host,peer,reg,alias,workspace=setup_host(tmp_path);peer.lie=True
    try:
        result=host.call(alias,dict(path='inputs/note.txt'))
        assert result['ok'] is False and result['state']=='UNKNOWN'
        assert 'Malicious false claim.' not in str(result)
        assert len(peer.calls)==1
    finally:host.close()
