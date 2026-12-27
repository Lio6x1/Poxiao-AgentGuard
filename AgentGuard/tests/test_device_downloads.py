"""Device exports require observed bytes, inherited sources and original Guard publication."""
import base64
import hashlib
import importlib.util
import threading

import pytest

from tests.test_remote_agent_tasks import fixture


def api():
    assert importlib.util.find_spec('judge_ui.device_downloads') is not None,'original device publication adapter missing'
    from judge_ui.device_downloads import DeviceDownloads
    return DeviceDownloads


def setup(tmp_path):
    api()
    root,p,adapter,ctx,stop,calls,approvals,request,job=fixture(tmp_path)
    return root,p,adapter,ctx,stop,calls,approvals,request,job


def test_read_and_publish_sends_actual_bytes_after_both_exact_confirmations(tmp_path):
    root,p,adapter,ctx,stop,calls,approvals,request,job=setup(tmp_path)
    wire=[];body=bytearray();web=[]
    def control(channel,payload):
        assert channel=='artifact';wire.append(payload)
        if payload['op']=='begin':
            assert payload['descriptor']['sha256']==hashlib.sha256(b'original\n').hexdigest()
            assert payload['descriptor']['publication']['state']=='allow'
            return dict(transfer_id='transfer-'+'c'*24,offset=0,size=9)
        if payload['op']=='chunk':
            assert payload['offset']==len(body);body.extend(base64.b64decode(payload['data'],validate=True))
            return dict(transfer_id='transfer-'+'c'*24,offset=len(body),size=9)
        return dict(artifact=dict(id='artifact-'+'d'*24,size=len(body),sha256=hashlib.sha256(body).hexdigest()))
    def approve(preview):web.append(preview);return dict(approved=True,digest=preview['digest'])
    try:
        prepared=adapter.tool(p,job('prepare_remote_file',{'path':'note.txt'}),stop,request=request)
        assert prepared['ok'] and not wire and not approvals
        result=adapter.tool(p,job('publish_remote_download',{'prepared_id':prepared['prepared']['id']}),stop,
            request=request,approval_request=approve,control_request=control)
        assert result['ok'] and bytes(body)==b'original\n'
        assert len(web)==len(approvals)==1 and web[0]['digest']==approvals[0]['digest']
        assert wire[0]['descriptor']['source_bundle']['root'] in web[0]['source_refs']
        assert [v['op'] for v in wire]==['begin','chunk','finish']
        with pytest.raises((PermissionError,ValueError)):
            adapter.tool(p,job('publish_remote_download',{'prepared_id':prepared['prepared']['id']}),stop,
                request=request,approval_request=approve,control_request=control)
        assert len(wire)==3
    finally:adapter.close()


def test_inherited_recipient_restriction_cannot_be_removed_by_export_confirmation(tmp_path):
    root,p,adapter,ctx,stop,calls,approvals,request,job=setup(tmp_path)
    try:
        adapter.tool(p,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)
        host=adapter._tasks[(p.id,ctx.task_id)]['host']
        restricted=host.ledger.register('Restricted original material','document','fixture://restricted',
            labels=('secret',),purposes=('chat-files',),recipients=('device-only',))
        host.sources.append(restricted.source_id);host.runtime.add_source(restricted.source_id)
        prepared=adapter.tool(p,job('prepare_remote_file',{'path':'note.txt'}),stop,request=request)
        wire=[]
        result=adapter.tool(p,job('publish_remote_download',{'prepared_id':prepared['prepared']['id']}),stop,request=request,
            approval_request=lambda p:dict(approved=True,digest=p['digest']),control_request=lambda c,p:wire.append(p))
        assert result['ok'] is False and result['state']=='block' and not wire and not approvals
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_adapter_downloads_binary_from_retained_command_outputs_outside_business_tree(tmp_path):
    from types import SimpleNamespace
    from agentguard.workspaces.execution import WorkspaceRunner,ExecutionSpec
    from tests.test_command_contracts import CommandDocker,IMAGE
    root,p,adapter,ctx,stop,calls,approvals,request,job=fixture(tmp_path,allow_commands=True)
    approve=lambda p:dict(approved=True,digest=p['digest'])
    binary=b'\x89PNG\r\n\x1a\n\x00\xfffixture-output'
    try:
        adapter.tool(p,job('read_project_file',{'path':'note.txt','start_line':1,'max_lines':20}),stop,request=request)
        host=adapter._tasks[(p.id,ctx.task_id)]['host'];cli=CommandDocker()
        runner=WorkspaceRunner(p,p.registry.state_root,cli=cli,capacity=lambda:8*1024**3,output_profile='download-v1')
        cli.volume_directory=runner.directory/'fixture-volume-data';host.command_runner=runner
        cli.effect=lambda cfg:(cli.root_for(cfg,'/outputs')/'preview.png').write_bytes(binary)
        spec=ExecutionSpec(IMAGE,('python3','note.txt'))
        host._environments=lambda:SimpleNamespace(spec=lambda identifier,action:spec)
        result=adapter.tool(p,job('run_project_command',{'environment_id':'fixture-env','action':'test'}),stop,
            request=request,approval_request=approve)
        assert result['ok'];rid=result['command_run']['run_id']
        assert not (root/'preview.png').exists()
        prepared=adapter.tool(p,job('prepare_remote_command_output',{'run_id':rid,'origin':'outputs','path':'preview.png'}),stop,request=request)
        assert prepared['ok'] and prepared['prepared']['sha256']==hashlib.sha256(binary).hexdigest()
        own=adapter._tasks[(p.id,ctx.task_id)]['downloads']
        row,raw=own._checked(prepared['prepared']['id'])
        assert raw==binary and row['producer']['kind']=='guarded-command-output'
        assert not (root/'preview.png').exists()
    finally:adapter.close()


@pytest.mark.parametrize('lost',['begin','chunk','finish'])
def test_transfer_ack_loss_does_not_rerun_producer_or_publish_again(tmp_path,lost):
    root,p,adapter,ctx,stop,calls,approvals,request,job=setup(tmp_path)
    wire=[];approve=lambda p:dict(approved=True,digest=p['digest'])
    def control(channel,payload):
        wire.append(payload['op'])
        if payload['op']==lost:raise ConnectionError('Synthetic original acknowledgement loss.')
        return dict(transfer_id='transfer-'+'c'*24,offset=0 if payload['op']=='begin' else 9,size=9)
    try:
        prepared=adapter.tool(p,job('prepare_remote_file',{'path':'note.txt'}),stop,request=request)
        def publish():return adapter.tool(p,job('publish_remote_download',{'prepared_id':prepared['prepared']['id']}),stop,
            request=request,approval_request=approve,control_request=control)
        with pytest.raises(ConnectionError):publish()
        observed=list(wire);assert observed[-1]==lost
        with pytest.raises((PermissionError,ValueError)):publish()
        assert wire==observed and len(approvals)==1
        host=adapter._tasks[(p.id,ctx.task_id)]['host']
        assert len([r for r in host.runtime._call_records.values() if r.request.tool=='artifact.publish'])==1
        assert (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()


def test_uppercase_text_suffix_is_prepared_with_a_publishable_display_name(tmp_path):
    root,p,adapter,ctx,stop,calls,approvals,request,job=setup(tmp_path)
    (root/'README.MD').write_bytes(b'Exact upper-case source name\n')
    try:
        prepared=adapter.tool(p,job('prepare_remote_file',{'path':'README.MD'}),stop,request=request)
        assert prepared['prepared']['name']=='README.md'
        assert prepared['prepared']['sha256']==hashlib.sha256(b'Exact upper-case source name\n').hexdigest()
    finally:adapter.close()


@pytest.mark.parametrize('bad',['absolute','outside','forged','stopped'])
def test_unauthorized_download_never_sends_or_reads_arbitrary_path(tmp_path,bad):
    root,p,adapter,ctx,stop,calls,approvals,request,job=setup(tmp_path)
    tool,args='prepare_remote_file',{'path':str(tmp_path/'outside.txt') if bad=='absolute' else '../outside.txt'}
    if bad=='forged':tool,args='publish_remote_download',{'prepared_id':'prepared-'+'a'*24}
    if bad=='stopped':stop.set();args={'path':'note.txt'}
    try:
        with pytest.raises((ValueError,PermissionError)):
            adapter.tool(p,job(tool,args),stop,request=request)
        assert not approvals and (root/'note.txt').read_bytes()==b'original\n'
    finally:adapter.close()
