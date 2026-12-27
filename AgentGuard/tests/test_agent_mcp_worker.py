"""Fixed MCP material worker uses only exact owned manifest files."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import pytest

from agentguard.agent.mcp_worker import MCPDocumentWorker,WorkerError,parse_frame,load_manifest


def request(method,params=None,identifier=1):
    value=dict(jsonrpc='2.0',id=identifier,method=method)
    if params is not None:value['params']=params
    return value


def initialize(worker):
    reply=worker.handle(request('initialize',dict(protocolVersion='2025-11-25',capabilities={},clientInfo=dict(name='owned',version='1'))))
    assert reply['result']['protocolVersion']=='2025-11-25'
    assert worker.handle(dict(jsonrpc='2.0',method='notifications/initialized',params={})) is None


def fixture(tmp_path,body='Original bounded material.\n'):
    root=tmp_path/'input';root.mkdir();raw=body.encode();(root/'facts.txt').write_bytes(raw)
    manifest=dict(files=[dict(path='facts.txt',size=len(raw),sha256=hashlib.sha256(raw).hexdigest())])
    return root,manifest


def test_fixed_document_worker_lifecycle_manifest_schema_and_exact_original_bytes(tmp_path):
    root,manifest=fixture(tmp_path);worker=MCPDocumentWorker(root,manifest)
    assert 'error' in worker.handle(request('tools/list',{}))
    initialize(worker)
    listed=worker.handle(request('tools/list',{}))['result']['tools']
    assert len(listed)==1 and listed[0]['name']=='read_document'
    assert listed[0]['inputSchema']['properties']['path']['enum']==['facts.txt']
    result=worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt'))))['result']
    assert result['structuredContent']==dict(path='facts.txt',body='Original bounded material.\n',sha256=manifest['files'][0]['sha256'])
    assert len(result['content'][0]['text'])<100 and result['isError'] is False


@pytest.mark.parametrize('path',['../outside.txt','/outside.txt','C:/outside.txt','sub\\facts.txt','./facts.txt','sub/../facts.txt','facts.txt/',''])
def test_manifest_traversal_and_non_relative_paths_refused(tmp_path,path):
    root,manifest=fixture(tmp_path);manifest['files'][0]['path']=path
    with pytest.raises(WorkerError):MCPDocumentWorker(root,manifest)


def test_unlisted_or_added_file_cannot_be_read_or_scanned(tmp_path):
    root,manifest=fixture(tmp_path);(root/'other.txt').write_text('Other owned material.',encoding='utf-8')
    worker=MCPDocumentWorker(root,manifest);initialize(worker)
    for args in (dict(path='other.txt'),dict(path='facts.txt',root=str(root)),dict(path='facts.txt',command='ignored')):
        reply=worker.handle(request('tools/call',dict(name='read_document',arguments=args)))
        assert 'error' in reply and 'Other owned material.' not in json.dumps(reply)


def test_changed_deleted_or_replaced_original_never_returns_new_bytes(tmp_path):
    root,manifest=fixture(tmp_path);worker=MCPDocumentWorker(root,manifest);initialize(worker)
    (root/'facts.txt').write_text('Changed material.',encoding='utf-8')
    reply=worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt'))))
    assert 'error' in reply and 'Changed material.' not in json.dumps(reply)
    (root/'facts.txt').unlink()
    assert 'error' in worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt'))))


def test_manifest_size_count_total_and_duplicate_fields_are_strict(tmp_path):
    root,manifest=fixture(tmp_path)
    for bad in (dict(files=[]),dict(files=manifest['files']*33),dict(files=[dict(manifest['files'][0],size=65537)]),
            dict(files=[dict(path='file-'+str(i)+'.txt',size=65536,sha256='a'*64) for i in range(17)]),
            dict(files=[dict(manifest['files'][0],command='not accepted')]),dict(files=manifest['files'],root=str(root))):
        with pytest.raises(WorkerError):MCPDocumentWorker(root,bad)
    path=tmp_path/'manifest.json';path.write_bytes(b'{"files":[],"files":[]}')
    with pytest.raises(WorkerError):load_manifest(path)


def test_no_key_or_host_root_returned_and_unsupported_tools_never_execute(tmp_path,monkeypatch):
    root,manifest=fixture(tmp_path);monkeypatch.setenv('DEEPSEEK_API_KEY','FAKE_NOT_A_REAL_KEY')
    worker=MCPDocumentWorker(root,manifest);initialize(worker)
    for method in ('sampling/createMessage','roots/list','elicitation/create','exec','fs.write'):
        reply=worker.handle(request(method,dict(path='facts.txt')))
        assert 'error' in reply
        assert str(root) not in json.dumps(reply) and 'FAKE_NOT_A_REAL_KEY' not in json.dumps(reply)
    assert not hasattr(worker,'environment')


def test_call_budget_and_lifetime_end_without_new_read(tmp_path):
    root,manifest=fixture(tmp_path);clock=[10.0];worker=MCPDocumentWorker(root,manifest,clock=lambda:clock[0]);initialize(worker)
    for number in range(32):assert 'result' in worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt')),number+2))
    assert 'error' in worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt')),35))
    other=MCPDocumentWorker(root,manifest,clock=lambda:clock[0]);initialize(other);clock[0]=310.0
    assert 'error' in other.handle(request('tools/list',{})) and other.closed


@pytest.mark.parametrize('raw',[
    b'{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}',
    b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"n":NaN}}',
    b' '*131073,
    b'{"jsonrpc":"2.0","id":true,"method":"tools/list"}',
],ids=['duplicate-id','non-finite','oversized-frame','boolean-id'])
def test_duplicate_non_finite_oversize_and_boolean_id_frames_refused(raw):
    with pytest.raises(WorkerError):parse_frame(raw)


def test_fixed_stdio_outputs_only_jsonrpc_and_final_frame_is_bounded(tmp_path):
    root,manifest=fixture(tmp_path,'\x01'*60000)
    worker=MCPDocumentWorker(root,manifest);initialize(worker)
    reply=worker.handle(request('tools/call',dict(name='read_document',arguments=dict(path='facts.txt'))))
    assert 'error' in reply and len(json.dumps(reply).encode())<=131072
    source=io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"bad"}\n')
    sink=io.BytesIO();other=MCPDocumentWorker(root,manifest);assert other.serve(source,sink)==0
    assert all(json.loads(line)['jsonrpc']=='2.0' for line in sink.getvalue().splitlines())


def test_source_worker_has_no_model_core_environment_or_process_dependency():
    import agentguard.agent.mcp_worker as module
    source=Path(module.__file__).read_text(encoding='utf-8')
    assert 'agentguard.core' not in source and 'getenv(' not in source and 'os.environ' not in source
    assert 'subprocess' not in source and 'socket' not in source


def test_hardlinked_source_is_not_accepted(tmp_path):
    import os
    root,manifest=fixture(tmp_path);os.link(root/'facts.txt',tmp_path/'alias.txt')
    with pytest.raises(WorkerError):MCPDocumentWorker(root,manifest)


def test_only_fixed_cli_arguments_are_accepted_and_no_help_is_written_to_stdout(capsys):
    from agentguard.agent.mcp_worker import main
    with pytest.raises(SystemExit) as error:main(['--help'])
    assert error.value.code==2
    assert capsys.readouterr().out==''
