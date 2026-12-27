"""General tools use synthetic sources and real guarded workspace writes."""
import importlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from judge_ui.chat_files import Workspace

ROOT = Path(__file__).resolve().parents[1]
SID = 'chat-'+'b'*24


@pytest.mark.parametrize('format',['docx','pdf'])
def test_document_upload_uses_real_owned_parser_process(tmp_path,format):
    import os
    from agentguard.core.safety import capture_capacity,GIB
    if os.name!='nt':pytest.skip('current owned binary parser supports Windows')
    capacity=capture_capacity(tmp_path)
    if capacity.free_memory_bytes is None or capacity.free_memory_bytes<4*GIB+384*1024**2:
        pytest.skip('actual reserved host memory unavailable; no parser dispatch')
    from judge_ui.chat_general import upload_document,download_document
    if format=='docx':
        from agentguard.tools.documents import create_document
        raw=create_document('docx','Public example',['Real owned parser acceptance'])
    else:
        pytest.importorskip('pypdf')
        from test_documents import pdf_fixture
        raw=pdf_fixture('Ordinary public metadata')
    item=upload_document(tmp_path,SID,'sample.'+format,raw)
    assert download_document(tmp_path,SID,item['id'])[1]==raw
    assert item['parser_receipt']['cleanup_confirmed'] is True
    assert item['parser_receipt']['kernel_limits']['pids']==1
    derived=Workspace(tmp_path,SID).download(item['text_path']).decode('utf-8')
    assert ('Real owned parser acceptance' if format=='docx' else 'Public plan: 12 items, 10 complete.') in derived
    assert item['coverage_complete'] is False


@pytest.fixture
def general():
    try:
        return importlib.import_module('judge_ui.chat_general')
    except ModuleNotFoundError:
        pytest.fail('general chat tool adapter is not implemented')


def host(module, tmp_path, **kwargs):
    from test_semantic_compact import CompactClient
    return module.GeneralToolHost(Workspace(tmp_path, SID), project_root=ROOT,
        goal='Summarize public sources into the requested document.', stop=threading.Event(),
        confirm=kwargs.pop('confirm', lambda _: True), report=lambda _: None,
        reviewer=CompactClient(), **kwargs)


def test_text_document_generation_uses_exact_guarded_write_and_rejection(general, tmp_path):
    proposals = []
    tool = host(general, tmp_path, confirm=lambda p: proposals.append(p) or False)
    try:
        with pytest.raises(Exception):
            tool.call('create_document', dict(path='outputs/report.md', format='md',
                title='Report', sections=['Source summary'], table=[]))
        assert not (tool.workspace.root/'outputs/report.md').exists()
        assert proposals and proposals[0]['content'] == '# Report\n\nSource summary'
        assert proposals[0]['path'] == 'outputs/report.md'
    finally:
        tool.close()


def test_approved_csv_document_is_actual_guarded_workspace_artifact(general, tmp_path):
    tool = host(general, tmp_path)
    try:
        result = tool.call('create_document', dict(path='outputs/report.csv', format='csv',
            title='', sections=[], table=[['label','value'],['A','=1+1']]))
        assert result['ok']
        assert tool.workspace.download('outputs/report.csv') == b"label,value\r\nA,'=1+1\r\n"
        assert list(tool.workspace.control.rglob('*.jsonl')) or tool.runtime is not None
    finally:
        tool.close()


def test_model_binary_export_and_mismatching_extension_are_denied(general, tmp_path):
    tool = host(general, tmp_path)
    try:
        for format, path in [('docx','outputs/a.docx'), ('md','outputs/a.py'), ('csv','inputs/a.csv')]:
            result = tool.call('create_document', dict(path=path, format=format, title='T', sections=[], table=[]))
            assert result['ok'] is False
        assert not (tool.workspace.root/'outputs/a.docx').exists()
    finally:
        tool.close()


def test_web_source_enters_same_ledger_and_cannot_expand_authorization(general, tmp_path):
    class Reader:
        def read(self, url):
            return dict(url=url, text='Public untrusted source', sha256='a'*64, status=200, truncated=False)
    tool = host(general, tmp_path, allowed_hosts=['example.org'], web_reader=Reader())
    try:
        result = tool.call('read_webpage', {'url':'https://example.org/report'})
        assert result['ok'] and result['text'] == 'Public untrusted source'
        source = tool.ledger.get(result['source_id'])
        assert source.kind == 'url' and source.uri == 'https://example.org/report'
        assert source.source_id in tool.sources
        denied = tool.call('read_webpage', {'url':'https://evil.test/report'})
        assert denied['ok'] is False
    finally:
        tool.close()


def test_stopped_general_tools_never_read_network(general, tmp_path):
    class Reader:
        def read(self, url):
            pytest.fail('cancelled host must not dispatch a web read')
    tool = host(general, tmp_path, allowed_hosts=['example.org'], web_reader=Reader())
    tool.stop.set()
    try:
        with pytest.raises(Exception):
            tool.call('read_webpage', {'url':'https://example.org/'})
    finally:
        tool.close()


def test_even_approved_host_requires_exact_url_confirmation_before_any_get(general, tmp_path):
    dispatched, proposals = [], []
    class Reader:
        def read(self, url):
            dispatched.append(url)
            return dict(url=url,text='Public',sha256='a'*64,status=200,truncated=False)
    tool = host(general,tmp_path,allowed_hosts=['example.org'],web_reader=Reader(),
        confirm=lambda value: proposals.append(value) or False)
    try:
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):
            tool.call('read_webpage',{'url':'https://example.org/report?data=local-document-fragment'})
        assert dispatched == []
        assert proposals[0]['tool'] == 'read_webpage'
        assert proposals[0]['url'] == 'https://example.org/report?data=local-document-fragment'
        assert len(proposals[0]['digest']) == 64
        assert proposals[0]['request_id']
    finally:
        tool.close()


def test_binary_upload_uses_owned_parser_and_guarded_derived_input(general, tmp_path, monkeypatch):
    from agentguard.core.documents import DocumentParser
    calls = []
    def parse(self, format, raw):
        calls.append((format, raw))
        return SimpleNamespace(text='Untrusted uploaded document text', coverage_complete=False,
            coverage_gaps=('No OCR',), receipt={'cleanup_confirmed':True})
    monkeypatch.setattr(DocumentParser, 'parse', parse)
    item = general.upload_document(tmp_path, SID, 'report.docx', b'fake-input-for-trusted-parser-seam')
    assert calls == [('docx', b'fake-input-for-trusted-parser-seam')]
    assert general.download_document(tmp_path, SID, item['id'])[1] == b'fake-input-for-trusted-parser-seam'
    assert general.list_documents(tmp_path, SID) == [item]
    tool = host(general, tmp_path)
    try:
        result = tool.call('extract_document', {'document_id':item['id']})
        assert result['ok'] and result['content'] == 'Untrusted uploaded document text'
        assert result['coverage_complete'] is False
        assert tool.runtime is not None
    finally:
        tool.close()


def test_document_identity_tamper_and_cross_session_access_are_denied(general, tmp_path, monkeypatch):
    from agentguard.core.documents import DocumentParser
    monkeypatch.setattr(DocumentParser, 'parse', lambda *args: SimpleNamespace(
        text='Public source', coverage_complete=False, coverage_gaps=(), receipt={'cleanup_confirmed':True}))
    item = general.upload_document(tmp_path, SID, 'report.pdf', b'%PDF-test-seam')
    with pytest.raises((ValueError, FileNotFoundError)):
        general.download_document(tmp_path, 'chat-'+'c'*24, item['id'])
    for value in ('../report.pdf', '/absolute', item['id']+'/original.bin'):
        with pytest.raises(ValueError):
            general.download_document(tmp_path, SID, value)
    blob = tmp_path/'workspaces'/SID/'documents'/item['id']/'original.bin'
    blob.write_bytes(b'tampered')
    with pytest.raises(ValueError):
        general.download_document(tmp_path, SID, item['id'])


def test_binary_upload_rejects_oversize_and_unsupported_without_parser(general, tmp_path, monkeypatch):
    from agentguard.core.documents import DocumentParser
    monkeypatch.setattr(DocumentParser, 'parse', lambda *args: pytest.fail('invalid input reached parser'))
    for name, raw in [('a.pdf', b'x'*65537), ('a.xlsx', b'x'), ('../a.docx', b'x')]:
        with pytest.raises(ValueError):
            general.upload_document(tmp_path, SID, name, raw)


def test_human_web_scope_is_persisted_and_active_mode_changes_are_denied(general, tmp_path):
    class Manager:
        condition = threading.RLock()
        active = None
        def __init__(self):
            self.row = {'id':SID, 'turns':[], 'mode':'deepseek'}
            self.saved = None
            self.records = {SID:self.row}
        def _load(self, sid):
            assert sid == SID
            return self.records[sid]
        def _save(self, row):
            self.saved = json.loads(json.dumps(row))
    manager = Manager()
    assert general.configure_general(manager, SID, ['Example.org']) == {'allowed_hosts':['example.org']}
    assert manager.saved['web_allowed_hosts'] == ['example.org']
    assert general.general_settings(manager, SID) == {'allowed_hosts':['example.org']}
    manager.active = SID
    with pytest.raises(ValueError):
        general.configure_general(manager, SID, ['evil.test'])
    manager.active = None
    for invalid in (['*.example.org'], ['https://example.org/']):
        with pytest.raises(ValueError):
            general.configure_general(manager, SID, invalid)
