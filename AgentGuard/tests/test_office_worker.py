"""Actual owned parser process on public generated documents; no API/Docker."""
import os
from pathlib import Path
import sys

import pytest

from tests.test_document_chunks import docx


pytestmark=pytest.mark.skipif(os.name!='nt',reason='Current native document Job requires Windows.')


def test_owned_office_worker_reads_large_original_without_expanding_stdout_contract(tmp_path):
    from agentguard.agent.document_parser import OfficeDocumentParser
    text='大型材料。'*15000;raw=docx(text)
    assert len(raw)>65536
    parser=OfficeDocumentParser(sys.executable,tmp_path)
    result=parser.parse('docx',raw)
    assert result['sections'][0]['text']==text and result['receipt']['result_bytes']>128*1024
    receipt=result['receipt']
    assert receipt['cleanup_confirmed'] is True and receipt['stdout_bytes']<4096
    assert receipt['kernel_limits']['memory_bytes']==384*1024**2
    assert receipt['kernel_limits']['pids']==1 and receipt['kernel_limits']['kill_on_close'] is True
    assert not list(tmp_path.glob('office-document-*'))


def test_legacy_document_parser_keeps_its_original_small_input_contract(tmp_path):
    from agentguard.core.documents import DocumentParser
    with pytest.raises(ValueError):DocumentParser(sys.executable,tmp_path).parse('docx',docx('x'*70000))


def test_real_pdf_worker_and_chunk_cache_bind_original_page_and_bytes(tmp_path):
    from io import BytesIO
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.document_chunks import DocumentChunkStore
    from agentguard.agent.document_parser import OfficeDocumentParser
    from agentguard.core.provenance import SourceLedger
    from tests.test_artifact_store import context
    from tests.test_general_documents import tiny_pdf
    ctx=context();ledger=SourceLedger();source=ledger.register('Accepted public PDF','user','fixture://pdf')
    artifacts=ArtifactStore(tmp_path/'artifacts',profile='office-v1')
    ref=artifacts.ingest(ctx,BytesIO(tiny_pdf()),name='public.pdf',mime='application/pdf',source_refs=(source.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'pdf-test','Read page one.',artifact_ids=(ref.id,),tool_set_id='office')
    (tmp_path/'native').mkdir()
    parser=OfficeDocumentParser(sys.executable,tmp_path/'native')
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=parser)
    assert chunks.parse(ref.id)['state']=='ready'
    page=chunks.read(ref.id)
    assert page['chunks'][0]['location']=={'kind':'pdf-page','page':1}
    assert page['chunks'][0]['text']=='Public report'
    assert chunks.parse(ref.id)['state']=='ready'
    assert len(parser.state.names('run-'))==1


def test_worker_failure_has_clean_job_receipt_and_original_input_hash(tmp_path):
    from agentguard.agent.document_parser import OfficeDocumentParser,OfficeParseError
    import hashlib
    parser=OfficeDocumentParser(sys.executable,tmp_path)
    with pytest.raises(OfficeParseError) as caught:parser.parse('docx',b'corrupt public package')
    assert caught.value.receipt['cleanup_confirmed'] is True
    assert caught.value.receipt['input_sha256']==hashlib.sha256(b'corrupt public package').hexdigest()
    assert caught.value.code=='invalid_document' and not list(tmp_path.glob('office-document-*'))


def test_fixed_parser_timeout_kills_owned_tree_and_preserves_diagnostic_receipt(tmp_path):
    from agentguard.agent.document_parser import OfficeDocumentParser,OfficeParseError
    parser=OfficeDocumentParser(sys.executable,tmp_path)
    # A host-selected synthetic slow parser exercises the same real Job path.
    worker=tmp_path/'slow-parser.py';worker.write_text('import time\ntime.sleep(60)\n',encoding='utf-8')
    parser.worker=worker;parser.identity=parser._runtime_identity()
    with pytest.raises(OfficeParseError) as caught:parser.parse('docx',docx())
    assert caught.value.receipt['cleanup_confirmed'] is True
    assert caught.value.receipt['kernel_limits']['pids']==1
    assert not list(tmp_path.glob('office-document-*'))
