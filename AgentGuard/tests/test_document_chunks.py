"""Original-location extraction and accepted-artifact pagination."""
from dataclasses import replace
from io import BytesIO
import hashlib
import json
import zipfile

import pytest

from agentguard.agent.artifacts import ArtifactStore
from agentguard.agent.contracts import TaskSpec
from agentguard.core.provenance import SourceLedger
from tests.test_artifact_store import context
from tests.test_general_documents import tiny_pdf


def docx(text='Original paragraph.'):
    output=BytesIO()
    xml=('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
         '<w:p><w:r><w:t>'+text+'</w:t></w:r></w:p>'
         '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Revenue</w:t></w:r></w:p></w:tc>'
         '<w:tc><w:p><w:r><w:t>0.30</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
         '</w:body></w:document>')
    with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_STORED) as archive:
        archive.writestr('[Content_Types].xml','<Types/>');archive.writestr('word/document.xml',xml)
    return output.getvalue()


def test_docx_body_and_table_locations_match_actual_input_nodes():
    from agentguard.agent.office_extract import extract_document
    result=extract_document('docx',docx())
    assert result['binary_sha256']==hashlib.sha256(docx()).hexdigest()
    assert result['sections']==[
        {'location':{'kind':'docx-paragraph','paragraph':1},'text':'Original paragraph.'},
        {'location':{'kind':'docx-table-cell','table':1,'row':1,'column':1},'text':'Revenue'},
        {'location':{'kind':'docx-table-cell','table':1,'row':1,'column':2},'text':'0.30'},
    ]
    assert result['coverage_complete'] is False and result['coverage_gaps']


def test_pdf_text_location_is_real_one_based_page():
    from agentguard.agent.office_extract import extract_document
    result=extract_document('pdf',tiny_pdf())
    assert result['sections']==[{'location':{'kind':'pdf-page','page':1},'text':'Public report'}]


def test_image_only_pdf_reports_ocr_required_instead_of_empty_success():
    from pypdf import PdfWriter
    from agentguard.agent.office_extract import extract_document
    writer=PdfWriter();writer.add_blank_page(width=200,height=200);output=BytesIO();writer.write(output)
    result=extract_document('pdf',output.getvalue())
    assert result['sections']==[] and result['coverage_complete'] is False
    assert 'ocr_required:page=1' in result['coverage_gaps']


def test_chunker_preserves_all_utf8_bytes_and_source_location():
    from agentguard.agent.document_chunks import build_chunks
    text='中文α🙂'*4000
    chunks=build_chunks('artifact-'+'a'*24,[{'location':{'kind':'pdf-page','page':7},'text':text}])
    assert ''.join(row['text'] for row in chunks)==text
    assert all(0<len(row['text'].encode('utf-8'))<=8192 for row in chunks)
    assert all(row['location']['page']==7 for row in chunks)
    assert chunks[0]['byte_start']==0 and chunks[-1]['byte_end']==len(text.encode('utf-8'))
    assert all(left['byte_end']==right['byte_start'] for left,right in zip(chunks,chunks[1:]))
    assert len({row['chunk_id'] for row in chunks})==len(chunks)


class FixtureParser:
    identity={'name':'public-fixture-parser','version':'1'}
    def __init__(self):self.calls=0
    def parse(self,format,raw):
        from agentguard.agent.office_extract import extract_document
        self.calls+=1
        return dict(extract_document(format,raw),receipt={'cleanup_confirmed':True,'fixture':True})


def store(tmp_path,text='原始材料。'*8000):
    from agentguard.agent.document_chunks import DocumentChunkStore
    ctx=context();ledger=SourceLedger()
    original=ledger.register('Original accepted document.','user','fixture://intake',labels=('confidential',),
        purposes=('document-analysis',),recipients=('user',))
    artifacts=ArtifactStore(tmp_path/'artifacts',profile='office-v1')
    ref=artifacts.ingest(ctx,BytesIO(docx(text)),name='facts.docx',
        mime='application/vnd.openxmlformats-officedocument.wordprocessingml.document',source_refs=(original.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'accepted-document','Read facts.',artifact_ids=(ref.id,),tool_set_id='office')
    parser=FixtureParser()
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=parser)
    return chunks,ctx,ledger,artifacts,ref,parser,spec


def test_pages_are_bounded_and_repeated_reads_keep_original_source_restrictions(tmp_path):
    chunks,ctx,ledger,artifacts,ref,parser,_=store(tmp_path)
    status=chunks.parse(ref.id)
    assert status['state']=='ready' and status['artifact_id']==ref.id and status['chunks']>4
    seen=[];cursor=None
    while True:
        page=chunks.read(ref.id,cursor=cursor)
        assert len(json.dumps(page,ensure_ascii=False,separators=(',',':')).encode('utf-8'))<=32768
        assert 1<=len(page['chunks'])<=20
        seen.extend(page['chunks'])
        for row in page['chunks']:
            source=ledger.get(row['source_ref'])
            assert source.text==row['text'] and source.labels==('confidential',)
            assert source.purposes==('document-analysis',) and source.recipients==('user',)
        if page['next_cursor'] is None:break
        cursor=page['next_cursor']
    assert len(seen)==status['chunks'] and parser.calls==1
    assert chunks.read(ref.id)['chunks'][0]['source_ref']==seen[0]['source_ref']


def test_same_conversation_other_document_is_not_implicitly_accepted(tmp_path):
    from agentguard.agent.document_chunks import DocumentChunkStore
    chunks,ctx,ledger,artifacts,ref,parser,spec=store(tmp_path)
    other=artifacts.ingest(ctx,BytesIO(docx()),name='other.docx',mime=ref.mime,intake=True)
    with pytest.raises(PermissionError):chunks.parse(other.id)
    assert parser.calls==0
    outsider=DocumentChunkStore(replace(ctx,session_id='other-chat'),task_spec=replace(spec,session_id='other-chat'),
        artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=parser)
    with pytest.raises(PermissionError):outsider.parse(ref.id)


def test_cursor_cannot_cross_task_or_changed_parser_and_raw_paths_are_not_cursors(tmp_path):
    from agentguard.agent.document_chunks import DocumentChunkStore
    chunks,ctx,ledger,artifacts,ref,parser,spec=store(tmp_path);chunks.parse(ref.id)
    cursor=chunks.read(ref.id)['next_cursor'];assert cursor
    other=DocumentChunkStore(replace(ctx,task_id='task-'+'c'*24),task_spec=spec,
        artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=parser)
    with pytest.raises(PermissionError):other.read(ref.id,cursor=cursor)
    for value in ('../../outside.json',{'index':1},'cursor-'+'f'*24):
        with pytest.raises((ValueError,PermissionError,FileNotFoundError)):chunks.read(ref.id,cursor=value)
    parser.identity={'name':'public-fixture-parser','version':'2'}
    with pytest.raises(PermissionError):chunks.read(ref.id,cursor=cursor)


def test_failed_parse_preserves_original_and_records_no_ready_chunks(tmp_path):
    chunks,ctx,ledger,artifacts,ref,parser,_=store(tmp_path)
    def failed(*args):raise ValueError('corrupt_document')
    parser.parse=failed
    result=chunks.parse(ref.id)
    assert result['state']=='failed' and result['error_code']=='parse_failed'
    with artifacts.open_read(ctx,ref.id) as original:assert len(original.read())==ref.size
    with pytest.raises(ValueError):chunks.read(ref.id)


def test_native_failure_receipt_and_safe_code_survive_restart(tmp_path):
    from agentguard.agent.document_parser import OfficeParseError
    from agentguard.agent.document_chunks import DocumentChunkStore
    chunks,ctx,ledger,artifacts,ref,parser,spec=store(tmp_path)
    receipt={'cleanup_confirmed':True,'input_sha256':ref.sha256,'state':'failed'}
    def failed(*args):raise OfficeParseError('dependency_missing',receipt)
    parser.parse=failed
    result=chunks.parse(ref.id)
    assert result['state']=='failed' and result['error_code']=='dependency_missing'
    persisted=chunks.storage.read(chunks._key(ref.id))
    assert persisted['receipt']==receipt
    restarted=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,
        directory=tmp_path/'chunks',parser=parser)
    assert restarted.parse(ref.id)==result and parser.calls==0


def test_host_source_resolver_is_only_called_for_verified_accepted_original(tmp_path):
    from agentguard.agent.document_chunks import DocumentChunkStore
    chunks,ctx,ledger,artifacts,ref,parser,spec=store(tmp_path,'Public facts')
    calls=[]
    def resolve(metadata):
        calls.append(metadata['id'])
        assert metadata['sha256']==ref.sha256
        return ref.source_refs
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,
        directory=tmp_path/'resolved',parser=parser,source_resolver=resolve)
    chunks.parse(ref.id)
    page=chunks.read(ref.id)
    assert ledger.get(page['chunks'][0]['source_ref']).parent_ids==ref.source_refs
    assert calls==[ref.id]
    other=artifacts.ingest(ctx,BytesIO(docx()),name='unaccepted.docx',mime=ref.mime,intake=True)
    with pytest.raises(PermissionError):chunks.read(other.id)
    assert calls==[ref.id]
    (artifacts.directory/(ref.id+'.blob')).write_bytes(b'changed')
    with pytest.raises((ValueError,PermissionError)):chunks.read(ref.id)
    assert calls==[ref.id]


def test_chunk_page_reserves_complete_model_tool_envelope(tmp_path):
    from agentguard.agent.storage import encoded
    first,*_=store(tmp_path/'measure','x'*30000)
    original=first.task_spec.artifact_ids[0];first.parse(original)
    length=len(encoded(first.read(original)))
    chunks,_,_,_,ref,_,_=store(tmp_path/'actual','x'*(30000+32764-length))
    chunks.parse(ref.id);page=chunks.read(ref.id)
    assert len(encoded(dict(ok=True,**page)))<=32768
    assert len(json.dumps(dict(ok=True,**page),ensure_ascii=False).encode('utf-8'))<=32768
    assert page['next_cursor'] is not None
