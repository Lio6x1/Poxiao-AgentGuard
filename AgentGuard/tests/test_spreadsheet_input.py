"""Public XLSX bytes, original cell types and accepted-workbook bounds."""
from io import BytesIO
import datetime
import zipfile
import pytest


def workbook_bytes():
    from openpyxl import Workbook
    book=Workbook();sheet=book.active;sheet.title='金额'
    sheet.append(['名称','金额','日期','待算'])
    sheet.append(['甲',0.1,datetime.date(2026,10,25),'=B2+B3'])
    sheet.append(['乙',0.2,None,None]);sheet.append(['丙',None,None,None])
    sheet.merge_cells('A6:B6');sheet['A6']='合并标题'
    out=BytesIO();book.save(out);return out.getvalue()


def test_real_workbook_preserves_dates_decimal_null_and_uncached_formula():
    from agentguard.agent.office_extract import extract_document
    parsed=extract_document('xlsx',workbook_bytes())
    sheet=parsed['workbook']['sheets'][0]
    cells={c['coordinate']:c for c in sheet['cells']}
    assert sheet['name']=='金额' and sheet['merged_ranges']==['A6:B6']
    assert cells['B2']['type']=='number' and cells['B2']['value']=='0.1'
    assert cells['B3']['value']=='0.2'
    assert cells['C2']['type']=='datetime' and cells['C2']['value'].startswith('2026-10-25')
    assert cells['D2']['state']=='unknown' and cells['D2']['formula']=='=B2+B3'
    assert 'B4' not in cells
    assert parsed['sections'][0]['location']['sheet']=='金额'


def test_sparse_giant_dimension_rejected_before_unbounded_iteration():
    from openpyxl import Workbook
    from agentguard.agent.office_extract import extract_document
    book=Workbook();sheet=book.active;sheet['A1']='first';sheet['XFD1048576']='far'
    out=BytesIO();book.save(out)
    with pytest.raises(ValueError):extract_document('xlsx',out.getvalue())


def test_too_many_sheets_rejected_and_macros_never_preserved():
    from openpyxl import Workbook
    from agentguard.agent.office_extract import extract_document
    book=Workbook()
    for n in range(20):book.create_sheet(str(n))
    out=BytesIO();book.save(out)
    with pytest.raises(ValueError):extract_document('xlsx',out.getvalue())
    raw=workbook_bytes();output=BytesIO()
    with zipfile.ZipFile(BytesIO(raw)) as source,zipfile.ZipFile(output,'w') as target:
        for item in source.infolist():target.writestr(item,source.read(item))
        target.writestr('xl/vbaProject.bin',b'not executed')
    with pytest.raises(ValueError):extract_document('xlsx',output.getvalue())


def test_cell_range_boundaries_and_task_acceptance(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.document_chunks import DocumentChunkStore
    from agentguard.agent.spreadsheets import SpreadsheetService
    from agentguard.core.provenance import SourceLedger
    from tests.test_artifact_store import context
    from tests.test_document_chunks import FixtureParser
    ctx=context();ledger=SourceLedger();source=ledger.register('Accepted sheet','user','fixture://xlsx')
    artifacts=ArtifactStore(tmp_path/'artifacts',profile='office-v1');raw=workbook_bytes()
    mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    ref=artifacts.ingest(ctx,BytesIO(raw),name='facts.xlsx',mime=mime,source_refs=(source.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'sheet-task','Read cells',artifact_ids=(ref.id,),tool_set_id='office')
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=FixtureParser())
    service=SpreadsheetService(chunks)
    page=service.read_cells(ref.id,'金额','A1:D4')
    assert page['artifact_id']==ref.id and len(page['cells'])==16
    blank=next(c for c in page['cells'] if c['coordinate']=='B4')
    assert blank['type']=='null' and blank['value'] is None
    assert ledger.get(page['source_ref']).parent_ids==(source.source_id,)
    with pytest.raises(ValueError):service.read_cells(ref.id,'金额','A1:ZZ10000')
    other=artifacts.ingest(ctx,BytesIO(raw),name='other.xlsx',mime=mime,intake=True)
    with pytest.raises(PermissionError):service.read_cells(other.id,'金额','A1:B2')


def test_real_owned_worker_reads_xlsx_and_preserves_cache_types(tmp_path):
    import os,sys
    if os.name!='nt':pytest.skip('Native owned Job requires Windows.')
    from agentguard.agent.document_parser import OfficeDocumentParser
    parsed=OfficeDocumentParser(sys.executable,tmp_path).parse('xlsx',workbook_bytes())
    assert parsed['workbook']['sheets'][0]['name']=='金额'
    assert parsed['receipt']['cleanup_confirmed'] is True


def test_calculation_receipt_uses_accepted_cells_and_cannot_be_reused_by_other_task(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.document_chunks import DocumentChunkStore
    from agentguard.agent.spreadsheets import SpreadsheetService
    from agentguard.core.provenance import SourceLedger
    from tests.test_artifact_store import context
    from tests.test_document_chunks import FixtureParser
    from dataclasses import replace
    ctx=context();ledger=SourceLedger();source=ledger.register('Public workbook','user','fixture://sheet')
    artifacts=ArtifactStore(tmp_path/'originals',profile='office-v1')
    ref=artifacts.ingest(ctx,BytesIO(workbook_bytes()),name='facts.xlsx',
        mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',source_refs=(source.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'calculate','Sum amount.',artifact_ids=(ref.id,),tool_set_id='office')
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=FixtureParser())
    service=SpreadsheetService(chunks);op={'kind':'aggregate','aggregates':[{'column':'金额','function':'sum','as':'合计'}]}
    result=service.calculate(ref.id,'金额','A1:B4',op)
    assert result['rows']==[['0.3']] and result['row_count']==1
    record=service.calculation(result['calculation_id'])
    assert record['result']['rows']==[['0.3']]
    assert any('!B2' in cell for cell in record['result']['source_cells'][0])
    assert ledger.get(result['source_ref']).parent_ids
    other=DocumentChunkStore(replace(ctx,task_id='task-'+'c'*24),task_spec=spec,
        artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=FixtureParser())
    with pytest.raises(PermissionError):SpreadsheetService(other).calculation(result['calculation_id'])
    with pytest.raises(ValueError):service.calculate(ref.id,'金额','A1:D4',
        {'kind':'aggregate','aggregates':[{'column':'待算','function':'sum','as':'合计'}]})


def test_calculation_each_page_source_contains_that_actual_page(tmp_path):
    import json
    from openpyxl import Workbook
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.document_chunks import DocumentChunkStore
    from agentguard.agent.spreadsheets import SpreadsheetService
    from agentguard.core.provenance import SourceLedger
    from tests.test_artifact_store import context
    from tests.test_document_chunks import FixtureParser
    book=Workbook();sheet=book.active;sheet.append(['amount'])
    for n in range(25):sheet.append([n])
    output=BytesIO();book.save(output)
    ctx=context();ledger=SourceLedger();source=ledger.register('Public amounts','user','fixture://amounts')
    artifacts=ArtifactStore(tmp_path/'originals',profile='office-v1')
    ref=artifacts.ingest(ctx,BytesIO(output.getvalue()),name='amounts.xlsx',
        mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',source_refs=(source.source_id,),intake=True)
    spec=TaskSpec(ctx.session_id,'pages','Read amounts.',artifact_ids=(ref.id,),tool_set_id='office')
    chunks=DocumentChunkStore(ctx,task_spec=spec,artifacts=artifacts,ledger=ledger,directory=tmp_path/'chunks',parser=FixtureParser())
    service=SpreadsheetService(chunks);first=service.calculate(ref.id,'Sheet','A1:A26',{'kind':'select','columns':['amount']})
    second=service.read_calculation(first['calculation_id'],offset=20)
    assert second['rows']==[[str(n)] for n in range(20,25)]
    data=json.loads(ledger.get(second['source_ref']).text)
    assert data['rows']==second['rows'] and data['calculation_id']==second['calculation_id']
    assert first['source_ref']!=second['source_ref']
