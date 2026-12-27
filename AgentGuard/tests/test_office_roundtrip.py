"""Independent quality checks report structural and rendered evidence truthfully."""
import builtins
import io
import os
from pathlib import Path
import zipfile

import pytest

from test_office_outputs import report_spec


def test_docx_without_layout_renderer_never_claims_visual_verified():
    from agentguard.agent.office_render import render_document
    from agentguard.agent.document_quality import inspect_output
    quality=inspect_output('docx',render_document('docx',report_spec())['content'])
    assert quality['visual_verified'] is False
    assert 'docx_layout_renderer_unavailable' in quality['warnings']
    assert any(c['name']=='structure' and c['passed'] for c in quality['checks'])


def test_pdfium_missing_preserves_unverified_status(monkeypatch):
    from agentguard.agent.office_render import render_document
    from agentguard.agent.document_quality import inspect_output
    raw=render_document('pdf',report_spec())['content'];original=builtins.__import__
    def blocked(name,*args,**kwargs):
        if name=='pypdfium2':raise ModuleNotFoundError('test missing renderer')
        return original(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',blocked)
    quality=inspect_output('pdf',raw)
    assert quality['visual_verified'] is False and not quality['previews']
    assert 'pdf_renderer_unavailable' in quality['warnings']


def test_pdf_actual_render_has_bounded_png_preview():
    from agentguard.agent.office_render import render_document
    from agentguard.agent.document_quality import inspect_output
    from PIL import Image
    quality=inspect_output('pdf',render_document('pdf',report_spec())['content'])
    assert quality['visual_verified'] is False  # Raster success alone is not human layout approval.
    assert quality['previews'] and quality['previews'][0]['page']==1
    assert any(c['name']=='render' and c['passed'] for c in quality['checks'])
    for preview in quality['previews']:
        image=Image.open(io.BytesIO(preview['content']))
        assert image.width<=1600 and image.height<=1600 and len(preview['content'])<=4*1024**2


def test_xlsx_date_number_and_unknown_roundtrip():
    from agentguard.agent.office_render import render_document
    from agentguard.agent.document_quality import inspect_output
    from openpyxl import load_workbook
    spec=report_spec();spec['charts']=[];table=spec['tables'][0]
    table['schema']=[{'name':'date','type':'datetime'},{'name':'amount','type':'number'}]
    table['rows']=[['2026-10-25T00:00:00','0.3'],['2026-10-26T00:00:00',{'unknown':True}]]
    raw=render_document('xlsx',spec)['content'];wb=load_workbook(io.BytesIO(raw),data_only=False)
    assert wb['Amounts']['A2'].value.year==2026 and wb['Amounts']['A2'].is_date
    assert wb['Amounts']['B2'].value==0.3 and wb['Amounts']['B2'].number_format=='0.00############'
    assert wb['Amounts']['B3'].value=='UNKNOWN'
    quality=inspect_output('xlsx',raw)
    assert any(c['name']=='structure' and c['passed'] for c in quality['checks'])
    assert quality['visual_verified'] is False


def test_chinese_requires_explicit_embeddable_font_and_long_table_repeats_header():
    from agentguard.agent.office_render import render_document
    from pypdf import PdfReader
    spec=report_spec();spec['title']='中文金额核对';spec['charts']=[]
    with pytest.raises(ValueError,match='font'):render_document('pdf',spec,font_path='/absent/report.ttf')
    font=os.environ.get('AGENTGUARD_OFFICE_FONT') or str(Path(__file__).resolve().parents[1]/'.tmp/office-components/fonts/report.ttf')
    if not font or not Path(font).is_file():pytest.skip('Official fixed CJK font not provisioned.')
    table=spec['tables'][0];table['rows']=[['中文长表行'+str(n),'0.3'] for n in range(160)]
    table['source_cells']=[['source-A'+str(n+2)] for n in range(160)]
    pdf=render_document('pdf',spec,font_path=font)['content'];reader=PdfReader(io.BytesIO(pdf))
    assert len(reader.pages)>2
    assert '中文金额核对' in reader.pages[0].extract_text()
    assert 'amount' in reader.pages[1].extract_text()
    embedded=[]
    for page in reader.pages:
        for fontref in page['/Resources']['/Font'].get_object().values():
            descriptor=fontref.get_object().get('/FontDescriptor')
            if descriptor is not None:embedded.append('/FontFile2' in descriptor.get_object())
    assert embedded and all(embedded)
    docx=render_document('docx',spec,font_path=font)['content']
    with zipfile.ZipFile(io.BytesIO(docx)) as archive:
        assert any(name.startswith('word/fonts/') for name in archive.namelist())
        assert b'tblHeader' in archive.read('word/document.xml')


def test_chinese_chart_uses_fixed_font_without_locked_temporary_font_failure():
    from agentguard.agent.office_render import render_document
    from PIL import Image
    font=str(Path(__file__).resolve().parents[1]/'.tmp/office-components/fonts/report.ttf')
    if not Path(font).is_file():pytest.skip('Official fixed CJK font not provisioned.')
    spec=report_spec();spec['title']='中文金额核对';spec['charts'][0]['title']='中文汇总图'
    spec['tables'][0]['rows'][0][0]='华东';spec['tables'][0]['rows'][1][0]='华南'
    raw=render_document('png',spec,font_path=font)['content']
    image=Image.open(io.BytesIO(raw));image.load()
    assert image.format=='PNG' and image.width>=600
