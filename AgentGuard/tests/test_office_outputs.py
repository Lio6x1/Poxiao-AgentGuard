"""Generated office bytes are real files; untrusted executable features are rejected."""
import copy
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import warnings
import zipfile

import pytest


def report_spec():
    return {'title':'Quarterly report','sections':[{'heading':'Results','text':'Measured total: 0.3'}],
        'tables':[{'id':'totals','title':'Amounts','schema':[{'name':'name','type':'text'},
            {'name':'amount','type':'number'}],'rows':[['alpha','0.1'],['beta','0.2']],
            'source_cells':[['source-A2','source-B2'],['source-A3','source-B3']],
            'calculation_receipt':{'algorithm':'fixed-table-v1','result_sha256':'a'*64}}],
        'charts':[{'type':'bar','title':'Amounts','table_id':'totals','x':'name','y':'amount'}],
        'source_refs':['source-accepted']}


def test_real_docx_pdf_xlsx_png_and_text_roundtrip():
    from agentguard.agent.office_render import render_document
    from docx import Document
    from openpyxl import load_workbook
    from PIL import Image
    from pypdf import PdfReader
    spec=report_spec()
    for kind in ('docx','pdf','xlsx','png','md','txt','csv','json'):
        result=render_document(kind,spec)
        raw=result['content']
        assert isinstance(raw,bytes) and 0<len(raw)<=10*1024**2 and result['mime']
        if kind=='docx':
            doc=Document(io.BytesIO(raw))
            assert doc.paragraphs[0].text=='Quarterly report'
            assert doc.tables[0].cell(1,1).text=='0.1'
        elif kind=='pdf':
            doc=PdfReader(io.BytesIO(raw))
            assert 'Quarterly report' in ''.join(p.extract_text() for p in doc.pages)
        elif kind=='xlsx':
            wb=load_workbook(io.BytesIO(raw),data_only=False)
            sheet=wb['Amounts']
            assert sheet['B2'].value==0.1 and sheet['B2'].data_type=='n'
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                assert any(name.startswith('xl/media/') for name in archive.namelist())
        elif kind=='png':
            image=Image.open(io.BytesIO(raw));image.load()
            assert image.format=='PNG' and image.width>=600 and image.height>=300
        elif kind=='csv':
            rows=list(csv.reader(io.StringIO(raw.decode('utf-8-sig'))))
            assert rows[0]==['name','amount'] and rows[2]==['beta','0.2']
        elif kind=='json':assert json.loads(raw)['tables'][0]['rows'][1]==['beta','0.2']
        else:assert 'Measured total: 0.3' in raw.decode('utf-8')


@pytest.mark.parametrize('dangerous',['=1+1','+SUM(A1:A2)','-1+2','@SUM(A1)',' \t=1+1','\r=1+1'])
def test_formula_injection_escaped_in_csv_and_excel(dangerous):
    from agentguard.agent.office_render import render_document
    from openpyxl import load_workbook
    spec=report_spec();spec['tables'][0]['rows'][0][0]=dangerous
    csv_raw=render_document('csv',spec)['content'].decode('utf-8-sig')
    assert list(csv.reader(io.StringIO(csv_raw)))[1][0]=="'"+dangerous
    wb=load_workbook(io.BytesIO(render_document('xlsx',spec)['content']),data_only=False)
    assert wb['Amounts']['A2'].value=="'"+dangerous
    assert wb['Amounts']['A2'].data_type!='f'


@pytest.mark.parametrize('field,value',[('template','evil.dotm'),('path','../../out'),
    ('code','import os'),('remote_images',['https://invalid.test/x.png']),('macro',True)])
def test_model_template_path_code_macro_and_remote_images_refused(field,value):
    from agentguard.agent.office_render import render_document
    spec=report_spec();spec[field]=value
    with pytest.raises(ValueError):render_document('docx',spec)


def test_bad_chart_refs_unknown_values_and_oversized_spec_refused():
    from agentguard.agent.office_render import render_document
    for change in ('table','column','charts','text'):
        spec=report_spec()
        if change=='table':spec['charts'][0]['table_id']='invented'
        elif change=='column':spec['charts'][0]['y']='invented'
        elif change=='charts':spec['charts']*=11
        else:spec['sections'][0]['text']='x'*32769
        with pytest.raises(ValueError):render_document('json',spec)
    spec=report_spec();spec['tables'][0]['rows'][0][1]={'unknown':True}
    with pytest.raises(ValueError):render_document('png',spec)


def test_csv_multiple_tables_requires_explicit_single_table():
    from agentguard.agent.office_render import render_document
    spec=report_spec();second=copy.deepcopy(spec['tables'][0]);second['id']='second';spec['tables'].append(second)
    with pytest.raises(ValueError):render_document('csv',spec)


def test_chart_control_whitespace_does_not_make_missing_glyphs_or_mutate_values():
    from agentguard.agent.office_render import render_document
    spec=report_spec();spec['tables'][0]['rows'][0][0]=' \t=1+1';spec['tables'][0]['rows'][1][0]='\r=1+1'
    original=copy.deepcopy(spec)
    with warnings.catch_warnings():
        warnings.filterwarnings('error',message=r'Glyph (9|13) ',category=UserWarning)
        assert render_document('png',spec)['content'].startswith(b'\x89PNG\r\n\x1a\n')
    assert spec==original
    rows=list(csv.reader(io.StringIO(render_document('csv',spec)['content'].decode('utf-8-sig'))))
    assert rows[1][0]=="' \t=1+1" and rows[2][0]=="'\r=1+1"


def test_fixed_worker_uses_files_and_bounded_receipt(tmp_path):
    spec=json.dumps(report_spec(),ensure_ascii=False).encode();source=tmp_path/'spec.json';source.write_bytes(spec)
    worker=Path(__file__).resolve().parents[1]/'agentguard/agent/office_render_worker.py'
    run=subprocess.run([sys.executable,'-B',str(worker),'xlsx',str(source),hashlib.sha256(spec).hexdigest(),str(tmp_path/'output.bin')],
        cwd=tmp_path,capture_output=True,timeout=30)
    assert run.returncode==0,run.stdout+run.stderr
    receipt=json.loads(run.stdout);raw=(tmp_path/'output.bin').read_bytes()
    assert len(run.stdout)<128*1024 and receipt['content_sha256']==hashlib.sha256(raw).hexdigest()
    quality=(tmp_path/'quality.json').read_bytes()
    assert receipt['quality_sha256']==hashlib.sha256(quality).hexdigest()
    assert receipt['size']==len(raw) and receipt['format']=='xlsx'


def test_fixed_worker_rejects_nonfixed_or_parent_output_path(tmp_path):
    source=tmp_path/'spec.json';source.write_text(json.dumps(report_spec()),encoding='utf-8')
    worker=Path(__file__).resolve().parents[1]/'agentguard/agent/office_render_worker.py'
    run=subprocess.run([sys.executable,'-B',str(worker),'json',str(source),hashlib.sha256(source.read_bytes()).hexdigest(),str(tmp_path/'../escape.bin')],
        cwd=tmp_path,capture_output=True,timeout=10)
    assert run.returncode!=0 and not (tmp_path.parent/'escape.bin').exists()
