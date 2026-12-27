"""Independent typed-value regressions from the final office review."""
import csv
import datetime
from decimal import Decimal
from io import BytesIO,StringIO
import json

import pytest
from tests.test_office_outputs import report_spec


def test_equal_numeric_group_keys_have_one_total_and_complete_lineage():
    from agentguard.agent.table_operations import apply_operation,verify_calculation
    table=dict(schema=[dict(name='key',type='number'),dict(name='amount',type='number')],
        rows=[['1','10'],['1.0','20'],['1e0','30'],[None,'5']],source_cells=[['a'],['b'],['c'],['d']])
    operation=dict(kind='group',group_by=['key'],aggregates=[dict(column='amount',function='sum',**{'as':'total'})])
    result=apply_operation(table,operation)
    assert result['rows']==[['1','60'],[None,'5']]
    assert set(result['source_cells'][0])=={'a','b','c'}
    assert verify_calculation(table,operation,result)


@pytest.mark.parametrize('value',['-0.3','-1e2','-12345678901234567890.123'])
def test_csv_negative_number_preserves_decimal_while_text_is_escaped(value):
    from agentguard.agent.office_render import render_document
    spec=report_spec();spec['charts']=[];spec['tables'][0]['rows'][0]=['-1+2',value]
    rows=list(csv.reader(StringIO(render_document('csv',spec)['content'].decode('utf-8-sig'))))
    assert rows[1][0]=="'-1+2"
    assert Decimal(rows[1][1])==Decimal(value)


def test_xlsx_high_precision_negative_is_exact_literal_text():
    from agentguard.agent.office_render import render_document
    from openpyxl import load_workbook
    spec=report_spec();spec['charts']=[];value='-12345678901234567890.123'
    spec['tables'][0]['rows'][0][1]=value
    book=load_workbook(BytesIO(render_document('xlsx',spec)['content']),data_only=False)
    try:
        cell=book['Amounts']['B2'];assert cell.data_type=='s' and cell.value==value
    finally:book.close()


def test_real_workbook_time_survives_calculation_and_report_roundtrip():
    from openpyxl import Workbook,load_workbook
    from agentguard.agent.office_extract import extract_document
    from agentguard.agent.table_operations import apply_operation
    from agentguard.agent.office_render import render_document
    book=Workbook();sheet=book.active;sheet.append(['time']);sheet.append([datetime.time(12,30,45)])
    data=BytesIO();book.save(data);book.close()
    cell=extract_document('xlsx',data.getvalue())['workbook']['sheets'][0]['cells'][1]
    assert cell['type']=='datetime' and cell['value']=='12:30:45'
    calculated=apply_operation(dict(schema=[dict(name='time',type=cell['type'])],rows=[[cell['value']]],
        source_cells=[['source-A2']]),dict(kind='select',columns=['time']))
    spec=report_spec();spec['charts']=[]
    spec['tables']=[dict(id='times',title='Times',**{key:calculated[key] for key in ('schema','rows','source_cells','calculation_receipt')})]
    assert json.loads(render_document('json',spec)['content'])['tables'][0]['rows']==[['12:30:45']]
    book=load_workbook(BytesIO(render_document('xlsx',spec)['content']),data_only=False)
    try:
        value=book['Times']['A2'];assert value.value==datetime.time(12,30,45) and value.data_type!='f'
    finally:book.close()
