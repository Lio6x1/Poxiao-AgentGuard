"""Bounded XLSX read-only extraction; formulas and links are never evaluated."""
from io import BytesIO
import datetime
import json
import re
import zipfile

from .document_limits import inspect_package,safe_xml

NS='{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
MAX_CELLS=100000


def coordinate(value):
    if type(value) is not str or re.fullmatch('[A-Z]{1,3}[1-9][0-9]{0,6}',value) is None:
        raise ValueError('Original cell coordinate required.')
    from openpyxl.utils.cell import coordinate_to_tuple
    row,column=coordinate_to_tuple(value)
    if row>1048576 or column>16384:raise ValueError('Cell is outside XLSX bounds.')
    return row,column


def validate_workbook(value):
    if (type(value) is not dict or set(value)!={'sheets','external_references'}
            or type(value['external_references']) is not bool or type(value['sheets']) is not list
            or not 1<=len(value['sheets'])<=20):raise ValueError('Bounded original workbook required.')
    names=set();total=0
    for sheet in value['sheets']:
        if (type(sheet) is not dict or set(sheet)!={'name','max_row','max_column','cells','merged_ranges'}
                or type(sheet['name']) is not str or not 1<=len(sheet['name'])<=31 or sheet['name'] in names
                or type(sheet['max_row']) is not int or type(sheet['max_column']) is not int
                or not 1<=sheet['max_row']<=1048576 or not 1<=sheet['max_column']<=16384
                or sheet['max_row']*sheet['max_column']>MAX_CELLS
                or type(sheet['cells']) is not list or type(sheet['merged_ranges']) is not list
                or len(sheet['merged_ranges'])>1000):raise ValueError('Workbook sheet exceeds bounds.')
        names.add(sheet['name']);seen=set();total+=len(sheet['cells'])
        if total>MAX_CELLS:raise ValueError('Workbook cell count exceeds bounds.')
        for merge in sheet['merged_ranges']:
            if type(merge) is not str or len(merge)>32:raise ValueError('Invalid merged range.')
            points=merge.split(':')
            if len(points)!=2:raise ValueError('Invalid merged range.')
            for point in points:coordinate(point)
        for cell in sheet['cells']:
            if (type(cell) is not dict or set(cell)!={'coordinate','row','column','type','value','state','formula'}
                    or cell['coordinate'] in seen or coordinate(cell['coordinate'])!=(cell['row'],cell['column'])
                    or cell['row']>sheet['max_row'] or cell['column']>sheet['max_column']
                    or cell['state'] not in ('known','unknown') or cell['type'] not in ('text','number','boolean','datetime','error','null')
                    or cell['formula'] is not None and (type(cell['formula']) is not str or len(cell['formula'])>8192)):
                raise ValueError('Invalid original cell.')
            seen.add(cell['coordinate']);raw=cell['value']
            if cell['state']=='unknown':
                if raw is not None:raise ValueError('Unknown cell cannot carry a known value.')
            elif cell['type']=='null':
                if raw is not None:raise ValueError('Null cell cannot carry a value.')
            elif cell['type']=='boolean':
                if type(raw) is not bool:raise ValueError('Boolean cell changed type.')
            elif type(raw) is not str or len(raw.encode('utf-8'))>32768:raise ValueError('Cell text exceeds bounds.')
    return value


def extract_workbook(content):
    import openpyxl
    package=inspect_package(content,'xlsx');physical={};count=0
    with zipfile.ZipFile(BytesIO(content)) as archive:
        workbook=safe_xml(archive.read('xl/workbook.xml'))
        sheets=workbook.find(NS+'sheets')
        if sheets is None or not 1<=len(sheets)<=20:raise ValueError('Workbook sheet count exceeds limits.')
        # Bounds are taken from actual XML cells, not attacker-controlled dimension.
        for name in archive.namelist():
            if re.fullmatch(r'xl/worksheets/sheet[0-9]+\.xml',name):
                tree=safe_xml(archive.read(name));cells={};mr=mc=1
                for element in tree.iter(NS+'c'):
                    rc=element.get('r');r,c=coordinate(rc)
                    if rc in cells:raise ValueError('Duplicate original cell coordinate.')
                    node=element.find(NS+'v');cells[rc]=node.text if node is not None else None
                    mr=max(mr,r);mc=max(mc,c);count+=1
                    if count>MAX_CELLS or mr*mc>MAX_CELLS:raise ValueError('Sparse workbook region exceeds iteration budget.')
                merged=[node.get('ref') for node in tree.iter(NS+'mergeCell')]
                if len(merged)>1000:raise ValueError('Merged range count exceeds limits.')
                physical[name]=(mr,mc,cells,merged)
    # OOXML preflight has already checked all XML, actual expansion and macros.
    formulas=openpyxl.load_workbook(BytesIO(content),read_only=True,data_only=False,keep_links=False,keep_vba=False)
    cached=openpyxl.load_workbook(BytesIO(content),read_only=True,data_only=True,keep_links=False,keep_vba=False)
    output=[]
    try:
        if len(formulas.worksheets)!=len(sheets):raise ValueError('Non-worksheet sheets are unsupported.')
        for sheet,values in zip(formulas.worksheets,cached.worksheets):
            path=sheet._worksheet_path.lstrip('/')
            if path not in physical:raise ValueError('Unsupported worksheet part name.')
            mr,mc,numeric,merged=physical[path];rows=[]
            values_iter=values.iter_rows(min_row=1,max_row=mr,min_col=1,max_col=mc)
            for raw_row,value_row in zip(sheet.iter_rows(min_row=1,max_row=mr,min_col=1,max_col=mc),values_iter):
                for original,value in zip(raw_row,value_row):
                    if original.value is None:continue
                    formula=original.value if original.data_type=='f' else None
                    actual=value.value if formula else original.value
                    state='unknown' if formula and actual is None else 'known'
                    if state=='unknown':kind='null';actual=None
                    elif actual is None:kind='null'
                    elif type(actual) is bool:kind='boolean'
                    elif isinstance(actual,(datetime.datetime,datetime.date,datetime.time)):
                        kind='datetime';actual=actual.isoformat()
                    elif type(actual) in (int,float):
                        kind='number';actual=numeric.get(original.coordinate) or str(actual)
                    else:kind='error' if original.data_type=='e' else 'text';actual=str(actual)
                    rows.append(dict(coordinate=original.coordinate,row=original.row,column=original.column,
                        type=kind,value=actual,state=state,formula=formula))
            output.append(dict(name=sheet.title,max_row=mr,max_column=mc,cells=rows,merged_ranges=merged))
    finally:formulas.close();cached.close()
    result=validate_workbook(dict(sheets=output,external_references=package['external_references']))
    sections=[]
    for sheet in output:
        sections.append(dict(location=dict(kind='xlsx-sheet',sheet=sheet['name']),
            text='\n'.join(json.dumps(c,ensure_ascii=False,separators=(',',':')) for c in sheet['cells'])))
    gaps=['Read-only stored cell values; formulas are never recalculated. Missing formula caches remain unknown. Layout and charts are not verified.']
    if package['external_references']:gaps.append('External links were not fetched or preserved.')
    return result,sections,dict(name='openpyxl',version=openpyxl.__version__),gaps
