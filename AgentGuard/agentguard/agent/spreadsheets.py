"""Task-accepted workbook ranges and original cell lineage on the shared ledger."""
import copy
from dataclasses import asdict
import re
import secrets

from .document_chunks import DocumentChunkStore,PAGE_BYTES,model_size
from .spreadsheet_extract import coordinate
from .storage import PrivateStore,encoded


def cell_range(value):
    if type(value) is not str or len(value)>32:raise ValueError('Bounded cell range required.')
    parts=value.split(':')
    if len(parts) not in (1,2):raise ValueError('Explicit rectangular cell range required.')
    start=coordinate(parts[0]);end=coordinate(parts[-1])
    if end[0]<start[0] or end[1]<start[1] or (end[0]-start[0]+1)*(end[1]-start[1]+1)>1000:
        raise ValueError('Cell range exceeds 1000 cells.')
    return start,end


class SpreadsheetService:
    def __init__(self,chunks):
        if not isinstance(chunks,DocumentChunkStore):raise ValueError('Accepted original document store required.')
        self.chunks=chunks
        self.storage=PrivateStore(chunks.storage.directory/'calculations',max_bytes=16*1024**2)

    def read_cells(self,artifact_id,sheet_name,range_name):
        start,end=cell_range(range_name);book=self.chunks.workbook(artifact_id)
        sheet=next((s for s in book['sheets'] if s['name']==sheet_name),None)
        if sheet is None:raise ValueError('Original worksheet name required.')
        lookup={c['coordinate']:c for c in sheet['cells']};cells=[]
        from openpyxl.utils.cell import get_column_letter
        for row in range(start[0],end[0]+1):
            for column in range(start[1],end[1]+1):
                address=get_column_letter(column)+str(row)
                cell=lookup.get(address,dict(coordinate=address,row=row,column=column,type='null',value=None,state='known',formula=None))
                cells.append(copy.deepcopy(cell))
        result=dict(artifact_id=artifact_id,sheet=sheet_name,range=range_name,cells=cells,
            merged_ranges=sheet['merged_ranges'],source_ref='src-'+'0'*32)
        if model_size(dict(ok=True,**result))>PAGE_BYTES:raise ValueError('Cell range exceeds model response budget; request a smaller range.')
        metadata,_,_=self.chunks._accepted(artifact_id);parents=self.chunks._parents(metadata)
        text=encoded(dict(sheet=sheet_name,range=range_name,cells=cells)).decode('utf-8')
        self._range_sources=getattr(self,'_range_sources',{});key=(artifact_id,sheet_name,range_name)
        if key not in self._range_sources:
            source=self.chunks.ledger.register(text,'document','artifact://'+artifact_id+'/cells',parent_ids=parents)
            self._range_sources[key]=source.source_id
        source=self.chunks.ledger.get(self._range_sources[key])
        if source.text!=text or source.parent_ids!=tuple(sorted(set(parents))):raise ValueError('Original cell source changed.')
        result['source_ref']=source.source_id
        return result

    def _table(self,artifact_id,sheet_name,range_name):
        page=self.read_cells(artifact_id,sheet_name,range_name);start,end=cell_range(range_name)
        width=end[1]-start[1]+1;cells=page['cells'];headers=cells[:width]
        if any(c['type']!='text' or c['state']!='known' or not c['value'] for c in headers):
            raise ValueError('The first range row must contain unique non-empty text column names.')
        names=[c['value'] for c in headers]
        if len(set(names))!=len(names) or width>100:raise ValueError('Unique bounded table columns required.')
        schema=[]
        for i,name in enumerate(names):
            types={c['type'] for c in cells[width+i::width] if c['state']=='known' and c['type']!='null'}
            if len(types)>1 or types-{'number','text','boolean','datetime'}:raise ValueError('Mixed or error cell column requires an explicit smaller range.')
            schema.append(dict(name=name,type=next(iter(types),'null')))
        rows=[];refs=[]
        prefix='artifact://'+artifact_id+'/'+sheet_name+'!'
        for offset in range(width,len(cells),width):
            group=cells[offset:offset+width]
            rows.append([{'unknown':True,**({'formula':c['formula']} if c['formula'] is not None else {})}
                if c['state']=='unknown' else c['value'] for c in group])
            refs.append([prefix+c['coordinate'] for c in [*headers,*group]])
        return dict(schema=schema,rows=rows,source_cells=refs),page['source_ref']

    def calculate(self,artifact_id,sheet_name,range_name,operation,*,right=None):
        from .table_operations import apply_operation
        table,source=self._table(artifact_id,sheet_name,range_name);right_table=None;parents=[source]
        inputs=[dict(artifact_id=artifact_id,sheet=sheet_name,range=range_name)]
        if right is not None:
            if type(right) is not dict or set(right)!={'artifact_id','sheet','range'}:raise ValueError('Explicit accepted right table required.')
            right_table,right_source=self._table(right['artifact_id'],right['sheet'],right['range']);parents.append(right_source);inputs.append(dict(right))
        if (operation.get('kind')=='join')!=(right is not None):raise ValueError('Join requires exactly two accepted tables.')
        result=apply_operation(table,operation,right=right_table)
        with self.storage.locked():
            if len(self.storage.names('calculation-'))>=4000:raise ValueError('Calculation receipt capacity reached.')
            identifier='calculation-'+secrets.token_hex(12)
            row=dict(context=asdict(self.chunks.context),inputs=inputs,operation=operation,result=result)
            self.storage.write(identifier+'.json',row)
        self._calculation_sources=getattr(self,'_calculation_sources',{})
        receipt_source=self.chunks.ledger.register(encoded(dict(calculation_id=identifier,
            receipt=result['calculation_receipt'],schema=result['schema'],row_count=len(result['rows']))).decode('utf-8'),
            'document','calculation://'+identifier,parent_ids=tuple(parents))
        self._calculation_sources[identifier]=receipt_source.source_id
        return self.read_calculation(identifier)

    def calculation(self,identifier):
        if type(identifier) is not str or re.fullmatch('calculation-[0-9a-f]{24}',identifier) is None:
            raise ValueError('Original calculation receipt ID required.')
        with self.storage.locked():row=self.storage.read(identifier+'.json')
        if row.get('context')!=asdict(self.chunks.context):raise PermissionError('Calculation belongs to another accepted task.')
        tables=[]
        for value in row['inputs']:
            table,_=self._table(value['artifact_id'],value['sheet'],value['range']);tables.append(table)
        from .table_operations import verify_calculation
        verify_calculation(tables[0],row['operation'],row['result'],right=tables[1] if len(tables)==2 else None)
        return row

    def read_calculation(self,identifier,*,offset=0,limit=20):
        row=self.calculation(identifier);result=row['result']
        if type(offset) is not int or type(limit) is not int or not 0<=offset<=len(result['rows']) or not 1<=limit<=20:
            raise ValueError('Bounded calculation page required.')
        source=getattr(self,'_calculation_sources',{}).get(identifier)
        if source is None:
            parents=[]
            for item in row['inputs']:
                _,sid=self._table(item['artifact_id'],item['sheet'],item['range']);parents.append(sid)
            source=self.chunks.ledger.register(encoded(result['calculation_receipt']).decode('utf-8'),
                'document','calculation://'+identifier,parent_ids=tuple(parents)).source_id
            self._calculation_sources=getattr(self,'_calculation_sources',{})
            self._calculation_sources[identifier]=source
        view=dict(calculation_id=identifier,schema=result['schema'],rows=[],row_count=len(result['rows']),
            next_offset=None,source_ref=source,calculation_receipt=result['calculation_receipt'],
            excluded_unknown_rows=result['excluded_unknown_rows'])
        end=min(offset+limit,len(result['rows']))
        while offset<end:
            proposed=dict(view,rows=[*view['rows'],result['rows'][offset]],next_offset=offset+1 if offset+1<len(result['rows']) else None)
            if model_size(dict(ok=True,**proposed))>PAGE_BYTES:break
            view=proposed;offset+=1
        if not view['rows'] and offset<len(result['rows']):raise ValueError('Calculation row exceeds model page bound.')
        text=encoded({k:v for k,v in view.items() if k!='source_ref'}).decode('utf-8')
        self._page_sources=getattr(self,'_page_sources',{})
        from .storage import digest
        key=digest(dict(calculation_id=identifier,page=text))
        if key not in self._page_sources:
            self._page_sources[key]=self.chunks.ledger.register(text,'document',
                'calculation://'+identifier+'/page',parent_ids=(source,)).source_id
        view['source_ref']=self._page_sources[key]
        return view

