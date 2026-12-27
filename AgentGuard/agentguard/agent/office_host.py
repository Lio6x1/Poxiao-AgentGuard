"""Office adapters sharing the original task catalog, ledger and effect authority."""
import json

from agentguard.core.chat_stream import ChatStreamError


def _tool(name,description,properties,required):
    return dict(type='function',function=dict(name=name,description=description,parameters=dict(
        type='object',properties=properties,required=required,additionalProperties=False)))


_ID={'type':'string','minLength':1,'maxLength':128}
_COLUMN={'type':'string','minLength':1,'maxLength':100}
_SHEET={'type':'string','minLength':1,'maxLength':31}
_RANGE={'type':'string','minLength':1,'maxLength':32}
_AGGREGATE={'type':'object','properties':{'column':_COLUMN,
    'function':{'type':'string','enum':['sum','mean','min','max','count']},'as':_COLUMN},
    'required':['column','function','as'],'additionalProperties':False}
_FILTER={'type':'object','properties':{'column':_COLUMN,
    'op':{'type':'string','enum':['eq','ne','gt','ge','lt','le','is_null']},
    'value':{'type':['string','boolean','null'],'maxLength':32768}},
    'required':['column','op','value'],'additionalProperties':False}
_OPERATION={'type':'object','properties':{
    'kind':{'type':'string','enum':['select','filter','group','aggregate','sort','join']},
    'columns':{'type':'array','minItems':1,'maxItems':100,'items':_COLUMN},
    'filters':{'type':'array','minItems':1,'maxItems':20,'items':_FILTER},
    'group_by':{'type':'array','maxItems':20,'items':_COLUMN},
    'aggregates':{'type':'array','minItems':1,'maxItems':20,'items':_AGGREGATE},
    'column':_COLUMN,'descending':{'type':'boolean'},'left_on':_COLUMN,'right_on':_COLUMN},
    'required':['kind'],'additionalProperties':False}
_TABLE={'artifact_id':_ID,'sheet':_SHEET,'range':_RANGE}
_RIGHT={'type':'object','properties':_TABLE,'required':list(_TABLE),'additionalProperties':False}
_SECTION={'type':'object','properties':{'heading':{'type':'string','maxLength':512},
    'text':{'type':'string','maxLength':32768}},'required':['heading','text'],'additionalProperties':False}
_REPORT_TABLE={'type':'object','properties':{'id':{'type':'string','minLength':1,'maxLength':64},
    'title':{'type':'string','minLength':1,'maxLength':512},'calculation_id':_ID},
    'required':['id','title','calculation_id'],'additionalProperties':False}
_CHART={'type':'object','properties':{'type':{'type':'string','enum':['bar','line','pie']},
    'title':{'type':'string','maxLength':512},'table_id':{'type':'string','maxLength':64},'x':_COLUMN,'y':_COLUMN},
    'required':['type','title','table_id','x','y'],'additionalProperties':False}
_REPORT={'type':'object','properties':{'title':{'type':'string','minLength':1,'maxLength':512},
    'sections':{'type':'array','maxItems':40,'items':_SECTION},
    'tables':{'type':'array','maxItems':20,'items':_REPORT_TABLE},
    'charts':{'type':'array','maxItems':10,'items':_CHART},
    'source_refs':{'type':'array','maxItems':40,'items':_ID}},
    'required':['title','sections','tables','charts','source_refs'],'additionalProperties':False}


OFFICE_TOOLS=[
    _tool('list_office_documents','List only original office artifacts accepted in this task.',{},[]),
    _tool('read_document_chunks','Read a bounded page with original positions, coverage gaps and source references.',
        {'artifact_id':{'type':'string','maxLength':128},'cursor':{'type':['string','null'],'maxLength':128}},['artifact_id']),
    _tool('read_spreadsheet_cells','Read at most 1000 original XLSX cells; preserve null, unknown formulas and positions.',_TABLE,list(_TABLE)),
    _tool('calculate_table','Apply one fixed select/filter/group/aggregate/sort/join operation to an accepted original range. Decimal values use text. Join requires an accepted right table.',
        dict(_TABLE,operation=_OPERATION,right=_RIGHT),[*_TABLE,'operation']),
    _tool('read_calculation','Read a bounded page of a host calculation with independently verified original cells and an actual-page source.',
        {'calculation_id':_ID,'offset':{'type':'integer','minimum':0,'maximum':10000},
         'limit':{'type':'integer','minimum':1,'maximum':20}},['calculation_id']),
    _tool('prepare_document','Generate a real draft in the fixed isolated office worker. Tables must reference host calculation IDs; charts use those table columns. No model-supplied table values, templates or filesystem paths. This does not publish.',
        {'format':{'type':'string','enum':['docx','pdf','xlsx','png','md','txt','csv','json']},
         'name':{'type':'string','minLength':1,'maxLength':100},'spec':_REPORT},['format','name','spec']),
    _tool('publish_document','Propose saving one exact draft. Wait for human confirmation of its original bytes and preview. A missing observation remains unknown; do not retry.',
        {'prepared_id':_ID},['prepared_id']),
    _tool('verify_output','Independently re-read a published output of this task and report format/byte checks and coverage. Raster generation does not equal human visual verification.',
        {'artifact_id':_ID},['artifact_id']),
]


class OfficeToolHost:
    def __init__(self,base,*,context,task_spec,service,owns_base=False,outputs=None):
        self.base=base;self.context=context;self.task_spec=task_spec;self.service=service;self.owns_base=owns_base
        self._original_sources={};self._chunks=None;self._tables=None
        from .office_outputs import OfficeOutputs
        self.outputs=outputs or OfficeOutputs(base,context=context,task_spec=task_spec,service=service,table_service=self._table_service)

    @property
    def ledger(self):return self.base.ledger
    @property
    def sources(self):return self.base.sources
    @property
    def runtime(self):return self.base.runtime

    def _source(self,metadata):
        if metadata['id'] not in self.task_spec.artifact_ids:raise PermissionError('Original not accepted in this task.')
        original=self.service.metadata(self.context.session_id,metadata['id'])
        if (original['sha256'],original['size'])!=(metadata['sha256'],metadata['size']):raise PermissionError('Original intake changed.')
        identifier=metadata['id']
        if identifier not in self._original_sources:
            source=self.ledger.register(json.dumps(dict(artifact_id=identifier,name=original['name'],
                sha256=original['sha256'],size=original['size']),ensure_ascii=False),
                'document','artifact://'+identifier+'/original')
            self._original_sources[identifier]=source.source_id;self.sources.append(source.source_id)
            if self.runtime is not None:self.runtime.add_source(source.source_id)
        return (self._original_sources[identifier],)

    def call(self,name,args):
        if self.base.stop.is_set():raise ChatStreamError('cancelled')
        try:
            if name in {'prepare_document','publish_document','verify_output'}:
                from .tools import validate_value
                definition=next(row['function']['parameters'] for row in OFFICE_TOOLS if row['function']['name']==name)
                validate_value(definition,args)
                if name=='prepare_document':result=dict(ok=True,prepared=self.outputs.prepare(args['spec'],format=args['format'],name=args['name']))
                elif name=='publish_document':result=self.outputs.publish(args['prepared_id'])
                else:result=self.outputs.verify(args['artifact_id'])
                return self._bounded(result)
            if name=='list_office_documents' and args=={}:
                documents=[]
                for row in self.service.list(self.context.session_id):
                    if row['id'] not in self.task_spec.artifact_ids:continue
                    view={key:row.get(key) for key in ('id','name','format','size','sha256','state','error_code')}
                    view.update(coverage_complete=False,coverage_gap_count=len(row.get('coverage_gaps',[])))
                    documents.append(view)
                return self._bounded(dict(ok=True,documents=documents))
            if name in {'read_spreadsheet_cells','calculate_table','read_calculation'}:
                return self._table_call(name,args)
            if name!='read_document_chunks' or type(args) is not dict or set(args)-{'artifact_id','cursor'} or 'artifact_id' not in args:
                raise ValueError('Office tool fields invalid.')
            if args['artifact_id'] not in self.task_spec.artifact_ids:raise PermissionError('Original was not accepted in this task.')
            self.service.metadata(self.context.session_id,args['artifact_id'])
            if self._chunks is None:self._chunks=self.service.chunks(self.context,self.task_spec,self.ledger,self._source)
            result=self._chunks.read(args['artifact_id'],cursor=args.get('cursor'))
            for row in result['chunks']:
                if row['source_ref'] not in self.sources:self.sources.append(row['source_ref'])
                if self.runtime is not None:self.runtime.add_source(row['source_ref'])
            return self._bounded(dict(ok=True,**result))
        except ChatStreamError:raise
        except (ValueError,OSError,RuntimeError,PermissionError,KeyError):
            return dict(ok=False,state='block',error=('办公产物未完成。请核对已准备办公组件、生成草稿及本轮材料范围；失败后保留原件。'
                if name in {'prepare_document','publish_document','verify_output'} else '办公原件尚未完成解析、已变化或不在本次接受范围内。'))

    @staticmethod
    def _bounded(result):
        if len(json.dumps(result,ensure_ascii=False,allow_nan=False).encode('utf-8'))>32768:
            raise ValueError('Office model result exceeds 32KiB.')
        return result

    def _table_call(self,name,args):
        from .tools import validate_value
        definition=next(row['function']['parameters'] for row in OFFICE_TOOLS if row['function']['name']==name)
        validate_value(definition,args)
        if name!='read_calculation':
            for identifier in [args['artifact_id'],*([args['right']['artifact_id']] if 'right' in args else [])]:
                if identifier not in self.task_spec.artifact_ids:raise PermissionError('Original not accepted in this task.')
                self.service.metadata(self.context.session_id,identifier)
        self._table_service()
        if name=='read_spreadsheet_cells':result=self._tables.read_cells(args['artifact_id'],args['sheet'],args['range'])
        elif name=='calculate_table':
            result=self._tables.calculate(args['artifact_id'],args['sheet'],args['range'],args['operation'],right=args.get('right'))
        else:result=self._tables.read_calculation(args['calculation_id'],offset=args.get('offset',0),limit=args.get('limit',20))
        source=result['source_ref'];self.ledger.get(source)
        if source not in self.sources:self.sources.append(source)
        if self.runtime is not None:self.runtime.add_source(source)
        return self._bounded(dict(ok=True,**result))

    def _table_service(self):
        from .spreadsheets import SpreadsheetService
        if self._chunks is None:self._chunks=self.service.chunks(self.context,self.task_spec,self.ledger,self._source)
        if self._tables is None:self._tables=SpreadsheetService(self._chunks)
        return self._tables

    def close(self):
        if self.owns_base:self.base.close()
