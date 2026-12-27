"""Accepted original artifacts, bounded chunk pages and original source refs.

Persisted parse data and cursors are locators/integrity records, never grants.
Every read rechecks the live accepted TaskSpec and immutable original bytes.
"""
from dataclasses import asdict
import hashlib
import json
import re
import secrets

from .artifacts import ArtifactStore
from .contracts import TaskContext,TaskSpec
from .storage import PrivateStore,digest,encoded
from agentguard.core.provenance import SourceLedger


RESULT_BYTES=16*1024**2
CHUNK_BYTES=8192
PAGE_BYTES=32768
_FORMATS={'pdf':'application/pdf','docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'xlsx':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'}


def model_size(value):
    """Match AgentEngine's actual tool JSON (including its whitespace)."""
    return len(json.dumps(value,ensure_ascii=False,allow_nan=False).encode('utf-8'))


def build_chunks(artifact_id,sections):
    if type(artifact_id) is not str or re.fullmatch('artifact-[0-9a-f]{24}',artifact_id) is None:
        raise ValueError('Original artifact identity required.')
    if type(sections) is not list or len(sections)>8192:raise ValueError('Bounded sections required.')
    chunks=[];total=0
    for index,row in enumerate(sections):
        if (type(row) is not dict or set(row)!={'location','text'} or type(row['text']) is not str
                or type(row['location']) is not dict or not 1<=len(row['location'])<=12
                or any(type(k) is not str or len(k)>64 or type(v) not in (str,int,bool,type(None))
                    or type(v) is str and len(v.encode('utf-8'))>1024 for k,v in row['location'].items())):
            raise ValueError('Original text with a bounded section location required.')
        raw=row['text'].encode('utf-8');total+=len(raw)
        if total>RESULT_BYTES:raise ValueError('Document text exceeds result budget.')
        offset=0
        while offset<len(raw):
            end=min(offset+CHUNK_BYTES,len(raw))
            while end>offset:
                try:text=raw[offset:end].decode('utf-8');break
                except UnicodeDecodeError:end-=1
            if end<=offset:raise ValueError('Invalid UTF-8 section.')
            identity=dict(artifact_id=artifact_id,section=index,location=row['location'],start=offset,end=end,
                sha256=hashlib.sha256(raw[offset:end]).hexdigest())
            chunks.append(dict(artifact_id=artifact_id,chunk_id='chunk-'+digest(identity)[:24],
                location=dict(row['location']),byte_start=offset,byte_end=end,text=text))
            if len(chunks)>8192:raise ValueError('Document chunk count exceeds limits.')
            offset=end
    return chunks


class DocumentChunkStore:
    def __init__(self,context,*,task_spec,artifacts,ledger,directory,parser,source_resolver=None):
        if (not isinstance(context,TaskContext) or not isinstance(task_spec,TaskSpec)
                or task_spec.session_id!=context.session_id or not isinstance(artifacts,ArtifactStore)
                or not isinstance(ledger,SourceLedger) or not callable(getattr(parser,'parse',None))
                or type(getattr(parser,'identity',None)) is not dict):
            raise ValueError('Original task, accepted artifacts, shared ledger and host parser required.')
        if source_resolver is not None and not callable(source_resolver):raise ValueError('Trusted source resolver required.')
        self.source_resolver=source_resolver
        self.context=context;self.task_spec=task_spec;self.artifacts=artifacts;self.ledger=ledger;self.parser=parser
        self.storage=PrivateStore(directory,max_bytes=RESULT_BYTES+1024)
        self.cursors=PrivateStore(self.storage.directory/'cursors')
        self._parser_id=digest(parser.identity);self._sources={}

    def _accepted(self,identifier,*,load=True):
        if identifier not in self.task_spec.artifact_ids:raise PermissionError('Document was not accepted in this task.')
        if digest(self.parser.identity)!=self._parser_id:raise PermissionError('Original parser changed.')
        metadata=self.artifacts.metadata(self.context,identifier)
        # Intake size and parser capacity are separate. Never allocate a large
        # accepted original merely to discover that the worker cannot parse it.
        from .document_limits import INPUT_BYTES
        if load and metadata['size']>INPUT_BYTES:
            raise ValueError('parse_input_resource_limit: original retained for download; not parsed.')
        with self.artifacts.open_read(self.context,identifier) as original:
            raw=original.read(INPUT_BYTES+1) if load else None
        format=metadata['name'].rsplit('.',1)[-1].lower()
        if format not in _FORMATS or metadata['mime']!=_FORMATS[format]:raise ValueError('Unsupported or mismatched document format.')
        return metadata,raw,format

    def _key(self,identifier):return 'document-'+identifier.removeprefix('artifact-')+'-'+self._parser_id[:16]+'.json'

    def _cached(self,metadata):
        row=self.storage.read(self._key(metadata['id']))
        if (type(row) is not dict or row.get('artifact_id')!=metadata['id'] or row.get('sha256')!=metadata['sha256']
                or row.get('parser_id')!=self._parser_id or row.get('owner_id')!=self.context.owner_id
                or row.get('session_id')!=self.context.session_id or row.get('state') not in ('parsing','ready','failed')):
            raise ValueError('Original document cache identity changed.')
        return row

    @staticmethod
    def _view(row):
        gaps=row.get('coverage_gaps',[])
        return dict(artifact_id=row['artifact_id'],state=row['state'],chunks=len(row.get('chunks',[])),
            error_code=row.get('error_code'),coverage_complete=False,coverage_gaps=gaps[:32],coverage_gap_count=len(gaps))

    def parse(self,identifier):
        metadata,_,format=self._accepted(identifier,load=False)
        with self.storage.locked():
            if self.storage.path(self._key(identifier)).exists():return self._view(self._cached(metadata))
            row=dict(artifact_id=identifier,sha256=metadata['sha256'],parser_id=self._parser_id,
                owner_id=self.context.owner_id,session_id=self.context.session_id,state='parsing')
            self.storage.write(self._key(identifier),row)
            try:
                from .document_limits import INPUT_BYTES
                if metadata['size']>INPUT_BYTES:
                    row.update(state='failed',error_code='parse_input_resource_limit',coverage_gaps=[
                        'Original retained for download; it exceeds this parser worker resource range and was not parsed.'])
                    self.storage.write(self._key(identifier),row)
                    return self._view(row)
                _,raw,_=self._accepted(identifier)
                parsed=self.parser.parse(format,raw)
                if (type(parsed) is not dict or parsed.get('format')!=format or parsed.get('binary_sha256')!=metadata['sha256']
                        or parsed.get('coverage_complete') is not False or type(parsed.get('coverage_gaps')) is not list
                        or len(parsed['coverage_gaps'])>1024 or any(type(v) is not str or len(v)>1024 for v in parsed['coverage_gaps'])
                        or type(parsed.get('receipt')) is not dict or parsed['receipt'].get('cleanup_confirmed') is not True):
                    raise ValueError('Complete original input/cleanup/coverage binding required.')
                chunks=build_chunks(identifier,parsed['sections'])
                row.update(state='ready',chunks=chunks,coverage_gaps=parsed['coverage_gaps'],receipt=parsed['receipt'])
                if format=='xlsx':
                    from .spreadsheet_extract import validate_workbook
                    row['workbook']=validate_workbook(parsed.get('workbook'))
                if len(encoded(row))>RESULT_BYTES:raise ValueError('Chunk cache exceeds limits.')
                self.storage.write(self._key(identifier),row)
            except (ValueError,OSError,RuntimeError,ImportError) as error:
                row={key:row[key] for key in ('artifact_id','sha256','parser_id','owner_id','session_id')}
                row.update(state='failed',error_code='parse_failed')
                from .document_parser import OfficeParseError
                if isinstance(error,OfficeParseError):
                    codes=('dependency_missing','invalid_document','cleanup_unconfirmed','cancelled','invalid_reply','input_changed','worker_failed')
                    row['error_code']=error.code if error.code in codes else 'parse_failed'
                    if type(error.receipt) is dict and len(encoded(error.receipt))<=32768:row['receipt']=error.receipt
                self.storage.write(self._key(identifier),row)
            return self._view(row)

    def _parents(self,metadata):
        parents=tuple(self.source_resolver(metadata) if self.source_resolver else metadata['source_refs'])
        if not parents:raise PermissionError('Document has no registered original source.')
        for identifier in parents:self.ledger.get(identifier)
        return parents

    def workbook(self,identifier):
        """Accepted, hash-reverified cached workbook; never a model path."""
        metadata,_,format=self._accepted(identifier,load=False)
        if format!='xlsx':raise ValueError('XLSX original required.')
        self.parse(identifier);row=self._cached(metadata)
        if row['state']!='ready':raise ValueError('Workbook parsing did not succeed.')
        from .spreadsheet_extract import validate_workbook
        import copy
        return copy.deepcopy(validate_workbook(row.get('workbook')))

    def chunk_ids(self,identifier):
        metadata,_,_=self._accepted(identifier,load=False);row=self._cached(metadata)
        if row['state']!='ready':raise ValueError('Original document is not ready.')
        return tuple(chunk['chunk_id'] for chunk in row['chunks'])

    def read_chunk(self,identifier,chunk_id):
        """Trusted index adapter: one actual accepted chunk, not a cursor grant."""
        metadata,_,_=self._accepted(identifier,load=False);row=self._cached(metadata)
        if row['state']!='ready':raise ValueError('Original document is not ready.')
        matches=[chunk for chunk in row['chunks'] if chunk['chunk_id']==chunk_id]
        if len(matches)!=1:raise PermissionError('No original chunk of the accepted artifact matches.')
        chunk=dict(matches[0]);parents=self._parents(metadata)
        source=self.ledger.register(chunk['text'],'document','artifact://'+identifier+'/'+chunk_id,parent_ids=parents)
        chunk['source_ref']=source.source_id;chunk['original_sha256']=metadata['sha256']
        return chunk

    def read(self,identifier,*,cursor=None):
        metadata,_,_=self._accepted(identifier,load=False)
        row=self._cached(metadata)
        if row['state']!='ready':raise ValueError('Document is not successfully parsed.')
        parents=self._parents(metadata);index=0
        if cursor is not None:
            if type(cursor) is not str or re.fullmatch('cursor-[0-9a-f]{24}',cursor) is None:raise ValueError('Opaque document cursor required.')
            value=self.cursors.read(cursor+'.json')
            if (type(value) is not dict or set(value)!={'context','artifact_id','sha256','parser_id','index'}
                    or value['context']!=asdict(self.context) or value['artifact_id']!=identifier
                    or value['sha256']!=metadata['sha256'] or value['parser_id']!=self._parser_id
                    or type(value['index']) is not int or not 0<=value['index']<len(row['chunks'])):
                raise PermissionError('Cursor belongs to another original document or task.')
            index=value['index']
        result=dict(self._view(row),chunks=[],next_cursor=None);start=index
        result['coverage_gaps']=result['coverage_gaps'][:4]
        while index<len(row['chunks']) and index-start<20:
            chunk=dict(row['chunks'][index],source_ref='src-'+'0'*32)
            proposed=dict(result,chunks=[*result['chunks'],chunk],next_cursor='cursor-'+'0'*24 if index+1<len(row['chunks']) else None)
            if model_size(dict(ok=True,**proposed))>PAGE_BYTES:break
            source_key=(identifier,chunk['chunk_id'])
            if source_key not in self._sources:
                source=self.ledger.register(chunk['text'],'document','artifact://'+identifier+'/'+chunk['chunk_id'],parent_ids=parents)
                self._sources[source_key]=source.source_id
            source=self.ledger.get(self._sources[source_key])
            if source.text!=chunk['text'] or source.parent_ids!=tuple(sorted(set(parents))):raise ValueError('Original chunk source changed.')
            chunk['source_ref']=source.source_id;result['chunks'].append(chunk);index+=1
        if index==start and index<len(row['chunks']):raise ValueError('Chunk page cannot fit its model bound.')
        if index<len(row['chunks']):
            with self.cursors.locked():
                if len(self.cursors.names('cursor-'))>=4000:raise ValueError('Document cursor capacity reached.')
                token='cursor-'+secrets.token_hex(12)
                self.cursors.write(token+'.json',dict(context=asdict(self.context),artifact_id=identifier,
                    sha256=metadata['sha256'],parser_id=self._parser_id,index=index))
                result['next_cursor']=token
        if model_size(dict(ok=True,**result))>PAGE_BYTES:raise ValueError('Document model page exceeds limits.')
        return result
