"""Admit complete, retained host download receipts as inert original artifacts.

Suggested filenames are display metadata only. This adapter never opens a
model-supplied path, executes a file, extracts an archive or imports a skill.
The existing ArtifactStore is the only byte store and quota authority.
"""
from __future__ import annotations

from dataclasses import asdict,dataclass
import hashlib
from io import BytesIO
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit

from .artifacts import ArtifactStore,safe_name
from .contracts import TaskContext,sha
from .storage import PrivateStore,digest
from agentguard.tools.citations import CitationRegistry
from agentguard.tools.public_https import public_url


_RECEIPT_FIELDS=frozenset(('receipt_ref','url','page_source_ref','page_revision','observed_at',
    'name','mime','size','sha256','body','complete','parent_ids'))
_EXTENSIONS={
    '.txt':('text/plain',),'.md':('text/markdown','text/plain'),'.csv':('text/csv','text/plain'),
    '.json':('application/json',),'.html':('text/html',),'.htm':('text/html',),
    '.pdf':('application/pdf',),'.png':('image/png',),'.jpg':('image/jpeg',),'.jpeg':('image/jpeg',),
    '.zip':('application/zip',),'.gz':('application/gzip',),'.py':('text/x-python','application/x-python'),
    '.sh':('text/x-shellscript','application/x-sh'),'.js':('text/javascript','application/javascript'),
    '.exe':('application/vnd.microsoft.portable-executable','application/x-msdownload','application/octet-stream'),
    '.docx':('application/vnd.openxmlformats-officedocument.wordprocessingml.document',),
    '.xlsx':('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',),
    '.pptx':('application/vnd.openxmlformats-officedocument.presentationml.presentation',),
}


def _media(name,mime,body):
    safe_name(name)
    device=name.split('.')[0].rstrip(' .').upper().translate(str.maketrans('¹²³','123'))
    if device in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:
        raise ValueError('Windows device names cannot be artifact display filenames.')
    if type(mime) is not str or len(mime)>128 or re.fullmatch(r'[a-z0-9.+-]+/[a-z0-9.+-]+',mime) is None:
        raise ValueError('A canonical artifact MIME type is required.')
    suffix=PurePosixPath(name).suffix.lower()
    if suffix in _EXTENSIONS and mime not in _EXTENSIONS[suffix]:
        raise ValueError('Download MIME contradicts its display filename extension.')
    signatures=(('application/pdf',b'%PDF-'),('image/png',b'\x89PNG\r\n\x1a\n'),
        ('image/jpeg',b'\xff\xd8\xff'),('application/gzip',b'\x1f\x8b'))
    for expected,magic in signatures:
        if (mime==expected and not body.startswith(magic)) or (body.startswith(magic) and mime!=expected):
            raise ValueError('Download MIME contradicts its original byte signature.')
    zipped=body.startswith((b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08'))
    zip_media=('application/zip',*_EXTENSIONS['.docx'],*_EXTENSIONS['.xlsx'],*_EXTENSIONS['.pptx'])
    if (mime in zip_media)!=zipped:raise ValueError('Archive MIME contradicts its byte signature.')
    if body.startswith(b'MZ') and mime not in _EXTENSIONS['.exe']:
        raise ValueError('Executable bytes are mislabeled as another media type.')
    if mime in _EXTENSIONS['.exe'] and suffix=='.exe' and not body.startswith(b'MZ'):
        raise ValueError('Executable MIME lacks the original byte signature.')
    if mime.startswith('text/') or mime in ('application/json','application/javascript','application/x-python','application/x-sh'):
        try:body.decode('utf-8',errors='strict')
        except UnicodeError:raise ValueError('Text download is not complete UTF-8 text.') from None
        if b'\x00' in body:raise ValueError('Text download contains binary NUL bytes.')
        if body.startswith(b'#!') and suffix not in ('.py','.sh','.js'):
            raise ValueError('Script bytes are mislabeled as a plain document.')


@dataclass(frozen=True)
class ApprovedDownloadDestination:
    """Trusted host proof, rebuilt from the original approved network receipt.

    This value is never accepted from JSON or from the model. Its producer
    must recheck the original proposal, authorization and retained response.
    """
    context: TaskContext
    receipt_ref: str
    url: str
    page_source_ref: str
    page_revision: str
    sha256: str
    proposal_id: str
    authorization_ref: str

    def __post_init__(self):
        if not isinstance(self.context,TaskContext):raise ValueError('Original task required.')
        for value in (self.proposal_id,self.authorization_ref):
            if type(value) is not str or not 1<=len(value)<=256 or any(ord(c)<33 or ord(c)==127 for c in value):
                raise ValueError('Original approved network references required.')
        sha(self.sha256)


class DownloadAdmission:
    def __init__(self,context,*,artifacts,citations,receipt_resolver,destination_authorizer=None):
        if (not isinstance(context,TaskContext) or not isinstance(artifacts,ArtifactStore)
                or not isinstance(citations,CitationRegistry) or citations.context!=context
                or not callable(receipt_resolver) or destination_authorizer is not None and not callable(destination_authorizer)):
            raise ValueError('Original task, artifact store, citation registry and host receipt resolver required.')
        self.context=context;self.artifacts=artifacts;self.citations=citations;self.receipt_resolver=receipt_resolver
        self.destination_authorizer=destination_authorizer
        self.storage=PrivateStore(artifacts.directory/'download-receipts')

    def _context(self,ctx):
        if not isinstance(ctx,TaskContext) or ctx!=self.context:
            raise PermissionError('Download belongs to another task or original scope.')

    def _receipt(self,ctx,identifier):
        if type(identifier) is not str or re.fullmatch(r'download-[0-9a-f]{24}',identifier) is None:
            raise PermissionError('A retained host byte receipt is required, never a path or payload.')
        row=self.receipt_resolver(ctx,identifier)
        if (type(row) is not dict or set(row)!=_RECEIPT_FIELDS or row['receipt_ref']!=identifier
                or row['complete'] is not True or type(row['body']) is not bytes
                or type(row['size']) is not int or not 0<=row['size']<=min(5*1024*1024,self.artifacts.max_input_bytes)
                or type(row['observed_at']) is not int or row['observed_at']<0
                or type(row['parent_ids']) is not tuple or len(row['parent_ids'])>40
                or len(set(row['parent_ids']))!=len(row['parent_ids'])):
            raise ValueError('Complete bounded original byte receipt required.')
        sha(row['sha256'])
        if len(row['body'])!=row['size'] or hashlib.sha256(row['body']).hexdigest()!=row['sha256']:
            raise ValueError('Download bytes were changed, truncated or repeated after observation.')
        _media(row['name'],row['mime'],row['body'])
        url,_=public_url(row['url']);page=self.citations.resolve(ctx,row['page_source_ref'])
        if (url!=row['url'] or page['kind']!='snapshot' or row['page_revision']!=page['revision']
                or row['observed_at']<page['observed_at']):
            raise PermissionError('Download no longer matches the original page observation.')
        if urlsplit(url).netloc!=urlsplit(page['url']).netloc:
            proof=None if self.destination_authorizer is None else self.destination_authorizer(ctx,dict(row))
            if (type(proof) is not ApprovedDownloadDestination or proof.context!=ctx
                    or any(getattr(proof,key)!=row[key] for key in ('receipt_ref','url','page_source_ref','page_revision','sha256'))):
                raise PermissionError('Cross-origin download lacks its original approved destination.')
        for identifier in row['parent_ids']:
            parent=self.artifacts.metadata(ctx,identifier)
            if parent['task_id'] not in (None,ctx.task_id):
                raise PermissionError('Download parent artifact belongs to another task.')
        return dict(row)

    def _name(self,ctx,identifier):
        return 'download-'+digest(dict(context=asdict(ctx),receipt_ref=identifier))[:48]+'.json'

    def admit(self,ctx,receipt_ref):
        self._context(ctx)
        row=self._receipt(ctx,receipt_ref)
        name=self._name(ctx,receipt_ref)
        # A durable intent precedes byte publication. Failed or interrupted
        # intake is retained as unknown and cannot replay itself after restart.
        # This metadata lock has a separate directory from ArtifactStore's lock.
        with self.storage.locked():
            if name in self.storage.names('download-'):
                raise PermissionError('Download receipt was already consumed or has an uncertain admission.')
            if len(self.storage.names('download-'))>=4000:
                raise ValueError('Download receipt metadata capacity exceeded.')
            metadata={key:value for key,value in row.items() if key not in ('body','complete')}
            metadata['parent_ids']=list(metadata['parent_ids'])
            journal=dict(schema='agent-download-v1',context=asdict(ctx),state='prepared',artifact_id=None,receipt=metadata)
            self.storage.write(name,journal)
            try:
                artifact=self.artifacts.ingest(ctx,BytesIO(row['body']),name=row['name'],mime=row['mime'],
                    source_refs=(row['page_source_ref'],),parent_ids=row['parent_ids'])
                if artifact.sha256!=row['sha256'] or artifact.size!=row['size']:
                    raise ValueError('Admitted artifact does not match original host bytes.')
                journal.update(state='accepted',artifact_id=artifact.id)
                self.storage.write(name,journal)
                return artifact
            except BaseException:
                journal.update(state='unknown')
                self.storage.write(name,journal)
                raise

    def metadata(self,ctx,artifact_id):
        self._context(ctx)
        artifact=self.artifacts.metadata(ctx,artifact_id)
        if artifact['task_id']!=ctx.task_id:
            raise PermissionError('Downloaded artifact belongs to another task.')
        with self.storage.locked():
            names=self.storage.names('download-')
            if len(names)>4000:raise ValueError('Download receipt metadata capacity exceeded.')
            for name in names:
                row=self.storage.read(name)
                if (type(row) is not dict or set(row)!={'schema','context','state','artifact_id','receipt'}
                        or row['schema']!='agent-download-v1'):
                    raise ValueError('Invalid retained download metadata.')
                if row['context']!=asdict(ctx) or row['artifact_id']!=artifact_id:continue
                receipt=row['receipt']
                if (row['state']!='accepted' or type(receipt) is not dict
                        or set(receipt)!=_RECEIPT_FIELDS-{'body','complete'}
                        or receipt['sha256']!=artifact['sha256'] or receipt['size']!=artifact['size']
                        or receipt['name']!=artifact['name'] or receipt['mime']!=artifact['mime']
                        or tuple(receipt['parent_ids'])!=tuple(artifact['parent_ids'])
                        or tuple(artifact['source_refs'])!=(receipt['page_source_ref'],)
                        or name!=self._name(ctx,receipt['receipt_ref'])):
                    raise ValueError('Retained download metadata no longer matches its artifact.')
                return dict(receipt)
        raise PermissionError('Artifact has no accepted download observation in this task.')
