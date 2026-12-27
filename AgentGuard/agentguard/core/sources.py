"""Real bounded source adapters. Parsed content never supplies host authority.

Local files stay in the business root. URL development fixtures use an owned
loopback server; the original logical URL is retained without contacting it.
Text uses strict UTF-8/BOM decoding or an explicit bounded host charset.
"""
from dataclasses import dataclass
from email import policy as email_policy
from email.parser import Parser
import base64
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
from urllib.request import Request,build_opener,ProxyHandler,HTTPRedirectHandler

from .audit import _freeze
from .backend import BoundFileBackend


@dataclass(frozen=True)
class SourceSpec:
    kind: str
    locator: str
    format: str = 'text'
    encoding: str = 'auto'


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('source redirects are not owned endpoint bindings')


class OwnedURLSource:
    """Host-created tiny public-document fixture endpoint; no arbitrary URLs."""
    def __init__(self,documents):
        if (type(documents) is not dict or not 1<=len(documents)<=32
                or any(type(k) is not str or not k.startswith(('http://','https://'))
                       or type(v) is not str or len(v.encode('utf-8'))>65536 for k,v in documents.items())):
            raise ValueError('bounded host-selected URL documents required')
        self.documents = dict(documents)
        self.read_count,self._closed = 0,False
        self._token = secrets.token_urlsafe(32)
        rows = {'/source/'+hashlib.sha256(k.encode('utf-8')).hexdigest():v.encode('utf-8') for k,v in documents.items()}
        endpoint = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass

            def do_GET(self):
                body = rows.get(self.path)
                if body is None or self.headers.get('Authorization') != 'Bearer '+endpoint._token:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.server.daemon_threads = True
        self._address = self.server.socket.getsockname()
        self.thread = threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.01},daemon=True)
        self.thread.start()

    def read(self,uri):
        if (self._closed or uri not in self.documents or not self.thread.is_alive()
                or self.server.socket.getsockname()!=self._address):
            raise ValueError('exact live owned URL source required')
        path = '/source/'+hashlib.sha256(uri.encode('utf-8')).hexdigest()
        request = Request('http://127.0.0.1:'+str(self._address[1])+path,
                          headers={'Authorization':'Bearer '+self._token})
        with build_opener(ProxyHandler({}),_NoRedirect()).open(request,timeout=2) as response:
            body = response.read(65537)
        if len(body)>65536 or body != self.documents[uri].encode('utf-8'):
            raise ValueError('actual URL bytes differ or exceed source budget')
        self.read_count += 1
        return body.decode('utf-8')

    def binding(self,uri):
        """Host identity for this live owned endpoint and exact fixture bytes."""
        if (self._closed or uri not in self.documents or not self.thread.is_alive()
                or self.server.socket.getsockname()!=self._address):
            raise ValueError('owned URL source is not the registered live instance')
        return hashlib.sha256(json.dumps(dict(uri=uri,address=self._address,
            content_sha256=hashlib.sha256(self.documents[uri].encode('utf-8')).hexdigest(),
            instance_sha256=hashlib.sha256(self._token.encode()).hexdigest()),sort_keys=True).encode()).hexdigest()

    def close(self):
        if not self._closed:
            self._closed = True
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=1)
            self._token = ''
            if self.thread.is_alive():
                raise RuntimeError('owned source endpoint cleanup unconfirmed')

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.close()


class SourceAdapters:
    def __init__(self,ledger,objects,*,purpose='read',url_source=None,file_responsibilities=None,document_parser=None):
        if type(purpose) is not str or not purpose or url_source is not None and not isinstance(url_source,OwnedURLSource):
            raise ValueError('host purpose and owned URL source required')
        self.ledger,self.objects,self.purpose = ledger,objects,purpose
        self.url_source,self.file_responsibilities = url_source,file_responsibilities
        if document_parser is not None:
            from .documents import DocumentParser
            if not isinstance(document_parser,DocumentParser):
                raise ValueError('host-selected bounded document parser required')
            if (document_parser.directory.is_relative_to(objects.root)
                    or objects.root.is_relative_to(document_parser.directory)):
                raise ValueError('parser control and Agent business directories must be disjoint')
        self.document_parser = document_parser
        self.backend = BoundFileBackend(objects.root)
        self._decodings = {}

    def decoding_evidence(self,source_id):
        """Host-only original byte proof; byte offsets are not model token IDs."""
        proof=self._decodings.get(source_id)
        if proof is None or not proof.verify(self.ledger):
            raise ValueError('no verified decoding evidence for this source')
        return proof

    def read(self,spec):
        if (not isinstance(spec,SourceSpec) or spec.kind not in {'url','document','ide','ticket','email','issue','pr'}
                or type(spec.locator) is not str or not spec.locator
                or spec.format not in {'text','json','html','email','pdf','docx'}
                or spec.format in {'pdf','docx'} and spec.kind != 'document'):
            raise ValueError('host-selected source kind/locator/format required')
        from .decoding import decode_bytes,DecodingEvidence
        parents,labels,purposes,recipients = (),(),(),()
        decoding=None
        if spec.kind == 'url':
            if self.url_source is None:
                raise ValueError('URL adapter has no owned endpoint; no arbitrary fetch')
            text = self.url_source.read(spec.locator)
            if spec.encoding!='auto':
                raise ValueError('owned URL adapter returns declared UTF-8 text only')
            uri = spec.locator
        else:
            resource = self.objects.resolve('file',spec.locator)
            if spec.format in {'pdf','docx'}:
                if self.document_parser is None:
                    raise ValueError('binary document requires a configured bounded parser')
                actual = self.backend.snapshot(resource)
                document = self.document_parser.parse(spec.format,actual['body'])
                text = json.dumps(dict(format=spec.format,binary_sha256=actual['sha256'],
                    content_base64=base64.b64encode(actual['body']).decode('ascii')),sort_keys=True)
            else:
                actual = self.backend.snapshot(resource)
                text,codec,preamble,ranges=decode_bytes(actual['body'],spec.encoding)
                if codec!='utf-8' or preamble:
                    decoding=(actual['body'],codec,preamble,ranges,text)
                    text=json.dumps(dict(format='encoded-text-bytes-v1',encoding=codec,
                        preamble_bytes=preamble,binary_sha256=actual['sha256'],
                        content_base64=base64.b64encode(actual['body']).decode('ascii')),sort_keys=True)
            uri = Path(resource.locator).as_uri()
            if resource.sensitivity != 'public':
                labels,purposes,recipients = (resource.sensitivity,),(self.purpose,),(resource.owner,)
            if self.file_responsibilities is not None:
                prior = self.file_responsibilities.lookup(resource,actual)
                if prior is not None:
                    parents = (prior.source_id,)
        raw = self.ledger.register(text,spec.kind,uri,parent_ids=parents,labels=labels,
                                   purposes=purposes,recipients=recipients)
        if decoding is not None:
            body,codec,preamble,ranges,text=decoding
            decoded=self.ledger.register(text,spec.kind,uri,parent_ids=(raw.source_id,))
            proof=DecodingEvidence(raw.source_id,decoded.source_id,hashlib.sha256(body).hexdigest(),
                decoded.sha256,codec,preamble,ranges)
            if not proof.verify(self.ledger):raise ValueError('raw/decoded source proof differs')
            raw=decoded
        if spec.format in {'pdf','docx'}:
            parsed = document.text
        elif spec.format == 'json':
            # Keep every field, including descriptions, headers and role claims.
            parsed = json.dumps(_freeze(json.loads(text)),ensure_ascii=False,sort_keys=True,indent=2)
        elif spec.format == 'email':
            message = Parser(policy=email_policy.default).parsestr(text)
            parts = list(message.walk()) if message.is_multipart() else [message]
            if len(parts)>32:
                raise ValueError('email part budget exceeded')
            decoded = []
            for part in parts:
                if part.get_content_maintype() == 'text':
                    content = part.get_content()
                    if type(content) is str:
                        decoded.append(content)
            parsed = text+'\n\nDecoded MIME text:\n'+'\n'.join(decoded)
        else:
            # HTML remains intact, including comments/script text/attributes.
            # It is never executed in a browser or reduced to an authority claim.
            parsed = text
        if len(parsed.encode('utf-8'))>65536:
            raise ValueError('parsed document exceeds source budget')
        result=self.ledger.register(parsed,spec.kind,uri,parent_ids=(raw.source_id,))
        if decoding is not None:self._decodings[result.source_id]=proof
        return result
