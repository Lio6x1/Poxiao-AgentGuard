"""Task-bound mappings to retained originals, never proof of generated claims.

Only host-owned snapshot resolvers and the original SearchProvider can enroll
sources. URLs, model text and persisted metadata cannot enroll themselves.
The existing SourceLedger keeps all source identities and responsibilities.
"""
from __future__ import annotations

import copy
from dataclasses import asdict
import hashlib
import re
import threading

from agentguard.agent.contracts import TaskContext
from agentguard.agent.storage import PrivateStore, digest
from agentguard.core.provenance import SourceLedger
from .public_https import public_url


def _source_id(value):
    if type(value) is not str or re.fullmatch(r'src-[0-9a-f]{32}',value) is None:
        raise PermissionError('A registered host source identity is required.')
    return value


class CitationRegistry:
    def __init__(self,context,*,ledger,search_provider=None,snapshot_resolver=None,storage=None):
        if not isinstance(context,TaskContext) or not isinstance(ledger,SourceLedger):
            raise ValueError('Original task context and shared source ledger required.')
        if snapshot_resolver is not None and not callable(snapshot_resolver):
            raise ValueError('Host snapshot resolver required.')
        if storage is not None and not isinstance(storage,PrivateStore):
            raise ValueError('Private citation metadata store required.')
        if search_provider is not None:
            from .search import SearchProvider
            if (not isinstance(search_provider,SearchProvider) or search_provider.context!=context
                    or search_provider.ledger is not ledger):
                raise PermissionError('Search citations require the original task provider and shared ledger.')
        self.context=context;self.ledger=ledger;self.search_provider=search_provider
        self.snapshot_resolver=snapshot_resolver;self.storage=storage
        self._known={};self._lock=threading.RLock()

    def _context(self,ctx):
        if not isinstance(ctx,TaskContext) or ctx!=self.context:
            raise PermissionError('Citation belongs to another task or original scope.')

    def _original(self,identifier):
        _source_id(identifier)
        record=self.ledger.get(identifier)
        if hashlib.sha256(record.text.encode('utf-8')).hexdigest()!=record.sha256:
            raise ValueError('Retained source bytes changed.')
        return record

    def _snapshot(self,ctx,identifier):
        if self.snapshot_resolver is None:
            raise PermissionError('No live host snapshot resolver is attached.')
        observed=self.snapshot_resolver(ctx,identifier)
        if (type(observed) is not dict or set(observed)!={'source_ref','url','revision','observed_at'}
                or observed['source_ref']!=identifier or type(observed['revision']) is not str
                or not 1<=len(observed['revision'])<=128
                or any(ord(char)<33 or ord(char)==127 for char in observed['revision'])
                or type(observed['observed_at']) is not int or observed['observed_at']<0):
            raise ValueError('Complete original snapshot observation required.')
        url,_=public_url(observed['url']);record=self._original(identifier)
        if observed['url']!=url or record.kind!='url' or record.uri!=url:
            raise ValueError('Snapshot source does not match its retained original URL.')
        return dict(source_ref=identifier,url=url,kind='snapshot',revision=observed['revision'],
            observed_at=observed['observed_at'],sha256=record.sha256,parent_ids=record.parent_ids)

    def _search(self,ctx,identifier):
        if self.search_provider is None:
            raise PermissionError('No original search provider is attached.')
        hit=self.search_provider.resolve(ctx,identifier);record=self._original(identifier)
        if record.kind!='derived' or len(record.parent_ids)!=1:
            raise ValueError('Search citation lacks its original raw response dependency.')
        raw=self._original(record.parent_ids[0])
        if raw.kind!='url':raise ValueError('Search citation parent is not an original HTTP source.')
        return dict(source_ref=identifier,url=hit['url'],kind='search_hit',revision=None,
            observed_at=None,sha256=record.sha256,parent_ids=record.parent_ids)

    def _enroll(self,ctx,identifier,kind):
        self._context(ctx);_source_id(identifier)
        with self._lock:
            row=self._snapshot(ctx,identifier) if kind=='snapshot' else self._search(ctx,identifier)
            if identifier in self._known and self._known[identifier]!=row:
                raise ValueError('Citation observation changed after registration.')
            # Recovery requires the fresh host observation above. A checksum in
            # private JSON is integrity metadata, never a new source grant.
            if self.storage is not None:
                name='citation-'+digest(dict(context=asdict(ctx),source_ref=identifier))[:48]+'.json'
                payload=dict(schema='agent-citation-v1',context=asdict(ctx),source=row)
                with self.storage.locked():
                    if name in self.storage.names('citation-'):
                        from agentguard.agent.storage import encoded
                        if encoded(self.storage.read(name))!=encoded(payload):
                            raise ValueError('Retained citation metadata changed.')
                    else:self.storage.write(name,payload)
            self._known[identifier]=copy.deepcopy(row)
            return copy.deepcopy(row)

    def register_snapshot(self,ctx,source_ref):return self._enroll(ctx,source_ref,'snapshot')

    def register_search(self,ctx,source_ref):return self._enroll(ctx,source_ref,'search_hit')

    def resolve(self,ctx,source_ref):
        self._context(ctx);_source_id(source_ref)
        with self._lock:
            row=self._known.get(source_ref)
            if row is None:raise PermissionError('Source was not observed and registered for this task.')
            current=self._snapshot(ctx,source_ref) if row['kind']=='snapshot' else self._search(ctx,source_ref)
            if current!=row:raise ValueError('Citation no longer matches its original observation.')
            return copy.deepcopy(row)

    def verify_quote(self,ctx,source_ref,quote):
        row=self.resolve(ctx,source_ref)
        if type(quote) is not str or not quote.strip() or len(quote.encode('utf-8'))>32*1024:
            raise ValueError('A bounded nonempty literal quote is required.')
        original=self._original(source_ref)
        if row['kind']=='search_hit':
            hit=self.search_provider.resolve(ctx,source_ref)
            texts=(('title',hit['title']),('snippet',hit['snippet']))
            offset_basis='decoded-field'
        else:
            texts=(('text',original.text),)
            offset_basis='source-text'
        for source_field,text in texts:
            start=text.find(quote)
            if start<0:continue
            end=start+len(quote)
            paragraph_start=text.rfind('\n\n',0,start)
            paragraph_start=0 if paragraph_start<0 else paragraph_start+2
            paragraph_end=text.find('\n\n',end)
            paragraph_end=len(text) if paragraph_end<0 else paragraph_end
            # A retained paragraph may be nearly the whole 2MiB source. Keep
            # only a UTF-8 bounded window around the literal, with absolute
            # offsets back into that same original. Never truncate the quote.
            before=text[paragraph_start:start].encode('utf-8')
            after=text[end:paragraph_end].encode('utf-8')
            available=32*1024-len(quote.encode('utf-8'))
            before_size=min(len(before),available//2)
            after_size=min(len(after),available-before_size)
            before_size=min(len(before),available-after_size)
            prefix=before[-before_size:].decode('utf-8',errors='ignore') if before_size else ''
            suffix=after[:after_size].decode('utf-8',errors='ignore')
            paragraph_start=start-len(prefix);paragraph_end=end+len(suffix)
            return dict(source_ref=source_ref,url=row['url'],source_exists=True,
                quoted_span_verified=True,semantic_claim_verified=False,quote=quote,
                source_field=source_field,offset_basis=offset_basis,offset_unit='unicode-codepoints',
                field_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                start=start,end=end,paragraph_start=paragraph_start,paragraph_end=paragraph_end,
                paragraph=prefix+quote+suffix)
        raise ValueError('Quoted span does not occur literally in the retained original source.')

    def validate_summary(self,ctx,text,*,quotes):
        self._context(ctx)
        if type(text) is not str or len(text.encode('utf-8'))>32*1024 or type(quotes) is not dict:
            raise ValueError('Bounded summary and explicit literal quote mapping required.')
        matches=list(re.finditer(r'\[source:([^\]\r\n]*)\]',text))
        markers=[match.group(1) for match in matches]
        if not markers or text.count('[source:')!=len(markers):
            raise ValueError('Summary requires complete source markers.')
        refs=tuple(dict.fromkeys(markers))
        for identifier in refs:self.resolve(ctx,identifier)
        if set(quotes)!=set(refs):raise ValueError('Every cited source requires an explicit literal span.')
        spans=[]
        for identifier in refs:
            span=self.verify_quote(ctx,identifier,quotes[identifier])
            spans.append(span)
        for match in matches:
            # Bind each marker to its own immediately preceding literal. A
            # correct quote elsewhere cannot validate a swapped attribution.
            pattern=re.escape(quotes[match.group(1)])+r'''[\s"'”’]*\Z'''
            if re.search(pattern,text[:match.start()]) is None:
                raise ValueError('Source marker must immediately follow its own verified literal quote.')
        return dict(source_refs=refs,quoted_spans_verified=True,semantic_claim_verified=False,spans=spans)
