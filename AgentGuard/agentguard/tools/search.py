"""One operator-selected OpenSearch endpoint and traceable result sources.

This host adapter does not grant browsing permission to returned links. The
host supplies the original context, shared source ledger and confirmation
callback; model input is only the bounded query. Registration is optional.
"""
from __future__ import annotations
import copy
import hashlib
import json
import re
import secrets
import threading
from urllib.parse import urlencode, urlsplit
from agentguard.agent.contracts import TaskContext
from agentguard.core.provenance import SourceLedger
from .public_https import PublicHTTPSClient, public_url


def _query(value):
    if (type(value) is not str or not value.strip() or len(value)>512
            or any(ord(c)<32 or ord(c)==127 for c in value)):
        raise ValueError('Search query must contain1–512 characters without controls.')
    return value


def _hits(raw,query):
    value=json.loads(raw)
    if (type(value) is not list or len(value)!=4 or value[0]!=query
            or any(type(column) is not list for column in value[1:])
            or not len(value[1])==len(value[2])==len(value[3])<=10):
        raise ValueError('OpenSearch response must match the query and at most10 results.')
    hits=[]
    for index,(title,snippet,url) in enumerate(zip(*value[1:])):
        if (type(title) is not str or len(title)>512 or type(snippet) is not str or len(snippet)>4096
                or any('\x00' in text for text in (title,snippet))):
            raise ValueError('Search title or description exceeds its text contract.')
        normalized,_=public_url(url)
        hits.append(dict(index=index,title=title,snippet=snippet,url=normalized))
    return hits


class SearchProvider:
    def __init__(self,context,*,endpoint=None,ledger,client=None):
        if not isinstance(context,TaskContext) or not isinstance(ledger,SourceLedger):
            raise ValueError('Original task context and shared source ledger required.')
        if endpoint is not None:
            normalized,_=public_url(endpoint)
            if urlsplit(normalized).query or '?' in endpoint:
                raise ValueError('Register a fixed endpoint without query parameters or credentials.')
            endpoint=normalized
        self.context=context;self._endpoint=endpoint;self.ledger=ledger;self.client=client or PublicHTTPSClient()
        self._known={};self._requests=0;self._operation=threading.Lock()

    @property
    def endpoint(self):return self._endpoint

    def capability(self):
        return dict(available=self.endpoint is not None,reason=None if self.endpoint else 'not_configured')

    def search(self,ctx,query,*,confirm,parent_ids=(),stop_requested=None):
        if ctx!=self.context:raise PermissionError('Search belongs to another task.')
        if self.endpoint is None:raise ValueError('not_configured')
        _query(query)
        if (not callable(confirm) or stop_requested is not None and not callable(stop_requested)
                or type(parent_ids) not in (tuple,list) or len(parent_ids)>1024):
            raise ValueError('Original host confirmation and source dependencies required.')
        parents=tuple(parent_ids)
        for identifier in parents:self.ledger.get(identifier)
        url,_=public_url(self.endpoint+'?'+urlencode({'q':query}))
        if not self._operation.acquire(blocking=False):raise PermissionError('Search is already in progress.')
        try:
            def check():
                if stop_requested is not None and stop_requested():raise PermissionError('Search cancelled.')
            check()
            if self._requests>=32:raise ValueError('Task search request bound exceeded.')
            proposal=dict(tool='search_web',request_id='search-'+secrets.token_hex(12),
                query=query,url=url,scope_digest=ctx.scope_digest)
            proposal['digest']=hashlib.sha256(json.dumps(proposal,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
            if confirm(copy.deepcopy(proposal)) is not True:raise PermissionError('Search query was not approved.')
            check();self._requests+=1
            result=self.client.fetch(url,method='GET',max_bytes=1024**2,stop_requested=stop_requested)
            check()
            if (type(result) is not dict or set(result)!={'url','status','headers','body','sha256'}
                    or result['url']!=url or type(result['status']) is not int or result['status']!=200
                    or type(result['body']) is not bytes or len(result['body'])>1024**2
                    or type(result['headers']) is not dict
                    or hashlib.sha256(result['body']).hexdigest()!=result['sha256']):
                raise ValueError('Search response lacks a complete original HTTP receipt.')
            media=result['headers'].get('content-type','').split(';',1)[0].strip().lower()
            if media not in ('application/json','application/x-suggestions+json'):
                raise ValueError('Search response is not OpenSearch JSON.')
            raw=result['body'].decode('utf-8',errors='strict');hits=_hits(raw,query)
            source=self.ledger.register(raw,'url',url,parent_ids=parents)
            output=[]
            for hit in hits:
                record=self.ledger.register(json.dumps(hit,ensure_ascii=False,sort_keys=True),
                    'derived','host://search-hit/'+source.source_id+'/'+str(hit['index']),parent_ids=(source.source_id,))
                row=dict(source_ref=record.source_id,title=hit['title'],url=hit['url'],snippet=hit['snippet'])
                self._known[record.source_id]=(source.source_id,hit['index'])
                output.append(row)
            return dict(query=query,source_ref=source.source_id,sha256=result['sha256'],hits=output)
        finally:self._operation.release()

    def resolve(self,ctx,source_ref):
        if ctx!=self.context or type(source_ref) is not str or source_ref not in self._known:
            raise PermissionError('Search reference does not belong to this task.')
        raw_id,index=self._known[source_ref];raw=self.ledger.get(raw_id);derived=self.ledger.get(source_ref)
        value=json.loads(raw.text);hits=_hits(raw.text,value[0]);hit=hits[index]
        if (derived.parent_ids!=(raw_id,) or json.loads(derived.text)!=hit
                or derived.uri!='host://search-hit/'+raw_id+'/'+str(index)):
            raise ValueError('Search reference no longer matches its recorded response.')
        return dict(source_ref=source_ref,title=hit['title'],url=hit['url'],snippet=hit['snippet'])
