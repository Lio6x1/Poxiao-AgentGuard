"""Task-bound browser locators. Persisted checksums are never new grants.

This first layer reserves identities only; it cannot launch a browser or mark
a DOM snapshot verified. A restarted host must obtain a new scope approval.
"""
from __future__ import annotations
import copy
from dataclasses import asdict,dataclass
import re
import secrets
import time
from .contracts import TaskContext
from .storage import PrivateStore
from .browser_protocol import exact_origin


def validate_snapshot(view):
    """Check a bounded worker observation; callers must still prove its origin."""
    from agentguard.tools.public_https import public_url
    if (type(view) is not dict or type(view.get('page_id')) is not str
            or re.fullmatch('page-[0-9a-f]{24}',view['page_id']) is None
            or type(view.get('revision')) is not str or re.fullmatch('[0-9a-f]{64}',view['revision']) is None
            or type(view.get('text')) is not str or len(view['text'].encode())>32768
            or type(view.get('title')) is not str or len(view['title'].encode())>4096
            or type(view.get('nodes')) is not list or len(view['nodes'])>200
            or not (type(view.get('truncated')) is bool or type(view.get('truncated')) is dict
                and set(view['truncated'])=={'text','nodes'} and all(type(v) is bool for v in view['truncated'].values()))
            or type(view.get('network_complete')) is not bool
            or type(view.get('blocked_resources')) is not int or view['blocked_resources']<0):raise ValueError('Invalid bounded browser snapshot.')
    public_url(view.get('url'))
    if 'blocked_requests' in view:
        from urllib.parse import urlsplit
        if type(view['blocked_requests']) is not list or len(view['blocked_requests'])>128:raise ValueError('Blocked resource summary bound exceeded.')
        for row in view['blocked_requests']:
            if (type(row) is not dict or set(row)!={'request_id','url','method'}
                    or type(row['request_id']) is not str or re.fullmatch('net-[0-9a-f]{24}',row['request_id']) is None
                    or row['method'] not in ('GET','HEAD','POST') or public_url(row['url'])[0]!=row['url']
                    or urlsplit(row['url']).query):raise ValueError('Blocked summaries must be bounded query-redacted observations.')
    seen=set()
    for node in view['nodes']:
        if (type(node) is not dict or type(node.get('node_id')) is not str
                or re.fullmatch('node-[0-9a-f]{24}',node['node_id']) is None or node['node_id'] in seen
                or any(type(node.get(k)) is not str or len(node[k].encode())>1024 for k in ('tag','role','name'))
                or type(node.get('secret')) is not bool):raise ValueError('Invalid bounded browser node.')
        seen.add(node['node_id'])
    return copy.deepcopy(view)


@dataclass(frozen=True)
class BrowserScope:
    context:TaskContext
    origins:tuple[str,...]
    expires_at:int
    methods:tuple[str,...]=('GET','HEAD')
    request_limit:int=128
    byte_limit:int=64*1024*1024

    def __post_init__(self):
        if (not isinstance(self.context,TaskContext) or type(self.origins) is not tuple or not 1<=len(self.origins)<=16
                or any(type(o) is not str for o in self.origins) or len(set(self.origins))!=len(self.origins) or any(exact_origin(o)!=o for o in self.origins)
                or type(self.methods) is not tuple or not self.methods or any(type(m) is not str for m in self.methods)
                or len(set(self.methods))!=len(self.methods) or any(m not in ('GET','HEAD','POST') for m in self.methods)
                or type(self.expires_at) is not int or not time.time()<self.expires_at<=time.time()+900
                or type(self.request_limit) is not int or not 1<=self.request_limit<=128
                or type(self.byte_limit) is not int or not 1<=self.byte_limit<=64*1024*1024):raise ValueError('浏览器范围或预算无效。')


class BrowserSessions:
    def __init__(self,directory):
        self.store=PrivateStore(directory);self._scopes={};self._pages={};self._snapshots={}

    def _record(self,ctx,identifier,*,allow_expired=False):
        if (not isinstance(ctx,TaskContext) or type(identifier) is not str or re.fullmatch('browser-[0-9a-f]{24}',identifier) is None):raise PermissionError('浏览器身份无效。')
        scope=self._scopes.get(identifier)
        if scope is None or scope.context!=ctx or not allow_expired and time.time()>=scope.expires_at:raise PermissionError('浏览器范围已失效，须重新授权。')
        row=self.store.read(identifier+'.json')
        # JSON round trip canonicalizes tuples while the original typed scope
        # remains the only live authority for this host instance.
        import json
        expected=json.loads(json.dumps(asdict(scope)))
        if (type(row) is not dict or set(row)!={'id','version','state','scope','pages'} or row['id']!=identifier
                or row['version']!=1 or row['state']!='prepared' or row['scope']!=expected
                or type(row['pages']) is not list or len(row['pages'])>3):raise PermissionError('浏览器记录与原始范围不一致。')
        seen=set()
        for page in row['pages']:
            if (type(page) is not dict or set(page)!={'id','origin','revision'} or type(page['id']) is not str
                    or re.fullmatch('page-[0-9a-f]{24}',page['id']) is None or page['id'] in seen
                    or page['origin'] not in scope.origins
                    or self._pages.get((identifier,page['id']))!=page):raise PermissionError('页面身份记录无效。')
            seen.add(page['id'])
        return row

    def live_scope(self,ctx,identifier,*,allow_expired=False):
        """Original host authority; expiry may be ignored only for owned cleanup."""
        with self.store.locked():
            self._record(ctx,identifier,allow_expired=allow_expired)
            return self._scopes[identifier]

    def prepare(self,ctx,scope):
        if not isinstance(scope,BrowserScope) or ctx!=scope.context or time.time()>=scope.expires_at:raise PermissionError('范围不属于当前任务。')
        with self.store.locked():
            if len(self._scopes)>=64:raise ValueError('浏览器准备记录已达上限。')
            identifier='browser-'+secrets.token_hex(12)
            row=dict(id=identifier,version=1,state='prepared',scope=asdict(scope),pages=[])
            self.store.write(identifier+'.json',row);self._scopes[identifier]=scope
            return dict(id=identifier,state='prepared',pages=[])

    def reserve_page(self,ctx,identifier,origin):
        with self.store.locked():
            row=self._record(ctx,identifier)
            if exact_origin(origin) not in self._scopes[identifier].origins:raise PermissionError('站点未在原始范围内。')
            if len(row['pages'])>=3:raise ValueError('同一浏览器最多3页。')
            page=dict(id='page-'+secrets.token_hex(12),origin=origin,revision=None)
            row['pages'].append(page);self.store.write(identifier+'.json',row)
            self._pages[(identifier,page['id'])]=copy.deepcopy(page);return copy.deepcopy(page)

    def accept_snapshot(self,ctx,identifier,view):
        """Trusted supervisor only, after live container/worker observation."""
        from urllib.parse import urlsplit
        checked=validate_snapshot(view)
        with self.store.locked():
            row=self._record(ctx,identifier)
            page=next((p for p in row['pages'] if p['id']==checked['page_id']),None)
            origin='https://'+urlsplit(checked['url']).netloc
            if page is None or origin not in self._scopes[identifier].origins:raise PermissionError('Snapshot is outside original browser scope.')
            page.update(origin=origin,revision=checked['revision'])
            self.store.write(identifier+'.json',row)
            self._pages[(identifier,page['id'])]=copy.deepcopy(page)
            self._snapshots[(identifier,page['id'])]=checked
            return copy.deepcopy(checked)

    def page(self,ctx,identifier,page_id,*,revision=None):
        with self.store.locked():
            row=self._record(ctx,identifier);page=next((p for p in row['pages'] if p['id']==page_id),None)
            if page is None or revision is not None and (page['revision'] is None or revision!=page['revision']):raise PermissionError('页面或快照不属于当前浏览器。')
            return copy.deepcopy(page)
