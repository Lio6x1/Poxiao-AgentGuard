"""One host browser, bound to live authority and independently owned resources.

The journal is a fence and evidence, never a recovered grant. An uncertain
native constructor or Docker observation keeps reservations until reconciled.
No operation is restarted or replayed here.
"""
from __future__ import annotations

from dataclasses import asdict
import copy
import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time

from agentguard.core.execution import BoundedCLI,CLIResult
from agentguard.workspaces.execution import ExecutionCapacity
from agentguard.workspaces.projects import check_path,_read_bytes
from agentguard.workspaces.testing import MIN_MEMORY,_INSPECT
from agentguard.tools.browser import PLAYWRIGHT_VERSION,CHROMIUM_REVISION
from .browser_container import prepare_bundle,container_record,create_arguments,owns_container,verify_configuration
from .browser_sessions import BrowserSessions
from .browser_transport import BrowserTransport
from .storage import PrivateStore,_unique


_INSPECTION=_INSPECT[:-1].replace('{{json .HostConfig.Tmpfs}}','{{json (index .HostConfig "Tmpfs")}}')+','+','.join(
    '"'+key+'":{{json '+source+'}}' for key,source in (
        ('env','.Config.Env'),('init','(index .HostConfig "Init")'),('log_config','.HostConfig.LogConfig'),
        ('devices','.HostConfig.Devices'),('device_requests','(index .HostConfig "DeviceRequests")'),
        ('port_bindings','.HostConfig.PortBindings'),('publish_all_ports','.HostConfig.PublishAllPorts'),
        ('shm_size','.HostConfig.ShmSize'))) + '}'


class BrowserSupervisor:
    def __init__(self,state_root,sessions,*,cli=None,capacity=None,transport_factory=None):
        if not isinstance(sessions,BrowserSessions):raise ValueError('Original BrowserSessions required.')
        root=check_path(Path(state_root).absolute())
        self.store=PrivateStore(root/'browser-runtime')
        self.sessions=sessions;self.cli=cli;self.capacity=capacity or ExecutionCapacity(root/'execution-capacity')
        self._factory=transport_factory or BrowserTransport
        self._row=None;self._scope=None;self._transport=None;self._leases=[];self._controls=[]
        self._finished=threading.Event();self._watcher=None;self._stop_requested=None;self._deadline=None
        self._action_authorizer=None;self._gateway=None;self._action_receipts={};self._action_seen=set();self._response_bytes={}
        self._policy_denials={}
        self._config=self.store.directory/'docker-config'
        self._config.mkdir(exist_ok=True,mode=0o700);check_path(self._config)
        info=self._config.lstat();self._config_identity=(info.st_dev,info.st_ino)
        self._host='npipe:////./pipe/docker_engine' if os.name=='nt' else 'unix:///var/run/docker.sock'

    def _save(self):
        self.store.write(self._row['id']+'.json',self._row)

    def _fence(self):
        return dict(id=self._row['id'],token=self._row['fence_token'])

    def _validate(self,ctx,identifier,*,cleanup=False):
        scope=self.sessions.live_scope(ctx,identifier,allow_expired=cleanup)
        if self._row is None or self._row['id']!=identifier or scope is not self._scope:
            raise PermissionError('Browser is not owned by this live supervisor.')
        if self.store.read(identifier+'.json')!=self._row:raise PermissionError('Browser runtime journal changed.')
        if self._row['state']!='closed' and self.store.read('active.json')!=self._fence():
            raise PermissionError('Host browser fence changed.')
        return scope

    def _prefix(self):
        # A fresh, empty private config and literal local endpoint suppress
        # inherited contexts, plugins, registry auth and remote DOCKER_HOST.
        check_path(self._config)
        info=self._config.lstat()
        if (info.st_dev,info.st_ino)!=self._config_identity or any(self._config.iterdir()):
            raise PermissionError('Browser Docker config must remain the original empty directory.')
        return ['--config',str(self._config),'--host',self._host]

    @staticmethod
    def _json(raw):
        return json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
            parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Non-finite Docker observation.')))

    def _call(self,arguments,*,check=True,stop_requested=None):
        prefix=self._prefix()
        if self.cli is None:self.cli=BoundedCLI(memory_mib=256,pids=4)
        lease=self.capacity.acquire(self._scope.context,256*1024**2,4)
        self._controls.append(lease);self._row['control_leases']=[asdict(v) for v in self._controls];self._save()
        # If construction, execution or observation raises, the lease remains:
        # a failed native constructor can already have created a child.
        value=self.cli.run([*prefix,*arguments],timeout=15,output_bytes=256*1024,stop_requested=stop_requested)
        if (not isinstance(value,CLIResult) or type(value.stdout) is not bytes or type(value.stderr) is not bytes
                or len(value.stdout)+len(value.stderr)>256*1024 or type(value.started) is not bool
                or type(value.cleanup_confirmed) is not bool or type(value.elapsed) not in (int,float)
                or not math.isfinite(value.elapsed) or value.elapsed<0):raise RuntimeError('Missing bounded Docker CLI observation.')
        if value.cleanup_confirmed:
            self.capacity.release(lease,cleanup_confirmed=True);self._controls.remove(lease)
            self._row['control_leases']=[asdict(v) for v in self._controls];self._save()
        if value.state!='completed' or value.cleanup_confirmed is not True or type(value.returncode) is not int:
            raise RuntimeError('Docker CLI outcome or native cleanup is unknown.')
        if check and value.returncode!=0:raise RuntimeError('Docker operation failed.')
        return value

    def _inspect(self,target,*,allow_absent=False):
        value=self._call(['inspect','--format',_INSPECTION,target],check=False)
        if value.returncode!=0:
            error=value.stderr.decode('utf-8','strict').strip()
            if (allow_absent and not value.stdout.strip() and re.fullmatch(
                    r'(?i)(?:Error(?: response from daemon)?:\s*)?No such (?:object|container)(?:: [^\r\n]+)?',error)):
                return None
            raise RuntimeError('Independent browser container inspection failed.')
        actual=self._json(value.stdout)
        if type(actual) is not dict:raise RuntimeError('Invalid browser container observation.')
        return actual

    def _check_stop(self):
        if self._stop_requested is None:return False
        value=self._stop_requested()
        if type(value) is not bool:raise ValueError('Trusted browser stop observer must return boolean.')
        return value

    def start(self,ctx,identifier,image_id,*,stop_requested=None):
        if type(image_id) is not str or re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None:
            raise ValueError('Immutable local browser image required.')
        if stop_requested is not None and not callable(stop_requested):raise ValueError('Trusted stop callback required.')
        with self.store.locked():
            scope=self.sessions.live_scope(ctx,identifier)
            if self.store.path('active.json').exists():raise PermissionError('A host browser is live or unresolved.')
            if self._row is not None or self.store.path(identifier+'.json').exists():raise PermissionError('Browser session cannot be replayed.')
            self._scope=scope;self._stop_requested=stop_requested
            if self._check_stop():raise InterruptedError('Browser cancelled before dispatch.')
            self._deadline=time.monotonic()+min(900,scope.expires_at-time.time())
            self._row=dict(id=identifier,state='creating',fence_token=secrets.token_hex(24),container=None,
                create_attempted=False,native_attempted=False,native_cleanup_confirmed=True,
                container_cleanup_confirmed=True,cleanup_confirmed=False,leases=[],control_leases=[])
            self._save();self.store.write('active.json',self._fence())
            try:
                from .browser_container import WORKER_LEASES
                for memory,pids in (*WORKER_LEASES,(256*1024**2,4)):
                    self._leases.append(self.capacity.acquire(ctx,memory,pids))
                    self._row['leases']=[asdict(v) for v in self._leases];self._save()
                platform=self._json(self._call(['info','--format','{"memory":{{json .MemTotal}},"os":{{json .OSType}},"security":{{json .SecurityOptions}}}'],stop_requested=stop_requested).stdout)
                if (type(platform) is not dict or platform.get('os')!='linux' or type(platform.get('memory')) is not int
                        or platform['memory']<MIN_MEMORY or type(platform.get('security')) is not list
                        or any(type(v) is not str or 'rootless' in v.casefold() or 'userns' in v.casefold() for v in platform['security'])):
                    raise RuntimeError('Browser requires rootful Linux Docker with at least4GiB memory.')
                image=self._json(self._call(['image','inspect','--format','{"id":{{json .Id}},"user":{{json .Config.User}},"env":{{json .Config.Env}}}',image_id],stop_requested=stop_requested).stdout)
                if type(image) is not dict or image.get('id')!=image_id or image.get('user')!='10001:10001':
                    raise PermissionError('Exact prepared nonroot browser image required.')
                bundle=prepare_bundle(self.store.directory/('bundle-'+secrets.token_hex(12)))
                self._row['container']=container_record(identifier,image_id,bundle,image.get('env'))
                self._save()
                self.sessions.live_scope(ctx,identifier)
                if self._check_stop():raise InterruptedError('Browser cancelled before creation.')
                cidfile=self.store.directory/(identifier+'.cid')
                arguments=create_arguments(self._row['container'],cidfile)
                self._row.update(create_attempted=True,container_cleanup_confirmed=False);self._save()
                created=self._call(arguments,stop_requested=stop_requested)
                cid=created.stdout.decode('ascii').strip()
                if re.fullmatch('[0-9a-f]{64}',cid) is None or _read_bytes(cidfile,100).decode('ascii').strip()!=cid:
                    raise RuntimeError('Browser create reply lacks independent cidfile identity.')
                record=self._row['container'];record['container_id']=cid;self._save()
                actual=self._inspect(cid);verify_configuration(actual,record)
                if actual.get('running') is not False:raise PermissionError('Fresh browser must be stopped before native attach.')
                record['configuration']=actual;self._save()
                self.sessions.live_scope(ctx,identifier)
                if self._check_stop():raise InterruptedError('Browser cancelled before native attach.')
                native_args=[self.cli.executable,*self._prefix(),'start','--attach','--interactive',cid]
                self._row.update(native_attempted=True,native_cleanup_confirmed=False);self._save()
                self._transport=self._factory(identifier,native_args,stop_requested=stop_requested,
                    lifetime=max(.001,min(900,self._deadline-time.monotonic())))
                limits=self._transport.host_limits
                if (type(limits) is not dict or type(limits.get('memory_bytes')) is not int or limits['memory_bytes']!=256*1024**2
                        or type(limits.get('pids')) is not int or limits['pids']!=4 or limits.get('kill_on_close') is not True):
                    raise PermissionError('Actual native browser transport limits changed.')
                hello=dict(scope_digest=scope.context.scope_digest,origins=list(scope.origins),methods=list(scope.methods),
                    expires_at=scope.expires_at,request_limit=scope.request_limit,byte_limit=scope.byte_limit,
                    playwright_version=PLAYWRIGHT_VERSION,chromium_revision=CHROMIUM_REVISION)
                info=self._transport.request('hello',hello,timeout=min(30,max(.001,self._deadline-time.monotonic())))
                if (type(info) is not dict or set(info)!={'playwright_version','chromium_revision','browser_version','sandbox_requested'}
                        or info['playwright_version']!=PLAYWRIGHT_VERSION or info['chromium_revision']!=CHROMIUM_REVISION
                        or type(info['browser_version']) is not str or re.fullmatch(r'\d+(?:\.\d+){3}',info['browser_version']) is None
                        or info['sandbox_requested'] is not True):raise PermissionError('Browser worker handshake differs from pinned component.')
                running=self._inspect(cid);verify_configuration(running,record)
                if running.get('running') is not True or self._transport.alive is not True:
                    raise RuntimeError('Browser worker did not remain running.')
                self.sessions.live_scope(ctx,identifier)
                if self._check_stop() or time.monotonic()>=self._deadline:raise InterruptedError('Browser start expired or cancelled.')
                record['running_configuration']=running;self._row.update(state='running',worker=info);self._save()
                self._watcher=threading.Thread(target=self._watch,daemon=True);self._watcher.start()
                return self._public()
            except Exception:
                # Cleanup always uses the original live objects, even if the
                # original authority has expired during a failed handshake.
                self._close_owned();raise

    def _public(self):
        return dict(id=self._row['id'],state=self._row['state'],cleanup_confirmed=self._row['cleanup_confirmed'])

    def bind_action_authorizer(self,authorizer):
        """Install once from the host that owns the original core dispatch."""
        if self._action_authorizer is not None or not callable(authorizer) or self._action_seen:
            raise PermissionError('Browser action authorizer is already fixed.')
        self._action_authorizer=authorizer

    def _live(self,ctx,identifier):
        scope=self._validate(ctx,identifier)
        if (self._row['state']!='running' or self._transport is None or self._transport.alive is not True
                or self._check_stop() or time.monotonic()>=self._deadline):raise PermissionError('Original browser worker is not live.')
        actual=self._inspect(self._row['container']['container_id'])
        verify_configuration(actual,self._row['container'])
        if actual.get('running') is not True:raise PermissionError('Browser container is not running.')
        return scope

    def snapshot(self,ctx,identifier,page_id):
        with self.store.locked():
            self._live(ctx,identifier);self.sessions.page(ctx,identifier,page_id)
            view=self._read_page_request(ctx,'snapshot',page_id)
            self._live(ctx,identifier)
            if view.get('page_id')!=page_id:raise PermissionError('Snapshot returned another page.')
            return self.sessions.accept_snapshot(ctx,identifier,view)

    def screenshot(self,ctx,identifier,page_id):
        with self.store.locked():
            self._live(ctx,identifier);page=self.sessions.page(ctx,identifier,page_id)
            if page['revision'] is None:raise PermissionError('A real original page snapshot is required before screenshot.')
            result=self._read_page_request(ctx,'screenshot',page_id)
            self._live(ctx,identifier);self.sessions.page(ctx,identifier,page_id,revision=page['revision'])
            if (type(result) is not dict or set(result)!={'page_id','revision','mime','content_base64','size','sha256'}
                    or result['page_id']!=page_id or result['revision']!=page['revision'] or result['mime']!='image/png'
                    or type(result['size']) is not int or not 0<result['size']<=5*1024**2
                    or type(result['content_base64']) is not str or len(result['content_base64'])>4*((5*1024**2+2)//3)):
                raise ValueError('Original bounded PNG screenshot receipt required.')
            raw=base64.b64decode(result['content_base64'],validate=True)
            if (len(raw)!=result['size'] or not raw.startswith(b'\x89PNG\r\n\x1a\n')
                    or hashlib.sha256(raw).hexdigest()!=result['sha256']):raise ValueError('Screenshot bytes differ from original receipt.')
            return copy.deepcopy(result)

    def _policy_reply(self,ctx,page_id,call_id,request,*,proposal_id=None):
        from agentguard.tools.public_https import public_url
        if (type(request) is not dict or request.get('cause_call_id')!=call_id or request.get('scope_digest')!=ctx.scope_digest
                or request.get('page_id')!=page_id or type(request.get('request_id')) is not str
                or re.fullmatch('net-[0-9a-f]{24}',request['request_id']) is None):raise PermissionError('Policy refusal requires original request binding.')
        url,_=public_url(request.get('url'))
        if request.get('method') not in ('GET','HEAD','POST'):raise ValueError('Invalid browser request method.')
        denial=dict(request_id=request['request_id'],page_id=page_id,url=url,method=request['method'],cause_call_id=call_id,proposal_id=proposal_id)
        previous=self._policy_denials.get(request['request_id'])
        if previous is not None and previous!=denial:raise PermissionError('Original blocked request identity changed.')
        if previous is None and len(self._policy_denials)>=128:raise PermissionError('Blocked request evidence bound exceeded.')
        self._policy_denials[request['request_id']]=denial
        return dict(url=request['url'],status=599,headers={'x-agentguard-policy-blocked':'1',
            'x-agentguard-policy-request-id':request['request_id']},body_base64='',body_sha256=hashlib.sha256(b'').hexdigest())

    def _read_page_request(self,ctx,operation,page_id):
        # Timers may ask for network while a read observes a page. They have no
        # action grant; deny them without mistaking policy refusal for lost IPC.
        from .browser_protocol import result_parts
        bound=[]
        def dispatched(call_id):
            if bound:raise PermissionError('Read call cannot dispatch twice.')
            bound.append(call_id)
        def network(request):
            if not bound:raise PermissionError('Original read call required.')
            reply=self._policy_reply(ctx,page_id,bound[0],request)
            for kind,payload in result_parts(reply):yield dict(request_id=request['request_id'],kind=kind,payload=payload)
        return self._transport.request(operation,dict(page_id=page_id),on_dispatch=dispatched,network_handler=network)

    def action(self,ctx,identifier,contract,values,*,attachment=None,request_material=None):
        from agentguard.core.browser_actions import validate_arguments,canonical,digest
        from agentguard.tools.browser_network import BrowserNetworkGrant,BrowserNetworkGateway
        from .browser_protocol import result_parts
        from agentguard.core.browser_forms import parts_contract,encode_fields,validate_multipart
        with self.store.locked():
            scope=self._live(ctx,identifier)
            validate_arguments(dict(url=contract.get('url'),action_contract=canonical(contract)))
            if (self._action_authorizer is None or self._action_authorizer(ctx,identifier,contract,values) is not True
                    or contract['context']!=asdict(ctx) or contract['session_id']!=identifier
                    or time.time()>=contract['expires_at'] or contract['expires_at']>scope.expires_at
                    or digest(values)!=contract['values_sha256'] or len(canonical(values).encode())!=contract['values_size']
                    or contract['proposal_id'] in self._action_seen):raise PermissionError('Browser action lacks original active authorization.')
            self.sessions.page(ctx,identifier,contract['page_id'],revision=contract['revision'])
            if attachment is not None:
                if (contract['action']!='upload' or len(contract['uploads'])!=1 or type(attachment) is not dict
                        or set(attachment)!={'artifact_id','sha256','mime_type','size','body'}
                        or any(attachment[k]!=contract['uploads'][0][k] for k in ('artifact_id','sha256','mime_type','size'))
                        or type(attachment['body']) is not bytes or len(attachment['body'])!=attachment['size']
                        or hashlib.sha256(attachment['body']).hexdigest()!=attachment['sha256']):raise PermissionError('Private attachment differs from original approval.')
            elif contract['action']=='upload':raise PermissionError('Upload requires verified original bytes.')
            if request_material is not None:
                metadata=parts_contract(request_material)
                for row in contract['requests']:
                    if row['content_type']=='multipart/form-data':
                        if metadata!=row['parts_contract'] or digest(metadata)!=row['parts_sha256']:raise PermissionError('Multipart approval material changed.')
                    elif row['method']=='POST':
                        raw=encode_fields(request_material,row['content_type'])
                        if hashlib.sha256(raw).hexdigest()!=row['body_sha256'] or len(raw)!=row['body_size']:raise PermissionError('Form body differs from original approval.')
            elif any(r['content_type']=='multipart/form-data' for r in contract['requests']):raise PermissionError('Original multipart material required.')
            if self._gateway is None:self._gateway=BrowserNetworkGateway(scope,identifier)
            grants=[];bound=[];receipts=[];attempted=set();self._action_receipts[contract['proposal_id']]=receipts
            def on_dispatch(call_id):
                # Already inside the original consumed core permit. No human UI
                # or new I/O is permitted in this trusted pre-wire callback.
                if bound:raise PermissionError('Browser call cannot dispatch twice.')
                bound.append(call_id);self._action_seen.add(contract['proposal_id'])
                for index,row in enumerate(contract['requests']):
                    grant=None if row['content_type']=='multipart/form-data' else BrowserNetworkGrant(ctx,identifier,contract['page_id'],call_id,row['url'],row['method'],
                        contract['expires_at'],digest(dict(proposal=contract['proposal_digest'],index=index)),
                        body_sha256=row['body_sha256'],body_size=row['body_size'],content_type=row['content_type'])
                    grants.append((index,row,grant))
            def network(request):
                if (not bound or type(request) is not dict or request.get('cause_call_id')!=bound[0]
                        or request.get('scope_digest')!=ctx.scope_digest or request.get('page_id')!=contract['page_id']
                        or type(request.get('request_id')) is not str or re.fullmatch('net-[0-9a-f]{24}',request['request_id']) is None):
                    raise PermissionError('Network cause or original page changed.')
                pair=next(((index,row,g) for index,row,g in grants if row['url']==request.get('url') and row['method']==request.get('method')),None)
                if pair is None:
                    reply=self._policy_reply(ctx,contract['page_id'],bound[0],request,proposal_id=contract['proposal_id'])
                    for kind,payload in result_parts(reply):yield dict(request_id=request['request_id'],kind=kind,payload=payload)
                    return
                index,row,grant=pair
                if index in attempted:raise PermissionError('Original network approval was already attempted.')
                attempted.add(index);concrete=copy.deepcopy(row);multipart=None
                if grant is None:
                    if self._action_authorizer(ctx,identifier,contract,values) is not True:raise PermissionError('Original multipart dispatch is no longer active.')
                    actual_body=base64.b64decode(request.get('body_base64',''),validate=True)
                    multipart=validate_multipart(actual_body,request.get('content_type'),request_material)
                    if multipart['parts_sha256']!=row['parts_sha256']:raise PermissionError('Multipart source contract changed.')
                    concrete=dict(url=row['url'],method=row['method'],**{k:multipart[k] for k in ('body_sha256','body_size','content_type')})
                    grant=BrowserNetworkGrant(ctx,identifier,contract['page_id'],bound[0],row['url'],row['method'],contract['expires_at'],
                        digest(dict(proposal=contract['proposal_digest'],index=index)),body_sha256=concrete['body_sha256'],
                        body_size=concrete['body_size'],content_type=concrete['content_type'])
                reply=self._gateway.fetch(ctx,request,grant)
                raw=base64.b64decode(reply['body_base64'],validate=True)
                receipt=dict(proposal_id=contract['proposal_id'],request=concrete,call_id=bound[0],
                    request_id=request['request_id'],response_sha256=reply['body_sha256'],response_size=len(raw),
                    status=reply['status'],observed_at=int(time.time()),complete=True)
                if multipart is not None:receipt.update(approved_request=copy.deepcopy(row),parts_sha256=multipart['parts_sha256'])
                receipts.append(receipt)
                self._response_bytes[(contract['proposal_id'],request['request_id'])]=dict(receipt=copy.deepcopy(receipt),
                    body=raw,headers=copy.deepcopy(reply['headers']))
                for kind,payload in result_parts(reply):yield dict(request_id=request['request_id'],kind=kind,payload=payload)
            try:
                if contract['action']=='open':
                    view=self._transport.request('open',dict(page_id=contract['page_id'],url=contract['url']),
                        on_dispatch=on_dispatch,network_handler=network)
                    self.sessions.accept_snapshot(ctx,identifier,view)
                    return dict(page_id=contract['page_id'],before_revision=None,node_id=None,action='open',
                        approval_digest=contract['proposal_digest'],action_status='observed',observed_at=int(time.time()),
                        network_complete=view['network_complete'],blocked_resources=view['blocked_resources'])
                return self._transport.request('action',dict(page_id=contract['page_id'],revision=contract['revision'],
                    node_id=contract['node_id'],action=contract['action'],values=copy.deepcopy(values),approval_digest=contract['proposal_digest']),
                    on_dispatch=on_dispatch,network_handler=network,**(dict(attachment=attachment) if attachment is not None else {}))
            except Exception:
                if bound:self._row['state']='unknown';self._save()
                raise

    def network_receipts(self,ctx,identifier,proposal_id):
        with self.store.locked():
            self._live(ctx,identifier)
            if proposal_id not in self._action_receipts:raise PermissionError('No original browser proposal receipt.')
            return copy.deepcopy(self._action_receipts[proposal_id])

    def response_receipt(self,ctx,identifier,proposal_id,request_id):
        """Original retained bytes for trusted download admission, never a path."""
        with self.store.locked():
            self._validate(ctx,identifier,cleanup=True)
            row=self._response_bytes.get((proposal_id,request_id))
            if row is None:raise PermissionError('No retained original response.')
            if hashlib.sha256(row['body']).hexdigest()!=row['receipt']['response_sha256']:raise PermissionError('Retained response changed.')
            return copy.deepcopy(row)

    def resolve_blocked_request(self,ctx,identifier,request_id):
        with self.store.locked():
            self._validate(ctx,identifier)
            row=self._policy_denials.get(request_id)
            if row is None:raise PermissionError('No original blocked browser request.')
            self.sessions.page(ctx,identifier,row['page_id'])
            return copy.deepcopy(row)

    def status(self,ctx,identifier):
        with self.store.locked():
            self._validate(ctx,identifier,cleanup=True)
            return self._public()

    def _cleanup_container(self):
        if not self._row['create_attempted']:return True
        record=self._row['container'];target=record['container_id'] or record['ownership']['name']
        actual=self._inspect(target,allow_absent=True)
        if actual is not None:
            if not owns_container(actual,record):raise PermissionError('Foreign browser container; cleanup refused.')
            record['container_id']=actual['id'];self._save()
            self._call(['rm','--force','--volumes',actual['id']])
        # Prove absence by both stable ID and exact original name. Empty output
        # from an errored CLI or a narrowed label filter cannot count as proof.
        filters=['name=^/'+record['ownership']['name']+'$']
        if record['container_id'] is not None:filters.append('id='+record['container_id'])
        for match in filters:
            value=self._call(['ps','--all','--no-trunc','--filter',match,'--format','{{.ID}}'])
            if value.stdout.strip():raise RuntimeError('Owned browser container absence is unconfirmed.')
        return True

    def _close_owned(self):
        # Caller holds the runtime lock and has validated live authority/fence.
        self._row['state']='stopping';self._save()
        if self._gateway is not None:self._gateway.close()
        native=not self._row['native_attempted']
        if self._transport is not None:
            try:
                self._transport.close();native=self._transport.native_cleanup_confirmed is True
            except Exception:native=False
        container=False
        try:container=self._cleanup_container()
        except Exception as error:self._row['cleanup_error']=type(error).__name__
        self._row.update(native_cleanup_confirmed=native,container_cleanup_confirmed=container)
        confirmed=native and container and not self._controls
        if confirmed:
            try:
                if self.store.read('active.json')!=self._fence():raise PermissionError('Host browser fence changed during cleanup.')
                for lease in list(self._leases):
                    self.capacity.release(lease,cleanup_confirmed=True);self._leases.remove(lease)
                self._row['leases']=[]
                self._row.update(state='closed',cleanup_confirmed=True);self._save()
                check_path(self.store.path('active.json')).unlink()
            except Exception as error:
                confirmed=False;self._row['cleanup_error']=type(error).__name__
        if not confirmed:
            self._row.update(state='unknown',cleanup_confirmed=False,leases=[asdict(v) for v in self._leases]);self._save()
        self._finished.set()
        return self._public()

    def close(self,ctx,identifier):
        with self.store.locked():
            self._validate(ctx,identifier,cleanup=True)
            if self._row['state']=='closed':return self._public()
            return self._close_owned()

    def _watch(self):
        while not self._finished.wait(.05):
            try:
                stop=self._check_stop() or time.monotonic()>=self._deadline or time.time()>=self._scope.expires_at or self._transport.alive is not True
            except Exception:stop=True
            if stop:
                try:self.close(self._scope.context,self._row['id'])
                except Exception:self._finished.set()
                return
