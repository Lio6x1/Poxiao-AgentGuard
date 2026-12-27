"""Authenticated relay state and WSS transport. No local filesystem grants."""
from __future__ import annotations

import asyncio
import copy
import hmac
import secrets
import ssl
import threading
import time

from .protocol import (ACTIONS, EFFECTS, TERMINAL, MAX_MESSAGE, WIRE_LOG, PrivateJSON,
                       decode, encode, digest, identifier, loopback, token_hash)


class RelayState:
    """Synchronous HTTP-host bridge; pass server-authenticated account credentials.

    Host admin alone calls provision_account. Client supplied owner/user_id never
    enters this API. This single-process store intentionally rejects unbounded
    histories instead of deleting deduplication records.
    """
    def __init__(self, state_path=None, *, clock=time.time):
        self.clock, self.lock = clock, threading.RLock()
        self.store = PrivateJSON(state_path,secret=True) if state_path is not None else None
        empty = dict(schema=1, accounts={}, pairs={}, devices={}, sessions={}, jobs={})
        self.data = self.store.read(empty) if self.store else empty
        if self.data.get('schema') != 1 or set(self.data) != set(empty):
            raise ValueError('invalid relay state')
        for row in self.data['devices'].values():
            row['online'] = False
            # Pending rotations keep both hashes until connector confirms its
            # durable token receipt. Reconnect resumes confirmation safely.
        for job in self.data['jobs'].values():
            if job['state'] == 'running':
                job['state'] = 'unknown' if job['action'] in EFFECTS else 'queued'
        self._save()

    def _save(self):
        if self.store:
            self.store.write(self.data)

    def provision_account(self, owner):
        identifier(owner)
        with self.lock:
            if len(self.data['accounts']) >= 1000 or owner in self.data['accounts']:
                raise ValueError('account already exists or account capacity reached')
            token = secrets.token_urlsafe(32)
            self.data['accounts'][owner] = token_hash(token)
            self._save()
            return token

    def owner(self, account_token):
        hashed = token_hash(account_token)
        with self.lock:
            for owner, known in self.data['accounts'].items():
                if hmac.compare_digest(hashed, known):
                    return owner
        raise PermissionError('remote authentication refused')

    def issue_pair(self, account_token, label='Local computer', ttl=120):
        owner = self.owner(account_token)
        if type(label) is not str or not 1 <= len(label) <= 80 or type(ttl) not in (int, float) or not 0 < ttl <= 120:
            raise ValueError('invalid pairing label/expiry')
        with self.lock:
            self.data['pairs'] = {k: v for k, v in self.data['pairs'].items() if v['expires_at'] > self.clock()}
            if len(self.data['pairs']) >= 1000:
                raise ValueError('pair capacity reached')
            code = secrets.token_urlsafe(18)
            result = dict(owner=owner, label=label, expires_at=self.clock()+ttl)
            self.data['pairs'][token_hash(code)] = result
            self._save()
            return dict(code=code, expires_at=result['expires_at'])

    def pair(self, code, projects, capabilities=None,*,product=None):
        from .catalog import product_catalog
        self._projects(projects)
        capabilities=self._capabilities(capabilities)
        product=product_catalog(product,projects)
        if ('tool' in capabilities)!=(product is not None):raise ValueError('Product tools require a local identity catalog.')
        with self.lock:
            pairing = self.data['pairs'].pop(token_hash(code), None)
            self._save()  # Consumption is durable even when the rest fails.
            if pairing is None or pairing['expires_at'] <= self.clock():
                raise PermissionError('pair code expired or consumed')
            if len(self.data['devices']) >= 1000:
                raise ValueError('device capacity reached')
            device_id, token = 'device-'+secrets.token_hex(12), secrets.token_urlsafe(32)
            row = dict(id=device_id, owner=pairing['owner'], label=pairing['label'], projects=projects,
                       online=False, revoked=False, capabilities=capabilities, token_hash=token_hash(token), pending_hash=None,
                       token_expires_at=self.clock()+30*86400)
            if product is not None:row['product']=product
            self.data['devices'][device_id] = row
            self._save()
            return self._device_public(row), token

    @staticmethod
    def _projects(projects):
        if type(projects) is not list or not 1 <= len(projects) <= 50 or len(set(projects)) != len(projects):
            raise ValueError('invalid project grants')
        for project in projects:
            identifier(project)

    @staticmethod
    def _capabilities(capabilities):
        if capabilities is None: return ['list','read','propose']
        if (type(capabilities) is not list or not capabilities or len(capabilities)>len(ACTIONS)
                or any(type(item) is not str or item not in ACTIONS for item in capabilities)
                or len(set(capabilities))!=len(capabilities)):
            raise ValueError('invalid connector capabilities')
        return sorted(capabilities)

    @staticmethod
    def _device_public(row):
        return copy.deepcopy({key: row[key] for key in ('id','owner','label','projects','online','revoked','capabilities','product') if key in row})

    def _device(self, device_id, owner=None):
        row = self.data['devices'].get(device_id)
        if row is None or owner is not None and row['owner'] != owner or row['revoked'] or row['token_expires_at'] <= self.clock():
            raise PermissionError('device expired or revoked')
        return row

    def authenticate_device(self, device_id, token):
        hashed = token_hash(token)
        with self.lock:
            row = self._device(device_id)
            if not any(hmac.compare_digest(hashed, known) for known in (row['token_hash'], row['pending_hash']) if known):
                raise PermissionError('device authentication refused')
            return self._device_public(row)

    def rotate_device(self, device_id, token, projects, capabilities=None,*,product=None):
        from .catalog import product_catalog
        self._projects(projects)
        capabilities=self._capabilities(capabilities)
        product=product_catalog(product,projects)
        if ('tool' in capabilities)!=(product is not None):raise ValueError('Product tools require a local identity catalog.')
        with self.lock:
            self.authenticate_device(device_id, token)
            row = self._device(device_id)
            if row['online']:
                raise PermissionError('device already connected')
            # Current token can recover an unacknowledged rotation; old token
            # loses all validity once the new token is durably acknowledged.
            new_token = secrets.token_urlsafe(32)
            row['pending_hash'] = token_hash(new_token)
            row['online'] = True  # Reserve this device during rotation handshake.
            row['projects'] = list(projects)
            row['capabilities'] = capabilities
            if product is not None:row['product']=product
            else:row.pop('product',None)
            self._save()
            return new_token

    def confirm_rotation(self, device_id, token):
        with self.lock:
            row = self._device(device_id)
            if not row['pending_hash'] or not hmac.compare_digest(token_hash(token), row['pending_hash']):
                raise PermissionError('rotation confirmation refused')
            row['token_hash'], row['pending_hash'] = row['pending_hash'], None
            row['token_expires_at'] = self.clock()+30*86400
            self._save()

    def connected(self, device_id, online):
        with self.lock:
            row = self.data['devices'][device_id]
            row['online'] = bool(online)
            if not online:
                for job in self.data['jobs'].values():
                    if job['device_id'] == device_id and job['state'] == 'running':
                        job['state'] = 'unknown' if job['action'] in EFFECTS else 'queued'
            self._save()

    def list_devices(self, account_token):
        owner = self.owner(account_token)
        with self.lock:
            return [self._device_public(row) for row in self.data['devices'].values() if row['owner'] == owner]

    def bind_session(self, account_token, session_id, device_id, project_id):
        owner = self.owner(account_token)
        identifier(session_id); identifier(project_id)
        with self.lock:
            device = self._device(device_id, owner)
            if project_id not in device['projects']:
                raise PermissionError('device has no such project grant')
            key = owner+'/'+session_id
            binding = dict(owner=owner, session_id=session_id, device_id=device_id, project_id=project_id)
            if key in self.data['sessions'] and self.data['sessions'][key] != binding:
                raise PermissionError('session is already bound to another device/project')
            if key not in self.data['sessions'] and len(self.data['sessions']) >= 1000:
                raise ValueError('session capacity reached')
            self.data['sessions'][key] = binding
            self._save()
            return copy.deepcopy(binding)

    def submit(self, account_token, session_id, task_id, action, args, job_id=None, ttl=120,*,defer_dispatch=False):
        owner = self.owner(account_token)
        identifier(session_id); identifier(task_id)
        job_id = identifier(job_id) if job_id is not None else 'job-'+secrets.token_hex(12)
        if (action not in ACTIONS or type(args) is not dict or type(ttl) not in (int,float) or not 0 < ttl <= 900
                or type(defer_dispatch) is not bool or defer_dispatch and action!='tool'):
            raise ValueError('invalid job action/arguments/deadline')
        encode(args)
        with self.lock:
            binding = self.data['sessions'].get(owner+'/'+session_id)
            if binding is None:
                raise PermissionError('session has no device grant')
            device = self._device(binding['device_id'], owner)
            if action not in device['capabilities']:
                raise PermissionError('local connector has no adapter for this action')
            if binding['project_id'] not in device['projects']:
                raise PermissionError('project grant no longer exists')
            request = dict(binding, task_id=task_id, action=action, args=copy.deepcopy(args))
            fingerprint = digest(request)
            old = self.data['jobs'].get(job_id)
            if old:
                if old['owner'] != owner:
                    raise PermissionError('job is unavailable')
                if old['fingerprint'] != fingerprint:
                    raise ValueError('job identifier already binds a different request')
                return self._public_job(old)
            if not device['online']:
                raise ConnectionError('device is offline')
            if len(self.data['jobs']) >= 1000:
                raise ValueError('job capacity reached; retain replay receipts')
            job = dict(request,id=job_id,fingerprint=fingerprint,state='queued',expires_at=self.clock()+ttl,result=None)
            if defer_dispatch:job['defer_dispatch']=True
            self.data['jobs'][job_id] = job
            self._save()
            return self._public_job(job)

    def activate_product_job(self,account_token,job_id):
        owner=self.owner(account_token)
        with self.lock:
            job=self.data['jobs'].get(job_id)
            if not job or job['owner']!=owner or job['action']!='tool':raise PermissionError('No original prepared device job.')
            self._expire(job)
            if job['state']!='queued' or not job.get('defer_dispatch'):
                raise PermissionError('Prepared job already dispatched, stopped or expired.')
            self._device(job['device_id'],owner)
            job['defer_dispatch']=False;self._save()
            return self._public_job(job)

    def bind_product_session(self,account_token,session_id,device_id,project_id):
        owner=self.owner(account_token);identifier(session_id);identifier(project_id)
        with self.lock:
            device=self._device(device_id,owner)
            if ('tool' not in device['capabilities'] or not device.get('product')
                    or project_id not in {p['id'] for p in device['product']['projects']}):
                raise PermissionError('Upgrade the local connector and confirm this product project first.')
            key=owner+'/'+session_id;old=self.data['sessions'].get(key)
            expected=dict(owner=owner,session_id=session_id,device_id=device_id,project_id=project_id)
            if old and old!=expected:
                if any(j['owner']==owner and j['session_id']==session_id and j['state'] in {'queued','running'}
                        for j in self.data['jobs'].values()):
                    raise PermissionError('Stop the existing device job before changing targets.')
                self.data['sessions'][key]=expected;self._save()
                return copy.deepcopy(expected)
            return self.bind_session(account_token,session_id,device_id,project_id)

    @staticmethod
    def _public_job(job):
        return copy.deepcopy({key:value for key,value in job.items() if key not in {'fingerprint','defer_dispatch'}})

    def _expire(self, job):
        if job['state'] not in TERMINAL and job['expires_at'] <= self.clock():
            job['state'] = 'unknown' if job['state']=='running' and job['action'] in EFFECTS else 'expired'
            self._save()

    def status(self, account_token, job_id):
        owner = self.owner(account_token)
        with self.lock:
            job = self.data['jobs'].get(job_id)
            if job is None or job['owner'] != owner:
                raise PermissionError('job is unavailable')
            self._expire(job)
            return self._public_job(job)

    def cancel(self, account_token, job_id):
        with self.lock:
            self.status(account_token,job_id)
            job=self.data['jobs'][job_id]
            if job['state'] not in TERMINAL:
                job['state']='unknown' if job['state']=='running' and job['action'] in EFFECTS else 'cancelled'
                self._save()
            return self._public_job(job)

    def revoke(self, account_token, device_id):
        owner = self.owner(account_token)
        with self.lock:
            row = self._device(device_id,owner)
            row['revoked'],row['online']=True,False
            row['token_hash'],row['pending_hash']='revoked',None
            for job in self.data['jobs'].values():
                if job['device_id']==device_id and job['state'] not in TERMINAL:
                    job['state']='unknown' if job['state']=='running' and job['action'] in EFFECTS else 'revoked'
            self._save()
            return self._device_public(row)

    def next_job(self, device_id):
        with self.lock:
            self._device(device_id)
            jobs=[job for job in self.data['jobs'].values() if job['device_id']==device_id]
            for job in jobs: self._expire(job)
            if any(job['state']=='running' for job in jobs):
                return None
            for job in jobs:
                if job['state']=='queued' and not job.get('defer_dispatch'):
                    job['state']='running'
                    self._save()  # Persist dispatch before network send.
                    return self._public_job(job)
            return None

    def record_result(self, device_id, job_id, state, result):
        if state not in ('completed','failed','unknown','cancelled'):
            raise ValueError('invalid result state')
        encode(result)
        with self.lock:
            device=self._device(device_id)
            job=self.data['jobs'].get(job_id)
            if job is None or job['device_id']!=device_id or job['owner']!=device['owner']:
                raise PermissionError('result does not bind this device')
            self._expire(job)
            if job['state']=='running':
                job['state'],job['result']=state,copy.deepcopy(result)
                self._save()


class RelayServer:
    def __init__(self,state,*,budget_handler=None,task_owner=None,job_handlers=None,job_cancel=None):
        if budget_handler is not None and not callable(budget_handler):raise ValueError('Trusted accounting handler required.')
        if task_owner is not None:identifier(task_owner)
        from .job_rpc import CHANNELS
        if (job_handlers is not None and (type(job_handlers) is not dict or set(job_handlers)-CHANNELS
                or any(not callable(h) for h in job_handlers.values()))):
            raise ValueError('Trusted original-job handlers required.')
        if job_cancel is not None and not callable(job_cancel):raise ValueError('Trusted original-job cancellation required.')
        self.state,self.server,self.uri=state,None,None
        self.budget_handler=budget_handler
        self.task_owner=task_owner
        self.job_handlers=dict(job_handlers or {});self.job_cancel=job_cancel

    async def start(self,host='127.0.0.1',port=0,*,ssl_context=None,allow_insecure_loopback=False):
        from websockets.asyncio.server import serve
        if ssl_context is None and not (allow_insecure_loopback and loopback(host)):
            raise ValueError('TLS certificate required outside explicit loopback development')
        if ssl_context is not None and not isinstance(ssl_context,ssl.SSLContext):
            raise ValueError('invalid TLS context')
        self.server=await serve(self._handle,host,port,ssl=ssl_context,max_size=MAX_MESSAGE,
            max_queue=4,compression=None,logger=WIRE_LOG,origins=[None],open_timeout=5,close_timeout=1,ping_interval=20,ping_timeout=20)
        actual=self.server.sockets[0].getsockname()[1]
        display='['+host+']' if ':' in host else host
        self.uri=('wss' if ssl_context else 'ws')+'://'+display+':'+str(actual)
        return self

    async def close(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def _handle(self,ws):
        from websockets.exceptions import ConnectionClosed
        device_id=None
        owns_connection=False
        active=None;controls=set();control_jobs=set();waiting_controls={};send_lock=asyncio.Lock()
        async def send(message):
            async with send_lock:await ws.send(encode(message))
        def stop_job(job_id):
            if self.job_cancel is not None and job_id is not None:self.job_cancel(device_id,job_id)
        async def control(message,original_job):
            from .job_rpc import job_response
            try:
                reply=await job_response(self.job_handlers,device_id,message,active_job=original_job)
                waiting_controls.pop(message['request_id'],None)
                await send(reply)
            except ConnectionClosed:pass
            finally:waiting_controls.pop(message['request_id'],None)
        try:
            # Reject path/query before ever receiving credentials.
            if ws.request.path != '/':
                raise PermissionError('invalid remote endpoint')
            hello=decode(await asyncio.wait_for(ws.recv(),5))
            if hello['type']=='account':
                if set(hello)!={'type','token'}: raise ValueError('invalid account hello')
                self.state.owner(hello['token'])
                await ws.send(encode(dict(type='ready')))
                await self._account(ws,hello['token'])
                return
            base_fields=set(hello)-{'product'}
            if hello['type']!='device' or base_fields not in (
                    {'type','pair_code','projects','capabilities'}, {'type','device_id','token','projects','capabilities'}):
                raise ValueError('invalid device hello')
            if 'pair_code' in hello:
                device,token=self.state.pair(hello['pair_code'],hello['projects'],hello['capabilities'],product=hello.get('product'))
                device_id=device['id']
                token=self.state.rotate_device(device_id,token,hello['projects'],hello['capabilities'],product=hello.get('product'))
            else:
                device_id=identifier(hello['device_id'])
                device=self.state.authenticate_device(device_id,hello['token'])
                token=self.state.rotate_device(device_id,hello['token'],hello['projects'],hello['capabilities'],product=hello.get('product'))
            owns_connection=True
            welcome=dict(type='welcome',device_id=device_id,owner=device['owner'],token=token)
            if hello.get('product') is not None:welcome['task_owner']=self.task_owner or device['owner']
            await send(welcome)
            ack=decode(await asyncio.wait_for(ws.recv(),5))
            if set(ack)!={'type','token'} or ack['type']!='ack': raise ValueError('invalid rotation ack')
            self.state.confirm_rotation(device_id,ack['token'])
            self.state.connected(device_id,True)
            await send(dict(type='ready'))
            cancel_sent=None
            while True:
                cancelled=None
                with self.state.lock:
                    self.state._device(device_id)
                    if active:
                        job=self.state.data['jobs'][active]
                        self.state._expire(job)
                        if job['state']!='running' and cancel_sent!=active:
                            cancelled=active;cancel_sent=active
                    job=self.state.next_job(device_id) if active is None else None
                if cancelled:
                    stop_job(cancelled)
                    await send(dict(type='cancel',job_id=cancelled))
                if job:
                    active=job['id']
                    cancel_sent=None
                    await send(dict(type='job',job=job))
                try:
                    message=decode(await asyncio.wait_for(ws.recv(),.05))
                except asyncio.TimeoutError:
                    continue
                if message['type']=='budget_request':
                    from .budget_rpc import budget_response
                    reply=await budget_response(self.budget_handler,device_id,message,active_job=active)
                    await send(reply)
                elif message['type']=='job_request':
                    from .job_rpc import _message
                    _message(message)
                    controls={task for task in controls if not task.done()}
                    if waiting_controls or len(controls)>=4 or message['job_id']!=active:
                        raise PermissionError('Original job control is unavailable or already waiting.')
                    control_jobs.add(active)
                    waiting_controls[message['request_id']]=active
                    task=asyncio.create_task(control(copy.deepcopy(message),active));controls.add(task)
                elif message['type']=='result' and set(message)=={'type','job_id','state','result'}:
                    if message['job_id']!=active:
                        # A late completed read may arrive after cancellation.
                        if message['job_id'] not in self.state.data['jobs']: raise PermissionError('unknown result')
                    if waiting_controls:
                        if message['job_id']!=active or message['state'] not in {'unknown','cancelled','failed'}:
                            raise PermissionError('Completed results cannot overtake pending control.')
                        stop_job(active)
                        for request_id,original in tuple(waiting_controls.items()):
                            if original==active:waiting_controls.pop(request_id)
                    self.state.record_result(device_id,message['job_id'],message['state'],message['result'])
                    if message['job_id']==active: active=None
                elif message=={'type':'ping'}:
                    await send(dict(type='pong'))
                else: raise ValueError('invalid device message')
        except (PermissionError,ValueError,KeyError,TypeError,asyncio.TimeoutError):
            try:
                await send(dict(type='error',error='remote request refused'))
                await ws.close(code=1008,reason='remote request refused')
            except ConnectionClosed:
                pass
        except ConnectionClosed:
            pass
        finally:
            if owns_connection:
                for job_id in control_jobs|({active} if active is not None else set()):stop_job(job_id)
                for task in controls:task.cancel()
                if controls:await asyncio.gather(*controls,return_exceptions=True)
                self.state.connected(device_id,False)

    async def _account(self,ws,token):
        methods={'pair':self.state.issue_pair,'devices':self.state.list_devices,
                 'bind':self.state.bind_session,'submit':self.state.submit,
                 'status':self.state.status,'cancel':self.state.cancel,'revoke':self.state.revoke}
        async for raw in ws:
            message=decode(raw)
            if set(message)!={'type','operation','args'} or message['type']!='request' or type(message['args']) is not dict:
                raise ValueError('invalid account request')
            method=methods.get(message['operation'])
            if method is None: raise PermissionError('unsupported account operation')
            try:
                result=method(token,**message['args'])
                await ws.send(encode(dict(type='response',result=result)))
            except (ValueError,PermissionError,ConnectionError,TypeError):
                await ws.send(encode(dict(type='error',error='remote request refused')))
