"""Pure browser worker RPC. Host supervisor owns isolation and permissions.

Driver replies are observations, not grants or business-success claims. A
broken stream ends this worker; it never replays a navigation or action.
"""
from __future__ import annotations
import argparse
import base64
import copy
import hashlib
import math
import os
import re
import secrets
import sys
import threading
import time
from urllib.parse import urlsplit
from .browser_protocol import MAX_FRAME_BYTES,ResultAssembler,decode_attachment,decode_frame,encode_frame,result_parts,validate_request


def _origin(url):
    from agentguard.tools.web import _host
    return 'https://'+_host(urlsplit(url).hostname or '')


class BrowserWorker:
    def __init__(self,session_id,input_stream,output_stream,*,driver_factory=None,lifetime=900):
        if type(session_id) is not str or re.fullmatch('browser-[0-9a-f]{24}',session_id) is None:raise ValueError('Original browser session required.')
        if type(lifetime) not in (int,float) or not math.isfinite(lifetime) or not 0<lifetime<=900:raise ValueError('Browser worker lifetime may only lower the900-second ceiling.')
        self.session_id=session_id;self.input=input_stream;self.output=output_stream
        self.factory=driver_factory or self._default_driver;self.driver=None;self._driver_closed=False
        self._rx=0;self._tx=0;self._call=None;self._closed=False;self._scope=None;self._pages=set();self._network_count=0;self._network_bytes=0;self._seen_calls=set()
        self._started=time.monotonic();self._deadline=self._started+lifetime;self._watchdogs=[];self._finished=threading.Event()

    @staticmethod
    def _default_driver(scope,network):
        from .browser_driver import PlaywrightDriver
        return PlaywrightDriver(scope,network)

    def _check(self):
        if time.monotonic()>=self._deadline or self._scope is not None and time.time()>=self._scope['expires_at']:raise PermissionError('Browser scope expired.')

    def _arm_watchdog(self,remaining):
        # Only the dedicated worker process owns these timers. A hard stop
        # cannot establish container cleanup or release a host resource lease.
        def expire():
            if not self._finished.is_set():os._exit(124)
        timer=threading.Timer(max(0,remaining),expire);timer.daemon=True
        self._watchdogs.append(timer);timer.start()

    def _read(self,kinds,*,call_id=None):
        self._check();raw=self.input.readline(MAX_FRAME_BYTES+1)
        if not raw:raise EOFError('Browser peer disconnected.')
        value=decode_frame(raw,session_id=self.session_id,expected_sequence=self._rx+1,call_id=call_id,kinds=kinds)
        self._rx+=1;return value

    def _emit(self,kind,payload):
        self._check();sequence=self._tx+1
        raw=encode_frame(dict(version=1,session_id=self.session_id,sequence=sequence,call_id=self._call,kind=kind,payload=payload))
        if self.output.write(raw)!=len(raw):raise OSError('Browser reply was not fully written.')
        self.output.flush();self._tx=sequence

    def _result(self,value):
        for kind,payload in result_parts(value):self._emit(kind,payload)

    def _network(self,request):
        from agentguard.tools.public_https import POST_BODY_MAX,validate_request_body
        self._check()
        if self._scope is None or self._network_count>=self._scope['request_limit'] or type(request) is not dict:raise PermissionError('Browser network request is outside scope.')
        if request.get('page_id') not in self._pages or request.get('method') not in self._scope['methods'] or _origin(request.get('url','')) not in self._scope['origins']:raise PermissionError('Browser network origin or method is not allowed.')
        encoded=request.get('body_base64');content_type=request.get('content_type','')
        if type(encoded) is not str or len(encoded)>4*((POST_BODY_MAX+2)//3):raise ValueError('Bounded original network body required.')
        body=base64.b64decode(encoded,validate=True);validate_request_body(request['method'],body,content_type)
        if request['method']=='POST' and (type(request.get('request_version')) is not int or request['request_version']!=2):raise ValueError('Versioned exact POST request required.')
        self._network_bytes+=len(body)
        if self._network_bytes>self._scope['byte_limit']:raise PermissionError('Browser network byte budget exceeded.')
        self._network_count+=1;identifier='net-'+secrets.token_hex(12)
        payload=dict(request,request_id=identifier,scope_digest=self._scope['scope_digest'],cause_call_id=self._call)
        names={'result':'network_request','result_start':'network_request_start','result_chunk':'network_request_chunk','result_end':'network_request_end'}
        for kind,part in result_parts(payload):self._emit(names[kind],part)
        assembler=None;value=None
        while value is None:
            frame=self._read(frozenset({'network_reply'}),call_id=self._call);part=frame['payload']
            if type(part) is not dict or set(part)!={'request_id','kind','payload'} or part['request_id']!=identifier:raise ValueError('Network reply is for another request.')
            if assembler is None:
                if part['kind']=='result':value=part['payload']
                elif part['kind']=='result_start':assembler=ResultAssembler(part['payload'])
                else:raise ValueError('Network response start is missing.')
            else:value=assembler.consume(part['kind'],part['payload'])
        if (type(value) is not dict or set(value)!={'url','status','headers','body_base64','body_sha256'}
                or value['url']!=request['url'] or type(value['status']) is not int or not 200<=value['status']<=599
                or type(value['headers']) is not dict or len(value['headers'])>64
                or any(type(k) is not str or type(v) is not str or len(k)>100 or len(v)>4096 or any(c in k+v for c in '\r\n\x00') for k,v in value['headers'].items())
                or type(value['body_base64']) is not str or len(value['body_base64'])>4*((5*1024**2+2)//3)
                or type(value['body_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',value['body_sha256']) is None):raise ValueError('Network response does not match its original request.')
        body=base64.b64decode(value['body_base64'],validate=True)
        if len(body)>5*1024**2 or hashlib.sha256(body).hexdigest()!=value['body_sha256']:raise ValueError('Network response bytes changed.')
        self._network_bytes+=len(body)
        if self._network_bytes>self._scope['byte_limit']:raise PermissionError('Browser network byte budget exceeded.')
        return dict(url=value['url'],status=value['status'],headers=value['headers'],body=body)

    def _attachment(self,artifact_id):
        frame=self._read(frozenset({'attachment','attachment_start'}),call_id=self._call)
        value=frame['payload']
        if frame['kind']=='attachment_start':
            assembler=ResultAssembler(value);value=None
            while value is None:
                part=self._read(frozenset({'attachment_chunk','attachment_end'}),call_id=self._call)
                value=assembler.consume(part['kind'].replace('attachment_','result_'),part['payload'])
        return decode_attachment(value,artifact_id=artifact_id)

    def _dispatch(self,operation,args):
        if operation=='hello':
            if self.driver is not None or not time.time()<args['expires_at']<=time.time()+900:raise PermissionError('A fresh, bounded browser scope is required.')
            self._scope=copy.deepcopy(args);self._arm_watchdog(self._scope['expires_at']-time.time())
            self.driver=self.factory(copy.deepcopy(args),self._network)
            return dict(self.driver.info)
        if self.driver is None:raise PermissionError('Browser handshake is required.')
        if operation=='close':
            self.driver.close();self._driver_closed=True;self._closed=True;return dict(closed=True)
        page=args['page_id']
        if operation=='open':
            if _origin(args['url']) not in self._scope['origins'] or page not in self._pages and len(self._pages)>=3:raise PermissionError('Page origin or count is outside scope.')
            self._pages.add(page)
            return self.driver.open(page,args['url'])
        if page not in self._pages:raise PermissionError('Page does not belong to this worker.')
        if operation=='snapshot':return self.driver.snapshot(page)
        if operation=='screenshot':return self.driver.screenshot(page)
        if operation=='action':
            if args['action']=='upload':return self.driver.action(**args,attachment=self._attachment(args['values']['artifact_id']))
            return self.driver.action(**args)
        raise ValueError('Unsupported browser operation.')

    def serve(self):
        self._arm_watchdog(self._deadline-time.monotonic())
        try:
            while not self._closed:
                frame=self._read(frozenset({'request'}));self._call=frame['call_id']
                if self._call in self._seen_calls:raise PermissionError('Browser operation must not be replayed.')
                self._seen_calls.add(self._call)
                request=validate_request(frame['payload']);value=self._dispatch(request['operation'],request['arguments'])
                self._result(value)
            return 0
        except Exception as error:
            if self._call is not None:
                code='dependency_missing' if isinstance(error,ModuleNotFoundError) else 'scope_refused' if isinstance(error,PermissionError) else 'worker_failure'
                try:self._emit('failure',dict(error_code=code))
                except Exception:pass
            return 1
        finally:
            if self.driver is not None and not self._driver_closed:
                try:self.driver.close();self._driver_closed=True
                except Exception:pass
            self._finished.set()
            for timer in self._watchdogs:timer.cancel()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--session-id',required=True)
    args=parser.parse_args(argv)
    return BrowserWorker(args.session_id,sys.stdin.buffer,sys.stdout.buffer).serve()


if __name__=='__main__':raise SystemExit(main())
