"""Bounded persistent native IPC for a host-selected browser worker.

This owns the native CLI process tree only. Killing a Docker CLI does not
prove its container stopped: the supervisor must observe that separately and
retain container/resource fences when it cannot. No retry or restart lives here.
"""
from __future__ import annotations
import copy
import math
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import threading
import time
from agentguard.core.model_process import minimal_child_environment
from agentguard.core.process_tree import ProcessTree
from .browser_protocol import MAX_FRAME_BYTES,ResultAssembler,attachment_parts,decode_frame,encode_frame,validate_attachment,validate_request


class BrowserTransportError(RuntimeError):
    state='unknown'

    def __init__(self,message,*,state='unknown'):
        super().__init__(message);self.state=state


class BrowserTransport:
    _callback_slots=threading.BoundedSemaphore(4)

    def __init__(self,session_id,arguments,*,stop_requested=None,lifetime=900,wire_limit=128*1024**2):
        if (type(session_id) is not str or re.fullmatch('browser-[0-9a-f]{24}',session_id) is None
                or type(arguments) not in (tuple,list) or not arguments or len(arguments)>256
                or any(type(a) is not str or '\x00' in a for a in arguments) or sum(len(a.encode()) for a in arguments)>16384
                or type(lifetime) not in (int,float) or not math.isfinite(lifetime) or not 0<lifetime<=900
                or stop_requested is not None and not callable(stop_requested)
                or type(wire_limit) is not int or not 1<=wire_limit<=128*1024**2):raise ValueError('Bounded host-selected browser transport required.')
        if os.name!='nt':raise RuntimeError('Browser native IPC ownership is not yet verified on this host platform.')
        executable=Path(arguments[0]).resolve(strict=True)
        if not executable.is_file() or executable.suffix.lower() in ('.bat','.cmd'):raise ValueError('Native browser transport executable required.')
        self.session_id=session_id;self._stop_requested=stop_requested;self._deadline=time.monotonic()+lifetime
        self._incoming=queue.Queue(16);self._outgoing=queue.Queue(16);self._stderr=bytearray()
        self._abort=threading.Event();self._closing=threading.Event();self._eof=threading.Event();self._reason='';self._close_lock=threading.Lock();self._operation_lock=threading.Lock()
        self._wire_bytes=0;self._wire_limit=wire_limit;self._wire_lock=threading.Lock()
        self._tx=0;self._rx=0;self._native_cleanup=False;self._threads=[]
        self._tree=ProcessTree([str(executable),*arguments[1:]],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env=minimal_child_environment(),shell=False,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),memory_mib=256,pids=4)
        self._process=self._tree.process
        try:
            self._host_limits=self._tree.resource_limits()
            if (self._host_limits['memory_bytes']!=256*1024**2 or self._host_limits['pids']!=4
                    or not self._host_limits['kill_on_close']):raise RuntimeError('Native browser transport limits were not applied.')
            for target in (self._read_stdout,self._read_stderr,self._write_stdin,self._monitor):
                thread=threading.Thread(target=target,daemon=True);self._threads.append(thread);thread.start()
        except Exception:
            self.close();raise

    @property
    def host_limits(self):return copy.deepcopy(self._host_limits)

    @property
    def native_cleanup_confirmed(self):return self._native_cleanup

    @property
    def alive(self):
        return not self._closing.is_set() and not self._abort.is_set() and not self._eof.is_set() and self._process.poll() is None

    def _fatal(self,reason):
        if not self._reason:self._reason=reason
        self._abort.set()

    def _account_wire(self,count):
        with self._wire_lock:
            self._wire_bytes+=count
            if self._wire_bytes>self._wire_limit:self._fatal('wire_budget');return False
            return True

    def _read_stdout(self):
        pending=bytearray()
        try:
            while not self._closing.is_set():
                raw=self._process.stdout.read1(4096)
                if not raw:
                    self._eof.set()
                    if pending:self._fatal('truncated_frame')
                    else:
                        try:self._incoming.put_nowait(None)
                        except queue.Full:self._fatal('reply_backpressure')
                    return
                if not self._account_wire(len(raw)):return
                pending.extend(raw)
                while b'\n' in pending:
                    end=pending.index(b'\n')+1
                    if end>MAX_FRAME_BYTES:self._fatal('frame_budget');return
                    frame=bytes(pending[:end]);del pending[:end]
                    while not self._closing.is_set() and not self._abort.is_set():
                        try:self._incoming.put(frame,timeout=.02);break
                        except queue.Full:pass
                if len(pending)>=MAX_FRAME_BYTES:self._fatal('frame_budget');return
        except (OSError,ValueError):
            if not self._closing.is_set():self._fatal('stdout_capture')

    def _read_stderr(self):
        try:
            while not self._closing.is_set():
                raw=self._process.stderr.read1(4096)
                if not raw:return
                remaining=65536-len(self._stderr);self._stderr.extend(raw[:remaining])
                if len(raw)>remaining:self._fatal('stderr_budget');return
        except (OSError,ValueError):
            if not self._closing.is_set():self._fatal('stderr_capture')

    def _write_stdin(self):
        while not self._closing.is_set():
            try:raw,done,error=self._outgoing.get(timeout=.05)
            except queue.Empty:continue
            try:
                if self._process.stdin.write(raw)!=len(raw):raise OSError('Incomplete browser frame write.')
                self._process.stdin.flush()
            except (OSError,ValueError) as caught:error.append(type(caught).__name__);self._fatal('stdin_capture')
            finally:done.set()

    def _monitor(self):
        while not self._closing.wait(.05):
            try:
                if self._stop_requested is not None and self._stop_requested():self._fatal('cancelled')
            except Exception:self._fatal('stop_observer_failed')
            if time.monotonic()>=self._deadline:self._fatal('lifetime')
            if self._abort.is_set():self.close();return

    def _check(self,deadline):
        if self._closing.is_set() or self._abort.is_set():raise BrowserTransportError(self._reason or 'closed')
        if time.monotonic()>=min(deadline,self._deadline):
            self._fatal('deadline');raise BrowserTransportError('deadline')
        if self._stop_requested is not None and self._stop_requested():
            self._fatal('cancelled');raise BrowserTransportError('cancelled')

    def _send(self,kind,payload,call_id,deadline):
        self._check(deadline);sequence=self._tx+1
        raw=encode_frame(dict(version=1,session_id=self.session_id,sequence=sequence,call_id=call_id,kind=kind,payload=payload))
        if not self._account_wire(len(raw)):raise BrowserTransportError('wire_budget')
        self._tx=sequence;done=threading.Event();error=[]
        try:self._outgoing.put_nowait((raw,done,error))
        except queue.Full:raise BrowserTransportError('request_backpressure') from None
        while not done.wait(.02):self._check(deadline)
        self._check(deadline)
        if error:raise BrowserTransportError('stdin_capture')

    def _network(self,payload,handler,call_id,deadline):
        if type(payload) is not dict or payload.get('cause_call_id')!=call_id:raise BrowserTransportError('network_cause_mismatch')
        if handler is None or not self._callback_slots.acquire(blocking=False):raise BrowserTransportError('network_not_available')
        replies=queue.Queue(2)
        def deliver(value):
            while not self._closing.is_set() and not self._abort.is_set() and time.monotonic()<deadline:
                try:replies.put(value,timeout=.02);return True
                except queue.Full:pass
            return False
        def callback():
            try:
                count=0
                for reply in handler(copy.deepcopy(payload)):
                    count+=1
                    if count>128 or type(reply) is not dict:raise ValueError('Network reply frame bound.')
                    if not deliver(('reply',reply)):return
                deliver(('end',None))
            except Exception:deliver(('failed',None))
            finally:self._callback_slots.release()
        threading.Thread(target=callback,daemon=True).start()
        while True:
            self._check(deadline)
            try:kind,value=replies.get(timeout=.02)
            except queue.Empty:continue
            if kind=='end':return
            if kind=='failed':raise BrowserTransportError('network_handler_failed')
            self._send('network_reply',value,call_id,deadline)

    def request(self,operation,arguments,*,timeout=30,network_handler=None,on_dispatch=None,attachment=None):
        payload=validate_request(dict(operation=operation,arguments=copy.deepcopy(arguments)))
        if (type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=30
                or network_handler is not None and not callable(network_handler)
                or on_dispatch is not None and not callable(on_dispatch)):raise ValueError('Bounded browser action timeout required.')
        upload=operation=='action' and payload['arguments']['action']=='upload'
        if upload:
            attachment=validate_attachment(attachment,artifact_id=payload['arguments']['values']['artifact_id'])
        elif attachment is not None:raise ValueError('Attachment bytes belong only to their current upload action.')
        with self._operation_lock:
            deadline=min(self._deadline,time.monotonic()+timeout);call_id='call-'+secrets.token_hex(12)
            if on_dispatch is not None:
                try:
                    self._check(deadline);on_dispatch(call_id)
                except Exception:
                    raise BrowserTransportError('dispatch_binding_refused',state='not_started') from None
            try:
                self._send('request',payload,call_id,deadline)
                if upload:
                    for kind,part in attachment_parts(attachment,artifact_id=payload['arguments']['values']['artifact_id']):
                        self._send(kind,part,call_id,deadline)
                while True:
                    reply=self._receive(call_id,deadline,frozenset({'result','result_start','failure','network_request','network_request_start'}))
                    if reply['kind']=='result':
                        if operation=='close':self.close()
                        return reply['payload']
                    if reply['kind']=='result_start':
                        assembler=ResultAssembler(reply['payload']);value=None
                        while value is None:
                            chunk=self._receive(call_id,deadline,frozenset({'result_chunk','result_end'}))
                            value=assembler.consume(chunk['kind'],chunk['payload'])
                        if operation=='close':self.close()
                        return value
                    if reply['kind']=='failure':raise BrowserTransportError('worker_failure')
                    network=reply['payload']
                    if reply['kind']=='network_request_start':
                        assembler=ResultAssembler(network);network=None
                        while network is None:
                            chunk=self._receive(call_id,deadline,frozenset({'network_request_chunk','network_request_end'}))
                            network=assembler.consume(chunk['kind'].replace('network_request_','result_'),chunk['payload'])
                    self._network(network,network_handler,call_id,deadline)
            except Exception as error:
                self._fatal(str(error) if isinstance(error,BrowserTransportError) else 'invalid_reply')
                self.close()
                if isinstance(error,BrowserTransportError):raise
                raise BrowserTransportError(self._reason) from None

    def _receive(self,call_id,deadline,kinds):
        while True:
            self._check(deadline)
            try:raw=self._incoming.get(timeout=.02)
            except queue.Empty:continue
            if raw is None:raise BrowserTransportError('worker_eof')
            reply=decode_frame(raw,session_id=self.session_id,expected_sequence=self._rx+1,call_id=call_id,kinds=kinds)
            self._rx+=1;return reply

    def close(self):
        with self._close_lock:
            if self._native_cleanup:return
            self._closing.set()
            try:self._tree.close()
            except Exception:
                self._fatal('native_cleanup_unknown');return
            for thread in self._threads:
                if thread is not threading.current_thread():thread.join(timeout=2)
            for pipe in (self._process.stdin,self._process.stdout,self._process.stderr):
                try:pipe.close()
                except (OSError,ValueError):pass
            self._native_cleanup=self._tree.cleanup_confirmed
