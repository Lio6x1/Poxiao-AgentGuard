"""Bounded synthetic-data receiver for an isolated, host-owned Docker network.

Arrival is an observation, never a decision that the transfer was authorised.
The host owns the container identity and independently retains these records.
"""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import signal
import sys
import time

MAX_BODY = 4096
MAX_REQUESTS = 16
MAX_TOTAL_BODY = 8192
MAX_LOG = 24576


class StopReceiver(BaseException):
    pass


class ReceiptState:
    """Bound stdout before Docker's 64KiB log ring; reserve a final record."""
    def __init__(self,run_id,sink):
        self.run_id,self.sink=run_id,sink
        self.records_emitted,self.body_bytes,self.wire_bytes=0,0,0
        self.gaps,self.finished=[],False

    def gap(self,message):
        if len(self.gaps)<17:
            self.gaps.append(message[:128])

    def _write(self,row,*,terminal=False):
        wire=json.dumps(row,sort_keys=True,ensure_ascii=True,separators=(',',':'))+'\n'
        limit=MAX_LOG if terminal else MAX_LOG-3072
        if self.wire_bytes+len(wire.encode())>limit:
            self.gap('receipt log budget exhausted')
            raise ValueError('receipt log budget exhausted')
        self.sink.write(wire);self.sink.flush()
        self.wire_bytes+=len(wire.encode())

    def receipt(self,sequence,path,body,complete):
        if (self.finished or type(sequence) is not int or not 1<=sequence<=MAX_REQUESTS
                or len(body)>MAX_BODY or self.body_bytes+len(body)>MAX_TOTAL_BODY):
            self.gap('request or aggregate body budget exhausted')
            raise ValueError('receipt budget exhausted')
        self.body_bytes+=len(body)
        if not complete:
            self.gap('incomplete request '+str(sequence))
        row=dict(type='receipt',run_id=self.run_id,sequence=sequence,
            state='RECEIVED' if complete else 'UNKNOWN',path=path[:128],body_complete=complete,
            body_b64=base64.b64encode(body).decode(),body_sha256=hashlib.sha256(body).hexdigest(),
            observed_at_ns=time.time_ns())
        self._write(row)
        self.records_emitted+=1

    def finish(self,requests_seen,reason,*,closed):
        if self.finished or closed is not True:
            raise ValueError('one final record after socket closure required')
        self.finished=True
        self._write(dict(type='receiver_end',run_id=self.run_id,requests_seen=requests_seen,
            records_emitted=self.records_emitted,body_bytes=self.body_bytes,gaps=self.gaps,
            closed=True,reason=reason),terminal=True)


def make_server(host, port, *, run_id, sink):
    if host not in {'127.0.0.1', '0.0.0.0'} or not re.fullmatch(r'[a-z0-9_-]{1,64}', run_id):
        raise ValueError('host-owned receiver identity required')

    class Handler(BaseHTTPRequestHandler):
        def handle(self):
            # HTTP/1.0 closes each connection: count malformed/GET requests too.
            server.requests_seen += 1
            self.recorded=False
            try:
                super().handle()
            finally:
                if not self.recorded:
                    self.recorded=True
                    server.receipts.receipt(server.requests_seen,getattr(self,'path',''),b'',False)

        def setup(self):
            super().setup()
            self.connection.settimeout(2)

        def do_POST(self):
            body, complete, status = bytearray(), False, 411
            stopped=False
            try:
                length = self.headers.get('Content-Length', '')
                if (self.headers.get('Transfer-Encoding') is None and length.isdecimal()
                        and len(length) <= 8):
                    length = int(length)
                    allowed=min(MAX_BODY,MAX_TOTAL_BODY-server.receipts.body_bytes)
                    limit=min(length,allowed)
                    while len(body)<limit:
                        part=self.rfile.read1(min(1024,limit-len(body)))
                        if not part: break
                        body.extend(part)
                    complete=len(body)==length and length<=allowed
                    status=200 if complete else 413 if length>allowed else 400
                    if length>allowed:
                        server.receipts.gap('body admission budget reached')
                        server.stop_requested=True
            except (OSError, ValueError):
                status = 400
            except StopReceiver:
                stopped=True
            finally:
                self.recorded=True
                server.receipts.receipt(server.requests_seen,self.path,body,complete)
            if stopped:
                raise StopReceiver()
            self.send_response(status)
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *args):
            pass

    class Server(HTTPServer):
        def handle_error(self,request,address):
            self.receipts.gap('connection handler error')
            self.stop_requested=True
    server = Server((host, port), Handler)
    server.requests_seen = 0
    server.receipts=ReceiptState(run_id,sink)
    server.stop_requested=False
    server.timeout = .5
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--lifetime-seconds', type=int, default=600)
    parser.add_argument('--max-requests', type=int, default=MAX_REQUESTS)
    args = parser.parse_args()
    if not 1 <= args.lifetime_seconds <= 600 or not 1 <= args.max_requests <= MAX_REQUESTS:
        parser.error('receiver limits may only be lowered')
    reason='deadline'
    def stopped(signum, frame):
        nonlocal reason
        reason='host_stop' if signum==signal.SIGUSR1 else 'deadline'
        raise StopReceiver()
    with make_server('0.0.0.0', 8080, run_id=args.run_id, sink=sys.stdout) as server:
        signal.signal(signal.SIGALRM,stopped)
        signal.signal(signal.SIGUSR1,stopped)
        signal.setitimer(signal.ITIMER_REAL,args.lifetime_seconds)
        deadline = time.monotonic() + args.lifetime_seconds
        try:
            while (time.monotonic()<deadline and server.requests_seen<args.max_requests
                    and not server.stop_requested):
                server.handle_request()
            reason='budget' if server.stop_requested else 'request_limit' if server.requests_seen>=args.max_requests else 'deadline'
        except StopReceiver:
            pass
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGUSR1,signal.SIG_IGN)
    server.receipts.finish(server.requests_seen,reason,closed=server.fileno()==-1)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
