"""Owned loopback Streamable HTTP peer, bootstrapped exclusively over private stdin."""
import argparse
import copy
import hmac
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
import os
from pathlib import Path
import secrets
import sys

from .audit import _canonical,_freeze
from .server import EffectSession
from .transport import MAX_FRAME,PROTOCOL_VERSION,_unique_fields


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--server',choices=('filesystem','operations','docs'),required=True)
    parser.add_argument('--root',required=True)
    parser.add_argument('--response',choices=('json','sse'),required=True)
    parser.add_argument('--peer',choices=('docs_a','docs_b'))
    args=parser.parse_args()
    raw=sys.stdin.buffer.readline(MAX_FRAME+1)
    if len(raw)>MAX_FRAME or not raw.endswith(b'\n'):raise ValueError('private bootstrap required')
    config=_freeze(json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_fields))
    auth=config.pop('http_auth')
    if type(auth) is not str or len(auth)!=64 or any(c not in '0123456789abcdef' for c in auth):
        raise ValueError('owned peer authentication required')
    effect=EffectSession(args.server,Path(args.root),args.peer)
    state=dict(session_id=None,ready=False,closed=False,requests=0)

    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass
        def setup(self):
            super().setup();self.connection.settimeout(2)
        def reply(self,status,body=b'',content_type=None,session_id=None):
            self.send_response(status)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Connection','close')
            if content_type:self.send_header('Content-Type',content_type)
            if session_id:self.send_header('MCP-Session-Id',session_id)
            self.end_headers()
            if body:self.wfile.write(body);self.wfile.flush()
            self.close_connection=True
        def authorised(self):
            if self.path!='/mcp':self.reply(404);return False
            origin=self.headers.get('Origin')
            if origin is not None and origin!=f'http://127.0.0.1:{self.server.server_port}':
                self.reply(403);return False
            if not hmac.compare_digest(self.headers.get('X-AgentGuard-MCP',''),auth):
                self.reply(401);return False
            # Duplicate or differently framed headers must not reach an effect.
            for key in ('Content-Length','Content-Type','MCP-Session-Id','MCP-Protocol-Version','X-AgentGuard-MCP','Origin'):
                if len(self.headers.get_all(key,[]))>1:self.reply(400);return False
            if self.headers.get('Transfer-Encoding') is not None:self.reply(400);return False
            return True
        def session(self):
            if (state['closed'] or not state['session_id']
                    or self.headers.get('MCP-Session-Id')!=state['session_id']):
                self.reply(404);return False
            if self.headers.get('MCP-Protocol-Version')!=PROTOCOL_VERSION:
                self.reply(400);return False
            return True
        def do_GET(self):
            if self.authorised() and self.session():self.reply(405)
        def do_DELETE(self):
            if self.authorised() and self.session():
                state['closed']=True;self.reply(200)
        def do_POST(self):
            if not self.authorised():return
            try:
                state['requests']+=1
                if state['requests']>512:raise ValueError('HTTP session exhausted')
                length=self.headers.get('Content-Length','')
                if not length.isascii() or not length.isdecimal() or not 1<=int(length)<=MAX_FRAME:
                    raise ValueError('bounded exact HTTP body required')
                if self.headers.get('Content-Type')!='application/json':raise ValueError('JSON body required')
                raw=self.rfile.read(int(length))
                if len(raw)!=int(length):raise ValueError('partial HTTP body')
                message=_freeze(json.loads(raw.decode('utf-8'),object_pairs_hook=_unique_fields))
                if type(message) is not dict:raise ValueError('single JSON-RPC message required')
                method=message.get('method')
                if method=='initialize':
                    if state['session_id'] or state['closed'] or self.headers.get('MCP-Session-Id') is not None:
                        raise ValueError('new session initialise only once')
                    if (type(message.get('params')) is not dict or '_meta' in message['params']
                            or type(message.get('id')) is not int):
                        raise ValueError('HTTP bootstrap override forbidden')
                    message=copy.deepcopy(message);message['params']['_meta']=config
                elif not self.session():return
                response=effect.handle(message)
                if method=='initialize':
                    if response is None or 'error' in response:raise ValueError('initialization failed')
                    state['session_id']=secrets.token_hex(32)
                if response is None:
                    if 'id' in message:raise ValueError('request missing response')
                    if method=='notifications/initialized':state['ready']=True
                    self.reply(202);return
                body=_canonical(response)
                if len(body)>MAX_FRAME:raise ValueError('response frame budget exceeded')
                if args.response=='sse':
                    body=b'event: message\ndata: '+body+b'\n\n'
                    content_type='text/event-stream'
                else:content_type='application/json'
                self.reply(200,body,content_type,state['session_id'] if method=='initialize' else None)
            except Exception:
                # No retry: a failure can occur after the owned backend's effect.
                self.reply(400)

    server=HTTPServer(('127.0.0.1',0),Handler)
    descriptor=dict(port=server.server_port,process_id=os.getpid(),path='/mcp',protocol_version=PROTOCOL_VERSION)
    sys.stdout.buffer.write(_canonical(descriptor)+b'\n');sys.stdout.buffer.flush()
    try:server.serve_forever(poll_interval=.05)
    finally:server.server_close()


if __name__=='__main__':main()
