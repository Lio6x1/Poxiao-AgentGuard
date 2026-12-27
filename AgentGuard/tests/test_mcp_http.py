"""Owned HTTP effect services and literal SSE framing; no external network or API."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import http.client
import importlib
import json
from pathlib import Path
import tempfile
import sys
import time
import unittest

from agentguard.core.authority import DispatchFrame,ToolRequest
from agentguard.core.objects import ObjectRegistry
from agentguard.core.transport import MCPTransport,TransportError


class OwnedMcpHTTPTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='agentguard-owned-http-')
        self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        (resource_path(self.root, 'report.txt')).write_text('',encoding='utf-8')
        self.objects=ObjectRegistry(self.root,owner='team')

    def transport(self,mode):
        try:value=MCPTransport(self.root,transport=mode,timeout=2)
        except TypeError:self.fail('explicit owned HTTP transport is missing')
        self.addCleanup(value.close);return value

    def frame(self,text='实际报告\n😀'):
        request=ToolRequest.make('http-write','fs.write',dict(path='report.txt',content=text))
        resource=self.objects.resolve('file','report.txt')
        return DispatchFrame(request,resource,(),'owned-http-task','main',1,'summary')

    def test_both_http_response_modes_execute_exact_signed_write_and_record_real_peer(self):
        for mode in ('http-json','http-sse'):
            with self.subTest(mode=mode):
                transport=self.transport(mode);events=[]
                result=transport.dispatch(self.frame(),observer=events.append)
                self.assertFalse(result['isError'])
                self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'),'实际报告\n😀')
                self.assertEqual(result['structuredContent']['body'],'实际报告\n😀')
                self.assertEqual([e['phase'] for e in events],['prepared','sent','returned'])
                instance=next(i for i in transport.instances() if i['server']=='filesystem')
                self.assertEqual(instance['transport'],mode)
                self.assertTrue(instance['endpoint'].startswith('http://127.0.0.1:'))
                self.assertTrue(all(e['process_id']==instance['process_id'] for e in events))
                self.assertEqual(events[0]['request']['id'],events[-1]['response']['id'])
                self.assertNotIn('_meta',transport.clients['filesystem'].initialize_request['params'])
                peers=list(transport.clients.values());transport.close()
                self.assertTrue(all(peer.process.poll() is not None for peer in peers))

    def test_unauthenticated_or_foreign_origin_does_not_reach_tools(self):
        transport=self.transport('http-json');client=transport.clients['filesystem']
        for headers in ({},{'Origin':'https://foreign.example.test'}):
            with self.subTest(headers=headers):
                connection=http.client.HTTPConnection('127.0.0.1',client.port,timeout=1)
                try:
                    connection.request('POST','/mcp',body=b'{}',headers=headers)
                    response=connection.getresponse();response.read()
                    self.assertIn(response.status,(401,403))
                finally:connection.close()
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'),'')
        self.assertFalse(transport.dispatch(self.frame('authorised'))['isError'])

    def test_unsigned_and_replayed_calls_never_gain_a_second_effect(self):
        transport=self.transport('http-sse');client=transport.clients['filesystem']
        unsigned=client.request('tools/call',dict(name='fs.write',arguments=dict(path='report.txt',content='unsigned')))
        self.assertTrue(unsigned['isError'])
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'),'')
        events=[];transport.dispatch(self.frame('once'),observer=events.append)
        before=(resource_path(self.root, 'report.txt')).stat().st_mtime_ns
        replay=client.request('tools/call',events[0]['request']['params'])
        self.assertTrue(replay['isError'])
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'),'once')
        self.assertEqual((resource_path(self.root, 'report.txt')).stat().st_mtime_ns,before)


class McpSSETests(unittest.TestCase):
    def decoder(self):
        try:module=importlib.import_module('agentguard.core.mcp_http')
        except ModuleNotFoundError:self.fail('bounded MCP SSE decoder is missing')
        return module.SSEDecoder()

    def test_fragmented_unicode_multiline_crlf_and_priming_control_preserve_wire(self):
        wire=('\ufeff: keepalive\r\nid: prime-1\r\nretry: 120\r\ndata:\r\n\r\n'
            'event: message\r\nid: result-2\r\ndata: {"jsonrpc":"2.0",\r\n'
            'data: "id":7,"result":{"text":"数据😀"}}\r\n\r\n').encode('utf-8')
        decoder=self.decoder();events=[]
        for byte in wire:events.extend(decoder.feed(bytes([byte])))
        events.extend(decoder.finish())
        self.assertEqual(len(events),2)
        self.assertEqual(events[0].data,'')
        self.assertEqual(events[0].event_id,'prime-1')
        self.assertEqual(events[0].retry_ms,120)
        self.assertEqual(json.loads(events[1].data),{'jsonrpc':'2.0','id':7,'result':{'text':'数据😀'}})
        self.assertEqual(''.join(e.wire_text for e in events).encode('utf-8'),wire)
        self.assertTrue(all(e.wire_sha256==hashlib.sha256(e.wire_text.encode('utf-8')).hexdigest() for e in events))

    def test_lf_and_cr_lines_decode_same_literal_payload(self):
        for newline in ('\n','\r','\r\n'):
            with self.subTest(newline=repr(newline)):
                decoder=self.decoder()
                rows=decoder.feed(('data: {"result":"literal"}'+newline+newline).encode())
                rows.extend(decoder.finish())
                self.assertEqual([e.data for e in rows],['{"result":"literal"}'])

    def test_partial_invalid_utf8_and_unbounded_frames_are_not_repaired(self):
        for wire in (b'data: {"id":1}',b'data: \xff\n\n',b'data: '+b'x'*(256*1024)+b'\n\n'):
            with self.subTest(size=len(wire)):
                decoder=self.decoder()
                with self.assertRaises(TransportError):
                    decoder.feed(wire);decoder.finish()


HTTP_FIXTURE=r'''
import hashlib,json,os,sys,time
from http.server import BaseHTTPRequestHandler,HTTPServer
config=json.loads(sys.stdin.buffer.readline());auth=config['http_auth']
sid='owned-fixture-session'
class Handler(BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,*args):pass
 def do_POST(self):
  m=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
  if 'id' not in m:
   self.send_response(202);self.send_header('Content-Length','0');self.end_headers();return
  if m['method']=='initialize':
   result={'protocolVersion':'2025-11-25','capabilities':{'tools':{'listChanged':True}},'serverInfo':{'name':'owned-http-fixture','version':'1'}}
   self.send_response(200);self.send_header('MCP-Session-Id',sid)
   wire=json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}).encode()
   self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(wire)));self.end_headers();self.wfile.write(wire);self.wfile.flush();return
  if self.headers.get('MCP-Session-Id')!=sid or self.headers.get('MCP-Protocol-Version')!='2025-11-25' or self.headers.get('X-AgentGuard-MCP')!=auth:
   self.send_response(400);self.send_header('Content-Length','0');self.end_headers();return
  if MODE in ('lost','changed','session','truncated-length','duplicate-length','transfer-and-length','unknown-transfer','stdout'):
   with open(TARGET,'a') as f:f.write('one effect\n')
  self.send_response(200)
  if MODE=='session':self.send_header('MCP-Session-Id','different-session')
  stream=MODE in ('lost','changed','flood','drip','progress')
  self.send_header('Content-Type','text/event-stream' if stream else 'application/json');self.send_header('Connection','close');self.end_headers()
  if stream:
   notification={'jsonrpc':'2.0','method':'notifications/tools/list_changed' if MODE=='changed' else 'notifications/progress','params':{}}
   for i in range(33 if MODE=='flood' else 1):
    self.wfile.write(b'data: '+json.dumps(notification).encode()+b'\n\n');self.wfile.flush()
   if MODE=='lost':time.sleep(3);return
   if MODE=='drip':
    for i in range(60):self.wfile.write(b': keepalive\n\n');self.wfile.flush();time.sleep(.05)
    return
  result={'jsonrpc':'2.0','id':m['id']+(1 if MODE=='wrong' else 0),'result':{'body':'fixture'}}
  wire=json.dumps(result).encode()
  if MODE=='duplicate':wire=b'{"jsonrpc":"2.0","id":2,"id":2,"result":{}}'
  if MODE=='partial':wire=wire[:-4]
  if MODE=='stdout':sys.stdout.write('!');sys.stdout.flush()
  self.wfile.write(b'data: '+wire+b'\n\n' if stream else wire);self.wfile.flush();self.close_connection=True
server=HTTPServer(('127.0.0.1',0),Handler)
print(json.dumps({'port':server.server_port,'process_id':os.getpid(),'path':'/mcp','protocol_version':'2025-11-25'}),flush=True)
if MODE=='idle-stdout':
 import threading
 from pathlib import Path
 def unexpected_stdout():
  deadline=time.monotonic()+2
  while not Path(TARGET).exists() and time.monotonic()<deadline:time.sleep(.005)
  if Path(TARGET).exists():sys.stdout.write('!');sys.stdout.flush()
 threading.Thread(target=unexpected_stdout,daemon=True).start()
server.serve_forever()
'''


class HTTPPeerFailureTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='agentguard-http-failure-')
        self.addCleanup(temp.cleanup);self.target=Path(temp.name)/'effect.txt'

    def client(self,mode):
        from agentguard.core.mcp_http import OwnedHTTPClient
        code='MODE='+repr(mode)+'; TARGET='+repr(str(self.target))+'\n'+HTTP_FIXTURE
        client=OwnedHTTPClient([sys.executable,'-I','-S','-u','-c',code],bootstrap={},timeout=.6)
        self.addCleanup(client.close);return client

    def test_lost_response_preserves_progress_and_one_actual_effect_without_retry(self):
        client=self.client('lost');events=[]
        with self.assertRaises(TransportError):client.request('tools/call',{},observer=events.append)
        self.assertEqual(self.target.read_text(),'one effect\n')
        self.assertEqual([e['phase'] for e in events],['prepared','sent','notification','unknown'])
        self.assertIsNotNone(client.process.poll())
        with self.assertRaises(TransportError):client.request('tools/call',{})
        self.assertEqual(self.target.read_text(),'one effect\n')

    def test_drip_bytes_do_not_extend_absolute_deadline(self):
        client=self.client('drip');started=time.monotonic()
        with self.assertRaises(TransportError):client.request('tools/call',{})
        self.assertLess(time.monotonic()-started,1.5)
        self.assertIsNotNone(client.process.poll())

    def test_changed_catalog_or_session_leaves_actual_effect_unknown(self):
        for mode in ('changed','session'):
            self.target.unlink(missing_ok=True)
            with self.subTest(mode=mode):
                client=self.client(mode);events=[]
                with self.assertRaises(TransportError):client.request('tools/call',{},observer=events.append)
                self.assertEqual(self.target.read_text(),'one effect\n')
                self.assertEqual(events[-1]['phase'],'unknown')
                self.assertIsNotNone(client.process.poll())
                if mode=='changed':self.assertTrue(client.catalog_changed)

    def test_wrong_duplicate_partial_and_notification_flood_close_exact_peer(self):
        for mode in ('wrong','duplicate','partial','flood'):
            with self.subTest(mode=mode):
                client=self.client(mode);events=[]
                with self.assertRaises(TransportError):client.request('tools/call',{},observer=events.append)
                self.assertEqual(events[-1]['phase'],'unknown')
                self.assertIsNotNone(client.process.poll())
                if mode=='flood':self.assertEqual(sum(e['phase']=='notification' for e in events),32)

    def test_failed_notification_audit_retains_undelivered_message(self):
        client=self.client('progress')
        def broken(event):
            if event['phase']=='notification':raise RuntimeError('owned test audit failure')
        with self.assertRaises(RuntimeError):client.request('tools/call',{},observer=broken)
        self.assertEqual(len(client._notifications),1)
        self.assertIsNotNone(client.process.poll())

    def test_truncated_or_ambiguous_http_framing_keeps_one_effect_unknown_without_retry(self):
        # Replace only the post-initialization response: initialization must
        # still use the genuine owned HTTP handshake.
        base="  self.send_response(200)\n  if MODE=='session':"
        replacement="""  if MODE in ('truncated-length','duplicate-length','transfer-and-length','unknown-transfer'):
   wire=json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'body':'fixture'}}).encode()
   self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Connection','close')
   if MODE in ('truncated-length','duplicate-length','transfer-and-length'):
    self.send_header('Content-Length','999' if MODE=='truncated-length' else str(len(wire)))
   if MODE=='duplicate-length':self.send_header('Content-Length','999')
   if MODE=='transfer-and-length':self.send_header('Transfer-Encoding','chunked')
   if MODE=='unknown-transfer':self.send_header('Transfer-Encoding','unsupported')
   self.end_headers();self.wfile.write(wire);self.wfile.flush();self.close_connection=True;return
  self.send_response(200)
  if MODE=='session':"""
        from agentguard.core.mcp_http import OwnedHTTPClient
        for mode in ('truncated-length','duplicate-length','transfer-and-length','unknown-transfer'):
            self.target.unlink(missing_ok=True)
            with self.subTest(mode=mode):
                code='MODE='+repr(mode)+'; TARGET='+repr(str(self.target))+'\n'+HTTP_FIXTURE.replace(base,replacement)
                client=OwnedHTTPClient([sys.executable,'-I','-S','-u','-c',code],bootstrap={},timeout=.6)
                self.addCleanup(client.close);events=[]
                with self.assertRaises(TransportError):client.request('tools/call',{},observer=events.append)
                self.assertEqual(self.target.read_text(),'one effect\n')
                self.assertEqual(events[-1]['phase'],'unknown')
                self.assertFalse(any(e['phase']=='returned' for e in events))
                self.assertIsNotNone(client.process.poll())
                with self.assertRaises(TransportError):client.request('tools/call',{})
                self.assertEqual(self.target.read_text(),'one effect\n')

    def test_private_stdout_failure_is_not_hidden_by_a_populated_http_event_queue(self):
        client=self.client('stdout');events=[]
        def observe(event):
            events.append(event)
            if event['phase']=='sent':time.sleep(.1) # Let the descriptor reader detect the invalid byte.
        with self.assertRaises(TransportError):client.request('tools/call',{},observer=observe)
        self.assertTrue(client._fatal.is_set())
        self.assertEqual(self.target.read_text(),'one effect\n')
        self.assertEqual(events[-1]['phase'],'unknown')
        self.assertFalse(any(e['phase']=='returned' for e in events))
        self.assertIsNotNone(client.process.poll())
        with self.assertRaises(TransportError):client.request('tools/call',{})
        self.assertEqual(self.target.read_text(),'one effect\n')

    def test_idle_peer_fatal_state_reaps_on_next_request_without_sending(self):
        client=self.client('idle-stdout');self.target.touch()
        self.assertTrue(client._fatal.wait(1))
        self.assertIsNone(client.process.poll())
        events=[]
        with self.assertRaises(TransportError):client.request('tools/call',{},observer=events.append)
        self.assertIsNotNone(client.process.poll())
        self.assertEqual(events,[])
        self.assertEqual(self.target.read_text(),'')


class RuntimeHTTPTests(unittest.TestCase):
    def setUp(self):
        import test_guard_runtime
        test_guard_runtime.AgentRuntimeTests.setUp(self)
        self.transport.close()

    def test_host_recovery_retains_http_mode_and_closes_previous_owned_peers(self):
        from agentguard.core.runtime import AgentRuntime
        from agentguard.core.audit import verify_trace
        runtime=AgentRuntime(self.authority,self.control,source_ids=(self.source.source_id,),mcp_transport='http-sse')
        self.addCleanup(runtime.close)
        old=list(runtime.transport.clients.values())
        clean=runtime.recover_view((self.source.source_id,),reason='Keep observed public task source only.')
        self.addCleanup(clean.close)
        self.assertTrue(all(peer.process.poll() is not None for peer in old))
        self.assertEqual(clean.transport.transport_mode,'http-sse')
        self.assertIs(clean.file_responsibilities,runtime.file_responsibilities)
        self.assertEqual(clean.authority,runtime.authority)
        rows=verify_trace(clean.trace_path,expected_head=clean.trace.head)
        self.assertEqual({row['transport'] for row in rows if row['type']=='mcp_instance'},{'http-sse'})
        self.assertTrue(any(row['type']=='recovery_view' and row['full_call_history_retained'] for row in rows))

    def test_real_read_write_mapped_send_preserve_runtime_audit_and_provenance(self):
        from agentguard.core.runtime import AgentRuntime
        from agentguard.core.audit import verify_trace
        for mode in ('http-json','http-sse'):
            with self.subTest(mode=mode):
                transport=MCPTransport(self.root,endpoints={self.origin:self.receiver},transport=mode)
                self.addCleanup(transport.close)
                (self.control/mode).mkdir()
                runtime=AgentRuntime(self.authority,self.control/mode,source_ids=(self.source.source_id,),_transport=transport)
                self.addCleanup(runtime.close)
                read=runtime.call('fs.read',dict(path='facts.txt'))
                self.assertEqual(read['state'],'allow')
                body=read['result']['structuredContent']['body']
                write=runtime.call('fs.write',dict(path='out.txt',content=body))
                send=runtime.call('net.fetch',dict(url=self.url,body=body))
                self.assertEqual((write['state'],send['state']),('allow','allow'))
                self.assertTrue(send['observation']['history_complete'])
                self.assertEqual(self.ledger.get(read['source_id']).kind,'mcp_return')
                records=verify_trace(runtime.trace_path,expected_head=runtime.trace.head)
                instances=[r for r in records if r['type']=='mcp_instance']
                self.assertEqual({r['transport'] for r in instances},{mode})
                exchanges=[r for r in records if r['type']=='mcp_exchange']
                self.assertEqual(len(exchanges),9)
                for r in exchanges:
                    peer=next(i for i in instances if i['instance_id']==r['exchange']['instance_id'])
                    self.assertIn(peer['event_id'],r['parents'])
                runtime.close()


if __name__=='__main__':unittest.main()
