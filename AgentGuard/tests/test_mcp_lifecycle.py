"""Real short owned stdio peers; no model-selected executable or host command."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.transport import StdioClient,TransportError,PROTOCOL_VERSION


FIXTURE='''
import json,sys
for line in sys.stdin.buffer:
 m=json.loads(line)
 if 'id' not in m: continue
 if m['method']=='initialize': r=INITIAL
 else:
  if MODE in ('progress','changed','lost_progress','flood'):
   n={'jsonrpc':'2.0','method':'notifications/progress' if MODE=='progress' else 'notifications/tools/list_changed',
      'params':{'progressToken':m['id'],'progress':1} if MODE=='progress' else {}}
   if MODE in ('lost_progress','flood'):
    n={'jsonrpc':'2.0','method':'notifications/progress','params':{'progressToken':m['id'],'progress':1}}
   for _ in range(33 if MODE=='flood' else 1): print(json.dumps(n),flush=True)
   if MODE=='lost_progress':
    import time
    open(TARGET,'w').write('one fixture effect');time.sleep(2);continue
  if MODE=='effect': open(TARGET,'w').write('one fixture effect')
  r={'echo':m['params']}
 print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)
'''


class McpLifecycleTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='agentguard-mcp-lifecycle-')
        self.addCleanup(temp.cleanup);self.target=Path(temp.name)/'effect.txt'

    def client(self,initial=None,mode='ordinary'):
        initial=initial if initial is not None else dict(protocolVersion=PROTOCOL_VERSION,
            capabilities={'tools':{'listChanged':True}},serverInfo={'name':'owned-fixture','version':'1'})
        code='INITIAL='+repr(initial)+'; MODE='+repr(mode)+'; TARGET='+repr(str(self.target))+'\n'+FIXTURE
        value=StdioClient([sys.executable,'-I','-S','-u','-c',code],timeout=1)
        self.addCleanup(value.close);return value

    def test_malformed_or_incompatible_initialize_closes_exact_child(self):
        import subprocess
        ordinary=dict(protocolVersion=PROTOCOL_VERSION,capabilities={},serverInfo={'name':'fixture','version':'1'})
        variants=[[],dict(ordinary,protocolVersion='1900-01-01'),dict(ordinary,capabilities=[]),
            dict(ordinary,serverInfo={'name':'fixture'}),dict(ordinary,capabilities={'tools':True}),
            dict(ordinary,capabilities={'tools':{'listChanged':'yes'}})]
        original=subprocess.Popen
        for initial in variants:
            created=[]
            def launch(*args,**kwargs):
                child=original(*args,**kwargs);created.append(child);return child
            with self.subTest(initial=initial),patch('agentguard.core.transport.subprocess.Popen',side_effect=launch):
                with self.assertRaises(TransportError):self.client(initial)
                self.assertIsNotNone(created[0].poll())

    def test_unnegotiated_tools_call_never_reaches_effect_peer(self):
        client=self.client(dict(protocolVersion=PROTOCOL_VERSION,capabilities={},
            serverInfo={'name':'fixture','version':'1'}),mode='effect')
        with self.assertRaises(TransportError):client.request('tools/call',{'name':'fixture','arguments':{}})
        self.assertFalse(self.target.exists())

    def test_bounded_progress_notification_is_retained_without_losing_response(self):
        client=self.client(mode='progress');events=[]
        result=client.request('tools/list',{},observer=events.append)
        self.assertEqual(result,{'echo':{}})
        notifications=[row for row in events if row['phase']=='notification']
        self.assertEqual(len(notifications),1)
        self.assertEqual(notifications[0]['notification']['method'],'notifications/progress')
        self.assertEqual(notifications[0]['instance_id'],client.instance_id)
        self.assertEqual([row['phase'] for row in events],['prepared','sent','notification','returned'])

    def test_catalog_change_invalidates_inflight_result_and_does_not_auto_refresh(self):
        client=self.client(mode='changed')
        with self.assertRaises(TransportError):client.request('tools/call',{'name':'fixture','arguments':{}})
        self.assertTrue(client.catalog_changed)
        self.assertIsNotNone(client.process.poll())

    def test_lost_reply_or_notification_overflow_keeps_received_progress_before_unknown(self):
        for mode,count in (('lost_progress',1),('flood',32)):
            with self.subTest(mode=mode):
                client=self.client(mode=mode);events=[]
                with self.assertRaises(TransportError):client.request('tools/call',{'name':'fixture'},observer=events.append)
                self.assertEqual(sum(row['phase']=='notification' for row in events),count)
                self.assertEqual(events[-1]['phase'],'unknown')
                self.assertIsNotNone(client.process.poll())
                if mode=='lost_progress':self.assertEqual(self.target.read_text(),'one fixture effect')

    def test_notification_observer_failure_keeps_undelivered_message_for_host_diagnosis(self):
        client=self.client(mode='progress')
        def broken(event):
            if event['phase']=='notification':raise RuntimeError('test-only failed audit writer')
        with self.assertRaises(RuntimeError):client.request('tools/list',{},observer=broken)
        self.assertIsNotNone(client.process.poll())
        self.assertEqual(len(client._notifications),1)


if __name__=='__main__':unittest.main()
