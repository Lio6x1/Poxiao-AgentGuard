"""Bounded stdio transport tests with short, hidden, trusted Python fixtures."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

try:
    from agentguard.core.transport import StdioClient, TransportError
except ImportError:
    StdioClient, TransportError = None, RuntimeError

FIXTURE = '''
import json,sys,time
for line in sys.stdin.buffer:
 m=json.loads(line)
 if 'id' not in m: continue
 if m['method']=='initialize':
  r={'protocolVersion':'2025-11-25','capabilities':{},'serverInfo':{'name':'fixture','version':'1'}}
 else:
  if MODE=='lost':
   open(TARGET,'w').write('one actual effect'); time.sleep(2); continue
  if MODE=='oversize': sys.stdout.write('x'*300000+'\\n'); sys.stdout.flush(); continue
  if MODE=='stderr': sys.stderr.write('x'*100000); sys.stderr.flush()
  r={'echo':m['params']}
 print(json.dumps({'jsonrpc':'2.0','id':m['id']+(1 if MODE=='wrong' and m['method']!='initialize' else 0),'result':r}),flush=True)
 if MODE=='no_read' and m['method']=='initialize': time.sleep(2)
'''


class StdioCleanupTests(unittest.TestCase):
    def setUp(self):
        import threading
        self.client = StdioClient.__new__(StdioClient)
        self.client._close_lock = threading.Lock()
        self.client._cleanup_complete = False
        self.client._process_tree = Mock()
        self.client.process = Mock()
        self.client._threads = []
        self.pipes = [self.client.process.stdin, self.client.process.stdout, self.client.process.stderr]

    def test_single_pipe_failure_keeps_cleanup_retryable(self):
        failure = OSError('fixture')
        self.pipes[1].close.side_effect = failure
        with self.assertRaisesRegex(TransportError, 'stdout') as caught:
            self.client.close()
        self.assertIs(caught.exception.__cause__, failure)
        self.assertTrue(self.client._closed)
        self.assertFalse(self.client._cleanup_complete)
        for pipe in self.pipes:
            pipe.close.assert_called_once_with()
        self.pipes[1].close.side_effect = None
        self.client.close()
        self.assertTrue(self.client._cleanup_complete)
        self.client.close()
        self.assertEqual(self.pipes[1].close.call_count, 2)

    def test_first_pipe_failure_preserved_when_reader_remains_alive(self):
        reader = Mock(ident=1)
        reader.is_alive.return_value = True
        self.client._threads = [reader]
        first = OSError('first')
        self.pipes[0].close.side_effect = first
        self.pipes[1].close.side_effect = ValueError('second')
        with self.assertRaisesRegex(TransportError, 'reader cleanup is incomplete') as caught:
            self.client.close()
        self.assertIs(caught.exception.__cause__, first)
        self.assertIn('stdout', ' '.join(caught.exception.__notes__))
        self.pipes[2].close.assert_called_once_with()
        self.assertEqual(reader.join.call_count, 2)
        self.assertFalse(self.client._cleanup_complete)

    def test_pipe_failure_does_not_replace_process_tree_error(self):
        from agentguard.core.safety import ResourceSafetyError
        primary = ResourceSafetyError('fixture process tree')
        self.client._process_tree.close.side_effect = primary
        self.pipes[0].close.side_effect = OSError('fixture')
        with self.assertRaises(ResourceSafetyError) as caught:
            self.client.close()
        self.assertIs(caught.exception, primary)
        self.assertIn('stdin', ' '.join(primary.__notes__))
        self.pipes[2].close.assert_called_once_with()
        self.assertFalse(self.client._cleanup_complete)


class TransportTests(unittest.TestCase):
    def test_registered_component_profile_reads_back_actual_native_resource_limits(self):
        from agentguard.core.transport import StdioClient
        code='MODE="ordinary"; TARGET='+repr(str(self.target))+'\n'+FIXTURE
        with StdioClient([sys.executable,'-I','-S','-u','-c',code],native_profile='component-v1') as client:
            actual=client._process_tree.resource_limits()
            self.assertEqual(actual['memory_bytes'],256*1024**2)
            self.assertEqual(actual['pids'],4)
            self.assertTrue(actual['kill_on_close'])
            self.assertEqual(client.request('echo',{'literal':'owned'}),{'echo':{'literal':'owned'}})

    def setUp(self):
        self.assertIsNotNone(StdioClient, 'bounded actual stdio transport is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-stdio-')
        self.addCleanup(self.temp.cleanup)
        self.target = Path(self.temp.name) / 'effect.txt'

    def client(self, mode='ordinary'):
        code = 'MODE=' + repr(mode) + '; TARGET=' + repr(str(self.target)) + '\n' + FIXTURE
        client = StdioClient([sys.executable, '-I', '-S', '-u', '-c', code], timeout=.8)
        self.addCleanup(client.close)
        return client

    def test_handshake_correlation_and_exact_unicode_arguments(self):
        client = self.client()
        result = client.request('fixture', {'text': '数据\n😀'})
        self.assertEqual(result, {'echo': {'text': '数据\n😀'}})
        client.close()
        self.assertIsNotNone(client.process.poll())

    def test_reply_lost_after_actual_effect_is_unknown_and_not_retried(self):
        client = self.client('lost')
        with self.assertRaises(TransportError):
            client.request('fixture', {'text': 'one'})
        self.assertEqual(self.target.read_text(), 'one actual effect')
        self.assertIsNotNone(client.process.poll())
        with self.assertRaises(TransportError):
            client.request('fixture', {'text': 'again'})

    def test_wrong_id_and_overflow_close_exact_owned_process(self):
        for mode in ('wrong', 'oversize'):
            with self.subTest(mode=mode):
                client = self.client(mode)
                with self.assertRaises(TransportError):
                    client.request('fixture', {})
                self.assertIsNotNone(client.process.poll())

    def test_stderr_without_newline_stays_bounded(self):
        client = self.client('stderr')
        self.assertEqual(client.request('fixture', {})['echo'], {})
        client.close()
        self.assertLessEqual(len(client.stderr), 8192)

    def test_server_not_reading_stdin_cannot_block_host_send_forever(self):
        client = self.client('no_read')
        with self.assertRaises(TransportError):
            client.request('fixture', {'text': 'x' * 100000})
        self.assertIsNotNone(client.process.poll())

    def test_reader_start_failure_reaps_created_process(self):
        import subprocess
        created = []
        original = subprocess.Popen
        def launch(*args, **kwargs):
            process = original(*args, **kwargs); created.append(process); return process
        with patch('agentguard.core.transport.subprocess.Popen', side_effect=launch), \
             patch('agentguard.core.transport.threading.Thread.start', side_effect=RuntimeError('fixture start failure')):
            with self.assertRaises(RuntimeError):
                self.client()
        self.assertEqual(len(created), 1)
        self.assertIsNotNone(created[0].poll())

    def test_observed_exchange_binds_actual_session_pid_request_and_response(self):
        client = self.client()
        observed = []
        result = client.request('fixture', {'text': 'literal 😀'}, observer=observed.append)
        self.assertEqual(result['echo']['text'], 'literal 😀')
        self.assertEqual([row['phase'] for row in observed], ['prepared', 'sent', 'returned'])
        self.assertTrue(all(row['process_id'] == client.process.pid for row in observed))
        self.assertTrue(all(row['instance_id'] == client.instance_id for row in observed))
        self.assertEqual(observed[0]['request']['id'], observed[-1]['response']['id'])
        self.assertEqual(observed[0]['request']['params'], {'text': 'literal 😀'})

    def test_lost_reply_has_exact_protocol_identity_and_unknown_evidence(self):
        client = self.client('lost')
        observed = []
        with self.assertRaises(TransportError):
            client.request('fixture', {'text': 'one'}, observer=observed.append)
        self.assertEqual([row['phase'] for row in observed], ['prepared', 'sent', 'unknown'])
        self.assertEqual(self.target.read_text(), 'one actual effect')
        self.assertTrue(all(row['rpc_id'] == observed[0]['rpc_id'] for row in observed))


if __name__ == '__main__':
    unittest.main()
