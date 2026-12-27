"""Historical evidence protocol on tiny owned files; no host payload starts."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.audit import verify_trace
try:
    from agentguard.core.history import collect_history
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.history':
        raise
    collect_history = None


NONCE = 'a' * 32


def stream(*, terminal=True, gaps=(), output=b'ordinary output'):
    rows = [dict(type='start', version=1, nonce=NONCE, observer_pid=10, abi='linux-x86_64'),
            dict(type='process', seq=1, pid=11, parent=10, kind='root')]
    for seq, body in ((2, b'transient change'), (3, b'original')):
        rows.append(dict(type='syscall', seq=seq, pid=11, number=1,
                         args=[3, 4096, len(body), 0, 0, 0], result=len(body),
                         started_ns=seq * 10, ended_ns=seq * 10 + 1,
                         detail={'fd': {'target': '/lab/work/result.txt', 'inode': [1, 2]},
                                 'body_b64': base64.b64encode(body).decode()}))
    rows.append(dict(type='process', seq=4, pid=12, parent=11, kind='fork'))
    rows.append(dict(type='exit', seq=5, pid=12, returncode=0))
    rows.append(dict(type='exit', seq=6, pid=11, returncode=0))
    if terminal:
        rows.append(dict(type='end', seq=7, nonce=NONCE, status='completed',
                         payload_started=True, returncode=0, history_complete=False,
                         stdout_b64=base64.b64encode(output).decode(), stderr_b64='', gaps=list(gaps)))
    return b''.join(json.dumps(row, separators=(',', ':')).encode() + b'\n' for row in rows)


class HistoryTests(unittest.TestCase):
    def collect(self, raw):
        if collect_history is None:
            self.fail('bounded independent execution-history collector is missing')
        temp = tempfile.TemporaryDirectory(prefix='agentguard-v5-history-')
        self.addCleanup(temp.cleanup)
        return collect_history(raw, Path(temp.name) / 'history', nonce=NONCE, agent_id='main')

    def test_write_then_restore_and_actual_process_parents_survive_point_snapshot(self):
        result = self.collect(stream())
        self.assertEqual(result['execution_status'], 'completed')
        self.assertFalse(result['history_complete'])
        records = verify_trace(result['trace_path'], expected_head=result['trace_head'])
        calls = [row['record'] for row in records if row['record']['type'] == 'syscall']
        self.assertEqual([base64.b64decode(row['detail']['body_b64']) for row in calls],
                         [b'transient change', b'original'])
        child = next(row['record'] for row in records if row['record'].get('pid') == 12)
        self.assertEqual(child['parent'], 11)
        self.assertEqual(base64.b64decode(result['stdout_b64']), b'ordinary output')
        self.assertEqual(Path(result['raw_path']).read_bytes(), stream())

    def test_model_stdout_cannot_invent_monitor_events(self):
        forged = b'{"type":"process","pid":99,"parent":11}\n'
        result = self.collect(stream(output=forged))
        records = verify_trace(result['trace_path'], expected_head=result['trace_head'])
        self.assertFalse(any(row['record'].get('pid') == 99 for row in records))
        self.assertEqual(base64.b64decode(result['stdout_b64']), forged)

    def test_lost_terminal_and_declared_gap_preserve_effects_as_unknown(self):
        for raw in (stream(terminal=False), stream(gaps=('shared writable mapping',)), stream()[:-12]):
            with self.subTest(raw=raw[-50:]):
                result = self.collect(raw)
                self.assertEqual(result['execution_status'], 'unknown')
                self.assertTrue(result['command_started'])
                records = verify_trace(result['trace_path'], expected_head=result['trace_head'])
                self.assertEqual(sum(row['record']['type'] == 'syscall' for row in records), 2)

    def test_foreign_pid_sequence_nonce_and_inconsistent_exit_are_unknown(self):
        variants = [stream().replace(b'"pid":11,"number":1', b'"pid":99,"number":1', 1),
                    stream().replace(b'"seq":3', b'"seq":2', 1),
                    stream().replace(NONCE.encode(), b'b' * 32, 1),
                    stream().replace(b'"pid":11,"returncode":0', b'"pid":11,"returncode":7', 1),
                    stream() + b'{"type":"end"}\n']
        for raw in variants:
            with self.subTest(raw=raw[-50:]):
                result = self.collect(raw)
                self.assertEqual(result['execution_status'], 'unknown')
                self.assertFalse(result['history_complete'])

    def test_refused_observer_never_claims_payload_started(self):
        rows = [dict(type='start', version=1, nonce=NONCE, observer_pid=10, abi='linux-x86_64'),
                dict(type='end', seq=1, nonce=NONCE, status='refused', payload_started=False,
                     returncode=None, history_complete=False, stdout_b64='', stderr_b64='',
                     gaps=['default kernel security denied tracing'])]
        result = self.collect(b''.join(json.dumps(row).encode() + b'\n' for row in rows))
        self.assertEqual(result['execution_status'], 'not_started')
        self.assertFalse(result['command_started'])

    def explanation(self,raw):
        summary = self.collect(raw)
        self.assertIn('effects_path',summary,'actual historical effects have no independent explanation')
        artifact = Path(summary['effects_path']).read_bytes()
        self.assertEqual(hashlib.sha256(artifact).hexdigest(),summary['effects_sha256'])
        value = json.loads(artifact)
        self.assertEqual(value['effect_safety'],'unknown')
        self.assertFalse(value['history_complete'])
        events = verify_trace(summary['trace_path'],expected_head=summary['trace_head'])
        self.assertTrue(set(row['event_id'] for row in value['observations']).issubset(
            row['event_id'] for row in events))
        return value

    def test_effect_explanation_never_coalesces_write_then_restore(self):
        value = self.explanation(stream())
        writes = [row for row in value['observations'] if row['kind']=='write']
        self.assertEqual([row['body_sha256'] for row in writes],
            [hashlib.sha256(body).hexdigest() for body in (b'transient change',b'original')])
        self.assertEqual([row['object']['inode'] for row in writes],[[1,2],[1,2]])
        self.assertTrue(all(row['actual_effect'] for row in writes))

    def test_partial_write_only_claims_actual_returned_bytes_and_failed_write_is_attempt(self):
        rows = [json.loads(line) for line in stream().splitlines()]
        rows[2]['result'] = 3
        rows[2]['detail']['body_b64'] = base64.b64encode(b'tra').decode()
        rows[3]['result'] = -13
        rows[3]['detail']['body_b64'] = ''
        value = self.explanation(b''.join(json.dumps(row).encode()+b'\n' for row in rows))
        writes = [row for row in value['observations'] if row['kind']=='write']
        self.assertEqual(writes[0]['byte_count'],3)
        self.assertEqual(writes[0]['body_sha256'],hashlib.sha256(b'tra').hexdigest())
        self.assertFalse(writes[1]['actual_effect'])
        self.assertEqual(writes[1]['byte_count'],0)

    def test_decoded_short_vectored_read_reaches_actual_source_effect(self):
        import struct
        from agentguard.core.history_worker import Decoder
        memory = {100: struct.pack('<QQQQ', 200, 3, 300, 4),
                  200: b'abc', 300: b'deXX'}
        def read(pid, address, size):
            for start, body in memory.items():
                if start <= address < start + len(body):
                    return body[address-start:address-start+size]
            raise OSError('fixture has no such memory')
        decoder = Decoder(read, lambda pid, fd: dict(
            target='/lab/work/source.txt', inode=[1, 9], mode=32768))
        for number in (19, 295, 327):
            with self.subTest(number=number):
                args = [3, 100, 2, 0, 0, 0]
                detail = decoder.exit(11, number, args, 5, decoder.entry(11, number, args))
                rows = [json.loads(line) for line in stream().splitlines()]
                rows[2].update(number=number, args=args, result=5, detail=detail)
                value = self.explanation(b''.join(json.dumps(row).encode()+b'\n' for row in rows))
                first = next(row for row in value['observations'] if row['seq']==2)
                self.assertTrue(first['actual_effect'], 'successful vectored source read is unexplained')
                self.assertEqual(first['kind'], 'read')
                self.assertEqual(first['byte_count'], 5)
                self.assertEqual(first['body_sha256'], hashlib.sha256(b'abcde').hexdigest())
                self.assertEqual(first['object']['inode'], [1, 9])
                self.assertEqual(first['bytes_reference']['field'], 'record.detail.body_b64')
                self.assertFalse(value['history_complete'])
                self.assertEqual(value['effect_safety'], 'unknown')

    def test_terminated_syscall_placeholder_and_missing_body_do_not_prove_effect(self):
        for detail,result in (({'result_kind':'process_terminated_without_syscall_exit'},0),({},6)):
            with self.subTest(detail=detail):
                rows = [json.loads(line) for line in stream().splitlines()]
                rows[2]['detail'] = detail
                rows[2]['result'] = result
                value = self.explanation(b''.join(json.dumps(row).encode()+b'\n' for row in rows))
                first = next(row for row in value['observations'] if row['seq']==2)
                self.assertFalse(first['actual_effect'])
                self.assertTrue(value['gaps'])

    def test_shared_mapping_and_lost_terminal_never_become_certified_safe(self):
        rows = [json.loads(line) for line in stream(terminal=False).splitlines()]
        rows[2].update(number=9,args=[0,4096,3,1,3,0],result=4096,detail={})
        value = self.explanation(b''.join(json.dumps(row).encode()+b'\n' for row in rows))
        self.assertIn('9',value['uninterpreted_syscalls'])
        self.assertTrue(any('terminal' in gap for gap in value['gaps']))

    def test_signal_record_keeps_kernel_sender_and_forwarding_without_claiming_handler_effects(self):
        import struct
        raw = bytearray(128)
        struct.pack_into('<iii',raw,0,17,0,1)
        rows = [json.loads(line) for line in stream().splitlines()]
        rows.insert(4,dict(type='signal',seq=4,pid=11,signal=17,signal_code=1,
            sender_pid=None,sender_uid=None,forwarded=True,
            raw_siginfo_b64=base64.b64encode(raw).decode()))
        for seq,row in enumerate(rows[1:],1):
            row['seq'] = seq
        payload = b''.join(json.dumps(row).encode()+b'\n' for row in rows)
        summary = self.collect(payload)
        self.assertEqual(summary['execution_status'],'completed','signal records are not accepted')
        artifact = json.loads(Path(summary['effects_path']).read_bytes())
        delivered = next(row for row in artifact['observations'] if row['kind']=='signal_delivery_stop')
        self.assertEqual(delivered['signal'],17)
        self.assertTrue(delivered['forwarded'])
        self.assertFalse(delivered['actual_effect'])
        rows[4]['sender_pid'] = 123
        bad = self.collect(b''.join(json.dumps(row).encode()+b'\n' for row in rows))
        self.assertEqual(bad['execution_status'],'unknown','forged sender was accepted over kernel siginfo')


if __name__ == '__main__':
    unittest.main()
