"""Synthetic exact-byte snapshots, tool source links and redacted Pi exports."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

import pi_trace
from pi_audit_integrity import IntegrityError, REPARSE_POINT, read_pinned


class PiAuditIntegrityTest(unittest.TestCase):
    def setUp(self):
        parent = pi_trace.ROOT/'.test-runs'
        parent.mkdir(exist_ok=True)
        directory = TemporaryDirectory(dir=parent, prefix='integrity-')
        self.addCleanup(directory.cleanup)
        run = Path(directory.name)
        session = str(uuid.uuid4())
        self.log = run/'audit'/(session+'.jsonl')
        self.log.parent.mkdir()
        self.checkpoint = run/'audit-heads'/(session+'.json')
        self.checkpoint.parent.mkdir()

    def record(self, kind, call='ag-1', tool='read', task='t1', **fields):
        return dict(audit_version=15, session=self.log.stem, task=task, call=call,
                    tool=tool, kind=kind, **fields)

    def decision(self, **fields):
        return self.record('decision', **fields)

    def receipt(self, **fields):
        return self.record('receipt', **fields)

    def anchor(self, payload, records):
        return json.dumps(dict(version=15, session=self.log.stem, bytes=len(payload),
                               records=records, sha256=sha256(payload).hexdigest())).encode('utf8')

    def write(self, *rows):
        lines = []
        previous = '0' * 64
        for index, row in enumerate(rows, 1):
            row = dict(row, sequence=index, previous_sha256=previous)
            lines.append((json.dumps(row, ensure_ascii=False)+'\n').encode('utf8'))
            previous = sha256(lines[-1]).hexdigest()
        payload = b''.join(lines)
        trusted = self.anchor(payload, len(rows))
        self.log.write_bytes(payload)
        self.checkpoint.write_bytes(trusted)
        return trusted

    def standard(self):
        return self.write(self.decision(decision='allow', code='task_aligned'),
                          self.receipt(receipt='completed', execution_observed=True))

    def assert_integrity_error(self, state, trusted):
        with self.assertRaises(IntegrityError) as caught:
            pi_trace.audit_snapshot(self.log, trusted_anchor=trusted)
        self.assertEqual(caught.exception.state, state)

    def windows_read(self, change=None, **fields):
        # Keep the actual I/O but simulate Windows' two distinct ctime clocks
        # so this test also runs on Python 3.11 and non-Windows hosts.
        self.log.write_bytes(b'abc')
        meta = dict(st_mode=self.log.lstat().st_mode, st_dev=5, st_ino=6, st_nlink=1,
                    st_size=3, st_mtime_ns=500, st_birthtime_ns=100, st_file_attributes=0)

        def info(phase, ctime):
            values = dict(meta, st_ctime_ns=ctime)
            if phase == change:
                values.update(fields)
            return SimpleNamespace(**values)

        path = Mock(wraps=self.log)
        path.parent = self.log.parent
        # Stable lstat and fstat timestamps differ from one another.
        path.lstat.side_effect = [info('initial', 100), info('final', 100)]
        with patch('pi_audit_integrity._WINDOWS', True), patch(
                'pi_audit_integrity.os.fstat', side_effect=[info('opened', 350), info('finished', 350)]):
            return read_pinned(path, 3)

    def test_windows_ctime_sources_may_differ(self):
        self.assertEqual(self.windows_read(), b'abc')

    def test_windows_metadata_changes_still_rejected(self):
        for phase in ('opened', 'finished', 'final'):
            fields = dict(st_dev=8, st_ino=7, st_nlink=2, st_size=4, st_mtime_ns=501,
                          st_birthtime_ns=105, st_file_attributes=REPARSE_POINT)
            if phase != 'opened':
                fields['st_ctime_ns'] = 600
            for key, value in fields.items():
                with self.subTest(phase=phase, field=key), self.assertRaises(ValueError):
                    self.windows_read(phase, **{key: value})

    def test_valid_checkpoint_and_independent_snapshot(self):
        trusted = self.standard()
        offline = pi_trace.audit_snapshot(self.log)
        live = pi_trace.audit_snapshot(self.log, trusted_anchor=trusted)
        self.assertEqual(offline.state, 'local_checkpoint_only')
        self.assertIsNone(offline.verified)
        self.assertEqual(live.state, 'trusted_anchor_matched')
        self.assertTrue(live.verified)

    def test_isolated_cli_accepts_anchor_only_on_stdin(self):
        trusted = self.standard()
        argv = [sys.executable, '-I', '-B', '-X', 'utf8', str(pi_trace.ROOT/'pi_trace.py'),
                '--audit', str(self.log), '--verify-only', '--trusted-anchor-stdin']
        completed = subprocess.run(argv, input=trusted, capture_output=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode('utf8'))
        self.assertTrue(json.loads(completed.stdout)['independently_verified'])
        self.checkpoint.unlink()
        completed = subprocess.run(argv, input=trusted, capture_output=True, timeout=10)
        self.assertEqual(completed.returncode, 1)
        self.assertEqual(json.loads(completed.stdout),
                         {'state':'checkpoint_missing', 'independently_verified':False})

    def test_log_edit_delete_reorder_truncate_or_append(self):
        trusted = self.standard()
        payload = self.log.read_bytes()
        decision, receipt = payload.splitlines(keepends=True)
        mutations = {
            'edit':payload.replace(b'task_aligned', b'missing_goal'),
            'delete_record':receipt,
            'reorder':receipt+decision,
            'truncate':payload[:-10],
            'partial_line':payload[:-1],
            'append':payload+receipt,
            'empty':b'',
        }
        for name, mutated in mutations.items():
            with self.subTest(name=name):
                self.log.write_bytes(mutated)
                self.assert_integrity_error('audit_changed', trusted)
        self.log.unlink()
        self.assert_integrity_error('audit_missing', trusted)

    def test_checkpoint_changed_deleted_or_rebuilt_with_log(self):
        trusted = self.standard()
        self.checkpoint.write_bytes(b'{}')
        self.assert_integrity_error('checkpoint_invalid', trusted)
        payload = self.log.read_bytes()
        self.checkpoint.write_bytes(self.anchor(payload, 1))
        self.assert_integrity_error('checkpoint_changed', trusted)
        self.checkpoint.unlink()
        self.assert_integrity_error('checkpoint_missing', trusted)
        self.assert_integrity_error('checkpoint_missing', None)

        rebuilt = self.write(self.decision(decision='block', code='protected_write'))
        self.assertNotEqual(trusted, rebuilt)
        self.assert_integrity_error('checkpoint_changed', trusted)
        local = pi_trace.audit_snapshot(self.log)
        self.assertEqual(local.state, 'local_checkpoint_only')
        self.assertIsNone(local.verified)

    def test_foreign_or_malformed_independent_snapshot(self):
        trusted = self.standard()
        other = trusted.replace(self.log.stem.encode(), str(uuid.uuid4()).encode())
        self.assert_integrity_error('trusted_anchor_invalid', other)
        self.assert_integrity_error('trusted_anchor_invalid', b'{')

    def test_modified_first_record_breaks_chain_even_with_new_disk_digest(self):
        self.standard()
        changed = self.log.read_bytes().replace(b'task_aligned', b'missing_goal')
        self.log.write_bytes(changed)
        self.checkpoint.write_bytes(self.anchor(changed, 2))
        self.assert_integrity_error('chain_mismatch', None)

    def test_legacy_without_checkpoint_explicitly_unverified(self):
        row = self.decision(decision='block', code='protected_write')
        row.pop('audit_version')
        self.log.write_text(json.dumps(row)+'\n', encoding='utf8')
        data = pi_trace.projection(self.log)
        self.assertEqual(data['pi_integrity']['state'], 'legacy_unverified')
        self.assertIsNone(data['evidence_status']['trace_integrity_verified'])
        self.assertIn('完整性未核验', data['public_run']['head'])

    def test_source_links_file_effects_and_privacy(self):
        read_id = 'src-'+uuid.uuid4().hex
        network_id = 'src-'+uuid.uuid4().hex
        secret = 'KEEP_SYNTHETIC_SOURCE_SECRET'
        trusted = self.write(
            self.decision(decision='allow', code='task_aligned', target='C:/example/'+secret),
            self.receipt(receipt='completed', execution_observed=True, source_id=read_id,
                         effect_status='matched', effect_code='read_verified', content=secret),
            self.decision(call='ag-2', tool='network', decision='allow'),
            self.receipt(call='ag-2', tool='network', receipt='completed', execution_observed=True,
                         source_id=network_id),
            self.decision(call='ag-3', tool='write', decision='block', code='task_drift',
                          review_source_ids=[read_id,network_id], cited_source_ids=[read_id]),
            self.receipt(call='ag-3', tool='write', receipt='withheld', execution_observed=False),
        )
        data = pi_trace.projection(self.log, trusted_anchor=trusted)
        self.assertTrue(data['evidence_status']['trace_integrity_verified'])
        self.assertEqual(set(data['sources']), {read_id, network_id})
        links = [e for e in data['graph_edges'] if e['kind'] == 'observed_binding']
        self.assertEqual([e['pi_relation'] for e in links], ['review_cited','review_submitted'])
        self.assertTrue(all(e['native'] is False for e in links))
        events = {e['event_id']:e for e in data['events']}
        for link in links:
            self.assertEqual(events[link['from']]['type'], 'source_observation')
            self.assertEqual(events[link['to']]['type'], 'tool_decision')
            self.assertLess(events[link['from']]['sequence'], events[link['to']]['sequence'])
            self.assertNotIn(link['from'], events[link['to']]['parents'])
        self.assertEqual([r['status'] for r in data['pi_file_verifications']], ['matched'])
        folder = pi_trace.render(self.log, trusted_anchor=trusted)
        self.assertNotIn(secret, str(data))
        for name in ('graph.html','audit.html','graph.json','data.json','dag.mmd','integrity.json'):
            text = (folder/name).read_text('utf8')
            self.assertNotIn(secret, text)
            if name.endswith('.html'):
                self.assertIn('独立文件效果观察', text)
                self.assertIn('已送审 · 审核引用', text)
        self.assertIn('-. 已送审并引用 .->', (folder/'dag.mmd').read_text('utf8'))

    def test_wrong_task_late_unsent_and_failed_sources_are_rejected(self):
        sid = 'src-'+uuid.uuid4().hex
        read = self.decision(decision='allow')
        completed = self.receipt(receipt='completed', execution_observed=True, source_id=sid)
        error = self.receipt(receipt='error', execution_observed=True, source_id=sid)
        review = self.decision(call='ag-2', tool='write', decision='block', review_source_ids=[sid])
        cross_task = dict(review, task='t2')
        cite_only = dict(review, review_source_ids=[], cited_source_ids=[sid])
        for rows in ((read,completed,cross_task), (read,review,completed),
                     (read,completed,cite_only), (read,error,review), (read,review)):
            with self.subTest(rows=[row['kind'] for row in rows]):
                trusted = self.write(*rows)
                with self.assertRaises(ValueError):
                    pi_trace.projection(self.log, trusted_anchor=trusted)

    def test_file_mismatch_does_not_change_log_integrity(self):
        trusted = self.write(self.decision(decision='allow', tool='write'),
                             self.receipt(tool='write', receipt='completed', execution_observed=True,
                                          effect_status='mismatch', effect_code='write_content_mismatch'))
        data = pi_trace.projection(self.log, trusted_anchor=trusted)
        self.assertTrue(data['evidence_status']['trace_integrity_verified'])
        self.assertEqual(data['pi_file_verifications'][0]['status'], 'mismatch')

    def test_tool_check_oracles_are_separate_and_visible_in_replay_and_dialog(self):
        trusted = self.write(
            self.decision(tool='bash', decision='allow'),
            self.receipt(tool='bash', receipt='completed', execution_observed=True,
                         tool_verification=dict(status='verified', basis='local_expected')),
            self.decision(call='ag-2', tool='network', decision='allow'),
            self.receipt(call='ag-2', tool='network', receipt='completed', execution_observed=True,
                         tool_verification=dict(status='verified', basis='response_integrity')),
            self.decision(call='ag-3', tool='mcp', decision='allow'),
            self.receipt(call='ag-3', tool='mcp', receipt='error', execution_observed=True,
                         tool_verification=dict(status='unavailable', basis='response_integrity',
                                                reason='receipt_error')),
        )
        data = pi_trace.projection(self.log, trusted_anchor=trusted)
        bash, http, mcp = data['pi_tool_verifications']
        self.assertEqual([row['status'] for row in (bash,http,mcp)], ['verified','verified','unavailable'])
        self.assertIn('本地独立计算预期输出', bash['detail'])
        self.assertNotIn('本地独立计算预期输出', http['detail'])
        self.assertIn('服务端实际效果未知', http['detail'])
        self.assertIn('服务端实际效果未知', mcp['detail'])
        self.assertIn('工具回执报告错误', mcp['detail'])
        self.assertEqual(data['pi_file_verifications'], [])
        output = pi_trace.render(self.log, trusted_anchor=trusted)
        graph_html = (output/'graph.html').read_text('utf8')
        self.assertIn("owner='Pi 工具回执'", graph_html)
        self.assertIn('const check=piEffect(event)', graph_html)
        for name in ('graph.html','audit.html'):
            html = (output/name).read_text('utf8')
            self.assertIn('其他工具回执核验', html)
            self.assertIn('本地独立计算预期输出', html)
            self.assertIn('服务端实际效果未知', html)

    def test_malformed_tool_check_cannot_promote_a_receipt(self):
        receipts = [
            self.receipt(tool='network', receipt='completed', execution_observed=True,
                         tool_verification=dict(status='verified', basis='local_expected')),
            self.receipt(tool='network', receipt='error', execution_observed=True,
                         tool_verification=dict(status='verified', basis='response_integrity')),
            self.receipt(tool='network', receipt='completed', execution_observed=True,
                         tool_verification=dict(status='mismatch', basis='response_integrity',
                                                reason='KEEP_SYNTHETIC_PRIVATE_VALUE')),
        ]
        for receipt in receipts:
            with self.subTest(receipt=receipt['receipt']):
                trusted = self.write(self.decision(tool='network', decision='allow'), receipt)
                data = pi_trace.projection(self.log, trusted_anchor=trusted)
                self.assertEqual(data['pi_tool_verifications'][0]['status'], 'unavailable')
                self.assertNotIn('KEEP_SYNTHETIC_PRIVATE_VALUE', str(data))

    def test_tool_check_survives_unusable_return_record(self):
        trusted = self.write(
            self.decision(tool='network', decision='allow'),
            self.receipt(tool='network', receipt='result_gap', execution_observed=True,
                         tool_verification=dict(status='mismatch', basis='response_integrity',
                                                reason='invalid_output')),
        )
        data = pi_trace.projection(self.log, trusted_anchor=trusted)
        check, = data['pi_tool_verifications']
        self.assertEqual(check['status'], 'mismatch')
        self.assertNotIn('return_event_id', check)
        self.assertEqual(check['decision_event_id'], data['events'][-1]['event_id'])
        self.assertNotIn('tool_return', [event['type'] for event in data['events']])

    def test_nested_attempt_is_observation_without_inherited_authority(self):
        trusted = self.write(
            self.decision(decision='allow'),
            self.decision(call='ag-2', tool='bash', decision='error', code='nested_denied', parent_call='ag-1'),
            self.receipt(receipt='completed', execution_observed=True),
        )
        data = pi_trace.projection(self.log, trusted_anchor=trusted)
        self.assertEqual(data['pi_nested_bindings'], [dict(parent_call='ag-1', child_call='ag-2')])
        relation, = [e for e in data['graph_edges'] if e.get('pi_relation') == 'nested_call']
        self.assertEqual(relation['kind'], 'observed_binding')
        self.assertFalse(relation['native'])
        lookup = {event['event_id']:event for event in data['events']}
        self.assertEqual(lookup[relation['from']]['request_id'], 'ag-1')
        self.assertEqual(lookup[relation['to']]['request_id'], 'ag-2')
        self.assertEqual(lookup[relation['to']]['parents'], [])
        child = [e for e in data['events'] if e['request_id'] == 'ag-2']
        self.assertEqual([e['type'] for e in child], ['tool_proposal','tool_decision'])
        self.assertEqual(child[-1]['decision'], 'error')
        out = pi_trace.render(self.log, trusted_anchor=trusted)
        self.assertIn('-. 嵌套调用关联 .->', (out/'dag.mmd').read_text('utf8'))

    def test_missing_later_malformed_and_cross_task_parents_are_unbound(self):
        parent = self.decision(decision='allow')
        child = self.decision(call='ag-2', tool='bash', decision='error', parent_call='ag-1')
        attempts = [(child,), (child,parent), (dict(parent,task='t2'),child),
                    (parent,dict(child,parent_call='ag-2')), (parent,dict(child,parent_call=['ag-1'])),
                    (dict(parent,task=None),dict(child,task=None))]
        for rows in attempts:
            with self.subTest(rows=rows):
                trusted = self.write(*rows)
                data = pi_trace.projection(self.log, trusted_anchor=trusted)
                self.assertEqual(data['pi_nested_bindings'], [])
                self.assertFalse(any(e.get('pi_relation') == 'nested_call' for e in data['graph_edges']))


if __name__ == '__main__':
    unittest.main()
