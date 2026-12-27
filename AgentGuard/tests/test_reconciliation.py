"""Trusted file-effect reconciliation uses real owned files, never replay."""
from agentguard.infrastructure.resources import resource_path
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from uuid import UUID
from unittest.mock import patch

from agentguard.core.audit import TraceLog, verify_trace
from agentguard.core.authority import Authority, DispatchFrame, Grant, TaskContract, ToolRequest
from agentguard.core.backend import BoundFileBackend
from agentguard.core.memory import FileResponsibilities
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import ReviewCall
try:
    from agentguard.core.reconciliation import EffectReconciler
except ImportError:
    EffectReconciler = None


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(EffectReconciler, 'trusted-host effect reconciliation is missing')
        self.temp = tempfile.TemporaryDirectory(prefix='agentguard-reconcile-')
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.root, self.control = base/'business', base/'control'
        self.root.mkdir(); self.control.mkdir()
        (resource_path(self.root, 'out.txt')).write_text('old bytes', encoding='utf-8')
        self.objects = ObjectRegistry(self.root, owner='team')
        self.output = self.objects.resolve('file', 'out.txt')
        self.ledger = SourceLedger()
        self.secret = self.ledger.register('FAKE_RECONCILIATION_PRIVATE', 'document', 'fixture://private',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        self.contract = TaskContract('reconcile-task', 'main', 'write owned output', 'summary', 1,
            (Grant('write', (self.output.resource_id,), ('summary',), ('team',)),))
        policy = compile_policy(dict(version=1, rules=[dict(id='owned',
            when={'eq': {'field': 'task.purpose', 'value': 'summary'}}, decision='allow',
            risk='low', reason='owned fixture task')]))
        self.authority = Authority(self.contract, policy, self.objects, self.ledger)
        self.responsibilities = FileResponsibilities.open_private(self.control, self.ledger)
        self.reconciler = EffectReconciler(self.control, self.root,
            authority=self.authority, file_responsibilities=self.responsibilities)
        self.trace_path = self.control/'trace-fixture.jsonl'
        self.trace = TraceLog(self.trace_path)
        self.request = ToolRequest.make('write-once', 'fs.write',
            dict(path='out.txt', content=self.secret.text))
        self.frame = DispatchFrame(self.request, self.output, (self.secret.source_id,),
            self.contract.task_id, self.contract.agent_id, self.contract.version, self.contract.purpose)
        self.proposal = self.event('tool_proposal', request_id=self.request.request_id,
            tool=self.request.tool, arguments=self.request.arguments(), source_ids=list(self.frame.source_ids))
        self.decision = self.event('tool_decision', parents=(self.proposal,),
            request_id=self.request.request_id, decision='allow', risk='low', reasons=['owned task'], rule_ids=['owned'])

    def event(self, kind, *, parents=(), **values):
        return self.trace.append(dict(type=kind, agent_id='main', parents=list(parents), **values))

    def pending(self, *, call_history=()):
        history = {} if not call_history else dict(call_history=call_history)
        return self.reconciler.create_pending(self.frame, trace_path=self.trace_path,
                                              expected_trace_head=self.trace.head, **history)

    def dispatch_event(self):
        return self.event('tool_dispatch', parents=(self.decision,),
            request_id=self.request.request_id, tool=self.request.tool, arguments=self.request.arguments(),
            resource_id=self.output.resource_id, resource_identity=self.output.identity,
            actual_locator=self.output.locator, task_id=self.frame.task_id,
            task_version=self.frame.task_version, purpose=self.frame.purpose, source_ids=list(self.frame.source_ids))

    def dispatch(self, *, write=True, call_history=()):
        marker = self.pending(call_history=call_history)
        dispatch = self.dispatch_event()
        if write:
            BoundFileBackend(self.root).invoke('fs.write', self.request.arguments(), self.output)
        self.unknown = self.event('dispatch_unknown', parents=(dispatch,),
            request_id=self.request.request_id, error_type='TransportError')
        return marker

    def inspect(self, marker):
        return self.reconciler.inspect(marker, trace_path=self.trace_path, expected_trace_head=self.trace.head)

    def resolve(self, inspection):
        return self.reconciler.resolve(inspection, confirmation=inspection.confirmation,
            reason='Human checked the exact owned file and acknowledges that the past reply remains unknown.')

    def resumed_history(self, **limits):
        method = getattr(self.reconciler, 'resumed_history', None)
        self.assertTrue(callable(method), 'public sealed-prefix history restoration is missing')
        return method(**limits)

    def historical_calls(self):
        parent = self.ledger.register('FAKE_HISTORY_ONLY_PRIVATE', 'document', 'fixture://history-only',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        dependency = self.ledger.derive('historical private output', (parent.source_id,))
        previous = ReviewCall.make('earlier-unknown', 'fs.read', dict(path='out.txt'),
            agent_id='main', status='unknown', task=self.contract,
            result=dict(state='unknown', error_type='EarlierGap'),
            dependency_ids=(dependency.source_id,)).as_dict()
        current = ReviewCall.make(self.request.request_id, self.request.tool, self.request.arguments(),
            agent_id='main', status='proposed', task=self.contract,
            dependency_ids=self.frame.source_ids).as_dict()
        return (previous, current), (parent.source_id, dependency.source_id)

    def large_history(self):
        text = 'FAKE_FULL_WEB_FACTS_LINE\n'*5000
        web = self.ledger.register(text, 'document', 'fixture://full-web')
        self.frame = replace(self.frame, source_ids=(*self.frame.source_ids, web.source_id))
        previous = ReviewCall.make('earlier-full-web', 'fs.read', dict(path='material.txt'),
            agent_id='main', status='completed', task=self.contract,
            result=dict(state='allow', source_id=web.source_id,
                result=dict(structuredContent=dict(body=text)))).as_dict()
        current = ReviewCall.make(self.request.request_id, self.request.tool, self.request.arguments(),
            agent_id='main', status='proposed', task=self.contract,
            dependency_ids=self.frame.source_ids).as_dict()
        return text, (previous, current)

    def test_large_marker_keeps_full_web_after_actual_write_lost_reply_and_reopen(self):
        text, snapshots = self.large_history()
        marker = self.dispatch(call_history=snapshots)
        persisted = json.loads(marker.read_text(encoding='utf-8'))
        refs = persisted['evidence_refs']
        self.assertEqual(len(refs), 3)
        self.assertEqual(refs['source_bundle'], refs['history_source_bundle'])
        self.assertEqual(len(tuple(self.control.glob('effect-evidence-*.json'))), 2)
        for evidence in (marker, *self.control.glob('effect-evidence-*.json')):
            self.assertLessEqual(evidence.stat().st_size, 256*1024)
        stamp = (resource_path(self.root, 'out.txt')).stat().st_mtime_ns
        receipt = self.resolve(self.inspect(marker))
        reopened = EffectReconciler(self.control, self.root, authority=self.authority,
            file_responsibilities=self.responsibilities)
        item, = reopened.resumed_history()
        self.assertEqual(item['call_history'][0], snapshots[0])
        self.assertEqual(item['call_history'][0]['result']['result']['structuredContent']['body'], text)
        self.assertIn(text, [source['text'] for source in item['history_source_bundle']['sources']])
        self.assertEqual(item['call_history'][1]['status'], 'unknown')
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).stat().st_mtime_ns, stamp, 'reconciliation replayed the write')

    def test_large_evidence_missing_tampered_and_partial_fail_closed(self):
        _, snapshots = self.large_history()
        marker = self.dispatch(call_history=snapshots)
        refs = json.loads(marker.read_text(encoding='utf-8'))['evidence_refs']
        path = self.control/refs['source_bundle']['name']
        original = path.read_bytes()
        for raw in (None, original.replace(b'FAKE_FULL_WEB', b'FORGED_WEB__', 1), original[:40]):
            with self.subTest(kind='missing' if raw is None else len(raw)):
                if raw is None:
                    path.unlink()
                else:
                    path.write_bytes(raw)
                with self.assertRaises((ValueError, RuntimeError, OSError)):
                    self.inspect(marker)
                path.write_bytes(original)
        self.assertEqual(self.inspect(marker).as_dict()['disposition'], 'postcondition_present')

    def test_orphan_evidence_and_partial_evidence_creation_keep_fence_closed(self):
        _, snapshots = self.large_history()
        write = self.reconciler._write_private
        def partial(path, raw):
            if path.name.startswith('effect-evidence-'):
                write(path, raw[:40])
                raise OSError('fixture crash during private evidence creation')
            return write(path, raw)
        with patch.object(self.reconciler, '_write_private', side_effect=partial), self.assertRaises(OSError):
            self.pending(call_history=snapshots)
        self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())
        self.assertTrue(tuple(self.control.glob('effect-evidence-*.json')))
        with self.assertRaises(RuntimeError):
            EffectReconciler(self.control, self.root).require_resolved()
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'old bytes')

    def test_extra_unindexed_evidence_fails_closed(self):
        self.resolve(self.inspect(self.dispatch()))
        (self.control/('effect-evidence-'+'f'*64+'.json')).write_text('{}', encoding='utf-8')
        with self.assertRaises(RuntimeError):
            self.reconciler.require_resolved()

    def test_source_block_over_single_record_budget_refuses_before_evidence_creation(self):
        _, snapshots = self.large_history()
        extra = self.ledger.register('F'*160000, 'document', 'fixture://too-large-source-bundle')
        self.frame = replace(self.frame, source_ids=(*self.frame.source_ids, extra.source_id))
        current = ReviewCall.make(self.request.request_id, self.request.tool, self.request.arguments(),
            agent_id='main', status='proposed', task=self.contract,
            dependency_ids=self.frame.source_ids).as_dict()
        with self.assertRaises(ValueError):
            self.pending(call_history=(snapshots[0], current))
        self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())
        self.assertEqual(tuple(self.control.glob('effect-evidence-*.json')), ())

    def test_total_evidence_budget_refuses_before_any_durable_file(self):
        with patch('agentguard.core.reconciliation._MAX_EVIDENCE_BYTES', 1024, create=True):
            with self.assertRaises(ValueError):
                self.pending()
        self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())
        self.assertEqual(tuple(self.control.glob('effect-evidence-*.json')), ())

    def test_total_evidence_budget_refuses_partial_receipt_and_keeps_unknown(self):
        _, snapshots = self.large_history()
        marker = self.dispatch(call_history=snapshots)
        inspection = self.inspect(marker)
        size = sum(path.stat().st_size for path in self.control.iterdir()
            if path.name.startswith(('pending-effect-', 'effect-evidence-')))
        with patch('agentguard.core.reconciliation._MAX_EVIDENCE_BYTES', size+1, create=True):
            with self.assertRaises(ValueError):
                self.resolve(inspection)
        self.assertEqual(tuple(self.control.glob('effect-receipt-*.json')), ())
        with self.assertRaises(RuntimeError):
            self.reconciler.require_resolved()

    def test_first_marker_reserves_journal_and_anchor_inventory_slots(self):
        count = len(tuple(self.control.iterdir()))
        for index in range(1024-count-3):
            (self.control/('unrelated-fixture-'+str(index))).touch()
        with self.assertRaises(ValueError):
            self.pending()
        self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())

    def test_resumed_history_returns_only_sealed_manual_prefix_and_preserves_unknown(self):
        receipt = self.resolve(self.inspect(self.dispatch()))
        suffix = self.event('host_note', reason='suffix is outside the authenticated receipt prefix')
        history = self.resumed_history()
        self.assertEqual(len(history), 1)
        item = history[0]
        self.assertEqual(item['trace_path'], str(self.trace_path))
        self.assertEqual(item['trace_head'], receipt['trace_head'])
        self.assertEqual(item['receipt'], receipt)
        self.assertEqual(item['records'][-1]['hash'], receipt['trace_head'])
        self.assertEqual(item['records'][-1]['type'], 'dispatch_unknown')
        self.assertNotIn(suffix, {row['event_id'] for row in item['records']})
        self.assertFalse(item['history_retained'])
        self.assertEqual(item['call_history'], ())
        self.assertIsNone(item['history_source_bundle'])

    def test_resumed_history_retains_snapshot_tasks_results_and_dependency_ancestors(self):
        snapshots, historical_ids = self.historical_calls()
        marker = self.dispatch(call_history=snapshots)
        original = json.loads(marker.read_text(encoding='utf-8'))
        self.assertEqual(original['source_ids'], list(self.frame.source_ids))
        receipt = self.resolve(self.inspect(marker))
        item, = self.resumed_history()
        self.assertTrue(item['history_retained'])
        previous, current = item['call_history']
        self.assertEqual(previous, snapshots[0])
        self.assertEqual(current['task'], snapshots[1]['task'])
        self.assertEqual(current['status'], 'unknown')
        self.assertEqual(current['result'], dict(state='unknown', request_id=self.request.request_id,
            event_id=self.unknown, error_type='TransportError'))
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertTrue(set(historical_ids).issubset(
            {source['source_id'] for source in item['history_source_bundle']['sources']}))
        self.assertEqual(original['call_history'][1]['status'], 'proposed', 'sealed marker snapshot was rewritten')
        item['call_history'][0]['task']['goal'] = 'caller mutation'
        item['records'][0]['type'] = 'caller mutation'
        again, = self.resumed_history()
        self.assertEqual(again['call_history'][0]['task'], snapshots[0]['task'])
        self.assertEqual(again['records'][0]['type'], 'tool_proposal')

    def test_resumed_history_does_not_parse_or_authenticate_later_partial_suffix(self):
        receipt = self.resolve(self.inspect(self.dispatch()))
        with self.trace_path.open('ab') as stream:
            stream.write(b'{"untrusted-partial-suffix":')
        item, = self.resumed_history()
        self.assertEqual(item['records'][-1]['hash'], receipt['trace_head'])
        self.assertEqual(item['records'][-1]['type'], 'dispatch_unknown')

    def test_result_and_artifact_sources_retain_their_exclusive_ancestors(self):
        snapshots, _ = self.historical_calls()
        read_parent = self.ledger.register('FAKE_EARLIER_READ_PRIVATE', 'document', 'fixture://earlier-read',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        read_result = self.ledger.derive('earlier read result', (read_parent.source_id,))
        artifact_parent = self.ledger.register('FAKE_ARTIFACT_PRIVATE', 'document', 'fixture://artifact',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        artifact = self.ledger.derive('earlier artifact result', (artifact_parent.source_id,))
        previous = dict(snapshots[0], status='completed', result=dict(
            state='allow', source_id=read_result.source_id,
            artifacts=[dict(artifact_id='earlier-artifact', source_id=artifact.source_id),
                       dict(artifact_id='without-source')]))
        previous.pop('dependency_ids')
        marker = self.dispatch(call_history=(previous, snapshots[1]))
        self.resolve(self.inspect(marker))
        reopened = EffectReconciler(self.control, self.root, authority=self.authority,
            file_responsibilities=self.responsibilities)
        item, = reopened.resumed_history()
        self.assertEqual(item['call_history'][0], previous)
        sources = {source['source_id']: source for source in item['history_source_bundle']['sources']}
        for source in (read_parent, read_result, artifact_parent, artifact):
            with self.subTest(source_id=source.source_id):
                self.assertIn(source.source_id, sources)
                self.assertEqual(sources[source.source_id], source.as_dict())
        self.assertEqual(json.loads(marker.read_text(encoding='utf-8'))['source_ids'],
                         list(self.frame.source_ids), 'historical outputs must not alter dispatch inputs')
        self.assertEqual(item['call_history'][1]['status'], 'unknown')

    def test_result_and_artifact_source_references_require_registered_host_ids(self):
        snapshots, _ = self.historical_calls()
        foreign = SourceLedger().register('foreign output', 'document', 'fixture://foreign')
        for sid in ('unregistered', foreign.source_id, '', None, [], {}, True):
            for result in (dict(source_id=sid), dict(artifacts=[dict(source_id=sid)])):
                with self.subTest(result=result), self.assertRaises(ValueError):
                    self.pending(call_history=(dict(snapshots[0], result=result), snapshots[1]))
                self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())

    def test_resumed_history_revalidates_result_sources_against_sealed_bundle(self):
        snapshots, _ = self.historical_calls()
        marker = self.dispatch(call_history=snapshots)
        excluded = self.ledger.register('not in the original retained graph', 'document', 'fixture://excluded')
        value = json.loads(marker.read_text(encoding='utf-8'))
        value['call_history'][0]['result']['source_id'] = excluded.source_id
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
        marker.write_bytes(raw)
        # Authentic old-host fixture: its result referenced a live ledger source
        # that was omitted from the sealed history graph. Live state cannot fill it.
        rows = dict(self.reconciler._store._read())
        rows[value['effect_id']] = dict(rows[value['effect_id']], marker_sha256=hashlib.sha256(raw).hexdigest())
        self.reconciler._store._commit(rows)
        self.reconciler._store.save_private_head()
        self.resolve(self.inspect(marker))
        with self.assertRaises(ValueError):
            self.resumed_history()

    def test_resumed_history_rejects_prefix_receipt_and_root_tampering(self):
        receipt = self.resolve(self.inspect(self.dispatch()))
        original = self.trace_path.read_bytes()
        self.trace_path.write_bytes(original.replace(b'TransportError', b'ForgedError', 1))
        with self.assertRaises(ValueError): self.resumed_history()
        self.trace_path.write_bytes(original)
        receipt_path = self.control/receipt['receipt_name']
        raw_receipt = receipt_path.read_bytes()
        receipt_path.write_bytes(raw_receipt.replace(b'unknown', b'allow', 1))
        with self.assertRaises(ValueError): self.resumed_history()
        receipt_path.write_bytes(raw_receipt)
        other = self.root.parent/'foreign-history-root'; other.mkdir()
        with self.assertRaises(ValueError): EffectReconciler(self.control, other).resumed_history()

    def test_resumed_history_has_lower_only_event_and_byte_budgets(self):
        self.resolve(self.inspect(self.dispatch()))
        self.assertEqual(len(self.resumed_history()), 1)
        for limits in (dict(max_events=1), dict(max_bytes=1), dict(max_events=4097),
                       dict(max_bytes=16*1024**2+1), dict(max_events=True), dict(max_bytes=0)):
            with self.subTest(limits=limits), self.assertRaises(ValueError):
                self.resumed_history(**limits)

    def test_call_history_invalid_shape_reference_identity_or_budget_refuses_before_marker(self):
        snapshots, _ = self.historical_calls()
        current = snapshots[1]
        cases = [dict(current, status='forged'), dict(current, dependency_ids=['unregistered']),
            dict(current, task=dict(task_id='missing-task-fields')), dict(current, extra='forged'),
            dict(current, arguments=dict(path='out.txt', content='different effect')),
            dict(current, status=[]), dict(current, call_id=[])]
        for row in cases:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.pending(call_history=(row,))
            self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())
        for rows in ((current, current), tuple(current for _ in range(257)),
                     (dict(current, result={'body': 'x'*(256*1024)}),)):
            with self.assertRaises(ValueError): self.pending(call_history=rows)
            self.assertEqual(tuple(self.control.glob('pending-effect-*.json')), ())

    def test_resumed_history_keeps_consumed_authority_snapshot_without_resetting_live_uses(self):
        self.assertEqual(self.authority.check(self.request, self.frame.source_ids).state, 'allow')
        self.authority.reserve(self.request)
        self.assertEqual(self.authority._uses, [1])
        receipt = self.resolve(self.inspect(self.dispatch()))
        later = ToolRequest.make('later-reservation', 'fs.write', dict(path='out.txt', content='later'))
        self.assertEqual(self.authority.check(later, self.frame.source_ids).state, 'allow')
        self.authority.reserve(later)
        item, = self.resumed_history()
        snapshot, = item['authority_state']
        self.assertEqual(snapshot['uses'], [1])
        self.assertEqual(snapshot['task_id'], 'reconcile-task')
        self.assertEqual(snapshot['agent_id'], 'main')
        self.assertEqual(snapshot['version'], 1)
        self.assertEqual(self.authority._uses, [2], 'history inspection changed live quota accounting')
        self.assertEqual(item['receipt'], receipt)

    def test_old_marker_without_snapshots_reports_explicit_history_and_quota_gaps(self):
        marker = self.dispatch()
        value = json.loads(marker.read_text(encoding='utf-8'))
        for field in ('call_history', 'history_retained', 'history_source_bundle', 'authority_state'):
            value.pop(field)
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
        marker.write_bytes(raw)
        # A trusted old-version fixture has its authentic original private
        # journal seal. This is not an attacker-supplied replacement marker.
        rows = dict(self.reconciler._store._read())
        rows[value['effect_id']] = dict(rows[value['effect_id']], marker_sha256=hashlib.sha256(raw).hexdigest())
        self.reconciler._store._commit(rows)
        self.reconciler._store.save_private_head()
        self.resolve(self.inspect(marker))
        item, = self.resumed_history()
        self.assertFalse(item['history_retained'])
        self.assertEqual(item['call_history'], ())
        self.assertIsNone(item['history_source_bundle'])
        self.assertIsNone(item['authority_state'])

    def test_actual_write_with_lost_reply_has_durable_receipt_and_no_replay(self):
        marker = self.dispatch()
        stamp = (resource_path(self.root, 'out.txt')).stat().st_mtime_ns
        inspected = self.inspect(marker)
        self.assertEqual(inspected.as_dict()['disposition'], 'postcondition_present')
        receipt = self.resolve(inspected)
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertFalse(receipt['replay_permitted'])
        self.assertIn(self.unknown, receipt['unknown_event_ids'])
        self.assertTrue(marker.is_file(), 'original pending effect must remain auditable')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), self.secret.text)
        self.assertEqual((resource_path(self.root, 'out.txt')).stat().st_mtime_ns, stamp, 'reconciliation replayed the write')
        self.assertEqual(len(EffectReconciler(self.control, self.root).require_resolved()), 1)
        records = verify_trace(self.trace_path, expected_head=self.trace.head)
        self.assertEqual(records[-1]['type'], 'dispatch_unknown')

    def test_no_effect_confirmed_is_current_observation_never_historical_success(self):
        marker = self.dispatch(write=False)
        inspection = self.inspect(marker)
        self.assertEqual(inspection.as_dict()['disposition'], 'no_effect_confirmed')
        receipt = self.resolve(inspection)
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'old bytes')

    def test_absent_prewrite_target_remains_absent_without_replay(self):
        (resource_path(self.root, 'out.txt')).unlink()
        self.output = self.objects.resolve('file', 'out.txt')
        self.authority.contract = replace(self.contract,
            grants=(Grant('write', (self.output.resource_id,), ('summary',), ('team',)),))
        self.frame = replace(self.frame, resource=self.output)
        inspection = self.inspect(self.dispatch(write=False))
        self.assertEqual(inspection.as_dict()['disposition'], 'no_effect_confirmed')
        receipt = self.resolve(inspection)
        self.assertIsNone(receipt['responsibility'])
        self.assertFalse((resource_path(self.root, 'out.txt')).exists())
        self.assertEqual(len(EffectReconciler(self.control, self.root).require_resolved()), 1)

    def test_sensitive_obligations_survive_fresh_ledger_after_reconciliation(self):
        self.resolve(self.inspect(self.dispatch()))
        ledger = SourceLedger()
        store = FileResponsibilities.open_private(self.control, ledger)
        objects = ObjectRegistry(self.root, owner='team')
        resource = objects.resolve('file', 'out.txt')
        observed = BoundFileBackend(self.root).invoke('fs.read', dict(path=resource.locator), resource)
        source = store.lookup(resource, observed)
        self.assertIn('credential', source.labels)
        self.assertEqual(source.purposes, ('summary',))
        self.assertEqual(source.recipients, ('team',))

    def test_multi_source_responsibility_survives_new_random_source_id_order(self):
        with patch('agentguard.core.provenance.uuid.uuid4', side_effect=[UUID(int=1), UUID(int=2)]):
            first = self.ledger.register(self.secret.text, 'document', 'fixture://first',
                labels=('credential',), purposes=('summary',), recipients=('team',))
            second = self.ledger.register('public supporting input', 'document', 'fixture://second')
        self.frame = replace(self.frame, source_ids=(first.source_id, second.source_id))
        inspection = self.inspect(self.dispatch())
        # The real ledger receives reverse-ordered new IDs on restoration.
        with patch('agentguard.core.provenance.uuid.uuid4',
                   side_effect=[UUID(int=value) for value in range(100, 0, -1)]):
            self.resolve(inspection)
        self.assertEqual(len(EffectReconciler(self.control, self.root).require_resolved()), 1)

    def test_read_only_inspection_keeps_fence_and_does_not_create_receipt(self):
        marker = self.dispatch()
        before = {p.name: p.read_bytes() for p in self.control.iterdir() if p.is_file()}
        self.inspect(marker)
        after = {p.name: p.read_bytes() for p in self.control.iterdir() if p.is_file()}
        self.assertEqual(before, after)
        with self.assertRaises(RuntimeError): self.reconciler.require_resolved()

    def test_tampering_between_inspect_and_resolve_keeps_fence(self):
        marker = self.dispatch()
        inspection = self.inspect(marker)
        (resource_path(self.root, 'out.txt')).write_text('different current bytes', encoding='utf-8')
        with self.assertRaises(ValueError): self.resolve(inspection)
        with self.assertRaises(RuntimeError): EffectReconciler(self.control, self.root).require_resolved()

    def test_marker_tampering_cannot_rebind_request_or_sources(self):
        marker = self.dispatch()
        inspection = self.inspect(marker)
        value = json.loads(marker.read_text(encoding='utf-8'))
        value['request']['arguments_json'] = json.dumps(dict(path='out.txt', content='forged'))
        marker.write_text(json.dumps(value), encoding='utf-8')
        with self.assertRaises(ValueError): self.resolve(inspection)
        with self.assertRaises((ValueError, RuntimeError)): EffectReconciler(self.control, self.root).require_resolved()

    def test_forged_evidence_wrong_confirmation_and_replay_are_refused(self):
        inspection = self.inspect(self.dispatch())
        with self.assertRaises(ValueError):
            self.reconciler.resolve(inspection.as_dict(), confirmation=inspection.confirmation, reason='forged')
        with self.assertRaises(ValueError):
            self.reconciler.resolve(replace(inspection), confirmation=inspection.confirmation, reason='copied')
        with self.assertRaises(ValueError):
            self.reconciler.resolve(inspection, confirmation='yes', reason='wrong binding')
        self.resolve(inspection)
        with self.assertRaises(ValueError): self.resolve(inspection)

    def test_stale_trace_or_self_supplied_head_cannot_seal_unknown(self):
        marker = self.dispatch()
        with self.assertRaises(ValueError):
            self.reconciler.inspect(marker, trace_path=self.trace_path, expected_trace_head='0'*64)
        inspection = self.inspect(marker)
        self.event('host_note', reason='trace changed after human inspection')
        with self.assertRaises(ValueError): self.resolve(inspection)

    def test_unexpected_current_bytes_are_unresolved_even_with_human_confirmation(self):
        marker = self.dispatch()
        (resource_path(self.root, 'out.txt')).write_text('partial or foreign bytes', encoding='utf-8')
        inspection = self.inspect(marker)
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')
        with self.assertRaises(ValueError): self.resolve(inspection)

    def test_deleting_marker_or_receipt_is_never_resolution(self):
        marker = self.dispatch()
        marker.unlink()
        with self.assertRaises((ValueError, RuntimeError)): EffectReconciler(self.control, self.root).require_resolved()

    def test_receipt_tamper_and_partial_seal_fail_closed(self):
        marker = self.dispatch()
        receipt = self.resolve(self.inspect(marker))
        path = self.control/receipt['receipt_name']
        path.write_text('{"state":"reconciled"}', encoding='utf-8')
        with self.assertRaises((ValueError, RuntimeError)): EffectReconciler(self.control, self.root).require_resolved()

    def test_partial_receipt_before_index_commit_keeps_unknown_fence(self):
        inspection = self.inspect(self.dispatch())
        with patch.object(self.reconciler._store, '_commit_locked', side_effect=OSError('fixture crash after receipt')):
            with self.assertRaises(OSError): self.resolve(inspection)
        with self.assertRaises((ValueError, RuntimeError)): EffectReconciler(self.control, self.root).require_resolved()

    def test_foreign_marker_root_and_linked_output_are_refused(self):
        marker = self.dispatch()
        foreign = self.root.parent/'foreign.json'
        foreign.write_bytes(marker.read_bytes())
        with self.assertRaises(ValueError): self.inspect(foreign)
        other = self.root.parent/'other-business'; other.mkdir()
        with self.assertRaises(ValueError): EffectReconciler(self.control, other).require_resolved()
        outside = self.root.parent/'outside.txt'; outside.write_text(self.secret.text, encoding='utf-8')
        (resource_path(self.root, 'out.txt')).unlink()
        try:
            (resource_path(self.root, 'out.txt')).symlink_to(outside)
        except OSError:
            self.skipTest('OS does not grant local symlink creation')
        with self.assertRaises((ValueError, PermissionError)): self.inspect(marker)

    def test_hardlinked_output_has_unobservable_foreign_alias_and_cannot_resolve(self):
        marker = self.dispatch()
        alias = self.root.parent/'foreign-alias.txt'
        alias.hardlink_to(resource_path(self.root, 'out.txt'))
        with self.assertRaises((ValueError, PermissionError)): self.inspect(marker)

    def test_owned_root_replaced_after_inspection_cannot_release_fence(self):
        inspection = self.inspect(self.dispatch())
        retired = self.root.parent/'retired-business'
        self.root.rename(retired)
        self.root.mkdir()
        (resource_path(self.root, 'out.txt')).write_text(self.secret.text, encoding='utf-8')
        with self.assertRaises(ValueError): self.resolve(inspection)

    def test_legacy_unindexed_marker_cannot_be_manually_asserted_safe(self):
        marker = self.control/'pending-effect-legacy.json'
        marker.write_text(json.dumps(dict(version=1, request_id='old', tool='fs.write',
            task_id='old', agent_id='main', source_ids=[])), encoding='utf-8')
        with self.assertRaises(RuntimeError): self.reconciler.require_resolved()
        with self.assertRaises(ValueError): self.inspect(marker)

    def test_known_completion_requires_success_trace_and_cannot_override_unknown(self):
        marker = self.dispatch()
        with self.assertRaises(ValueError):
            self.reconciler.complete_known(marker, trace_path=self.trace_path, expected_trace_head=self.trace.head)

    def test_success_reply_alone_cannot_complete_pending_file_effect(self):
        marker = self.pending()
        dispatch = self.dispatch_event()
        self.event('tool_return', parents=(dispatch,), request_id=self.request.request_id,
            result=dict(isError=False, structuredContent=dict(body='untrusted success claim')))
        with self.assertRaises(ValueError):
            self.reconciler.complete_known(marker, trace_path=self.trace_path, expected_trace_head=self.trace.head)

    def test_known_completion_survives_later_trace_suffix_and_keeps_obligations(self):
        sibling = EffectReconciler(self.control, self.root)
        marker = self.pending()
        dispatch = self.dispatch_event()
        actual = BoundFileBackend(self.root).invoke('fs.write', self.request.arguments(), self.output)
        returned = self.event('tool_return', parents=(dispatch,), request_id=self.request.request_id,
            result=dict(isError=False, structuredContent=actual))
        self.event('file_observation', parents=(returned,), request_id=self.request.request_id, observation=actual)
        resource = self.objects.resolve('file', 'out.txt')
        self.responsibilities.record(resource, actual, (self.secret.source_id,))
        self.responsibilities.save_private_head()
        self.event('file_responsibility', parents=(returned,), request_id=self.request.request_id,
            inode=actual['inode'], file_sha256=actual['sha256'], store_head=self.responsibilities.head)
        receipt = self.reconciler.complete_known(marker, trace_path=self.trace_path, expected_trace_head=self.trace.head)
        with patch.object(self.reconciler, 'require_resolved', side_effect=AssertionError('unnecessary inventory scan')):
            self.reconciler.check_ready()
        self.assertEqual(len(sibling.require_resolved()), 1, 'delegated runtimes lost the shared host journal')
        self.event('host_note', reason='a later independent call can append to the same trace')
        reopened = EffectReconciler(self.control, self.root)
        self.assertEqual(reopened.require_resolved()[0]['past_result'], 'completed')
        self.assertEqual(self.resumed_history(), (), 'ordinary known completion is not resumed UNKNOWN history')
        self.assertIsNotNone(receipt['responsibility'])

    def test_unsupported_operation_stays_unresolved_with_exact_unknown_trace(self):
        self.request = ToolRequest.make('opaque-effect', 'exec', dict(profile='out.txt', command='opaque fixture'))
        self.frame = replace(self.frame, request=self.request)
        self.proposal = self.event('tool_proposal', request_id=self.request.request_id,
            tool=self.request.tool, arguments=self.request.arguments(), source_ids=list(self.frame.source_ids))
        self.decision = self.event('tool_decision', parents=(self.proposal,),
            request_id=self.request.request_id, decision='allow')
        marker = self.dispatch(write=False)
        inspection = self.inspect(marker)
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')
        with self.assertRaises(ValueError): self.resolve(inspection)

    def test_file_effect_tools_carry_a_real_pre_state_snapshot_of_the_owned_file(self):
        """The pre-state is observed, not inferred from the tool's name.

        The legacy file tools and the separate project byte-patch tool take the
        snapshot; the tools whose effect is not a file's bytes deliberately keep
        ``before`` absent rather than guess one. The snapshot is metadata about
        the owned file -- the content digest, size and inode -- so the pending
        marker still holds no copy of the file's bytes.
        """
        from agentguard.core.reconciliation import _EFFECT_TOOLS, _FILE_EFFECT_TOOLS
        self.assertEqual(_FILE_EFFECT_TOOLS, frozenset({'fs.write', 'fs.import', 'fs.patch', 'fs.delete','project.patch'}))
        self.assertEqual(set(_EFFECT_TOOLS) - set(_FILE_EFFECT_TOOLS),
                         {'exec', 'git.push', 'net.fetch', 'memory.write','memory.update','memory.delete', 'project.run_tests','project.run_command','project.path_action',
                          'project.git_commit','browser.action','artifact.publish'})
        marker = self.dispatch()
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), self.secret.text)
        raw = marker.read_text(encoding='utf-8')
        before = json.loads(raw)['before']
        # The effect ran, so the pre-state can only have been read before it.
        self.assertNotEqual(before['sha256'], hashlib.sha256(self.secret.text.encode('utf-8')).hexdigest())
        self.assertEqual(before['exists'], True)
        self.assertEqual(before['sha256'], hashlib.sha256(b'old bytes').hexdigest())
        self.assertEqual(before['size'], len(b'old bytes'))
        self.assertEqual(before['state'], 'completed')
        self.assertEqual([type(part) for part in before['inode']], [int, int])
        self.assertNotIn('body', before, 'the pre-state snapshot is not a second copy of the file')
        self.assertNotIn('old bytes', raw)
        # A changed pre-state snapshot is a changed marker, and it is refused
        # before any observation is used rather than read as a missing gap.
        for change in ({'before': None}, {}, {'before': dict(before, sha256='0' * 64)},
                       {'before': dict(before, size=before['size'] + 1)}):
            with self.subTest(change=sorted(change) or ['before removed']):
                value = json.loads(raw)
                if change:
                    value.update(change)
                else:
                    value.pop('before')
                marker.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True), encoding='utf-8')
                with self.assertRaises(ValueError):
                    self.inspect(marker)

    def test_patch_pre_state_is_kept_and_its_disposition_is_never_guessed(self):
        """A patch's exact post-bytes are not derivable, so it stays unresolved.

        The snapshot exists and the file is untouched, which is precisely the
        state a name-based shortcut would call "no effect"; the contract keeps
        ``unresolved`` because the observed bytes were never compared with a
        derivable postcondition.
        """
        self.request = ToolRequest.make('patch-once', 'fs.patch',
            dict(path='out.txt', old_string='old bytes', new_string='replacement bytes',
                 replace_all='false', expected_sha256=hashlib.sha256(b'old bytes').hexdigest()))
        self.frame = replace(self.frame, request=self.request)
        self.proposal = self.event('tool_proposal', request_id=self.request.request_id,
            tool=self.request.tool, arguments=self.request.arguments(), source_ids=list(self.frame.source_ids))
        self.decision = self.event('tool_decision', parents=(self.proposal,),
            request_id=self.request.request_id, decision='allow')
        marker = self.dispatch(write=False)
        before = json.loads(marker.read_text(encoding='utf-8'))['before']
        self.assertEqual(before['sha256'], hashlib.sha256(b'old bytes').hexdigest())
        inspection = self.inspect(marker)
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_text(encoding='utf-8'), 'old bytes')
        with self.assertRaises(ValueError):
            self.resolve(inspection)

    def test_cli_defaults_to_inspection_and_explicit_confirmation_seals(self):
        marker = self.dispatch()
        script = Path(__file__).resolve().parents[1]/'scripts'/'reconcile_effects.py'
        args = [sys.executable, '-X', 'utf8', str(script), '--control-root', str(self.control),
            '--business-root', str(self.root), '--marker', marker.name,
            '--trace', self.trace_path.name, '--trace-head', self.trace.head]
        inspected = subprocess.run(args, capture_output=True, text=True, encoding='utf-8', timeout=10)
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        value = json.loads(inspected.stdout)
        self.assertEqual(value['disposition'], 'postcondition_present')
        with self.assertRaises(RuntimeError): self.reconciler.require_resolved()
        resolved = subprocess.run([*args, '--resolve', '--confirm', value['confirmation'],
            '--reason', 'Human inspected owned output; history stays unknown.'], capture_output=True,
            text=True, encoding='utf-8', timeout=10)
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual(json.loads(resolved.stdout)['past_result'], 'unknown')
        self.assertEqual(len(EffectReconciler(self.control, self.root).require_resolved()), 1)


if __name__ == '__main__':
    unittest.main()
