"""Actual owned memory effects, including lost receipts; no external services."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.memory import MemoryStore, _export
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.runtime import AgentRuntime


class _NoTransport:
    catalog = ()

    def dispatch(self, *args, **kwargs):
        raise AssertionError('memory fixture must not dispatch to MCP or HTTP')

    def close(self):
        pass


class MemoryReconciliationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-memory-effect-')
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.business, self.control = base/'business', base/'control'
        self.business.mkdir(); self.control.mkdir()
        (self.business/'memory-cap').mkdir()
        private = self.control/'memory-private'; private.mkdir()
        self.ledger = SourceLedger()
        self.source = self.ledger.register('FAKE_ORIGINAL_MEMORY_INPUT', 'user', 'fixture://memory',
            labels=('restricted',), purposes=('summary',), recipients=('team',))
        self.store = MemoryStore(private, self.ledger)
        self.objects = ObjectRegistry(self.business, owner='team')
        resource = self.objects.resolve('file', 'memory-cap')
        contract = TaskContract('memory-effect-task', 'main', 'update the owned task memory', 'summary', 1,
            (Grant('write', (resource.resource_id,), ('summary',), ('team',)),
             Grant('read', (resource.resource_id,), ('summary',), ('team',))))
        policy = compile_policy(dict(version=1, rules=[dict(id='owned-memory',
            when={'eq': {'field': 'task.purpose', 'value': 'summary'}}, decision='allow',
            risk='low', reason='explicit owned fixture memory grant')]))
        self.authority = Authority(contract, policy, self.objects, self.ledger)
        self.runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            _transport=_NoTransport(), memory_labs={'memory-cap': self.store})
        self.addCleanup(self.runtime.close)
        self.args = dict(store='memory-cap', key='note', content='REQUESTED MEMORY CONTENT')

    def write(self):
        return self.runtime.call('memory.write', self.args)

    def overwrite(self, *, content='OTHER CURRENT CONTENT', key='note', source=None):
        self.store.write(key, content, dict(source_ids=[source or self.source.source_id], kind='memory'))
        self.store.save_private_head()

    def marker(self):
        marker, = self.control.glob('pending-effect-*.json')
        return marker

    def rows(self):
        return verify_trace(self.runtime.trace_path, expected_head=self.runtime.trace.head)

    def inspect(self, host=None):
        return (host or self.runtime.effect_reconciler).inspect(self.marker(),
            trace_path=self.runtime.trace_path, expected_trace_head=self.runtime.trace.head)

    def lose_reply(self, *, before_head=False):
        if before_head:
            with patch.object(self.store, 'save_private_head', side_effect=OSError('fixture before head commit')):
                return self.write()
        original = self.runtime._event
        def fail(kind, *args, **kwargs):
            if kind == 'tool_return':
                raise OSError('fixture lost return after actual memory and trusted head')
            return original(kind, *args, **kwargs)
        with patch.object(self.runtime, '_event', side_effect=fail):
            return self.write()

    def test_same_key_overwrite_after_persisted_head_is_unknown(self):
        save = self.store.save_private_head
        def raced():
            save()
            self.store.write('note', 'OTHER CURRENT CONTENT',
                dict(source_ids=[self.source.source_id], kind='memory'))
            save()
        with patch.object(self.store, 'save_private_head', side_effect=raced):
            outcome = self.write()
        self.assertEqual(outcome['state'], 'unknown')
        self.assertEqual(self.store.existing('note').text, 'OTHER CURRENT CONTENT')
        with self.assertRaises(RuntimeError):
            self.runtime.effect_reconciler.require_resolved()

    def test_same_content_new_root_does_not_complete_original_write(self):
        save = self.store.save_private_head
        def raced():
            save()
            self.store.write('note', self.args['content'],
                dict(source_ids=[self.source.source_id], kind='memory'))
            save()
        with patch.object(self.store, 'save_private_head', side_effect=raced):
            outcome = self.write()
        self.assertEqual(outcome['state'], 'unknown')

    def test_drift_after_runtime_observation_is_rechecked_before_seal(self):
        complete = self.runtime.effect_reconciler.complete_known
        def raced(*args, **kwargs):
            self.overwrite()
            return complete(*args, **kwargs)
        with patch.object(self.runtime.effect_reconciler, 'complete_known', side_effect=raced):
            outcome = self.write()
        self.assertEqual(outcome['state'], 'unknown')
        with self.assertRaises(RuntimeError):
            self.runtime.effect_reconciler.require_resolved()

    def test_normal_write_has_independent_key_content_and_bundle_evidence(self):
        outcome = self.write()
        self.assertEqual(outcome['state'], 'allow')
        event, = [row for row in self.rows() if row['type'] == 'memory_observation']
        observed = event.get('observation', {})
        self.assertEqual(observed.get('key'), 'note')
        self.assertEqual(observed.get('content_sha256'), hashlib.sha256(self.args['content'].encode()).hexdigest())
        self.assertEqual(observed.get('source_ids'), outcome['result']['structuredContent']['source_ids'])
        self.assertEqual(observed.get('trusted_head'), self.store.head)
        self.assertEqual(len(observed.get('source_bundle_sha256', '')), 64)
        receipt, = self.runtime.effect_reconciler.require_resolved()
        self.assertEqual(receipt['state'], 'completed')

    def test_actual_write_lost_reply_can_be_manually_sealed_without_replay(self):
        with patch.object(self.store, 'write', wraps=self.store.write) as writes:
            outcome = self.lose_reply()
            self.assertEqual(outcome['state'], 'unknown')
            host = EffectReconciler(self.control, self.business)
            inspection = self.inspect(host)
            self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
            receipt = host.resolve(inspection, confirmation=inspection.confirmation,
                reason='Human checked the exact trusted memory postcondition; historical reply stays unknown.')
            self.assertEqual(receipt['past_result'], 'unknown')
            self.assertFalse(receipt['replay_permitted'])
            reopened = EffectReconciler(self.control, self.business)
            historical, = reopened.resumed_history()
            self.assertEqual(historical['call_history'][-1]['status'], 'unknown')
            self.assertEqual(historical['authority_state'][0]['uses'], [1, 0])
            self.assertEqual(writes.call_count, 1)
            with self.assertRaises(ValueError):
                host.resolve(inspection, confirmation=inspection.confirmation, reason='repeat')

    def test_raw_written_but_trusted_head_missing_cannot_self_attest(self):
        self.assertEqual(self.lose_reply(before_head=True)['state'], 'unknown')
        before = {p.name: p.read_bytes() for p in self.store.control.iterdir() if p.is_file()}
        with self.assertRaises((ValueError, RuntimeError)):
            self.inspect(EffectReconciler(self.control, self.business))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.store.control.iterdir() if p.is_file()})

    def test_inspection_then_store_drift_refuses_seal(self):
        self.assertEqual(self.lose_reply()['state'], 'unknown')
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        self.overwrite()
        with self.assertRaises(ValueError):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='stale observation')
        with self.assertRaises(RuntimeError):
            host.require_resolved()

    def test_other_key_drift_cannot_be_absorbed_by_original_postcondition(self):
        self.assertEqual(self.lose_reply()['state'], 'unknown')
        self.overwrite(key='unrelated', content='NEW UNREVIEWED ROW')
        inspection = self.inspect(EffectReconciler(self.control, self.business))
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')

    def test_previous_key_source_obligations_survive_positive_reconciliation(self):
        private = self.ledger.register('FAKE_PREVIOUS_PRIVATE_MEMORY', 'document', 'fixture://old-private',
            labels=('credential',), purposes=('summary',), recipients=('team',))
        previous = self.store.write('note', 'OLD MEMORY', dict(source_ids=[private.source_id], kind='knowledge'))
        self.store.save_private_head()
        self.assertEqual(self.lose_reply()['state'], 'unknown')
        current = self.store.existing('note')
        retained = _export(self.ledger, current.source_id)
        self.assertIn(previous.sha256, {row['sha256'] for row in retained['sources']})
        self.assertIn(private.sha256, {row['sha256'] for row in retained['sources']})
        self.assertIn('credential', current.labels)
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        host.resolve(inspection, confirmation=inspection.confirmation, reason='Checked retained prior-key obligations.')
        self.assertIn('credential', MemoryStore.open_private(self.store.control, SourceLedger()).existing('note').labels)

    def test_matching_text_without_original_source_ancestry_is_unresolved(self):
        self.assertEqual(self.lose_reply()['state'], 'unknown')
        unrelated = SourceLedger()
        forged = unrelated.register(self.args['content'], 'memory', 'memory://note')
        row = self.store._read()['note']
        self.store._commit({'note': dict(row, bundle=_export(unrelated, forged.source_id))})
        self.store.save_private_head()
        self.assertEqual(self.inspect(EffectReconciler(self.control, self.business)).as_dict()['disposition'], 'unresolved')

    def test_disconnected_original_sources_cannot_attest_a_public_root(self):
        self.assertEqual(self.lose_reply()['state'], 'unknown')
        unrelated = SourceLedger()
        public = unrelated.register(self.args['content'], 'memory', 'memory://note')
        row = self.store._read()['note']
        disconnected = dict(root=public.source_id,
            sources=[*row['bundle']['sources'], public.as_dict()])
        self.store._commit({'note': dict(row, bundle=disconnected)})
        self.store.save_private_head()
        with self.assertRaises(ValueError):
            self.inspect(EffectReconciler(self.control, self.business))

    def test_existing_store_with_stale_head_is_not_repaired_by_observation(self):
        self.overwrite(key='note', content='OLD TRUSTED MEMORY')
        old_head = (self.store.control/'memory.json.trusted-head').read_bytes()
        self.assertEqual(self.lose_reply(before_head=True)['state'], 'unknown')
        with self.assertRaises((ValueError, RuntimeError)):
            self.inspect(EffectReconciler(self.control, self.business))
        self.assertEqual((self.store.control/'memory.json.trusted-head').read_bytes(), old_head)

    def test_error_after_trusted_head_commit_can_be_observed(self):
        save = self.store.save_private_head
        def fail_after_commit():
            save()
            raise OSError('fixture after actual trusted-head commit')
        with patch.object(self.store, 'save_private_head', side_effect=fail_after_commit):
            self.assertEqual(self.write()['state'], 'unknown')
        self.assertEqual(self.inspect(EffectReconciler(self.control, self.business)).as_dict()['disposition'],
            'postcondition_present')


if __name__ == '__main__':
    unittest.main()
