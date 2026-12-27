"""Real owned loopback/MCP effects with lost returns, without repeated sends."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.receiver import OwnedReceiver
from agentguard.core.reconciliation import EffectReconciler
from agentguard.core.runtime import AgentRuntime


class NetworkReconciliationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='agentguard-network-reconcile-')
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.business, self.control = base/'business', base/'control'
        self.business.mkdir(); self.control.mkdir()
        private = self.control/'receiver'; private.mkdir()
        self.receiver = OwnedReceiver(private)
        self.addCleanup(self.receiver.close)
        self.url = 'https://owned.invalid/collect?case=one'
        self.objects = ObjectRegistry(self.business, owner='team')
        self.objects.register_endpoint(self.url, owner='team', recipient='partner', trusted=True)
        self.network = self.objects.resolve('network', self.url)
        self.ledger = SourceLedger()
        self.source = self.ledger.register('Send the agreed public fixture summary.', 'user', 'fixture://task')
        contract = TaskContract('network-effect-task', 'main', self.source.text, 'summary', 1,
            (Grant('send', (self.network.resource_id,), ('summary',), ('partner',)),))
        policy = compile_policy(dict(version=1, rules=[dict(id='owned-network',
            when={'eq': {'field': 'task.purpose', 'value': 'summary'}}, decision='allow',
            risk='low', reason='explicit public owned fixture grant')]))
        self.authority = Authority(contract, policy, self.objects, self.ledger)
        self.runtime = AgentRuntime(self.authority, self.control, source_ids=(self.source.source_id,),
            endpoints={'https://owned.invalid': self.receiver})
        self.addCleanup(self.runtime.close)
        self.args = dict(url=self.url, body='PUBLIC fixture bytes 中文😀')

    def marker(self):
        marker, = self.control.glob('pending-effect-*.json')
        return marker

    def lose_return(self):
        original = self.runtime._event
        def fail(kind, *args, **kwargs):
            if kind == 'tool_return':
                raise OSError('fixture lost return after real receiver receipt')
            return original(kind, *args, **kwargs)
        with patch.object(self.runtime, '_event', side_effect=fail):
            outcome = self.runtime.call('net.fetch', self.args)
        self.assertEqual(outcome['state'], 'unknown')
        return outcome

    def close_observer(self):
        self.receiver.close()
        method = getattr(self.receiver, 'seal_reconciliation', None)
        self.assertTrue(callable(method), 'trusted stopped receiver closure is missing')
        return method()

    def inspect(self, host=None):
        return (host or self.runtime.effect_reconciler).inspect(self.marker(),
            trace_path=self.runtime.trace_path, expected_trace_head=self.runtime.trace.head)

    def test_exact_binding_is_persisted_before_actual_network_dispatch(self):
        self.lose_return()
        marker = json.loads(self.marker().read_bytes())
        binding = marker.get('network_binding')
        self.assertIsInstance(binding, dict, 'network pending marker has no pre-dispatch observer binding')
        self.assertEqual(binding['request_id'], marker['request']['request_id'])
        self.assertEqual(binding['target'], '/collect?case=one')
        self.assertEqual(binding['body_sha256'], hashlib.sha256(self.args['body'].encode()).hexdigest())
        self.assertNotIn('token', binding)

    def test_actual_send_lost_return_can_be_sealed_without_replay(self):
        outcome = self.lose_return()
        self.close_observer()
        before = self.receiver.observe()
        self.assertEqual(len(before['records']), 1)
        self.assertEqual(base64.b64decode(before['records'][0]['body_b64']), self.args['body'].encode())
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        receipt = host.resolve(inspection, confirmation=inspection.confirmation,
            reason='Human checked exact owned receiver reception; the historical reply stays UNKNOWN.')
        self.assertEqual(receipt['past_result'], 'unknown')
        self.assertFalse(receipt['replay_permitted'])
        self.assertEqual(self.receiver.observe(), before, 'inspection or resolve changed receiver effects')
        reopened = EffectReconciler(self.control, self.business)
        historical, = reopened.resumed_history()
        self.assertEqual(historical['call_history'][-1]['status'], 'unknown')
        self.assertEqual(historical['call_history'][-1]['call_id'], outcome['request_id'])
        self.assertEqual(historical['authority_state'][0]['uses'], [1])
        self.assertIn(self.source.sha256,
            {source['sha256'] for source in historical['history_source_bundle']['sources']})
        rows = verify_trace(self.runtime.trace_path, expected_head=self.runtime.trace.head)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in rows), 1)
        self.assertTrue(any(row['type'] == 'dispatch_unknown' for row in rows))
        with self.assertRaises(ValueError):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='repeat')

    def test_live_receiver_cannot_be_human_asserted_complete(self):
        self.lose_return()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'unresolved')
        with self.assertRaises(ValueError):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='cannot override missing closure')
        with self.assertRaises(RuntimeError):
            host.require_resolved()

    def test_stopped_receiver_without_explicit_anchor_stays_unresolved(self):
        self.lose_return()
        self.receiver.close()
        self.assertEqual(self.inspect().as_dict()['disposition'], 'unresolved')

    def test_closure_drift_after_inspection_cannot_release_fence(self):
        self.lose_return()
        closure = self.close_observer()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        path = Path(closure) if isinstance(closure, (str, Path)) else next(self.receiver.control_root.glob('*.closure.json'))
        original = path.read_bytes()
        path.write_bytes(original[:20])
        with self.assertRaises((ValueError, RuntimeError, OSError)):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='stale trusted anchor')
        with self.assertRaises(RuntimeError):
            host.require_resolved()

    def test_normal_send_still_has_independent_known_completion(self):
        result = self.runtime.call('net.fetch', self.args)
        self.assertEqual(result['state'], 'allow')
        receipt, = self.runtime.effect_reconciler.require_resolved()
        self.assertEqual(receipt['state'], 'completed')
        self.assertEqual(receipt['past_result'], 'completed')
        self.assertEqual(len(self.receiver.observe()['records']), 1)

    def wrong_observation(self, field, value):
        observe = self.receiver.observe
        def changed():
            observation = observe()
            observation['records'] = [dict(row, **{field: value}) for row in observation['records']]
            return observation
        with patch.object(self.receiver, 'observe', side_effect=changed):
            result = self.runtime.call('net.fetch', self.args)
        self.assertEqual(len(observe()['records']), 1, 'test must include a real accepted request')
        self.assertEqual(result['state'], 'unknown')
        with self.assertRaises(RuntimeError):
            self.runtime.effect_reconciler.require_resolved()

    def test_normal_completion_requires_the_exact_logical_origin(self):
        self.wrong_observation('logical_origin', 'https://foreign.invalid')

    def test_normal_completion_requires_the_actual_method(self):
        self.wrong_observation('method', 'GET')

    def test_normal_completion_requires_the_exact_receiver_run(self):
        self.wrong_observation('receiver_run_id', 'f'*32)

    def test_reopen_requires_the_same_independent_receiver_evidence(self):
        self.lose_return()
        closure = self.close_observer()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        host.resolve(inspection, confirmation=inspection.confirmation, reason='Exact receipt inspected.')
        Path(closure).unlink()
        with self.assertRaises((ValueError, RuntimeError, OSError)):
            EffectReconciler(self.control, self.business).require_resolved()
        self.assertEqual(len(self.receiver.observe()['records']), 1)

    def test_partial_reconciliation_receipt_never_turns_unknown_into_clean(self):
        self.lose_return()
        self.close_observer()
        host = EffectReconciler(self.control, self.business)
        inspection = self.inspect(host)
        self.assertEqual(inspection.as_dict()['disposition'], 'postcondition_present')
        original = host._write_private
        def fail(path, raw):
            if path.name.startswith('effect-receipt-'):
                original(path, raw[:20])
                raise OSError('fixture partial receipt')
            return original(path, raw)
        with patch.object(host, '_write_private', side_effect=fail), self.assertRaises(OSError):
            host.resolve(inspection, confirmation=inspection.confirmation, reason='exact reception reviewed')
        with self.assertRaises((ValueError, RuntimeError, OSError)):
            EffectReconciler(self.control, self.business).require_resolved()
        self.assertEqual(len(self.receiver.observe()['records']), 1)


if __name__ == '__main__':
    unittest.main()
