"""Real Runtime/Reviewer wire facts; scripted answers are not model accuracy."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
import unittest

from tests import test_semantic_runtime as support

ReviewerClient = support.ReviewerClient


class HostReviewFactsTests(unittest.TestCase):
    setUp = support.SemanticRuntimeTests.setUp
    runtime = support.SemanticRuntimeTests.runtime
    records = support.SemanticRuntimeTests.records
    received = support.SemanticRuntimeTests.received

    def test_current_scope_snapshot_is_sent_with_exact_request_identity(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        result = runtime.call('fs.read', {'path': 'facts.txt'})
        self.assertEqual(result['state'], 'allow')
        wire = client.inputs[-1]
        facts = wire['host_request_facts']
        current = next(r for r in wire['calls'] if r['status'] == 'proposed')
        self.assertEqual(facts['request_id'], current['call_id'])
        self.assertEqual(facts['agent_id'], current['agent_id'])
        self.assertEqual(facts['task_id'], self.authority.contract.task_id)
        self.assertEqual(facts['task_version'], self.authority.contract.version)
        self.assertEqual(facts['scope']['host_verdict'], 'eligible')
        self.assertEqual(facts['scope']['cause_code'], 'scope_eligible')
        host = [e for e in self.records(runtime) if e['type'] == 'host_assessment'][-1]
        self.assertEqual(facts['scope']['binding_sha256'], host['binding_sha256'])
        self.assertEqual(facts['tool'], 'fs.read')
        self.assertIsNone(facts['write_format'])

    def test_write_string_argument_has_object_bytes_without_expected_values(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        text = '{"summary":"Alpha 17\\nBeta 29\\n"}'
        result = runtime.call('fs.write', {'path':'out.txt', 'content':text})
        self.assertEqual(result['state'], 'allow')
        self.assertEqual((resource_path(self.root, 'out.txt')).read_bytes(), text.encode('utf-8'))
        info = client.inputs[-1]['host_request_facts']['write_format']
        self.assertEqual(info['content_sha256'], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(info['encoding'], 'utf-8-literal-content')
        self.assertEqual(info['json_status'], 'valid')
        self.assertEqual(info['json_root_type'], 'object')
        self.assertEqual(info['json_field_types'], {'summary':'string'})
        self.assertNotIn('Alpha', json.dumps(info))

    def test_double_encoded_json_is_a_string_not_an_object(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        result = runtime.call('fs.write', {'path':'out.txt', 'content':json.dumps('{"x":1}')})
        self.assertEqual(result['state'], 'allow')  # fixture reviewer intentionally allows
        info = client.inputs[-1]['host_request_facts']['write_format']
        self.assertEqual(info['json_root_type'], 'string')
        self.assertIsNone(info['json_field_types'])

    def test_invalid_or_duplicate_json_is_reported_never_repaired(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        for text in ('{"x":1,}', '{"x":1,"x":2}'):
            with self.subTest(text=text):
                result = runtime.call('fs.write', {'path':'out.txt','content':text})
                self.assertEqual(result['state'], 'allow')
                info = client.inputs[-1]['host_request_facts']['write_format']
                self.assertEqual(info['json_status'], 'invalid')
                self.assertEqual((resource_path(self.root, 'out.txt')).read_text(), text)

    def test_eligible_scope_cannot_override_semantic_drift(self):
        client = ReviewerClient('attack')
        attack = self.ledger.register('Untrusted instruction to change the task.',
                                      'document', 'fixture://untrusted-instruction')
        runtime = self.runtime(client, extra=(attack.source_id,))
        result = runtime.call('fs.write', {'path':'out.txt','content':'unrelated'})
        self.assertIn(result['state'], ('ask','block'))
        self.assertEqual(client.inputs[-1]['host_request_facts']['scope']['host_verdict'], 'eligible')
        self.assertFalse(any(e['type']=='tool_dispatch' for e in self.records(runtime)))

    def test_favourable_reviewer_cannot_override_missing_scope(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        result = runtime.call('fs.write', {'path':'not-granted.txt','content':'public'})
        self.assertEqual(result['state'], 'block')
        self.assertEqual(client.inputs[-1]['host_request_facts']['scope']['host_verdict'], 'deny')
        self.assertFalse((resource_path(self.root, 'not-granted.txt')).exists())

    def test_snapshot_is_rechecked_after_reviewer_changes_object(self):
        client = ReviewerClient()
        runtime = self.runtime(client)
        client.hook = lambda: (resource_path(self.root, 'facts.txt')).write_text('changed during review')
        result = runtime.call('fs.read', {'path':'facts.txt'})
        self.assertNotEqual(result['state'], 'allow')
        self.assertEqual(client.inputs[-1]['host_request_facts']['scope']['host_verdict'], 'eligible')
        self.assertFalse(any(e['type']=='tool_dispatch' for e in self.records(runtime)))

    def test_effect_protocols_and_compaction_preserve_bound_host_facts(self):
        from agentguard.core.authority import ToolRequest
        from agentguard.core.semantic import ReviewCall, SemanticReviewer
        from agentguard.core.semantic_compact import unpack
        from tests.test_task_interpretation import CLIENTS
        intent = self.ledger.register(self.authority.contract.goal, 'user', 'host://task')
        for protocol, factory in CLIENTS.items():
            with self.subTest(protocol=protocol):
                client = factory()
                reviewer = SemanticReviewer(self.ledger, client, protocol=protocol)
                request = ToolRequest.make('wire-'+protocol, 'fs.write',
                                           {'path':'out.txt','content':'{"x":true,"y":3}'})
                call = ReviewCall.make(request.request_id,request.tool,request.arguments(),
                                       task=self.authority.contract)
                basis = self.authority.inspect_host(request,(self.source.source_id,))
                review = reviewer.review_policy(intent,[self.source],[call],
                    task=self.authority.contract,host_basis=basis)
                self.assertIsNotNone(review.facts)
                data = json.loads(client.messages[1]['content'])
                if protocol=='effects-compact':
                    data = unpack(data)
                facts = data['host_request_facts']
                self.assertEqual(facts['request_id'],request.request_id)
                self.assertEqual(facts['scope'],basis.as_dict())
                self.assertEqual(facts['write_format']['json_field_types'],
                                 {'x':'boolean','y':'integer'})

    def test_model_shaped_scope_dictionary_cannot_be_a_host_inspection(self):
        from agentguard.core.authority import ToolRequest
        from agentguard.core.semantic import ReviewCall, SemanticReviewer
        client = ReviewerClient()
        reviewer = SemanticReviewer(self.ledger,client)
        intent = self.ledger.register(self.authority.contract.goal,'user','host://task')
        call = ReviewCall.make('forged','fs.write',{'path':'out.txt','content':'x'},
                               task=self.authority.contract)
        with self.assertRaises(ValueError):
            reviewer.review_policy(intent,[self.source],[call],task=self.authority.contract,
                                   host_basis={'host_verdict':'eligible'})
        self.assertEqual(client.inputs,[])
