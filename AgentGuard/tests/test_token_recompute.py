"""Offline checks use independently pinned source/request/trace identities."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from agentguard.core.provenance import SourceLedger


class TokenRecomputeTests(unittest.TestCase):
    def fixture(self, include_parent=True):
        from agentguard.core.tokens import (InputReceipt, TemplateBinding, map_tokens,
                                         source_view, with_special_tokens)
        ledger = SourceLedger()
        a = ledger.register('same\n中', 'document', 'fixture://first', labels=['confidential'],
                            purposes=['review'], recipients=['team'])
        b = ledger.register(a.text, 'memory', 'fixture://second')
        child = ledger.derive(a.text, [a.source_id])
        payload = {'messages': [{'content': a.text, 'role': 'user'},
                                {'role': 'user', 'content': child.text},
                                {'role': 'user', 'content': b.text}], 'model': 'fixture-model'}
        template = json.dumps(payload['messages'], ensure_ascii=True, separators=(',', ':'))
        fields = {('messages', 0, 'content'): ('MARK_A', source_view(a if include_parent else child, ledger)),
                  ('messages', 1, 'content'): ('MARK_CHILD', source_view(child, ledger)),
                  ('messages', 2, 'content'): ('MARK_B', source_view(b, ledger))}
        marked = copy.deepcopy(payload['messages'])
        for index, marker in enumerate(('MARK_A', 'MARK_CHILD', 'MARK_B')):
            marked[index]['content'] = marker
        marked = json.dumps(marked, ensure_ascii=True, separators=(',', ':'))
        base = [{'id': 100 + i, 'piece': [byte]} for i, byte in enumerate(template.encode())]
        pieces = [{'id': 1, 'piece': '<B>'}, *base]
        response = {'id': 'fixture-inference', 'model': payload['model'], 'usage': {'prompt_tokens': len(pieces)},
                    '__verbose': {'prompt': '<B>' + template, 'tokens_evaluated': len(pieces),
                                  'truncated': False, 'id_slot': 0, 'stop_type': 'eos'}}
        receipt = InputReceipt.make(payload, template, base, pieces, response,
                                    actual_tokens=pieces, session_id='fixture-owned-session')
        binding = TemplateBinding.make(receipt, marked, fields)
        actual = with_special_tokens(binding.reconstruct(receipt), base, pieces)
        mapped = map_tokens(actual, pieces, ledger, receipt=receipt, binding=binding)
        anchors = [{key: value for key, value in source.as_dict().items() if key != 'text'}
                   for source in ledger.records()]
        self.ledger, self.receipt, self.mapped, self.anchors = ledger, receipt, mapped, anchors
        self.expected_request = hashlib.sha256(receipt.payload_json.encode()).hexdigest()
        return {'receipt': receipt.as_dict(), 'mapping': mapped.as_dict()}

    def recompute(self, body, **changes):
        from agentguard.core.tokens import recompute_input_evidence
        options = dict(source_anchors=self.anchors, expected_session_id='fixture-owned-session',
                       expected_payload_sha256=self.expected_request)
        options.update(changes)
        return recompute_input_evidence(body, **options)

    def test_rebuilds_duplicate_sources_escaped_unicode_and_parent_closure(self):
        body = self.fixture()
        result = self.recompute(body)
        self.assertEqual(result.as_dict(), self.mapped.as_dict())
        self.assertTrue(result.verified and result.inference_input_verified)
        self.assertEqual(set(body['mapping']['sources']), {row['source_id'] for row in self.anchors})
        source_ids = {origin['source_id'] for token in result.tokens for origin in token['origins']
                      if 'source_id' in origin}
        self.assertEqual(source_ids, set(body['mapping']['sources']))
        self.assertTrue(any(origin.get('precision') == 'transformed_range' for token in result.tokens
                            for origin in token['origins']))

    def test_self_hashed_changed_source_is_rejected_against_external_anchor(self):
        body = self.fixture()
        source = next(iter(body['mapping']['sources'].values()))
        source['text'] = 'forged'
        source['sha256'] = hashlib.sha256(source['text'].encode()).hexdigest()
        with self.assertRaises(ValueError):
            self.recompute(body)

    def test_nonliteral_ancestor_is_preserved_without_claiming_literal_token_origin(self):
        body = self.fixture(include_parent=False)
        parent = next(row['source_id'] for row in self.anchors if row['kind'] == 'document')
        result = self.recompute(body)
        self.assertIn(parent, body['mapping']['sources'])
        literal = {origin['source_id'] for token in result.tokens for origin in token['origins']
                   if 'source_id' in origin}
        self.assertNotIn(parent, literal)

    def test_changed_source_metadata_or_missing_ancestor_is_rejected(self):
        body = self.fixture()
        for field, value in (('kind', 'system'), ('parent_ids', []), ('labels', []), ('uri', 'fixture://forged')):
            changed = copy.deepcopy(body)
            child = next(row for row in changed['mapping']['sources'].values() if row['parent_ids'])
            child[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.recompute(changed)
        parent = next(row for row in self.anchors if row['kind'] == 'document')['source_id']
        del body['mapping']['sources'][parent]
        with self.assertRaises(ValueError):
            self.recompute(body)

    def test_serialized_booleans_and_mapping_origins_are_recomputed(self):
        body = self.fixture()
        for section, key, value in (('mapping', 'verified', False),
                                    ('mapping', 'inference_input_verified', 1),
                                    ('receipt', 'verified', False),
                                    ('receipt', 'raw_input_ids_observed', True)):
            changed = copy.deepcopy(body)
            changed[section][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.recompute(changed)
        changed = copy.deepcopy(body)
        origin = next(origin for token in changed['mapping']['tokens'] for origin in token['origins']
                      if 'source_id' in origin)
        origin['start'] += 1
        with self.assertRaises(ValueError):
            self.recompute(changed)

    def test_saved_view_and_differential_path_must_rebuild_exactly(self):
        body = self.fixture()
        changed = copy.deepcopy(body)
        changed['mapping']['view']['spans'][0]['end'] += 1
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed = copy.deepcopy(body)
        changed['mapping']['template_binding']['fields'][0]['path'][1] = 2
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed = copy.deepcopy(body)
        changed['mapping']['template_binding']['marked_payload_json'] = '{}'
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed = copy.deepcopy(body)
        changed['mapping']['template_binding']['marked_template'] += 'unknown'
        with self.assertRaises(ValueError):
            self.recompute(changed)

    def test_missing_binding_receipt_or_external_identity_is_not_a_pass(self):
        body = self.fixture()
        for section, key in (('mapping', 'template_binding'), ('mapping', 'view'), ('receipt', 'response_json')):
            changed = copy.deepcopy(body)
            changed[section].pop(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.recompute(changed)
        for options in ({'expected_session_id': 'another-owned-session'},
                        {'expected_payload_sha256': '0' * 64}, {'source_anchors': []},
                        {'source_anchors': self.anchors + self.anchors[:1]}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.recompute(body, **options)

    def test_unverified_receipt_cannot_be_made_true_by_editing_flags(self):
        body = self.fixture()
        response = json.loads(body['receipt']['response_json'])
        response['__verbose']['prompt'] = 'wrong'
        body['receipt']['response_json'] = json.dumps(response)
        with self.assertRaises(ValueError):
            self.recompute(body)

    def test_plain_mapping_without_differential_proof_is_not_offline_verified(self):
        from agentguard.core.tokens import map_tokens, host_view
        self.fixture()
        mapped = map_tokens(host_view(self.receipt.actual_prompt), self.receipt.input_pieces,
                            self.ledger, receipt=self.receipt)
        body = dict(receipt=self.receipt.as_dict(), mapping=mapped.as_dict())
        with self.assertRaises(ValueError):
            self.recompute(body)

    def offline(self, *, connected=True):
        from agentguard.core.audit import TraceLog
        from agentguard.core.tokens import save_input_evidence, verify_input_evidence
        self.fixture()
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-v5-offline-')
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / 'trace.jsonl'
        trace = TraceLog(path)
        source_events = []
        for anchor in self.anchors:
            fields = dict(anchor)
            fields['source_kind'] = fields.pop('kind')
            source_events.append(trace.append(dict(type='source_input', agent_id='main', parents=[], **fields)))
        def append(kind, *, parents, **data):
            return trace.append(dict(type=kind, agent_id='main', parents=list(parents), **data))
        event_id = save_input_evidence(append, self.receipt, self.mapped, parents=source_events if connected else [])
        return path, dict(expected_head=trace.head, event_id=event_id,
                          expected_session_id='fixture-owned-session', expected_payload_sha256=self.expected_request)

    def test_offline_entry_verifies_trusted_head_and_earlier_source_events(self):
        from agentguard.core.tokens import verify_input_evidence
        path, options = self.offline()
        result = verify_input_evidence(path, **options)
        self.assertEqual(result.as_dict(), self.mapped.as_dict())
        options['expected_head'] = '0' * 64
        with self.assertRaises(ValueError):
            verify_input_evidence(path, **options)

    def test_unconnected_source_events_do_not_anchor_the_input(self):
        from agentguard.core.tokens import verify_input_evidence
        path, options = self.offline(connected=False)
        with self.assertRaises(ValueError):
            verify_input_evidence(path, **options)


if __name__ == '__main__':
    unittest.main()
