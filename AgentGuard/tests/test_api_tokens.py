"""Offline observer mappings; fixture tokens make no provider-token claim."""
import copy
import base64
from dataclasses import replace
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import tempfile
import unittest

from agentguard.core.api_model import ApiExchange
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import PromptSpan, TextView, concat_views, escape_view, source_view


class ApiTokensTests(unittest.TestCase):
    def api(self):
        self.assertIsNotNone(importlib.util.find_spec('agentguard.core.api_tokens'),
                             'host API token observer mapping is not implemented')
        from agentguard.core import api_tokens
        return api_tokens

    def fixture(self):
        api = self.api()
        ledger = SourceLedger()
        first = ledger.register('A\u200b中🙂Z', 'document', 'fixture://one',
                                labels=['confidential'], purposes=['review'])
        second = ledger.register(first.text, 'memory', 'fixture://two')
        child = ledger.derive(first.text, (first.source_id,))
        payload = {'model': 'fixture-model', 'messages': [
            {'role': 'user', 'content': second.text},
            {'role': 'user', 'content': child.text}], 'stream': False}
        wire = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
        exchange = ApiExchange('openai_compatible', 'https://fixture.invalid/chat/completions',
                               wire, hashlib.sha256(wire.encode()).hexdigest(), '{}')
        bindings = {('messages', 0, 'content'): source_view(second, ledger),
                    ('messages', 1, 'content'): source_view(child, ledger)}
        # Explicit tiny fixture vocabulary, never used as a production fallback.
        pieces = {'fixture-model': [{'id': 1, 'piece': 'fixture-model'}],
                  'user': [{'id': 2, 'piece': 'user'}],
                  first.text: [{'id': 10, 'piece': [65, 226]},
                               {'id': 11, 'piece': [128, 139]},
                               {'id': 12, 'piece': '中'},
                               {'id': 13, 'piece': '🙂Z'}]}
        identity = api.TokenizerIdentity('fixture/vocabulary', '1', 'a' * 64)
        tokenizer = api.OfflineTokenizer(identity, lambda text: copy.deepcopy(pieces[text]))
        self.api_module, self.ledger, self.exchange = api, ledger, exchange
        self.bindings, self.tokenizer, self.pieces = bindings, tokenizer, pieces
        self.first, self.second, self.child = first, second, child
        self.anchors = [{key: value for key, value in row.as_dict().items() if key != 'text'}
                        for row in ledger.records()]
        return api.map_api_input(exchange, bindings, ledger, tokenizer)

    def recompute(self, body, **changes):
        options = dict(source_anchors=self.anchors,
                       expected_request_sha256=self.exchange.request_sha256,
                       expected_bindings=self.bindings, tokenizer=self.tokenizer)
        options.update(changes)
        return self.api_module.recompute_api_input_evidence(body, **options)

    def test_duplicate_text_retains_source_identity_and_nonliteral_ancestry(self):
        mapped = self.fixture()
        self.assertEqual(mapped.token_origins(('messages', 0, 'content'), 0)[0]['source_id'],
                         self.second.source_id)
        self.assertEqual(mapped.token_origins(('messages', 1, 'content'), 0)[0]['source_id'],
                         self.child.source_id)
        body = mapped.as_dict()
        self.assertEqual(set(body['sources']),
                         {self.first.source_id, self.second.source_id, self.child.source_id})
        self.assertEqual(body['sources'][self.child.source_id]['parent_ids'], [self.first.source_id])
        self.assertEqual(body['tokenizer']['name'], 'fixture/vocabulary')
        self.assertEqual(body['tokenizer']['version'], '1')
        self.assertEqual(body['tokenizer']['scope'], 'reference')
        self.assertFalse(body['server_input_token_evidence'])
        self.assertTrue(body['host_input_token_evidence'])

    def test_zero_width_multibyte_and_split_codepoint_use_explicit_byte_offsets(self):
        mapped = self.fixture()
        field = next(row for row in mapped.as_dict()['fields']
                     if row['path'] == ['messages', 0, 'content'])
        self.assertEqual(field['tokens'], [[10, 0, 2], [11, 2, 4], [12, 4, 7], [13, 7, 12]])
        self.assertEqual(mapped.as_dict()['coordinate_unit'], 'utf8_byte')
        origin = mapped.token_origins(('messages', 0, 'content'), 1)[0]
        self.assertEqual((origin['start'], origin['end']), (2, 4))
        self.assertEqual(origin['coordinate_unit'], 'utf8_byte')

    def test_token_crossing_distinct_sources_preserves_both_ranges(self):
        self.fixture()
        a = self.ledger.register('A', 'document', 'fixture://prefix')
        b = self.ledger.register('\u200b中🙂Z', 'document', 'fixture://suffix')
        view = concat_views((source_view(a, self.ledger), source_view(b, self.ledger)))
        bindings = {**self.bindings, ('messages', 0, 'content'): view}
        mapped = self.api_module.map_api_input(self.exchange, bindings, self.ledger, self.tokenizer)
        origins = mapped.token_origins(('messages', 0, 'content'), 0)
        self.assertEqual([(row['source_id'], row['start'], row['end']) for row in origins],
                         [(a.source_id, 0, 1), (b.source_id, 0, 1)])

    def test_exact_outgoing_text_rejects_forged_binding_and_request_hash(self):
        self.fixture()
        forged = TextView(self.second.text,
                          (PromptSpan(0, 12, self.first.source_id, 0, 11, (), 'document'),))
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange,
                {**self.bindings, ('messages', 0, 'content'): forged}, self.ledger, self.tokenizer)
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(replace(self.exchange, request_sha256='0' * 64),
                                          self.bindings, self.ledger, self.tokenizer)
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange,
                {**self.bindings, ('messages', 8, 'content'): self.bindings[('messages', 0, 'content')]},
                self.ledger, self.tokenizer)

    def test_recompute_requires_independent_complete_source_anchors(self):
        body = self.fixture().as_dict()
        self.assertEqual(self.recompute(body).as_dict(), body)
        with self.assertRaises(ValueError):
            self.recompute(body, source_anchors=[])
        changed = copy.deepcopy(body)
        changed['sources'][self.first.source_id]['uri'] = 'fixture://forged'
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed = copy.deepcopy(body)
        del changed['sources'][self.first.source_id]
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed = copy.deepcopy(body)
        row = changed['sources'][self.second.source_id]
        row['text'] = 'forged'
        row['sha256'] = hashlib.sha256(b'forged').hexdigest()
        with self.assertRaises(ValueError):
            self.recompute(changed)

    def test_recompute_rejects_saved_flags_token_offsets_and_source_downgrade(self):
        body = self.fixture().as_dict()
        mutations = []
        for flag, value in [('host_input_token_evidence', False),
                            ('server_input_token_evidence', True)]:
            changed = copy.deepcopy(body)
            changed[flag] = value
            mutations.append(changed)
        changed = copy.deepcopy(body)
        changed['fields'][0]['tokens'][0][0] = 999
        mutations.append(changed)
        changed = copy.deepcopy(body)
        changed['fields'][0]['tokens'][0][2] += 1
        mutations.append(changed)
        changed = copy.deepcopy(body)
        field = next(row for row in changed['fields'] if row['path'] == ['messages', 0, 'content'])
        span = field['view']['spans'][0]
        span.update(source_id=None, source_start=0, source_end=0, kind='host')
        mutations.append(changed)
        changed = copy.deepcopy(body)
        changed['host_input_token_evidence'] = 1
        mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed.keys()), self.assertRaises(ValueError):
                self.recompute(changed)

    def test_recompute_pins_payload_and_tokenizer_identity_and_reencodes(self):
        body = self.fixture().as_dict()
        with self.assertRaises(ValueError):
            self.recompute(body, expected_request_sha256='0' * 64)
        changed = copy.deepcopy(body)
        changed['request_json'] += ' '
        changed['request_sha256'] = hashlib.sha256(changed['request_json'].encode()).hexdigest()
        with self.assertRaises(ValueError):
            self.recompute(changed)
        changed_tokenizer = self.api_module.OfflineTokenizer(
            replace(self.tokenizer.identity, version='2'), self.tokenizer.encode_pieces)
        with self.assertRaises(ValueError):
            self.recompute(body, tokenizer=changed_tokenizer)
        # Same declared identity cannot hide a changed encoder implementation.
        changed_tokenizer = self.api_module.OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': 999, 'piece': text}])
        with self.assertRaises(ValueError):
            self.recompute(body, tokenizer=changed_tokenizer)

    def test_no_tokenizer_is_an_explicit_backend_gap(self):
        self.fixture()
        with self.assertRaises(self.api_module.TokenizerUnavailableError):
            self.api_module.map_api_input(self.exchange, self.bindings, self.ledger, None)

    def test_token_and_byte_budgets_stop_before_claiming_evidence(self):
        self.fixture()
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange, self.bindings, self.ledger,
                                          self.tokenizer, max_tokens=3)
        wire = json.dumps({'messages': [{'content': 'x' * (96 * 1024)}]})
        exchange = replace(self.exchange, request_json=wire,
                           request_sha256=hashlib.sha256(wire.encode()).hexdigest())
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(exchange, {}, self.ledger, self.tokenizer)

    def test_reference_pieces_must_reconstruct_exact_text_without_normalization(self):
        self.fixture()
        tokenizer = self.api_module.OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': 9, 'piece': text.replace('\u200b', '')}])
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange, self.bindings, self.ledger, tokenizer)
        tokenizer = self.api_module.OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': True, 'piece': text}])
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange, self.bindings, self.ledger, tokenizer)

    def test_compressed_receipt_is_lossless_and_detects_tampering(self):
        mapped = self.fixture()
        envelope = self.api_module.encode_api_input_evidence(mapped)
        self.assertEqual(self.api_module.decode_api_input_evidence(envelope), mapped.as_dict())
        changed = dict(envelope, sha256='0' * 64)
        with self.assertRaises(ValueError):
            self.api_module.decode_api_input_evidence(changed)
        with self.assertRaises(ValueError):
            self.api_module.decode_api_input_evidence(dict(envelope, data=envelope['data'] + '!'))

    def test_strict_payload_and_bounded_adapter_validation(self):
        self.fixture()
        for wire in ('{"messages":[],"messages":[]}', '{"x":NaN}'):
            exchange = replace(self.exchange, request_json=wire,
                               request_sha256=hashlib.sha256(wire.encode()).hexdigest())
            with self.subTest(wire=wire), self.assertRaises(ValueError):
                self.api_module.map_api_input(exchange, {}, self.ledger, self.tokenizer)
        with self.assertRaises(ValueError):
            self.api_module.TokenizerIdentity('', '1', 'a' * 64)
        with self.assertRaises(ValueError):
            self.api_module.OfflineTokenizer(self.tokenizer.identity, None)

    def test_host_origin_boolean_byte_coordinates_cannot_masquerade_as_integers(self):
        self.fixture()
        view = TextView(self.second.text, (PromptSpan(0, 12, None, False, 0, (), 'host'),))
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(self.exchange,
                {**self.bindings, ('messages', 0, 'content'): view}, self.ledger, self.tokenizer)

    def test_escaped_source_ranges_are_reconstructed_from_original_bytes(self):
        self.fixture()
        source = self.ledger.register('\nA', 'document', 'fixture://escaped')
        view = escape_view(source_view(source, self.ledger))
        wire = json.dumps({'content': view.text}, ensure_ascii=False, separators=(',', ':'))
        exchange = replace(self.exchange, request_json=wire,
                           request_sha256=hashlib.sha256(wire.encode()).hexdigest())
        tokenizer = self.api_module.OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': 7, 'piece': '\\'}, {'id': 8, 'piece': 'nA'}])
        mapped = self.api_module.map_api_input(exchange, {('content',): view}, self.ledger, tokenizer)
        origins = mapped.token_origins(('content',), 0)
        self.assertEqual((origins[0]['start'], origins[0]['end']), (0, 1))
        self.assertEqual(origins[0]['precision'], 'transformed_range')
        self.assertEqual(origins[0]['transforms'], ['json'])

    def test_larger_explicit_token_budget_preserves_all_tokens_without_truncation(self):
        self.fixture()
        wire = json.dumps({'content': 'A' * 8193}, separators=(',', ':'))
        exchange = replace(self.exchange, request_json=wire,
                           request_sha256=hashlib.sha256(wire.encode()).hexdigest())
        tokenizer = self.api_module.OfflineTokenizer(self.tokenizer.identity,
            lambda text: [{'id': 4, 'piece': 'A'} for _ in range(8193)])
        with self.assertRaises(ValueError):
            self.api_module.map_api_input(exchange, {}, self.ledger, tokenizer)
        mapped = self.api_module.map_api_input(exchange, {}, self.ledger, tokenizer, max_tokens=8200)
        self.assertEqual(len(mapped.as_dict()['fields'][0]['tokens']), 8193)
        self.assertEqual(mapped.as_dict()['fields'][0]['tokens'][-1], [4, 8192, 8193])

    def test_compression_inflation_and_concatenated_streams_are_rejected(self):
        mapped = self.fixture()
        envelope = self.api_module.encode_api_input_evidence(mapped)
        compressed = base64.b64decode(envelope['data']) + gzip.compress(b'{}')
        with self.assertRaises(ValueError):
            self.api_module.decode_api_input_evidence(dict(envelope,
                data=base64.b64encode(compressed).decode('ascii')))
        bomb = gzip.compress(b'x' * (8 * 1024 * 1024 + 1), mtime=0)
        with self.assertRaises(ValueError):
            self.api_module.decode_api_input_evidence(dict(envelope,
                data=base64.b64encode(bomb).decode('ascii')))

    def test_large_receipt_uses_chained_chunks_inside_existing_trace_limits(self):
        self.fixture()
        self.assertTrue(callable(getattr(self.api_module, 'save_api_input_evidence', None)),
                        'bounded API token audit chunk saving is not implemented')
        from agentguard.core.audit import TraceLog, verify_trace
        text = self.first.text + random.Random(43).randbytes(230000).hex()
        source = self.ledger.register(text, 'document', 'fixture://large-source')
        view = TextView(self.first.text, (PromptSpan(0, 12, source.source_id, 0, 12, (), 'document'),))
        mapped = self.api_module.map_api_input(self.exchange,
            {**self.bindings, ('messages', 0, 'content'): view}, self.ledger, self.tokenizer)
        self.assertEqual(mapped.token_count, 11)
        self.assertGreater(len(self.api_module.encode_api_input_evidence(mapped)['data']), 256 * 1024)
        with tempfile.TemporaryDirectory(prefix='agentguard-api-token-trace-') as directory:
            trace = TraceLog(Path(directory) / 'trace.jsonl')
            parent = trace.append(dict(type='request', agent_id='main', parents=[]))
            def append(kind, *, parents, **data):
                return trace.append(dict(type=kind, agent_id='main', parents=list(parents), **data))
            event_id = self.api_module.save_api_input_evidence(append, mapped, parents=(parent,))
            events = verify_trace(Path(directory) / 'trace.jsonl', expected_head=trace.head)
        manifest = next(event for event in events if event['event_id'] == event_id)
        self.assertEqual(manifest['type'], 'api_input_tokens')
        self.assertEqual(manifest['request_sha256'], self.exchange.request_sha256)
        self.assertEqual(manifest['tokenizer'], mapped.as_dict()['tokenizer'])
        self.assertFalse(manifest['server_input_token_evidence'])
        self.assertEqual(self.api_module.load_api_input_evidence(events, manifest), mapped.as_dict())
        changed = copy.deepcopy(events)
        chunk = next(event for event in changed if event['type'] == 'api_input_token_chunk')
        chunk['parents'] = []
        with self.assertRaises(ValueError):
            self.api_module.load_api_input_evidence(changed, manifest)
        with self.assertRaises(ValueError):
            self.api_module.load_api_input_evidence(events[2:], manifest)
        with self.assertRaises(ValueError):
            self.api_module.load_api_input_evidence(events, manifest, max_bytes=1024)


if __name__ == '__main__':
    unittest.main()
