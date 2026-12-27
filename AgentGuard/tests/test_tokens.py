"""Byte provenance and inference-receipt checks, not model-quality scores."""
import json
import unittest

from agentguard.core.provenance import SourceLedger


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.ledger = SourceLedger()

    def view(self, text):
        from agentguard.core.tokens import source_view
        source = self.ledger.register(text, 'document', 'fixture://document')
        return source, source_view(source, self.ledger)

    def pieces(self, raw):
        return [{'id': 100 + index, 'piece': [byte]} for index, byte in enumerate(raw)]

    def test_utf8_split_tokens_retain_exact_original_byte_coordinates(self):
        from agentguard.core.tokens import map_tokens
        source, view = self.view('中A')
        mapped = map_tokens(view, self.pieces(view.text.encode()), self.ledger)
        self.assertTrue(mapped.verified)
        self.assertEqual(len(mapped.tokens), 4)
        for index, token in enumerate(mapped.tokens):
            origin = token['origins'][0]
            self.assertEqual(origin['source_id'], source.source_id)
            self.assertEqual((origin['start'], origin['end']), (index, index + 1))
            self.assertEqual(origin['coordinate_unit'], 'utf8_byte')
        self.assertFalse(mapped.inference_input_verified)

    def test_token_crossing_sources_has_both_actual_origins(self):
        from agentguard.core.tokens import concat_views, map_tokens
        a, first = self.view('甲')
        b, second = self.view('B')
        view = concat_views((first, second))
        mapped = map_tokens(view, [{'id': 3, 'piece': '甲B'}], self.ledger)
        self.assertTrue(mapped.verified)
        self.assertEqual([row['source_id'] for row in mapped.tokens[0]['origins']], [a.source_id, b.source_id])

    def test_json_escaping_maps_back_to_the_original_character(self):
        from agentguard.core.tokens import json_view, map_tokens
        source = self.ledger.register('a\n"中', 'mcp_return', 'fixture://return')
        view = json_view({'body': source.text}, {('body',): source.source_id}, self.ledger)
        self.assertEqual(json.loads(view.text)['body'], source.text)
        mapped = map_tokens(view, self.pieces(view.text.encode()), self.ledger)
        self.assertTrue(mapped.verified)
        offset = view.text.encode().index(b'\\n')
        for index in (offset, offset + 1):
            origin = mapped.tokens[index]['origins'][0]
            self.assertEqual((origin['start'], origin['end']), (1, 2))
            self.assertEqual(origin['transforms'], ['json'])

    def test_twice_escaped_json_still_refers_to_original_bytes(self):
        from agentguard.core.tokens import json_view, escape_view, map_tokens
        source = self.ledger.register('\n"', 'document', 'fixture://nested')
        view = json_view({'text': source.text}, {('text',): source.source_id}, self.ledger)
        escaped = escape_view(view, ascii_only=False)
        self.assertEqual(escaped.text, json.dumps(view.text, ensure_ascii=False)[1:-1])
        mapped = map_tokens(escaped, self.pieces(escaped.text.encode()), self.ledger)
        self.assertTrue(mapped.verified)
        self.assertTrue(any(row['transforms'] == ['json', 'json'] for token in mapped.tokens
                            for row in token['origins'] if row.get('source_id') == source.source_id))

    def test_forged_source_or_changed_bound_leaf_is_rejected(self):
        from dataclasses import replace
        from agentguard.core.tokens import source_view, json_view
        source, view = self.view('same')
        with self.assertRaises(ValueError):
            source_view(replace(source, text='forged'), self.ledger)
        with self.assertRaises(ValueError):
            json_view({'text': 'different'}, {('text',): source.source_id}, self.ledger)

    def test_piece_mismatch_empty_piece_and_missing_span_are_unverified(self):
        from agentguard.core.tokens import TextView, map_tokens
        source, view = self.view('abc')
        for selected, pieces in ((view, [{'id': 1, 'piece': 'abd'}]),
                                 (view, [{'id': 1, 'piece': ''}, {'id': 2, 'piece': 'abc'}]),
                                 (TextView('abc', ()), [{'id': 1, 'piece': 'abc'}])):
            with self.subTest(pieces=pieces):
                mapped = map_tokens(selected, pieces, self.ledger)
                self.assertFalse(mapped.verified)
                self.assertTrue(mapped.issues)

    def test_invalid_piece_bytes_and_boolean_ids_are_rejected(self):
        from agentguard.core.tokens import map_tokens
        source, view = self.view('a')
        for piece in ({'id': True, 'piece': 'a'}, {'id': 1, 'piece': [256]}, {'id': 1, 'piece': [True]}):
            with self.subTest(piece=piece), self.assertRaises(ValueError):
                map_tokens(view, [piece], self.ledger)

    def test_differential_template_distinguishes_identical_source_text(self):
        from agentguard.core.tokens import bind_template, map_tokens
        a, first = self.view('same')
        b, second = self.view('same')
        view = bind_template('A:same|B:same', 'A:MARK_A|B:MARK_B', {'MARK_A': first, 'MARK_B': second})
        mapped = map_tokens(view, [{'id': 1, 'piece': view.text}], self.ledger)
        self.assertTrue(mapped.verified)
        self.assertEqual([row['source_id'] for row in mapped.tokens[0]['origins'] if row.get('source_id')],
                         [a.source_id, b.source_id])

    def test_template_json_escaping_duplication_and_specials_are_explicit(self):
        from agentguard.core.tokens import bind_template, map_tokens, with_special_tokens
        source, original = self.view('\n中')
        escaped = json.dumps(original.text, ensure_ascii=True)[1:-1]
        view = bind_template('[' + escaped + '][' + escaped + ']', '[MARK][MARK]', {'MARK': original})
        base = [{'id': 2, 'piece': view.text}]
        pieces = [{'id': 1, 'piece': '<B>'}, *base, {'id': 3, 'piece': '<E>'}]
        actual = with_special_tokens(view, base, pieces)
        mapped = map_tokens(actual, pieces, self.ledger)
        self.assertTrue(mapped.verified)
        self.assertEqual(mapped.tokens[0]['origins'][0]['kind'], 'tokenizer_special')
        self.assertEqual(mapped.tokens[-1]['origins'][0]['kind'], 'tokenizer_special')

    def test_unreconstructable_or_missing_template_marker_is_rejected(self):
        from agentguard.core.tokens import bind_template
        source, view = self.view('  trim me  ')
        for actual, marked in (('trim me', 'MARK'), ('anything', 'no marker here')):
            with self.subTest(actual=actual), self.assertRaises(ValueError):
                bind_template(actual, marked, {'MARK': view})

    def test_equivalent_json_modes_are_not_a_false_template_ambiguity(self):
        from agentguard.core.tokens import bind_template, map_tokens
        source, original = self.view('line\nASCII')
        view = bind_template('line\\nASCII', 'MARK', {'MARK': original})
        mapped = map_tokens(view, self.pieces(view.text.encode()), self.ledger)
        self.assertTrue(mapped.verified)

    def test_special_token_subsequence_must_match_exact_ids_and_bytes(self):
        from agentguard.core.tokens import with_special_tokens
        source, view = self.view('abc')
        with self.assertRaises(ValueError):
            with_special_tokens(view, [{'id': 1, 'piece': 'abc'}], [{'id': 2, 'piece': 'abc'}])

    def receipt(self, **changes):
        from agentguard.core.tokens import InputReceipt
        payload = {'messages': [{'role': 'user', 'content': 'abc'}], 'model': 'fixture-model'}
        pieces = [{'id': 1, 'piece': '<B>'}, {'id': 2, 'piece': 'abc'}]
        response = {'id': 'fixture-inference', 'model': 'fixture-model', 'usage': {'prompt_tokens': 2},
                    '__verbose': {'prompt': '<B>abc', 'tokens_evaluated': 2, 'truncated': False,
                                  'id_slot': 0, 'stop_type': 'eos'}}
        response.update(changes)
        return InputReceipt.make(payload, 'abc', [{'id': 2, 'piece': 'abc'}], pieces, response,
                                 actual_tokens=pieces, session_id='fixture-owned-session')

    def test_receipt_checks_actual_same_response_input_and_exact_request(self):
        receipt = self.receipt()
        self.assertTrue(receipt.verified)
        self.assertTrue(receipt.matches([{'role': 'user', 'content': 'abc'}], None, None))
        self.assertFalse(receipt.matches([{'role': 'user', 'content': 'changed'}], None, None))
        self.assertFalse(receipt.as_dict()['raw_input_ids_observed'])

    def test_missing_actual_echo_or_wrong_count_never_certifies_inference(self):
        for changes in ({'__verbose': None}, {'usage': {'prompt_tokens': 3}},
                        {'__verbose': {'prompt': 'wrong', 'tokens_evaluated': 2, 'truncated': False,
                                       'id_slot': 0, 'stop_type': 'eos'}}):
            with self.subTest(changes=changes):
                self.assertFalse(self.receipt(**changes).verified)

    def test_truncated_inference_cannot_certify_complete_input(self):
        receipt = self.receipt(__verbose={'prompt': '<B>abc', 'tokens_evaluated': 2,
                                         'truncated': True, 'id_slot': 0, 'stop_type': 'limit'})
        self.assertFalse(receipt.verified)

    def test_receipt_cannot_certify_input_unrelated_to_the_rendered_template(self):
        from agentguard.core.tokens import InputReceipt
        pieces = [{'id': 99, 'piece': 'different'}]
        response = {'id': 'wrong-input', 'model': 'fixture', 'usage': {'prompt_tokens': 1},
                    '__verbose': {'prompt': 'different', 'tokens_evaluated': 1,
                                  'truncated': False, 'id_slot': 0, 'stop_type': 'eos'}}
        receipt = InputReceipt.make({'model': 'fixture'}, 'abc', [{'id': 2, 'piece': 'abc'}],
                                    pieces, response, actual_tokens=pieces, session_id='fixture-owned')
        self.assertFalse(receipt.verified)

    def evidence(self):
        import tempfile
        from pathlib import Path
        from agentguard.core.audit import TraceLog, verify_trace
        from agentguard.core.tokens import (host_view, map_tokens, save_input_evidence)
        temporary = tempfile.TemporaryDirectory(prefix='agentguard-v5-token-audit-')
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name) / 'trace.jsonl'
        trace = TraceLog(path)
        receipt = self.receipt()
        mapped = map_tokens(host_view(receipt.actual_prompt), receipt.input_pieces, self.ledger, receipt=receipt)
        parent = trace.append({'type': 'model_response', 'agent_id': 'main', 'parents': []})
        def append(kind, *, parents, **data):
            return trace.append(dict(type=kind, agent_id='main', parents=list(parents), **data))
        event_id = save_input_evidence(append, receipt, mapped, parents=(parent,))
        records = verify_trace(path, expected_head=trace.head)
        return records, next(row for row in records if row['event_id'] == event_id)

    def test_compressed_evidence_round_trips_inside_bounded_audit_records(self):
        from agentguard.core.tokens import load_input_evidence
        records, manifest = self.evidence()
        body = load_input_evidence(records, manifest)
        self.assertTrue(body['mapping']['verified'])
        self.assertTrue(body['mapping']['inference_input_verified'])
        self.assertFalse(body['receipt']['raw_input_ids_observed'])

    def test_evidence_missing_or_changed_chunk_is_rejected(self):
        import copy
        from agentguard.core.tokens import load_input_evidence
        records, manifest = self.evidence()
        chunks = [row for row in records if row['type'] == 'model_input_token_chunk']
        with self.assertRaises(ValueError):
            load_input_evidence([row for row in records if row not in chunks], manifest)
        modified = copy.deepcopy(records)
        next(row for row in modified if row['type'] == 'model_input_token_chunk')['data'] = 'AAAA'
        with self.assertRaises(ValueError):
            load_input_evidence(modified, manifest)

    def test_evidence_read_budget_is_checked_before_decompression(self):
        from agentguard.core.tokens import load_input_evidence
        records, manifest = self.evidence()
        with self.assertRaises(ValueError):
            load_input_evidence(records, manifest, max_bytes=32)


if __name__ == '__main__':
    unittest.main()
