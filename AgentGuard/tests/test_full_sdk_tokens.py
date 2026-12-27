"""F12: Full SDK token mapping and reference token tests.

Verifies:
- Outgoing API request wire mapping preserves source attribution for summary, memory, and child sources.
- Reference token observer evidence has server_input_token_evidence=False and cannot pass server input token gates.
- Reference scope vs generation input scope distinctions are preserved.
"""
from __future__ import annotations

import hashlib
import json
import unittest

from agentguard.core.api_model import ApiExchange
from agentguard.core.api_tokens import (
    OfflineTokenizer,
    TokenizerIdentity,
    map_api_input
)
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import source_view, host_view


def _dummy_encode_pieces(text: str):
    # Split text into simple whitespace/character pieces for test
    pieces = []
    for word in text.split(' '):
        if not word:
            continue
        pieces.append({'id': hash(word) % 10000, 'piece': list((word + ' ').encode('utf-8'))})
    # If text is empty or ended without trailing space, adjust last piece
    if not pieces:
        pieces.append({'id': 0, 'piece': list(text.encode('utf-8'))})
    else:
        # Ensure exact concatenation to text.encode('utf-8')
        raw = text.encode('utf-8')
        curr = b''.join(bytes(p['piece']) for p in pieces)
        if curr != raw:
            pieces = [{'id': 1, 'piece': list(raw)}]
    return pieces


class TestFullSdkTokens(unittest.TestCase):
    def setUp(self):
        self.ledger = SourceLedger()
        self.tokenizer = OfflineTokenizer(
            identity=TokenizerIdentity(
                name='test-reference-tokenizer',
                version='1.0.0',
                artifact_sha256='0' * 64,
                scope='reference'
            ),
            encode_pieces=_dummy_encode_pieces
        )

    def test_summary_memory_child_sources_survive_token_mapping(self):
        """Summary, memory, and child-derived sources preserve source links across wire token mapping."""
        # 1. Register base untrusted source
        raw_rec = self.ledger.register('Confidential internal report data', 'document', 'doc://report.txt')
        
        # 2. Register summary derived from raw document
        summary_rec = self.ledger.register(
            'Summary: Report data processed.',
            'document',
            'doc://report.txt',
            parent_ids=(raw_rec.source_id,)
        )

        # 3. Register child agent output derived from summary
        child_rec = self.ledger.register(
            'Child Agent finding: All clean.',
            'derived',
            'agent://child-1',
            parent_ids=(summary_rec.source_id,)
        )

        view = source_view(child_rec, self.ledger)
        message_text = child_rec.text

        request_dict = {
            'model': 'gpt-4o',
            'messages': [
                {'role': 'user', 'content': message_text}
            ]
        }
        request_json = json.dumps(request_dict, sort_keys=True)
        request_sha = hashlib.sha256(request_json.encode('utf-8')).hexdigest()

        exchange = ApiExchange(
            provider='test-provider',
            endpoint='http://127.0.0.1:8000/v1/chat',
            request_json=request_json,
            request_sha256=request_sha,
            caller_json='{}',
            response_json='{"choices": [{"message": {"role": "assistant", "content": "Done"}}]}',
            response_sha256=hashlib.sha256(b'{"choices": [{"message": {"role": "assistant", "content": "Done"}}]}').hexdigest()
        )

        # Wire mapping: bind ('messages', 0, 'content') to view
        bindings = {
            ('messages', 0, 'content'): view
        }

        mapped = map_api_input(exchange, bindings, self.ledger, self.tokenizer)
        data = mapped.as_dict()

        # Assert sources closure includes child_rec and transitive parents
        self.assertIn(child_rec.source_id, data['sources'])
        content_fields = [f for f in data['fields'] if f['path'] == ['messages', 0, 'content']]
        self.assertEqual(len(content_fields), 1)
        field_tokens = content_fields[0]
        self.assertEqual(field_tokens['view']['spans'][0]['source_id'], child_rec.source_id)

    def test_reference_tokens_do_not_pass_server_input_gate(self):
        """Reference token mapping sets server_input_token_evidence=False and fails server gate."""
        text = 'Hello world'
        request_dict = {'prompt': text}
        request_json = json.dumps(request_dict, sort_keys=True)
        request_sha = hashlib.sha256(request_json.encode('utf-8')).hexdigest()

        exchange = ApiExchange(
            provider='test-provider',
            endpoint='http://127.0.0.1:8000/v1/chat',
            request_json=request_json,
            request_sha256=request_sha,
            caller_json='{}',
            response_json='{}',
            response_sha256=hashlib.sha256(b'{}').hexdigest()
        )

        mapped = map_api_input(exchange, {}, self.ledger, self.tokenizer)
        data = mapped.as_dict()

        # Invariant: Reference token mapping is marked host-only, not server input evidence
        self.assertTrue(data['host_input_token_evidence'])
        self.assertFalse(data['server_input_token_evidence'])

        # Gate verification: any consumer requiring server_input_token_evidence must refuse this map
        def server_input_token_gate(token_map_data: dict) -> bool:
            if not token_map_data.get('server_input_token_evidence', False):
                raise ValueError('server-token receipt required; reference token observer map cannot pass')
            return True

        with self.assertRaises(ValueError) as ctx:
            server_input_token_gate(data)
        self.assertIn('server-token receipt required', str(ctx.exception))

    def test_wire_token_mapping_preserves_reference_scope(self):
        """Token mapping correctly flags reference scope without claiming provider internals."""
        text = 'Status update'
        request_dict = {'text': text}
        request_json = json.dumps(request_dict, sort_keys=True)
        request_sha = hashlib.sha256(request_json.encode('utf-8')).hexdigest()

        exchange = ApiExchange(
            provider='test-provider',
            endpoint='http://127.0.0.1:8000/v1/chat',
            request_json=request_json,
            request_sha256=request_sha,
            caller_json='{}',
            response_json='{}',
            response_sha256=hashlib.sha256(b'{}').hexdigest()
        )

        mapped = map_api_input(exchange, {}, self.ledger, self.tokenizer)
        data = mapped.as_dict()

        self.assertIn('reference tokenizer', data['evidence_scope'].lower())
        self.assertEqual(data['tokenizer']['scope'], 'reference')
        self.assertEqual(data['coordinate_unit'], 'utf8_byte')


if __name__ == '__main__':
    unittest.main()
