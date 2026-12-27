"""Explicit bounded observer budgets; fixture vocabulary makes no server claim."""
import hashlib
import json
import unittest
from unittest import mock

from agentguard.core.api_model import ApiExchange, ApiModelClient, ApiModelError
from agentguard.core.api_tokens import OfflineTokenizer, TokenizerIdentity
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import source_view


class ApiTokenBudgetTests(unittest.TestCase):
    def tokenizer(self):
        return OfflineTokenizer(TokenizerIdentity('fixture/bytes', '1', 'f' * 64),
            lambda text: [{'id': byte, 'piece': [byte]} for byte in text.encode('utf-8')])

    def test_larger_explicit_budget_maps_long_input_default_still_fails_closed(self):
        ledger = SourceLedger()
        source = ledger.register('x' * 9000, 'document', 'fixture://long-input')
        wire = json.dumps({'messages': [{'role': 'user', 'content': source.text}]})
        exchange = ApiExchange('openai_compatible', 'https://fixture.invalid/chat/completions',
            wire, hashlib.sha256(wire.encode()).hexdigest(), '{}')
        bindings = {('messages', 0, 'content'): source_view(source, ledger)}
        client = ApiModelClient(api_key='fixture-key', input_tokenizer=self.tokenizer())
        client.last_api_exchange = exchange
        with self.assertRaises(ValueError):
            client.observe_input_tokens(bindings, ledger)
        client = ApiModelClient(api_key='fixture-key', input_tokenizer=self.tokenizer(),
            input_token_max_tokens=9500)
        client.last_api_exchange = exchange
        body = client.observe_input_tokens(bindings, ledger).as_dict()
        self.assertTrue(body['host_input_token_evidence'])
        self.assertFalse(body['server_input_token_evidence'])
        self.assertEqual(client.requests_attempted, 0)

    def test_invalid_budget_is_rejected_before_reading_credentials(self):
        for limit in (True, 0, -1, 32769, 1.5, '8192', None):
            with self.subTest(limit=limit), mock.patch(
                    'agentguard.core.api_model.read_api_key', side_effect=AssertionError('credential read')):
                with self.assertRaises(ApiModelError):
                    ApiModelClient(input_tokenizer=self.tokenizer(), input_token_max_tokens=limit)


if __name__ == '__main__':
    unittest.main()
