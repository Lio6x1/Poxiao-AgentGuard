"""Owned model HTTP works without unrelated TLS trust-store initialization."""
import unittest
from unittest.mock import patch


class HTTPTransportTests(unittest.TestCase):
    def test_owned_model_http_chat_does_not_require_system_tls_context(self):
        from test_semantic_model_client import ModelTests
        case = ModelTests()
        case.setUp()
        try:
            with patch('ssl._create_default_https_context', side_effect=AssertionError('unrelated TLS initialization')):
                with case.session() as session:
                    result = session.client.chat([{'role': 'user', 'content': 'owned HTTP fixture'}])
                    self.assertTrue(session.client.last_input_receipt.verified)
            self.assertEqual(result['content'], 'owned HTTP fixture')
            self.assertTrue(case.groups[-1].cleanup_confirmed)
        finally:
            case.doCleanups()
