"""Real pinned official vocabulary tests; never require downloads or API calls."""
from agentguard.infrastructure.resources import resource_path
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from agentguard.core.api_model import ApiExchange
from agentguard.core.api_tokens import OfflineTokenizer, TokenizerUnavailableError
from agentguard.core.api_tokens import map_api_input, recompute_api_input_evidence
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import source_view
from reference_dependencies import pinned_reference_dependencies


ROOT = Path(__file__).resolve().parents[1]
RESOURCE = resource_path(ROOT, 'artifacts/v5/reference-tokenizer-v41-20261010/tokenizer.json')
REVISION = '8cadfede7063c896b944e7bae05daa3549ae97ea'
ARTIFACT_SHA256 = '81f64d1248a68ce3663e07ab3ee48b851e5df0e32d27cb98e4c9a268151e8d99'


class ReferenceTokenizerAvailabilityTests(unittest.TestCase):
    def test_explicit_offline_adapter_exists(self):
        self.assertIsNotNone(importlib.util.find_spec('agentguard.core.reference_tokenizer'),
                             'explicit offline DeepSeek V4.1 reference adapter is missing')


class ReferenceTokenizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enterClassContext(pinned_reference_dependencies(ROOT))
        if importlib.util.find_spec('agentguard.core.reference_tokenizer') is None:
            raise unittest.SkipTest('adapter implementation absent; availability test must fail')
        from agentguard.core import reference_tokenizer
        cls.module = reference_tokenizer
        cls.adapter = reference_tokenizer.load_deepseek_reference(RESOURCE)
        cls.config = json.loads(RESOURCE.read_bytes())

    def pieces(self, text):
        return self.adapter.encode_pieces(text)

    def assert_exact(self, text, ids=None):
        rows = self.pieces(text)
        if ids is not None:
            self.assertEqual([row['id'] for row in rows], ids)
        self.assertEqual(b''.join(bytes(row['piece']) for row in rows), text.encode('utf-8'))
        for row in rows:
            self.assertEqual(set(row), {'id', 'piece'})
            self.assertIs(type(row['id']), int)
            self.assertIs(type(row['piece']), list)
            self.assertTrue(row['piece'])
        return rows

    def test_pinned_identity_and_empty_input_have_no_added_framing(self):
        self.assertIsInstance(self.adapter, OfflineTokenizer)
        identity = self.adapter.identity
        self.assertEqual(identity.name, 'deepseek-ai/DeepSeek-V4.1-Flash:recipe-v41')
        self.assertEqual(identity.version, REVISION + ';tokenizers=0.23.2')
        self.assertEqual(identity.artifact_sha256, ARTIFACT_SHA256)
        self.assertEqual(identity.scope, 'reference')
        self.assertEqual(self.pieces(''), [])
        self.assert_exact('Hello, world!', [19923, 14, 2058, 3])

    def test_real_multilingual_ids_and_exact_bytes(self):
        cases = [('中文分词', [21134, 121402]), ('日本語です', [88768, 8262]),
                 ('Привет мир', [24797, 8919, 74779]),
                 ('АaＡａ１２３', [7626, 67, 65503, 108152, 127167, 25081])]
        for text, ids in cases:
            with self.subTest(text=text):
                self.assert_exact(text, ids)
        for text in [' e\u0301 é\r\n\t\x00', 'A\u200bB\u200cC\u200dD\ufeff',
                     'مرحبا 世界 Ελληνικά हिन्दी', '\U0010ffff', 'ＡaАＡ', '   tail  ']:
            with self.subTest(text=text):
                self.assert_exact(text)

    def test_split_unicode_is_preserved_as_raw_bytes_without_lossy_decode(self):
        rows = self.assert_exact('🙂', [80300, 227])
        self.assertEqual([row['piece'] for row in rows], [[240, 159, 153], [130]])
        with self.assertRaises(UnicodeDecodeError):
            bytes(rows[0]['piece']).decode('utf-8')
        self.assert_exact('🙂🧑🏽\u200d💻', [80300, 227, 91825, 242, 40965, 124, 46088, 23903, 122])
        self.assert_exact('\u200b\u200c\u200d\ufeff', [35020, 300, 237, 46088, 15251])

    def test_every_real_added_token_keeps_its_id_and_literal_utf8(self):
        self.assertEqual(len(self.config['added_tokens']), 1283)
        for token in self.config['added_tokens']:
            with self.subTest(token_id=token['id']):
                rows = self.assert_exact(token['content'], [token['id']])
                self.assertEqual(rows[0]['piece'], list(token['content'].encode('utf-8')))
        self.assert_exact('<｜begin▁of▁sentence｜><｜User｜><|EOT|><｜image｜>',
                          [0, 128803, 128805, 129264])

    def test_backend_encoder_ids_agree_but_per_token_decoder_is_lossy(self):
        import tokenizers
        oracle = tokenizers.Tokenizer.from_file(str(RESOURCE))
        text = '🙂 中文\u200b <｜image｜> AАＡ'
        ids = oracle.encode(text, add_special_tokens=False).ids
        self.assert_exact(text, ids)
        emoji_ids = oracle.encode('🙂', add_special_tokens=False).ids
        lossy = ''.join(oracle.decode([token_id], skip_special_tokens=False) for token_id in emoji_ids)
        self.assertNotEqual(lossy, '🙂')

    def test_resource_missing_directory_size_and_hash_drift_fail_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            for path in [base / 'missing.json', base]:
                with self.subTest(path=str(path)), self.assertRaises(TokenizerUnavailableError):
                    self.module.load_deepseek_reference(path)
            path = base / 'tokenizer.json'
            path.write_bytes(b'{}')
            with self.assertRaises(TokenizerUnavailableError):
                self.module.load_deepseek_reference(path)
            changed = bytearray(RESOURCE.read_bytes())
            changed[-1] ^= 1
            path.write_bytes(changed)
            with self.assertRaises(TokenizerUnavailableError):
                self.module.load_deepseek_reference(path)

    def test_unaliased_file_is_required(self):
        with self.assertRaises(TokenizerUnavailableError):
            self.module.load_deepseek_reference(RESOURCE.parent / '..' / RESOURCE.parent.name / RESOURCE.name)
        # A mocked filesystem attribute exercises Windows junction/reparse policy
        # without creating a symlink or changing filesystem configuration.
        original = Path.lstat
        def aliased(path):
            result = original(path)
            if path == RESOURCE:
                return mock.Mock(st_mode=result.st_mode, st_file_attributes=0x400)
            return result
        with mock.patch.object(Path, 'lstat', aliased), self.assertRaises(TokenizerUnavailableError):
            self.module.load_deepseek_reference(RESOURCE)

    def test_network_and_alternate_stream_paths_are_rejected_without_filesystem_access(self):
        for path in ['//example.invalid/tokenizer.json', 'tokenizer.json:alternate']:
            with self.subTest(path=path), mock.patch.object(Path, 'lstat') as access:
                access.side_effect = AssertionError('alias path reached the filesystem')
                with self.assertRaises(TokenizerUnavailableError):
                    self.module.load_deepseek_reference(path)
                access.assert_not_called()

    def test_missing_library_and_version_drift_fail_closed(self):
        with mock.patch.object(self.module, 'import_module', side_effect=ImportError('unavailable')):
            with self.assertRaises(TokenizerUnavailableError):
                self.module.load_deepseek_reference(RESOURCE)
        import tokenizers
        for version in ['0.23.3', None]:
            with mock.patch.object(tokenizers, '__version__', version):
                with self.assertRaises(TokenizerUnavailableError):
                    self.module.load_deepseek_reference(RESOURCE)
        with mock.patch.object(self.module.metadata, 'version', return_value='0.23.3'):
            with self.assertRaises(TokenizerUnavailableError):
                self.module.load_deepseek_reference(RESOURCE)

    def test_unexpected_specification_is_rejected_before_encoding(self):
        mutations = [('decoder', {'type': 'Metaspace'}), ('normalizer', {'type': 'NFKC'}),
                     ('padding', {'pad_id': 2}), ('truncation', {'max_length': 1})]
        for key, value in mutations:
            changed = copy.deepcopy(self.config)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(TokenizerUnavailableError):
                self.module._validate_configuration(changed)
        changed = copy.deepcopy(self.config)
        changed['added_tokens'][0]['lstrip'] = True
        with self.assertRaises(TokenizerUnavailableError):
            self.module._validate_configuration(changed)
        changed = copy.deepcopy(self.config)
        changed['model']['fuse_unk'] = 0
        with self.assertRaises(TokenizerUnavailableError):
            self.module._validate_configuration(changed)

    def test_lossy_byte_reconstruction_is_rejected_even_with_valid_encoder_ids(self):
        with mock.patch.dict(self.module._BYTELEVEL_INVERSE, {'H': ord('h')}):
            with self.assertRaises(TokenizerUnavailableError):
                self.pieces('Hello')

    def test_invalid_or_excessive_input_fails_without_normalization_or_truncation(self):
        for value in [b'hello', None, '\ud800', 'x' * (96 * 1024 + 1)]:
            with self.subTest(value_type=type(value).__name__), self.assertRaises(TokenizerUnavailableError):
                self.pieces(value)
        self.assertNotEqual([r['id'] for r in self.pieces('Ａ')], [r['id'] for r in self.pieces('A')])

    def test_duplicate_sources_and_independent_mapping_reconstruction_use_real_ids(self):
        ledger = SourceLedger()
        text = '🙂 中\u200bАaＡ <｜image｜>'
        first = ledger.register(text, 'document', 'test://first')
        second = ledger.register(text, 'memory', 'test://second')
        child = ledger.derive(text, (first.source_id,))
        payload = {'model': 'deepseek-flash', 'messages': [
            {'role': 'user', 'content': second.text}, {'role': 'user', 'content': child.text}]}
        wire = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
        exchange = ApiExchange('deepseek', 'https://fixture.invalid/chat/completions',
                               wire, hashlib.sha256(wire.encode()).hexdigest(), '{}')
        bindings = {('messages', 0, 'content'): source_view(second, ledger),
                    ('messages', 1, 'content'): source_view(child, ledger)}
        mapped = map_api_input(exchange, bindings, ledger, self.adapter)
        for index, source in [(0, second), (1, child)]:
            origins = mapped.token_origins(('messages', index, 'content'), 1)
            self.assertEqual(origins[0]['source_id'], source.source_id)
            self.assertEqual((origins[0]['start'], origins[0]['end']), (3, 4))
        body = mapped.as_dict()
        self.assertFalse(body['server_input_token_evidence'])
        self.assertTrue(body['host_input_token_evidence'])
        anchors = [{key: value for key, value in row.as_dict().items() if key != 'text'}
                   for row in ledger.records()]
        kwargs = dict(source_anchors=anchors, expected_request_sha256=exchange.request_sha256,
                      expected_bindings=bindings, tokenizer=self.adapter)
        self.assertEqual(recompute_api_input_evidence(body, **kwargs).as_dict(), body)
        changed = copy.deepcopy(body)
        changed['fields'][0]['tokens'][0][0] += 1
        with self.assertRaises(ValueError):
            recompute_api_input_evidence(changed, **kwargs)
        with self.assertRaises(ValueError):
            recompute_api_input_evidence(body, **{**kwargs, 'source_anchors': anchors[1:]})


if __name__ == '__main__':
    unittest.main()
