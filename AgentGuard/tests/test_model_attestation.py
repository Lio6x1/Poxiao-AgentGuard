"""Host-observed model identity gates, with no live server requests."""
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from agentguard.model_attestation import attest_server


class ModelAttestationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (resource_path(self.root, 'models')).mkdir()
        (resource_path(self.root, 'runtime')).mkdir()
        self.weight = resource_path(self.root, 'models', 'model.gguf')
        self.binary = resource_path(self.root, 'runtime', 'server.exe')
        self.weight.write_bytes(b'synthetic weights')
        self.binary.write_bytes(b'synthetic executable')
        self.template = '{{ messages }}'
        digest = lambda data: hashlib.sha256(data).hexdigest()
        self.profile = dict(model='demo', weight_path='models/model.gguf',
                            weight_sha256=digest(self.weight.read_bytes()),
                            runtime_executable='runtime/server.exe',
                            server_sha256=digest(self.binary.read_bytes()),
                            chat_template_sha256=digest(self.template.encode()),
                            context_size=8192, parallel_slots=1, runtime_tag='demo-build')
        self.props = dict(model_alias='demo', model_path=str(self.weight),
                          chat_template=self.template, total_slots=1,
                          default_generation_settings={'n_ctx': 8192, 'params': {}},
                          build_info='demo-build-123')

    def test_valid_identity_records_observed_hashes(self):
        result = attest_server(self.root, self.profile, self.props)
        self.assertEqual(result['identity']['weight_sha256'], self.profile['weight_sha256'])
        self.assertEqual(result['identity']['chat_template_sha256'],
                         self.profile['chat_template_sha256'])
        self.assertEqual(result['observed']['model_alias'], 'demo')

    def test_wrong_alias_template_or_weight_fails_before_run(self):
        for mutate in ('alias', 'template', 'weight'):
            with self.subTest(mutate=mutate):
                props = dict(self.props)
                if mutate == 'alias':
                    props['model_alias'] = 'other'
                elif mutate == 'template':
                    props['chat_template'] = 'different'
                else:
                    self.weight.write_bytes(b'different weights')
                with self.assertRaises(ValueError):
                    attest_server(self.root, self.profile, props)
                self.weight.write_bytes(b'synthetic weights')

    def test_wrong_loaded_path_or_runtime_binary_fails(self):
        props = dict(self.props, model_path=str(self.binary))
        with self.assertRaises(ValueError):
            attest_server(self.root, self.profile, props)
        self.binary.write_bytes(b'changed executable')
        with self.assertRaises(ValueError):
            attest_server(self.root, self.profile, self.props)

    def test_utf8_bom_startup_record_is_accepted(self):
        self.profile['base_url'] = 'http://127.0.0.1:18080'
        self.profile['startup_record'] = 'runtime/server-process.json'
        record = dict(executable=str(self.binary), model=str(self.weight),
                      base_url=self.profile['base_url'], pid=123)
        (resource_path(self.root, self.profile['startup_record'])).write_text(json.dumps(record), encoding='utf-8-sig')
        result = attest_server(self.root, self.profile, self.props)
        self.assertEqual(result['observed']['startup_record']['pid'], 123)


if __name__ == '__main__':
    unittest.main()
