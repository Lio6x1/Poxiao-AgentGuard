"""Startup inspection must be secret-free, bounded and not a resource launch."""
from agentguard.infrastructure.resources import resource_path
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from tests.test_full_config import _workspace


def test_json_chain_reports_actual_profile_without_constructing_client(tmp_path, monkeypatch):
    from scripts.startup_preflight import inspect_startup
    from agentguard.core.api_model import ApiModelClient
    root = _workspace(tmp_path)
    monkeypatch.setattr(ApiModelClient, '__init__', lambda *a, **k: pytest.fail('client constructed'))
    secret = 'SYNTHETIC-CANARY-NOT-FOR-REPORT'
    report = inspect_startup(root, 'data/v5_agent_host.example.json',
                             environ={'DEEPSEEK_API_KEY': secret})
    profile = report['model_profiles']['current-api']
    assert profile['model'] == 'deepseek-flash'
    assert profile['endpoint'] == 'https://api.deepseek.com/chat/completions'
    assert profile['api_key_env'] == 'DEEPSEEK_API_KEY'
    assert report['environment']['DEEPSEEK_API_KEY'] is True
    assert report['environment']['AGENTGUARD_MEMORY_DSN'] is False
    assert secret not in json.dumps(report)
    assert report['resources_started'] == 0
    assert report['real_readiness'] == 'BLOCKED'


@pytest.mark.parametrize('field, locator', [
    ('policy_path', 'data/v5/reviewer-holdout-20261012.json'),
    ('security_resources_path', 'data/v5/reviewer-holdout-20261012-seal.json'),
    ('resources_manifest_path', '.agentguard-private/memory-dsn.env'),
])
def test_exclusion_precedes_any_read_or_hash(tmp_path, monkeypatch, field, locator):
    from scripts.startup_preflight import inspect_startup, StartupRefused
    root = _workspace(tmp_path)
    host = resource_path(root, 'data/v5_agent_host.example.json')
    config = json.loads(host.read_text(encoding='utf-8'))
    config[field] = locator
    host.write_text(json.dumps(config), encoding='utf-8')
    real_read = Path.read_bytes
    def guarded(path):
        assert path != resource_path(root, locator), 'excluded path was read before refusal'
        return real_read(path)
    monkeypatch.setattr(Path, 'read_bytes', guarded)
    with pytest.raises(StartupRefused, match='excluded'):
        inspect_startup(root, host, environ={})


def test_profile_secret_field_and_route_conflict_are_refused(tmp_path):
    from scripts.startup_preflight import inspect_startup, StartupRefused
    root = _workspace(tmp_path)
    with pytest.raises(StartupRefused, match='routes'):
        inspect_startup(root, 'data/v5_agent_host.example.json',
                        models='data/v5_agent_models.scripted.example.json', environ={})
    profile = resource_path(root, 'data/v5_api_model_profile.json')
    profile.write_text('{"api_key":"SYNTHETIC-CANARY"}', encoding='utf-8')
    with pytest.raises(StartupRefused) as error:
        inspect_startup(root, 'data/v5_agent_host.example.json', environ={})
    assert 'SYNTHETIC-CANARY' not in str(error.value)


def test_embedding_inspection_reads_manifest_metadata_only(tmp_path, monkeypatch):
    from scripts.startup_preflight import inspect_startup
    root = _workspace(tmp_path)
    directory = resource_path(root, '.agentguard-models/paraphrase-multilingual-MiniLM-L12-v2')
    directory.mkdir(parents=True)
    weights = directory / 'model.safetensors'
    weights.write_bytes(b'SYNTHETIC-WEIGHT-BYTES')
    (directory / 'model-manifest.json').write_text(json.dumps({
        'schema_version': 'agentguard-embedding-resource-v1',
        'resource_id': 'minilm-multilingual-v1', 'revision': 'synthetic-revision',
        'dimensions': 384, 'files': [{'path': 'model.safetensors',
                                    'size': weights.stat().st_size, 'sha256': '0' * 64}],
    }), encoding='utf-8')
    original = Path.read_bytes
    def guarded(path):
        assert path != weights, 'preflight read weight bytes without approval'
        return original(path)
    monkeypatch.setattr(Path, 'read_bytes', guarded)
    report = inspect_startup(root, 'data/v5_agent_host.example.json', environ={})
    assert report['embedding']['verification'] == 'manifest-metadata-only'
    assert report['embedding']['weights_loaded'] is False
    assert report['embedding']['revision'] == 'synthetic-revision'


def test_one_explicit_child_inherits_presence_without_secret_in_argv_or_output(monkeypatch):
    from scripts.startup_preflight import child_presence
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'SYNTHETIC-INHERIT-CANARY')
    monkeypatch.delenv('AGENTGUARD_CHECKPOINT_DSN', raising=False)
    child = child_presence(['DEEPSEEK_API_KEY', 'AGENTGUARD_CHECKPOINT_DSN'])
    assert child['presence'] == {'DEEPSEEK_API_KEY': True, 'AGENTGUARD_CHECKPOINT_DSN': False}
    assert child['children_started'] == 0
    assert child['pid'] != os.getpid()
    assert 'SYNTHETIC-INHERIT-CANARY' not in json.dumps(child)


def test_child_mode_never_recurses_and_unknown_arguments_refuse():
    script = Path(__file__).resolve().parents[1] / 'scripts/startup_preflight.py'
    result = subprocess.run([sys.executable, '-B', '-X', 'utf8', str(script),
                             '--child-presence', 'DEEPSEEK_API_KEY'],
                            capture_output=True, timeout=15)
    assert result.returncode == 0
    assert json.loads(result.stdout)['children_started'] == 0
    bad = subprocess.run([sys.executable, '-B', str(script), '--unknown-mode'],
                         capture_output=True, timeout=15)
    assert bad.returncode == 2

