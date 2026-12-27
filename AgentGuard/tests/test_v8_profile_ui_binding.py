import json
from pathlib import Path
import pytest

from agentguard.infrastructure.resources import resource_path

ROOT = Path(__file__).resolve().parents[1]


def configured_root(tmp_path):
    logical = 'data/v5_api_model_profile.json'
    target = tmp_path / logical
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(resource_path(ROOT, logical).read_bytes())
    return tmp_path


def test_new_ui_execution_refuses_replacing_deepseek_with_a_legacy_profile(tmp_path):
    from judge_ui.local_runner import validate_profiles
    root = configured_root(tmp_path)
    path = root / 'data/v5_api_model_profile.json'
    profile = json.loads(path.read_text(encoding='utf-8-sig'))
    profile['model'] = 'unsupported-model'
    path.write_text(json.dumps(profile), encoding='utf-8')
    with pytest.raises(ValueError):
        validate_profiles(root)


def test_deepseek_does_not_require_or_parse_legacy_profiles(tmp_path):
    from judge_ui.local_runner import validate_profiles
    root = configured_root(tmp_path)
    validate_profiles(root)
    current = root / 'data/current'
    current.mkdir()
    for name in ('model-other.json', 'routes-other.json'):
        (current / name).write_text('invalid-unused-profile', encoding='utf-8')
    validate_profiles(root)
