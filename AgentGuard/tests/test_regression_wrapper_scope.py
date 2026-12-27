"""The final wrapper fingerprints public source before touching content."""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path
from unittest.mock import patch
import pytest
import sys

from scripts import regression as wrapper


def test_snapshot_refuses_reserved_and_private_names_before_reads(tmp_path, monkeypatch):
    for name in ('tests/synthetic-seal.py', 'scripts/synthetic-private.py', 'agentguard/synthetic-holdout.py'):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('synthetic payload', encoding='utf-8')
    monkeypatch.setattr(wrapper, 'ROOT', tmp_path)
    with patch.object(Path, 'read_bytes', side_effect=AssertionError('protected content read')) as read:
        assert wrapper.snapshot() == {}
    read.assert_not_called()


def test_snapshot_includes_actual_untracked_source_and_algorithm_inputs(tmp_path, monkeypatch):
    for name in ('scripts/new.py', 'data/v5/algorithms/candidate/algorithm.py',
                 'data/v5/algorithms/candidate/parameters.schema.json'):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{}', encoding='utf-8')
    monkeypatch.setattr(wrapper, 'ROOT', tmp_path)
    assert set(wrapper.snapshot()) == {'scripts/new.py', 'data/v5/algorithms/candidate/algorithm.py',
                                       'data/v5/algorithms/candidate/parameters.schema.json'}


def test_unlisted_host_json_is_not_opened(tmp_path, monkeypatch):
    path = resource_path(tmp_path, 'data/v5_agent_custom.json')
    path.parent.mkdir()
    path.write_text('{}', encoding='utf-8')
    monkeypatch.setattr(wrapper, 'ROOT', tmp_path)
    with patch.object(Path, 'read_bytes', side_effect=AssertionError('unlisted config opened')):
        assert wrapper.snapshot() == {}


def test_the_default_deadline_is_the_one_reviewed_complete_window():
    # 2700 s produced a TIMEOUT at 76% with no result; a caller that asks for
    # nothing must get the complete window; user extended it to 2 hours.
    assert wrapper.REGRESSION_DEADLINE_SECONDS == 7200


@pytest.mark.parametrize('node', ['tests/test_long_tasks.py',
    'tests/agent_acceptance/test_manifest.py',
    'tests/agent_acceptance/test_engine_flow.py::test_public_case'])
def test_explicit_public_acceptance_namespace_reaches_source_verification(monkeypatch, node):
    class VerifiedPath(Exception):
        pass
    monkeypatch.setattr(sys, 'argv', ['regression', '--group', 'synthetic', node])
    def verified(path):
        raise VerifiedPath()
    monkeypatch.setattr(wrapper, 'checked_source', verified)
    with pytest.raises(VerifiedPath):
        wrapper.main()


@pytest.mark.parametrize('node', ['tests/agent_acceptance/../test_long_tasks.py',
    'tests/agent_acceptance/inner/test_case.py', 'tests/other/test_case.py',
    'tests/agent_acceptance/test_private.py', 'tests/agent_acceptance/test_holdout.py',
    'tests/agent_acceptance/case.py', '--paid'])
def test_acceptance_namespace_never_widens_protected_or_arbitrary_paths(monkeypatch, node):
    monkeypatch.setattr(sys, 'argv', ['regression', '--group', 'synthetic', node])
    with pytest.raises(SystemExit) as error:
        wrapper.main()
    assert error.value.code == 2
