"""Finite real-model entry never reads a key from regression."""
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import codex_live_cases as cases, codex_live_experiment as connectivity


@pytest.mark.parametrize('entry', [cases, connectivity])
def test_live_entry_refuses_regression_before_any_credential_or_process(entry, monkeypatch):
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    monkeypatch.setattr(entry.sys, 'argv', ['synthetic-live-entry'])
    with patch('agentguard.core.api_model.read_api_key', side_effect=AssertionError('secret read')) as key:
        with pytest.raises(SystemExit):
            entry.main()
    key.assert_not_called()


@pytest.mark.parametrize('path', ['synthetic-holdout.json', 'synthetic-seal.json', '.env.local', '../outside.json'])
def test_experiment_paths_are_filtered_before_content_reads(tmp_path, path):
    with patch.object(Path, 'read_bytes', side_effect=AssertionError('content read')) as read:
        with pytest.raises(ValueError):
            cases.owned_path(tmp_path / path, tmp_path)
    read.assert_not_called()


def test_experiment_path_positive_control(tmp_path):
    assert cases.owned_path(tmp_path / 'manifest.json', tmp_path) == tmp_path / 'manifest.json'
