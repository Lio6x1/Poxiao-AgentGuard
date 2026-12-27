"""A submitted source manifest cannot turn fingerprinting into payload reads."""
import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts import agent_framework as cli


@pytest.mark.parametrize('relative', [
    'data/synthetic-holdout.json', 'data/synthetic-seal.json',
    '.agentguard-private/synthetic.env', '../outside.py',
    'scripts/synthetic-seal.py', 'scripts/../data/synthetic-holdout.json'])
def test_refused_manifest_path_is_filtered_before_content_io(tmp_path, relative):
    # Make every synthetic submitted path appear present; otherwise the old
    # existence check would satisfy this assertion without doing path filtering.
    with patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'read_bytes', side_effect=AssertionError('forbidden content read')) as read:
        ok, issues = cli.verify_files_manifest(tmp_path, {relative: 'a' * 64})
    assert not ok and issues
    read.assert_not_called()


def test_source_manifest_positive_control(tmp_path):
    path = tmp_path / 'agentguard/example.py'
    path.parent.mkdir()
    path.write_text('VALUE = 1\n', encoding='utf-8')
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert cli.compute_files_manifest(tmp_path) == {'agentguard/example.py': digest}
    assert cli.verify_files_manifest(tmp_path, {'agentguard/example.py': digest}) == (True, [])
def test_algorithm_metadata_remains_frozen_after_namespace_migration(tmp_path):
    from scripts.agent_framework import compute_files_manifest, verify_files_manifest
    files = [f'agentguard/core/algorithms/{name}/{kind}'
             for name in ('context_relation', 'task_relation')
             for kind in ('manifest.json', 'parameters.schema.json')]
    for name in files:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{}', encoding='utf-8')
    frozen = compute_files_manifest(tmp_path)
    assert set(frozen) == set(files)
    assert verify_files_manifest(tmp_path, frozen) == (True, [])
    (tmp_path / files[0]).write_text('{"changed":true}', encoding='utf-8')
    valid, reasons = verify_files_manifest(tmp_path, frozen)
    assert valid is False and reasons
