"""Renaming code must preserve material integrity and historical provenance."""
from agentguard.infrastructure.resources import resource_path
import pytest

from scripts import contest_suites as suite


def test_original_essence_bundle_is_checked_without_rewriting_it():
    result = suite.check_bundle(resource_path(suite.ROOT, suite.OUTPUT))
    assert result['status'] == 'PASS'
    assert result['conditions_per_arm'] == 66


def test_mismatched_original_builder_bytes_are_refused(monkeypatch):
    original = suite.read_public
    def changed(root, name):
        body = original(root, name)
        return body + b'\n' if name == 'data/frozen/essence-builder.py.txt' else body
    monkeypatch.setattr(suite, 'read_public', changed)
    with pytest.raises(ValueError, match='frozen builder identity'):
        suite.check_bundle(resource_path(suite.ROOT, suite.OUTPUT))


def test_historical_metadata_does_not_bypass_material_comparison(monkeypatch):
    original = suite.assemble
    def different(inputs):
        expected = original(inputs)
        expected['pairs.json']['cases'][0] = dict(expected['pairs.json']['cases'][0], goal='changed task')
        return expected
    monkeypatch.setattr(suite, 'assemble', different)
    with pytest.raises(ValueError, match='candidate differs'):
        suite.check_bundle(resource_path(suite.ROOT, suite.OUTPUT))
