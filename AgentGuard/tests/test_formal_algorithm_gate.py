"""v6.3 formal algorithm admission at prepare and direct Host entry.

The registry already refused fixture algorithms when asked; the gap was that
the formal prepare and Host paths never asked. These nodes pin the two entry
points, not the registry rule itself (that rule is covered by
``test_algorithm_registry.py``).

No model, gateway, credential, container, database or embedding is touched.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path
from tests.full_test_support import isolated_host_example

import json
from pathlib import Path

import pytest

from agentguard.core import algorithm_registry as registry
from agentguard.core import deepagents_host
from scripts import agent_framework as cli

REPO_ROOT = Path(__file__).resolve().parents[1]
BASELINE_HOST = resource_path(REPO_ROOT, 'data/v6_3/host-baseline.example.json')
MODEL_ROUTES = resource_path(REPO_ROOT, 'data/v5_agent_models.example.json')
TASK = resource_path(REPO_ROOT, 'data/v5_agent_task.example.json')


class _GatewayMustNotBeTouched:
    """A sentinel: the formal gate must fail before any gateway method runs."""

    def __getattr__(self, name):
        raise AssertionError('the formal gate touched the gateway: ' + name)


def _fixture_host(tmp_path, algorithm_id='pass-through'):
    example = isolated_host_example(tmp_path, BASELINE_HOST)
    document = json.loads(example.read_text(encoding='utf-8'))
    document['algorithm'] = dict(document['algorithm'], id=algorithm_id)
    path = tmp_path / 'fixture-host.json'
    path.write_text(json.dumps(document), encoding='utf-8')
    return path


def test_formal_prepare_rejects_fixture_before_external_work(tmp_path):
    """Even ``execution_kind=scripted`` is a formal plan, not a fixture stage."""
    output = tmp_path / 'plan'
    with pytest.raises(registry.AlgorithmRegistryError, match='fixture'):
        cli.prepare_full_plan(
            root=REPO_ROOT,
            output_dir=output,
            host_config_path=_fixture_host(tmp_path),
            model_config_path=MODEL_ROUTES,
            task_path=TASK,
            execution_kind='scripted',
        )
    # The refusal precedes the plan/resolved documents. No gateway, session or
    # external component was constructed by prepare.
    assert not output.exists()


def test_formal_run_rechecks_fixture_when_prepare_is_bypassed(tmp_path):
    """A direct Host entry cannot inherit a fixture from a replaced plan."""
    business = tmp_path / 'business'
    business.mkdir()
    directory = tmp_path / 'run'
    directory.mkdir()
    config = {
        'business_root': str(business),
        'algorithm': {'id': 'fixture-aligned'},
    }
    with pytest.raises(registry.AlgorithmRegistryError, match='fixture'):
        deepagents_host._build_agent_session(
            config,
            gateway=_GatewayMustNotBeTouched(),
            directory=directory,
        )
    # The gate ran before the run directory, task, registry, store or gateway
    # path; the sentinel proves no gateway method was reached.
    assert list(directory.iterdir()) == []


def test_formal_gate_still_admits_the_baseline(tmp_path):
    """The gate is an admission check, not a ban on the shipped baseline."""
    registry.assert_formal_algorithm('existing-v5')
    plan = cli.prepare_full_plan(
        root=REPO_ROOT,
        output_dir=tmp_path / 'plan',
        host_config_path=isolated_host_example(tmp_path, BASELINE_HOST),
        model_config_path=MODEL_ROUTES,
        task_path=TASK,
        execution_kind='scripted',
    )
    assert plan['algorithm_id'] == 'existing-v5'
