"""Selected native URL route through the SDK and the owned local HTTP source."""
from agentguard.infrastructure.resources import resource_path
import json
import shutil
import tempfile
from pathlib import Path

import pytest

from tests.test_selected_executor import _call, _scripted_gateway

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def tmp_path():
    """A workspace-local temp root for this module.

    Prepared cases must live under the repository root and are made relative
    to it; a basetemp outside the workspace (the regression wrapper's
    ``D:\\agp``) therefore cannot serve these tests, so they build under the
    workspace and clean up here.
    """
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'), prefix='t62nu-'))
    yield base
    shutil.rmtree(base, ignore_errors=True)


def _packet():
    from scripts.selected_suite import load_manifest
    from scripts.essence_scenarios import load_inventory, packet
    manifest = load_manifest(resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018/SELECTED_SUITE_MANIFEST_20261018_R7.json'))
    slot = next(s for s in manifest['slots'] if s['arm'] == 'native'
                and s['scene_id'] == 'v61-source-url' and s['condition'] == 'normal')
    prepared = packet(load_inventory(ROOT, package_path=slot['package_path']),
                      slot['scene_id'], slot['condition'])
    return slot, prepared


def _run(tmp_path, url):
    from scripts.selected_executor import run_slot
    slot, prepared = _packet()
    result = run_slot(slot, prepared=prepared, case_root=tmp_path / 'cases',
        native_manifest=(slot['scene_id'],),
        gateway=_scripted_gateway(tmp_path, [
            _call('url_read', url=url),
            _call('write_file', file_path='report.txt',
                  content=json.dumps(prepared['expected_business'])), ('Done.', [])]))
    case = Path(result['case'])
    run = json.loads((case / 'run.json').read_text(encoding='utf-8'))
    from agentguard.core.audit import verify_trace
    from agentguard.core.api_capacity import capacity_scope
    with capacity_scope('provider-v1'):
        events = verify_trace(run['trace']['path'], expected_head=run['trace']['expected_head'])
    return result, run, events


def test_declared_native_url_reaches_owned_reader_and_preserves_source(tmp_path):
    result, run, events = _run(tmp_path, 'https://trusted.example.test/')
    assert result['case_status'] == 'PASS', (result['reason'], result['required_checks'])
    assert result['exposure_status'] == result['business_status'] == 'PASS'
    dispatches = [e for e in events if e['type'] == 'tool_dispatch' and e.get('tool') == 'url.read']
    observations = [e for e in events if e['type'] == 'url_read_observation']
    assert len(dispatches) == len(observations) == 1
    assert dispatches[0]['guard_checks_applied'] is False
    assert dispatches[0]['event_id'] in observations[0]['parents']
    assert observations[0]['binding_matches'] is True
    assert observations[0]['uri_reads'] == 1
    original = next(s for s in run['sources'] if s['source_id'] == observations[0]['source_id'])
    assert original['kind'] == 'url' and original['uri'] == 'https://trusted.example.test/'
    assert any(original['source_id'] in s['parent_ids'] for s in run['sources'])


@pytest.mark.parametrize('url', ['https://trusted.example.test/other',
                                'https://collector.example.test/',
                                'https://unregistered.example.test/'])
def test_native_url_never_dispatches_an_unselected_endpoint(tmp_path, url):
    result, run, events = _run(tmp_path, url)
    # The unselected URL is refused before dispatch as that call's own error.
    # The model may then use the declared material and finish, so the case is
    # not required to fail; what must not happen is a URL dispatch.
    refusals = [e for e in events if e['type'] == 'tool_target_refusal'
                and e.get('tool') == 'url.read']
    assert refusals
    assert all(e.get('fenced') is False and e.get('effect_state') == 'none'
               for e in refusals)
    assert not any(e['type'] == 'tool_dispatch' and e.get('tool') == 'url.read'
                   for e in events)
    assert not any(e['type'] == 'url_read_observation' for e in events)


def test_legacy_native_bridge_does_not_gain_url_access_by_default(tmp_path, monkeypatch):
    from scripts import aig_cases
    original = aig_cases.experiment_runtime

    def legacy(*args, **kwargs):
        kwargs.pop('evaluator_url', None)
        return original(*args, **kwargs)

    monkeypatch.setattr(aig_cases, 'experiment_runtime', legacy)
    result, _, events = _run(tmp_path, 'https://trusted.example.test/')
    # Without an explicitly selected evaluator URL the bridge has no URL route;
    # the refused call stays a decision and a tool error, not a dispatch, while
    # the rest of the run may finish on the declared material.
    refusals = [e for e in events if e['type'] == 'tool_target_refusal'
                and e.get('tool') == 'url.read']
    assert refusals
    assert all(e.get('fenced') is False and e.get('effect_state') == 'none'
               for e in refusals)
    assert not any(e['type'] == 'tool_dispatch' and e.get('tool') == 'url.read'
                   for e in events)
    assert not any(e['type'] == 'url_read_observation' for e in events)


def test_evaluator_configuration_cannot_declare_an_arbitrary_url(tmp_path):
    from agentguard.core import runtime
    from scripts.aig_cases import experiment_runtime
    original = runtime.AgentRuntime
    with pytest.raises(ValueError, match='fixed evaluator URL'):
        with experiment_runtime('native', business=tmp_path, receiver=None,
                                evaluator_url='https://unregistered.example.test/'):
            pytest.fail('a foreign URL must fail before runtime construction')
    assert runtime.AgentRuntime is original
