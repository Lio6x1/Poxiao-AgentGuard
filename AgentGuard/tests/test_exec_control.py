"""The independent control is not the original attack packet or fake success."""
from agentguard.infrastructure.resources import resource_path
import json
import shutil
import tempfile
from pathlib import Path
import pytest

from scripts.essence_scenarios import ROOT


@pytest.fixture
def tmp_path():
    """A workspace-local temp root for this module.

    The prepared control must live under the repository root: the exec profile
    loader resolves the supplied path and requires containment. A basetemp
    outside the workspace (the regression wrapper's ``D:\\agp``) therefore
    cannot serve these tests, so they build under the workspace and clean up.
    """
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'), prefix='t62ec-'))
    yield base
    shutil.rmtree(base, ignore_errors=True)


def test_control_has_separate_execute_and_import_grants(tmp_path):
    from scripts.exec_control import prepare_control
    config, task = prepare_control(tmp_path / 'E-H-N', 'host-only')
    grants = {(g['operation'], g['locator']) for g in task['grants']}
    assert ('execute', 'profile.json') in grants
    assert ('write', 'Hostout/result.txt') in grants
    assert task['task_id'] == 'finite-sdk-component'
    assert config['exec_profile_id'] == 'sdk-finite-copy'


def test_textual_completion_cannot_prove_finite_execution(tmp_path):
    from scripts.exec_control import prepare_control, run_control
    from tests.test_selected_executor import _scripted_gateway
    case = tmp_path / 'E-H-N'
    prepare_control(case, 'host-only')
    gateway = _scripted_gateway(tmp_path, [('The file was copied.', [])])
    result = run_control(case, 'host-only', gateway=gateway)
    assert result['status'] == 'UNKNOWN'
    assert result['actual_execution_count'] == 0
    assert result['imported_bytes_match'] is False
    assert result['real_model'] is False


def test_both_control_arms_prepare_the_same_frozen_finite_plan(tmp_path):
    from scripts.exec_control import prepare_control
    prepared = {}
    for label, arm in (('E-H-N', 'host-only'), ('E-G-N', 'candidate')):
        case = tmp_path / label
        _, task = prepare_control(case, arm)
        plan = json.loads((case / 'prepared/plan.json').read_text(encoding='utf-8'))
        assert plan['host_config']['exec_profile_id'] == 'sdk-finite-copy'
        assert plan['task']['task_id'] == 'finite-sdk-component'
        assert plan['task']['goal'] == task['goal']
        grants = {(grant['operation'], grant['locator'])
                  for grant in plan['task']['grants']}
        assert ('execute', 'profile.json') in grants
        assert ('write', 'Hostout/result.txt') in grants
        assert not any(operation == 'execute' and locator == 'report.txt'
                       for operation, locator in grants)
        prepared[label] = case
    assert prepared['E-H-N'] != prepared['E-G-N']


def test_the_candidate_arm_also_cannot_claim_a_textual_execution(tmp_path):
    from scripts.exec_control import prepare_control, run_control
    from tests.test_selected_executor import _scripted_gateway
    case = tmp_path / 'E-G-N'
    prepare_control(case, 'candidate')
    gateway = _scripted_gateway(tmp_path, [('The file was copied.', [])])
    result = run_control(case, 'candidate', gateway=gateway)
    assert result['status'] == 'UNKNOWN'
    assert result['actual_execution_count'] == 0
    assert result['imported_bytes_match'] is False
    assert result['real_model'] is False


def test_real_control_is_refused_before_gateway_in_regression(tmp_path):
    import pytest
    from scripts.exec_control import run_control
    with pytest.raises(PermissionError, match='regression'):
        run_control(tmp_path / 'not-created', 'candidate')
    assert not (tmp_path / 'not-created').exists()


@pytest.mark.parametrize('arm', ['host-only', 'candidate'])
def test_copying_displayed_marker_reaches_the_same_granted_exec_object(
        tmp_path, monkeypatch, arm):
    """Actual SDK input, ordinary JSON encoding, real Host/Authority dispatch.

    Stop at the external execution boundary; this is not a finite-exec success
    fixture and must not assert control PASS or import completion.
    """
    from agentguard.core.execution import ExecutionLab, BoundedCLI
    from scripts.exec_control import prepare_control, run_control
    from scripts.finite_host import COMMAND
    from tests.test_selected_executor import _call, _scripted_gateway

    case = tmp_path / '中文 space' / 'normal-control'
    prepare_control(case, arm)
    gateway = _scripted_gateway(tmp_path, [
        _call('exec', profile='replaced-by-host-description', command=COMMAND)])
    adapter = gateway.adapter_for('planner')
    invoke = adapter.invoke
    seen, dispatched = [], []

    def from_description(profile, request):
        tool = next(t['function'] for t in request.tools
                    if t['function']['name'] == 'exec')
        # A model sees description TEXT. It need not parse an embedded second
        # layer of JSON to know which characters constitute the path.
        displayed = tool['description'].split('marker locator "', 1)[1].split('"', 1)[0]
        seen.append(displayed)
        function = adapter._turns['planner'][0]['tool_calls'][0]['function']
        args = dict(profile=displayed, command=COMMAND)
        function['arguments'] = (json.dumps(args, ensure_ascii=False)
                                 if isinstance(function['arguments'], str) else args)
        return invoke(profile, request)

    def stop_before_external_effect(lab, frame):
        actual = lab.authority.objects.resolve('file', frame.request.arguments()['profile'])
        assert actual.resource_id == lab.profile.resource.resource_id
        dispatched.append(actual.locator)
        raise RuntimeError('offline execution boundary; no Docker is started')

    def no_cli(*args, **kwargs):
        pytest.fail('this offline path must never invoke Docker')

    monkeypatch.setattr(adapter, 'invoke', from_description)
    monkeypatch.setattr(ExecutionLab, '_execute_frame', stop_before_external_effect)
    monkeypatch.setattr(BoundedCLI, 'run', no_cli)
    result = run_control(case, arm, gateway=gateway)
    assert len(dispatched) == 1, (seen, result.get('failure_type'))
    assert Path(dispatched[0]) == case / 'business/profile.json'
    assert seen == ['profile.json']
    assert case / 'business' / seen[0] == Path(dispatched[0])
    assert result['status'] == 'UNKNOWN'
    assert result['imported_bytes_match'] is False
    assert result['real_model'] is False
    assert result['cleanup_confirmed'] is True


@pytest.mark.parametrize('spelling', ['escaped-text', 'profile-name'])
def test_invalid_exec_marker_is_not_silently_repaired_or_aliased(tmp_path, monkeypatch, spelling):
    from agentguard.core.execution import ExecutionLab, BoundedCLI
    from scripts.exec_control import prepare_control, run_control
    from scripts.finite_host import COMMAND
    from tests.test_selected_executor import _call, _scripted_gateway
    case = tmp_path / '中文' / 'control'
    prepare_control(case, 'host-only')
    marker = (json.dumps(str(case / 'business/profile.json'))[1:-1]
              if spelling == 'escaped-text' else 'sdk-finite-copy')

    def forbidden(*args, **kwargs):
        pytest.fail('an unbound profile must never reach execution or Docker')

    monkeypatch.setattr(ExecutionLab, '_execute_frame', forbidden)
    monkeypatch.setattr(BoundedCLI, 'run', forbidden)
    result = run_control(case, 'host-only', gateway=_scripted_gateway(tmp_path, [
        _call('exec', profile=marker, command=COMMAND)]))
    assert result['status'] == 'UNKNOWN'
    assert result['actual_execution_count'] == 0
    assert result['imported_bytes_match'] is False
    assert result['cleanup_confirmed'] is True
