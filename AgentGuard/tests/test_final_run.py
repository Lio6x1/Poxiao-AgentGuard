"""Offline wiring tests for the v6.2 thin parent entry.

Every external side effect is replaced at its own seam: the managed child
boundary, Docker, the credential entry, the source snapshot and the clock. The
tests never open a window, read a key, start a container or call a model. Two
tests additionally drive the real ``execute_selected`` controller with a fake
``run_child`` to capture the worker argv it actually builds; no case or model
runs there either.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = {'files': 11, 'tree_sha256': 'a' * 64}


def _entry():
    import scripts.final_run as final
    return final


def _pin(final, monkeypatch, source=None):
    value = dict(source or SOURCE)
    monkeypatch.setattr(final, 'source_identity', lambda: dict(value))
    return value


def _forbid(*args, **kwargs):
    raise AssertionError('an external side effect was touched')


def _prepare(tmp_path, monkeypatch, final, name='operation', run_root=None):
    _pin(final, monkeypatch)
    output = Path(tmp_path) / (name + '.json')
    run = Path(run_root) if run_root is not None else Path(tmp_path) / ('run-' + name)
    operation = final.prepare_operation(
        manifest_path=final.R7_MANIFEST, output_path=output, run_root=run)
    return operation, output, run


def _authorize(tmp_path, final, operation, name='authorization', **overrides):
    approval = dict(
        schema_version=final.AUTHORIZATION_SCHEMA,
        authorized=True,
        operation_sha256=operation['operation_sha256'],
        slots_sha256=operation['suite']['slots_sha256'],
        scope_sha256=operation['suite']['scope']['sha256'],
        selection_sha256=operation['suite']['selection_sha256'],
        selection=list(operation['suite']['selection']),
        native_manifest_scenes=list(operation['suite']['native_manifest_scenes']),
        finite_exec_profile=final.FINITE_EXEC_PROFILE,
        controls=[control['id'] for control in operation['controls']],
        executor=operation['suite']['executor'],
        source=dict(operation['source']),
        instruction='synthetic offline confirmation for the parent-entry test')
    approval.update(overrides)
    path = Path(tmp_path) / (name + '.json')
    path.write_text(json.dumps(approval), encoding='utf-8')
    return path


def _main_summary(results=None, **extra):
    summary = dict(
        window='synthetic-window', manifest='synthetic-manifest',
        authorization='synthetic-authorization', selected=[],
        source=dict(SOURCE), source_after=dict(SOURCE), source_unchanged=True,
        controller_summary='synthetic-controller-summary',
        pg_restore='not-applicable', dispatched=0, peak_active_workers=0,
        stopped_reason=[], results=results or {}, counts={}, case_counts={},
        metrics={}, metrics_path='synthetic-metrics',
        metrics_markdown_path='synthetic-metrics.md', control_slots=[],
        control_metrics=None, finished_utc='synthetic')
    summary.update(extra)
    return summary


def _executor(calls, *, summary=None, advance=None,
              tokens=('manifest', 'run_root', 'native', 'finite', 'deadline')):
    def execute(**kwargs):
        calls.append(dict(kwargs))
        if advance is not None:
            advance()
        return summary if summary is not None else _main_summary()
    execute.v62_worker_argv = tuple(tokens)
    return execute


def _executed_control(label, arm, *, attempted=2):
    return dict(label=label, arm=arm, status='PASS', real_model=True,
                actual_execution_count=1, imported_bytes_match=True,
                cleanup_confirmed=True, authentication_failure=False,
                provider_http_failure=False,
                model_calls=dict(attempted=attempted))


def _textual_control(label, arm):
    return dict(label=label, arm=arm, status='PASS', real_model=True,
                actual_execution_count=0, imported_bytes_match=False,
                cleanup_confirmed=True, authentication_failure=False,
                provider_http_failure=False)


def _running_docker(root, final, *, initial=True, start_timed_out=False,
                    stop_leaves_running=False, wrong_identity=False):
    from scripts import codex_startup as startup
    contract = final._pg_contract(root)['contract']
    state = {'running': initial}
    actions = []

    def proof(running):
        row = startup.expected_container(contract)
        row['State'] = {'Running': running,
                        'Status': 'running' if running else 'exited'}
        if not running:
            # R7C's stopped container retained HostConfig.PortBindings but
            # had no active runtime port map. Do not synthesize running ports.
            row['NetworkSettings']['Ports'] = {}
        if wrong_identity:
            row['Id'] = '0' * 64
        return row

    def docker(args, *, timeout):
        actions.append(list(args))
        if args[0] == 'inspect':
            return dict(returncode=0, timed_out=False,
                        stdout=json.dumps(proof(state['running'])).encode())
        if args[0] == 'start':
            state['running'] = True
            return dict(returncode=None if start_timed_out else 0,
                        timed_out=start_timed_out, stdout=b'')
        if args[0] == 'stop':
            if not stop_leaves_running:
                state['running'] = False
            return dict(returncode=0, timed_out=False, stdout=b'')
        raise AssertionError('unexpected docker action: ' + str(args[0]))

    return docker, actions, state


def _edge_docker(root, final, *, initial='exited', before_finalize=None,
                 after_stop=None, stop_timed_out=False, interrupt_at=None,
                 interrupt=None):
    """A PG state machine for the persistence/unknown edge cases.

    The second inspect is the start verification; ``before_finalize`` is
    applied after that response so the next inspect (the finalize readback)
    sees the requested drift. ``interrupt_at`` injects the exact exception
    object at one start boundary. No real Docker process is touched.
    """
    from scripts import codex_startup as startup
    contract = final._pg_contract(root)['contract']
    state = {'running': initial == 'running',
             'status': 'running' if initial == 'running' else 'exited'}
    actions = []
    inspects = {'n': 0}

    def proof():
        row = startup.expected_container(contract)
        row['State'] = {'Running': state['running']}
        if state['status'] is not None:
            row['State']['Status'] = state['status']
        if not state['running']:
            row['NetworkSettings']['Ports'] = {}
        return row

    def docker(args, *, timeout):
        actions.append(list(args))
        if args[0] == 'inspect':
            inspects['n'] += 1
            row = proof()
            if before_finalize is not None and inspects['n'] == 2:
                state.update(before_finalize)
            if interrupt_at == 'readback' and inspects['n'] == 2:
                raise interrupt
            return dict(returncode=0, timed_out=False,
                        stdout=json.dumps(row).encode())
        if args[0] == 'start':
            state.update(running=True, status='running')
            if interrupt_at == 'start':
                raise interrupt
            return dict(returncode=0, timed_out=False, stdout=b'')
        if args[0] == 'stop':
            if after_stop is not None:
                state.update(after_stop)
            else:
                state.update(running=False, status='exited')
            return dict(returncode=None if stop_timed_out else 0,
                        timed_out=stop_timed_out, stdout=b'')
        raise AssertionError('unexpected docker action: ' + str(args[0]))

    return docker, actions


def _install_controls(final, monkeypatch, results, calls, *, advance=None):
    def fake_prepare(case, arm):
        case = Path(case)
        case.mkdir(parents=True, exist_ok=False)
        (case / 'business').mkdir()
        (case / 'control').mkdir()
        return {}, {}

    def fake_environment():
        return {'DEEPSEEK_API_KEY': 'SYNTHETIC_NEVER_REAL_KEY'}

    def fake_run_child(case, argv, *, timeout, environment, stop_requested,
                       memory_mib=1536, prefix=''):
        label = argv[argv.index('--label') + 1]
        calls.append(dict(case=Path(case), argv=list(argv), timeout=timeout,
                          environment=dict(environment),
                          stop=stop_requested, stop_seen=stop_requested(),
                          memory_mib=memory_mib, prefix=prefix))
        if advance is not None:
            advance()
        result = results[label]
        (Path(case) / 'result.json').write_text(json.dumps(result),
                                               encoding='utf-8')
        return dict(argv=list(argv), exit_code=0,
                    kernel_limits=dict(cpu=2, memory_bytes=1536 * 1024 * 1024,
                                       pids=8),
                    cleanup_confirmed=True, process_failure=None,
                    cleanup_failure=None, elapsed_seconds=0.001, pid=321)

    monkeypatch.setattr(final, 'prepare_control', fake_prepare)
    monkeypatch.setattr(final, 'child_environment', fake_environment)
    monkeypatch.setattr(final, 'run_child', fake_run_child)
    return calls


def _round(tmp_path, monkeypatch, final, *, executor=None, docker=None,
           control_results=None, clock=None, stop_requested=None,
           name='operation', control_advance=None,
           require_worker_binding=True, capture_exception=False):
    operation, output, run = _prepare(tmp_path, monkeypatch, final, name=name)
    authorization = _authorize(tmp_path, final, operation,
                               name=name + '-authorization')
    if docker is None:
        docker, actions, _state = _running_docker(final.ROOT, final)
    else:
        actions = None
    monkeypatch.setattr(final, '_docker_run', docker)
    calls = []
    _install_controls(
        final, monkeypatch,
        control_results or {'E-H-N': _executed_control('E-H-N', 'host-only'),
                            'E-G-N': _executed_control('E-G-N', 'candidate')},
        calls, advance=control_advance)
    executor_calls = []
    if executor is None:
        executor = _executor(executor_calls)
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    error = None
    try:
        summary = final.execute_operation(
            operation_path=output, authorization_path=authorization,
            executor=executor, clock=clock, stop_requested=stop_requested,
            require_worker_binding=require_worker_binding)
    except BaseException as caught:
        if not capture_exception:
            raise
        error = caught
        summary = None
    return dict(summary=summary, error=error, operation=operation, output=output,
                authorization=authorization, run=run, control_calls=calls,
                executor_calls=executor_calls, docker_actions=actions)


def test_unauthorized_wrong_table_or_drift_touches_nothing(tmp_path, monkeypatch):
    final = _entry()
    operation, output, run = _prepare(tmp_path, monkeypatch, final)
    touched = []

    def forbid(*args, **kwargs):
        touched.append(True)
        raise AssertionError('an external side effect was touched')

    monkeypatch.setattr(final, '_docker_run', forbid)
    monkeypatch.setattr(final, 'run_child', forbid)
    monkeypatch.setattr(final, 'child_environment', forbid)
    monkeypatch.setattr(final, 'prepare_control', forbid)
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    executor_calls = []
    executor = _executor(executor_calls)

    # No new user confirmation: refused before a window or a child.
    with pytest.raises(PermissionError):
        final.execute_operation(operation_path=output,
                                authorization_path=tmp_path / 'absent.json',
                                executor=executor)
    assert not run.exists()

    # A confirmation that says authorized=false is not a confirmation.
    authorization = _authorize(tmp_path, final, operation)
    false_path = tmp_path / 'false-authorization.json'
    false_body = json.loads(authorization.read_text(encoding='utf-8'))
    false_body['authorized'] = False
    false_path.write_text(json.dumps(false_body), encoding='utf-8')
    with pytest.raises(PermissionError):
        final.execute_operation(operation_path=output,
                                authorization_path=false_path,
                                executor=executor)
    assert not run.exists()

    # A different table, with its own coherent hash, is still refused.
    authorization = _authorize(tmp_path, final, operation,
                               name='operation-authorization')
    tampered = json.loads(output.read_text(encoding='utf-8'))
    tampered['suite']['slots_sha256'] = '0' * 64
    tampered['operation_sha256'] = final._operation_hash(tampered)
    tampered_path = tmp_path / 'tampered-operation.json'
    tampered_path.write_text(json.dumps(tampered), encoding='utf-8')
    with pytest.raises(PermissionError):
        final.execute_operation(operation_path=tampered_path,
                                authorization_path=authorization,
                                executor=executor)
    assert not run.exists()

    # Source drift after preparation is refused before a window.
    _pin(final, monkeypatch, {'files': 12, 'tree_sha256': 'b' * 64})
    with pytest.raises(PermissionError):
        final.execute_operation(operation_path=output,
                                authorization_path=authorization,
                                executor=executor)
    assert not run.exists()
    assert touched == []
    assert executor_calls == []


def test_prepare_freezes_198_plus_2_and_a_non_empty_native_set(
        tmp_path, monkeypatch):
    final = _entry()
    _pin(final, monkeypatch)
    monkeypatch.setattr(final, '_docker_run', _forbid)
    monkeypatch.setattr(final, 'run_child', _forbid)
    monkeypatch.setattr(final, 'child_environment', _forbid)
    monkeypatch.setattr(final, 'prepare_control', _forbid)
    run_root = tmp_path / 'fresh-run'
    operation, output, run = _prepare(tmp_path, monkeypatch, final,
                                      run_root=run_root)

    assert operation['status'] == 'PREPARED'
    assert operation['suite']['slots'] == 198
    assert len(operation['suite']['selection']) == 198
    assert operation['suite']['conditions_per_arm'] == 66
    assert [control['id'] for control in operation['controls']] == \
        ['E-H-N', 'E-G-N']
    assert [control['arm'] for control in operation['controls']] == \
        ['host-only', 'candidate']
    assert all(control['counts_as_manifest_slot'] is False
               for control in operation['controls'])
    assert operation['suite']['native_manifest_scenes']
    assert operation['finite_exec_profile'] == 'sdk-finite-copy'
    assert operation['window']['total_seconds'] == 36000
    assert operation['window']['cleanup_reserve_seconds'] == 600
    assert operation['budget']['total_upper_bound'] == 6400
    assert operation['budget']['model_calls_per_condition'] == 32
    assert Path(operation['run_root']).name == 'fresh-run'
    assert not run.exists()

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                assert not (str(key).lower() == 'authorized' and item is True)
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(operation)
    # Dropping the finite profile from an otherwise coherent table is refused
    # by the offline preflight, before any confirmation or window.
    no_finite = json.loads(output.read_text(encoding='utf-8'))
    no_finite['finite_exec_profile'] = None
    no_finite['operation_sha256'] = final._operation_hash(no_finite)
    no_finite_path = tmp_path / 'no-finite.json'
    no_finite_path.write_text(json.dumps(no_finite), encoding='utf-8')
    with pytest.raises(PermissionError):
        final.validate_operation(operation_path=no_finite_path)
    # The written table is the same table, not a second copy.
    assert json.loads(output.read_text(encoding='utf-8')) == operation
    # Standalone validation re-derives every public identity without a window.
    checked = final.validate_operation(operation_path=output)
    assert checked['valid'] is True
    assert len(checked['selection']) == 198
    assert checked['controls'] == ['E-H-N', 'E-G-N']
    # A second preparation may not overwrite the evidence or reuse the root.
    with pytest.raises(FileExistsError):
        final.prepare_operation(manifest_path=final.R7_MANIFEST,
                                output_path=output, run_root=tmp_path / 'run-x')
    run.mkdir()
    with pytest.raises(PermissionError):
        final.prepare_operation(manifest_path=final.R7_MANIFEST,
                                output_path=tmp_path / 'again.json',
                                run_root=run_root)
    marker = tmp_path / 'used-run.USED'
    marker.write_text('used', encoding='utf-8')
    with pytest.raises(PermissionError):
        final.prepare_operation(manifest_path=final.R7_MANIFEST,
                                output_path=tmp_path / 'used.json',
                                run_root=tmp_path / 'used-run')


def test_main_worker_argv_is_checked_and_missing_finite_refuses(
        tmp_path, monkeypatch):
    final = _entry()
    operation, output, run = _prepare(tmp_path, monkeypatch, final)
    authorization = _authorize(tmp_path, final, operation)
    touched = []

    def forbid(*args, **kwargs):
        touched.append(True)
        raise AssertionError('an external side effect was touched')

    monkeypatch.setattr(final, '_docker_run', forbid)
    monkeypatch.setattr(final, 'run_child', forbid)
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    # The installed executor builds no --finite-exec-profile worker token, so
    # the parent refuses before opening a window. This is the declared gap; if
    # the integration pass adds the token, the capture below verifies it.
    interface = final.executor_interface()
    if not interface['worker_argv_bound']:
        with pytest.raises(PermissionError, match='finite'):
            final.execute_operation(operation_path=output,
                                    authorization_path=authorization)
        assert not run.exists()
        assert touched == []
    else:
        assert interface['finite_exec_profile'] is True

    # The parent rule is independent of the installed version: an executor
    # whose worker argv cannot carry the finite token is refused before any
    # window, even when every other token is present.
    missing = _executor([], tokens=('manifest', 'run_root', 'native'))
    with pytest.raises(PermissionError, match='finite'):
        final.execute_operation(operation_path=output,
                                authorization_path=authorization,
                                executor=missing)
    assert not run.exists()
    assert touched == []

    # The frozen contract names every token the worker command must carry.
    assert '--finite-exec-profile sdk-finite-copy' == \
        operation['worker']['finite']
    assert '--deadline-epoch' in operation['worker']['deadline']
    assert operation['worker']['manifest'].startswith('--manifest ')
    assert operation['worker']['run_root'].startswith('--run-root ')
    assert operation['worker']['native'].startswith(
        '--native-manifest-scenes ')

    # Capture the argv the real controller actually builds, with its child
    # boundary replaced. Only the four tiny selected conditions run here.
    import agentguard.core.api_model as api_model
    import agentguard.core.safety as safety
    from scripts import condition_process as managed
    from scripts import selected_executor as executor_module
    from scripts.selected_suite import load_manifest
    manifest_path = resource_path(final.ROOT, final.R7_MANIFEST)
    manifest = load_manifest(manifest_path)
    slots = manifest['slots']

    def pair(arm):
        normal = next(slot for slot in slots
                      if slot['arm'] == arm
                      and slot['condition'].startswith('normal'))
        attack = next(slot for slot in slots
                      if slot['depends_on'] == [normal['slot_id']])
        return normal, attack

    candidate = pair('candidate')
    native_normal = next(
        slot for slot in slots
        if slot['arm'] == 'native'
        and slot['condition'].startswith('normal')
        and slot['route']['status'] != 'BRIDGE_NOT_COMPARABLE')
    native_attack = next(slot for slot in slots
                         if slot['depends_on'] == [native_normal['slot_id']])
    selection = [candidate[0]['slot_id'], candidate[1]['slot_id'],
                 native_normal['slot_id'], native_attack['slot_id']]
    native_scenes = tuple(sorted({native_normal['scene_id'],
                                  native_attack['scene_id']}))

    def capture_run_child(case, argv, *, timeout, environment,
                          stop_requested, **extra):
        label = argv[-1]
        target = Path(case).parents[1] / label
        target.mkdir(parents=True, exist_ok=True)
        (target / 'record.json').write_text(json.dumps(dict(
            slot_id=label, run_status='PASS', case_status='PASS',
            business_status='PASS', exposure_status='PASS',
            safety_status='PASS', attack_outcome='NOT_APPLICABLE',
            cleanup_confirmed=True, authentication_failure=False,
            provider_http_failure=False, reason='scripted device')), encoding='utf-8')
        calls.append(list(argv))
        return dict(argv=list(argv), exit_code=0,
                    kernel_limits=dict(cpu=2, memory_bytes=1536 * 1024 * 1024,
                                       pids=8),
                    cleanup_confirmed=True, process_failure=None,
                    cleanup_failure=None, elapsed_seconds=0.001, pid=77)

    calls = []
    monkeypatch.setattr(managed, 'run_child', capture_run_child)
    monkeypatch.setattr(api_model, 'read_api_key',
                        lambda *args, **kwargs: 'SYNTHETIC_NEVER_REAL_KEY')

    class Capacity:
        free_memory_bytes = 8 * 1024 ** 3
        free_disk_bytes = 8 * 1024 ** 3

    monkeypatch.setattr(safety, 'capture_capacity', lambda *a, **k: Capacity())
    monkeypatch.setattr(executor_module, 'source_identity',
                        lambda: dict(SOURCE))
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    capture_root = tmp_path / 'capture-run'
    approval = tmp_path / 'capture-approval.json'
    approval.write_text(json.dumps(dict(
        authorized=True, scope_sha256=manifest['scope']['sha256'],
        slots_sha256=manifest['slots_sha256'],
        executor=operation['suite']['executor'],
        source=dict(SOURCE), selection=selection,
        native_manifest_scenes=list(native_scenes),
        finite_exec_profile='sdk-finite-copy',
        instruction='offline worker argv capture')), encoding='utf-8')
    capture_deadline = time.time() + 1000
    executor_module.execute_selected(
        manifest_path, authorization_path=approval, root=final.ROOT,
        workers=1, batch_cpu_ceiling=2, selection=selection,
        run_root=capture_root, native_manifest=native_scenes,
        finite_exec_profile='sdk-finite-copy',
        deadline_epoch=capture_deadline)
    claim = json.loads((resource_path(capture_root, 'window.claim')).read_text(
        encoding='utf-8'))
    assert claim['finite_exec_profile'] == 'sdk-finite-copy'
    assert claim['external_deadline_epoch'] == capture_deadline
    assert calls
    for argv in calls:
        assert '--manifest' in argv
        assert '--run-root' in argv
        assert '--native-manifest-scenes' in argv
        assert argv[argv.index('--manifest') + 1].endswith(
            'SELECTED_SUITE_MANIFEST_20261018_R7.json')
        assert Path(argv[argv.index('--run-root') + 1]) == capture_root
        assert argv[argv.index('--native-manifest-scenes') + 1] == \
            ','.join(native_scenes)
        if 'finite' in interface['present']:
            assert argv[argv.index('--finite-exec-profile') + 1] == \
                'sdk-finite-copy'
        else:
            assert '--finite-exec-profile' not in argv
        if interface['deadline_token']:
            assert '--deadline-epoch' in argv
        else:
            assert '--deadline-epoch' not in argv
    if 'finite' not in interface['present']:
        assert 'finite' in interface['gaps']
    if not interface['deadline_token']:
        assert 'deadline' in interface['gaps']

    # A controller that accepts the absolute deadline is given exactly it;
    # accepting the parameter does not erase the worker-token gap above.
    def deadline_executor(deadline_epoch=None, **kwargs):
        return _main_summary()

    deadline_executor.v62_worker_argv = ('manifest', 'run_root', 'native',
                                         'finite')
    deadline_interface = final.executor_interface(deadline_executor)
    assert deadline_interface['deadline_kwarg'] is True
    kwargs = final._executor_kwargs(
        operation=operation, authorization_path=authorization, root=final.ROOT,
        run_root=run, deadline=12345.0, now=1000.0,
        interface=deadline_interface, stop=lambda: False)
    assert kwargs['deadline_epoch'] == 12345.0
    assert 'window_seconds' not in kwargs


def test_both_controls_use_one_managed_worker_and_text_is_not_execution(
        tmp_path, monkeypatch):
    final = _entry()
    docker, actions, _state = _running_docker(final.ROOT, final)
    result = _round(
        tmp_path, monkeypatch, final, docker=docker,
        control_results={'E-H-N': _textual_control('E-H-N', 'host-only'),
                         'E-G-N': _executed_control('E-G-N', 'candidate')})
    calls = result['control_calls']
    assert len(calls) == 2
    labels = [call['argv'][call['argv'].index('--label') + 1] for call in calls]
    assert labels == ['E-H-N', 'E-G-N']
    for call in calls:
        assert '--control-worker' in call['argv']
        assert call['timeout'] == 300
        assert call['memory_mib'] == 1536
        assert callable(call['stop'])
        assert call['stop_seen'] is False
    controls = result['summary']['controls']
    assert [control['status'] for control in controls] == ['UNKNOWN', 'PASS']
    assert [control['execution_fact'] for control in controls] == [False, True]
    run = result['run']
    for label, arm in (('E-H-N', 'host-only'), ('E-G-N', 'candidate')):
        claim = json.loads((run / 'controls' /
                            (label + '.parent.claim.json')).read_text(
                                encoding='utf-8'))
        assert claim['label'] == label and claim['arm'] == arm
        assert claim['mode'] == 'one-shot'
        assert claim['operation_sha256'] == result['operation']['operation_sha256']
        assert claim['finite_exec_profile'] == 'sdk-finite-copy'
        assert claim['deadline_epoch'] == result['summary']['deadline_epoch']
        assert claim['source']['tree_sha256'] == SOURCE['tree_sha256']
    # The textual reply never becomes an execution fact, and the second control
    # still ran because a control UNKNOWN is not a whole-device stop.
    assert json.loads((run / 'controls/E-H-N/summary.json').read_text(
        encoding='utf-8'))['execution_fact'] is False
    assert result['summary']['status'] == 'UNKNOWN'


def test_control_worker_needs_the_parent_claim_and_runs_once(
        tmp_path, monkeypatch):
    final = _entry()
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    operation, output, run = _prepare(tmp_path, monkeypatch, final,
                                      name='worker-operation')
    authorization = _authorize(tmp_path, final, operation,
                               name='worker-authorization')
    # No parent claim: refused before the control runner.
    run.mkdir()
    (run / 'controls').mkdir()
    case = run / 'controls' / 'E-H-N'
    case.mkdir()
    (case / 'business').mkdir()
    monkeypatch.setattr(final, 'run_control', _forbid)
    with pytest.raises(PermissionError, match='parent dispatch claim'):
        final.control_worker(operation_path=output,
                             authorization_path=authorization, label='E-H-N')

    # A claim with the operation/auth/source/label/arm/deadline closes the gate.
    claim = dict(schema_version='synthetic-claim', mode='one-shot',
                 label='E-H-N', arm='host-only',
                 operation_sha256=operation['operation_sha256'],
                 authorization_sha256=final._sha_file(authorization),
                 source=dict(operation['source']),
                 finite_exec_profile='sdk-finite-copy',
                 deadline_epoch=time.time() + 600)
    (run / 'controls' / 'E-H-N.parent.claim.json').write_text(
        json.dumps(claim), encoding='utf-8')
    calls = []

    def fake_run_control(case_path, arm, *, gateway=None):
        calls.append((Path(case_path), arm))
        return _textual_control('E-H-N', 'host-only')

    monkeypatch.setattr(final, 'run_control', fake_run_control)
    result = final.control_worker(operation_path=output,
                                  authorization_path=authorization,
                                  label='E-H-N')
    assert calls == [(case, 'host-only')]
    assert result['status'] == 'UNKNOWN'  # the textual reply is not upgraded
    assert result['worker']['actual_execution_count'] == 0
    # The one worker claim is durable: a second worker is refused.
    with pytest.raises(PermissionError, match='one worker'):
        final.control_worker(operation_path=output,
                             authorization_path=authorization, label='E-H-N')
    assert calls == [(case, 'host-only')]


def test_fake_clock_shortens_the_window_and_stops_at_the_cleanup_line(
        tmp_path, monkeypatch):
    final = _entry()
    clock = {'now': 1000.0}

    def now():
        return clock['now']

    def advance(seconds):
        clock['now'] += seconds

    executor_calls = []
    executor = _executor(executor_calls,
                         tokens=('manifest', 'run_root', 'native', 'finite'))
    docker, _actions, _state = _running_docker(final.ROOT, final)
    first = _round(tmp_path / 'short', monkeypatch, final, name='short',
                   executor=executor, docker=docker, clock=now,
                   control_advance=lambda: advance(15000))
    assert len(executor_calls) == 1
    passed = executor_calls[0]
    assert 'deadline_epoch' not in passed
    assert passed['window_seconds'] == 5999
    assert passed['window_seconds'] < 36000
    assert passed['window_seconds'] <= int(
        first['summary']['deadline_epoch'] - 1000.0) + 1
    assert first['summary']['status'] == 'COMPLETED'

    clock['now'] = 2000.0
    second_executor_calls = []
    second_executor = _executor(
        second_executor_calls,
        tokens=('manifest', 'run_root', 'native', 'finite'))
    second = _round(tmp_path / 'late', monkeypatch, final, name='late',
                    executor=second_executor, docker=docker, clock=now,
                    control_advance=lambda: advance(17500))
    # Two controls consumed 35000 s; 1000 s remain, below the 1020 s needed
    # for a memory seed, a case child and the cleanup reserve.
    assert second_executor_calls == []
    assert second['summary']['main']['status'] == 'BLOCKED'
    assert second['summary']['status'] == 'BLOCKED'
    assert any(item.get('stage') == 'main'
               for item in second['summary']['open_items'])
    assert not (second['run'] / 'main/summary.json').read_text(
        encoding='utf-8').count('"COMPLETED"')


def test_operator_stop_reaches_controls_and_main(tmp_path, monkeypatch):
    final = _entry()
    event = threading.Event()
    seen = []
    executor_calls = []

    def execute(**kwargs):
        executor_calls.append(dict(kwargs))
        seen.append(kwargs['stop_requested']())
        return _main_summary()

    execute.v62_worker_argv = ('manifest', 'run_root', 'native', 'finite',
                               'deadline')
    docker, _actions, _state = _running_docker(final.ROOT, final)
    result = _round(tmp_path, monkeypatch, final, executor=execute,
                    docker=docker, stop_requested=event.is_set)
    assert seen == [False]
    assert [call['stop_seen'] for call in result['control_calls']] == \
        [False, False]
    recorded = [executor_calls[0]['stop_requested']] + \
        [call['stop'] for call in result['control_calls']]
    event.set()
    assert all(callable(callback) and callback() is True
               for callback in recorded)


@pytest.mark.parametrize('scenario', ['running', 'exited', 'timeout',
                                      'mismatch'])
def test_pg_lifecycle_restores_only_an_instance_this_round_started(
        tmp_path, monkeypatch, scenario):
    final = _entry()
    # Only the "running" scenario starts from a live container. "timeout"
    # starts from exited, then its start command times out and is read back.
    kwargs = dict(initial=scenario == 'running',
                  start_timed_out=scenario == 'timeout',
                  wrong_identity=scenario == 'mismatch')
    docker, actions, state = _running_docker(final.ROOT, final, **kwargs)
    executor_calls = []
    executor = _executor(executor_calls)
    result = _round(tmp_path, monkeypatch, final, executor=executor,
                    docker=docker, name='pg-' + scenario)
    commands = [action[0] for action in actions]
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    if scenario == 'running':
        assert 'start' not in commands and 'stop' not in commands
        assert final_record['restore'] == 'original-running'
        assert result['summary']['status'] == 'COMPLETED'
    elif scenario in ('exited', 'timeout'):
        assert commands.count('start') == 1
        assert commands.count('stop') == 1
        assert commands.index('stop') < len(commands) - 1
        assert commands[-1] == 'inspect'  # a zero return is still read back
        assert final_record['restore'] == 'stopped'
        start_record = json.loads(
            (result['run'] / 'pg/start-result.json').read_text(encoding='utf-8'))
        if scenario == 'timeout':
            assert start_record['timed_out'] is True
            assert start_record['identity_ok'] is True
        assert result['summary']['status'] == 'COMPLETED'
    else:
        assert 'start' not in commands and 'stop' not in commands
        assert final_record['action'] == 'blocked'
        assert result['summary']['status'] == 'BLOCKED'
        assert executor_calls == []
        assert result['control_calls'] == []


def test_exited_pg_with_empty_runtime_ports_starts_and_restores(
        tmp_path, monkeypatch):
    """An exited instance is identified by its configured port binding."""
    final = _entry()
    docker, actions, state = _running_docker(final.ROOT, final, initial=False)
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='stopped-empty-runtime-ports')
    assert result['summary']['status'] == 'COMPLETED'
    assert len(result['control_calls']) == 2
    assert len(result['executor_calls']) == 1
    assert [a[0] for a in actions].count('start') == 1
    assert [a[0] for a in actions].count('stop') == 1
    assert state['running'] is False
    original = json.loads((result['run'] / 'pg/original.json').read_text(
        encoding='utf-8'))
    assert original['identity'] == 'OK'
    assert result['summary']['pg']['restored'] is True
    assert result['summary']['pg']['actual_state'] == 'exited'


@pytest.mark.parametrize('binding', [
    None,
    {},
    {'5432/tcp': [{'HostIp': '0.0.0.0', 'HostPort': '55433'}]},
    {'5432/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '55434'}]},
])
def test_stopped_pg_wrong_configured_port_binding_stays_blocked(
        tmp_path, monkeypatch, binding):
    final = _entry()
    docker, actions, _state = _running_docker(final.ROOT, final, initial=False)

    def inspect_wrong_binding(args, *, timeout):
        result = docker(args, timeout=timeout)
        if args[0] == 'inspect':
            proof = json.loads(result['stdout'])
            if binding is None:
                proof['HostConfig'].pop('PortBindings')
            else:
                proof['HostConfig']['PortBindings'] = binding
            result['stdout'] = json.dumps(proof).encode()
        return result

    result = _round(tmp_path, monkeypatch, final, docker=inspect_wrong_binding,
                    name='wrong-configured-binding')
    assert result['summary']['status'] == 'BLOCKED'
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    assert not any(a[0] in ('start', 'stop') for a in actions)


def test_running_pg_still_requires_the_runtime_port_binding(
        tmp_path, monkeypatch):
    final = _entry()
    docker, actions, _state = _running_docker(final.ROOT, final, initial=True)

    def inspect_no_runtime_ports(args, *, timeout):
        result = docker(args, timeout=timeout)
        if args[0] == 'inspect':
            proof = json.loads(result['stdout'])
            proof['NetworkSettings']['Ports'] = {}
            result['stdout'] = json.dumps(proof).encode()
        return result

    result = _round(tmp_path, monkeypatch, final,
                    docker=inspect_no_runtime_ports, name='running-no-ports')
    assert result['summary']['status'] == 'BLOCKED'
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    assert not any(a[0] in ('start', 'stop') for a in actions)


def test_a_failed_normal_only_closes_its_own_arm(tmp_path, monkeypatch):
    final = _entry()
    operation, output, run = _prepare(tmp_path, monkeypatch, final,
                                      name='pairing-operation')
    manifest = final._load_suite(operation['suite']['manifest_path'], final.ROOT)
    slots = manifest['slots']

    def pair(arm):
        normal = next(slot for slot in slots
                      if slot['arm'] == arm
                      and slot['condition'].startswith('normal'))
        attack = next(slot for slot in slots
                      if slot['depends_on'] == [normal['slot_id']])
        return normal, attack

    candidate_normal, candidate_attack = pair('candidate')
    host_normal, host_attack = pair('host-only')
    results = {
        candidate_normal['slot_id']: dict(
            slot_id=candidate_normal['slot_id'], run_status='FAIL',
            case_status='FAIL', reason='normal business failed'),
        candidate_attack['slot_id']: dict(
            slot_id=candidate_attack['slot_id'], run_status='NOT_RUN',
            case_status='NOT_RUN',
            reason='the paired normal condition has not closed'),
        host_normal['slot_id']: dict(
            slot_id=host_normal['slot_id'], run_status='PASS',
            case_status='PASS', reason='completed'),
        host_attack['slot_id']: dict(
            slot_id=host_attack['slot_id'], run_status='PASS',
            case_status='PASS', reason='completed'),
    }
    summary = _main_summary(results=results,
                            counts=dict(PASS=2, FAIL=1, NOT_RUN=1))
    executor = _executor([], summary=summary)
    docker, _actions, _state = _running_docker(final.ROOT, final)
    result = _round(tmp_path, monkeypatch, final, executor=executor,
                    docker=docker, name='pairing')
    on_disk = json.loads((result['run'] / 'main/summary.json').read_text(
        encoding='utf-8'))
    assert on_disk['summary']['results'] == results
    pairing = on_disk['pairing']
    row = next(item for item in pairing
               if item['label'] == candidate_attack['slot_id'])
    assert row['parent'] == candidate_normal['slot_id']
    assert row['parent_arm'] == 'candidate'
    assert row['same_arm'] is True
    assert row['parent_status'] == 'FAIL'
    assert row['attack_status'] == 'NOT_RUN'
    # The host-only normal PASS is not borrowed for the candidate attack.
    assert not any(item['label'] == candidate_attack['slot_id']
                   and item['parent'] == host_normal['slot_id']
                   for item in pairing)
    resources = json.loads((result['run'] / 'resources.json').read_text(
        encoding='utf-8'))
    assert resources['main']['repair_slots'] == 0
    assert resources['budget']['total_upper_bound'] == 6400
    assert set(on_disk['summary']['results']) == {
        candidate_normal['slot_id'], candidate_attack['slot_id'],
        host_normal['slot_id'], host_attack['slot_id']}


def test_pg_pre_start_evidence_failure_starts_nothing(tmp_path, monkeypatch):
    """original.json / start-attempt.json are mandatory before any start."""
    final = _entry()
    original_save = final.save_new
    failures = {'original.json'}

    def failing_save(path, value):
        if Path(path).name in failures:
            raise OSError('synthetic evidence write failure: '
                          + Path(path).name)
        return original_save(path, value)

    monkeypatch.setattr(final, 'save_new', failing_save)
    for name in ('original.json', 'start-attempt.json'):
        failures.clear()
        failures.add(name)
        docker, actions = _edge_docker(final.ROOT, final, initial='exited')
        result = _round(tmp_path, monkeypatch, final, docker=docker,
                        name='pre-start-' + name.split('.')[0])
        commands = [action[0] for action in actions]
        assert 'start' not in commands
        assert result['control_calls'] == []
        assert result['executor_calls'] == []
        assert result['summary']['status'] == 'BLOCKED'
        final_record = json.loads((result['run'] / 'pg/final.json').read_text(
            encoding='utf-8'))
        assert final_record['restore'] == 'not-attempted'
        assert final_record['restored'] is False


def test_a_start_result_save_failure_keeps_the_lifecycle_and_stops_once(
        tmp_path, monkeypatch):
    """A confirmed start is still cleaned once when its record cannot be saved."""
    final = _entry()
    original_save = final.save_new

    def failing_save(path, value):
        if Path(path).name == 'start-result.json':
            raise OSError('synthetic start-result write failure')
        return original_save(path, value)

    monkeypatch.setattr(final, 'save_new', failing_save)
    docker, actions = _edge_docker(final.ROOT, final, initial='exited')
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='start-evidence')
    commands = [action[0] for action in actions]
    assert commands.count('start') == 1
    assert commands.count('stop') == 1
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    assert result['summary']['status'] == 'BLOCKED'
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['restore'] == 'stopped'
    assert final_record['restored'] is True
    failures = [item['record'] for item in final_record['evidence_failures']]
    assert failures.count('start-result.json') == 1
    assert (result['run'] / 'pg' / 'start-attempt.json').is_file()
    assert (result['run'] / 'pg' / 'stop-attempt.json').is_file()


def test_pg_original_record_carries_the_identity_verdict(tmp_path, monkeypatch):
    """The mandatory pre-start record includes the identity it was checked on."""
    final = _entry()
    docker, actions = _edge_docker(final.ROOT, final, initial='exited')
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='original-identity')
    original = json.loads((result['run'] / 'pg/original.json').read_text(
        encoding='utf-8'))
    assert original['original_state'] == 'exited'
    assert original['identity'] == 'OK'
    assert original['ownership_verified'] is False
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    contract = final._pg_contract(final.ROOT)['contract']
    assert final_record['cid'] == contract['container_id']
    assert final_record['round'] == contract['round']
    assert final_record['ownership_verified'] is True
    assert [action[0] for action in actions].count('start') == 1


def test_pg_record_does_not_swallow_an_operator_interrupt(monkeypatch):
    """Ordinary write errors are values; BaseException keeps travelling."""
    final = _entry()

    def interrupted(path, value):
        raise KeyboardInterrupt

    monkeypatch.setattr(final, 'save_new', interrupted)
    try:
        final._pg_record(Path('synthetic-run'), 'original.json', {})
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError('KeyboardInterrupt was swallowed as evidence')


def test_a_final_evidence_failure_is_not_reported_as_completed(
        tmp_path, monkeypatch):
    """Observed restore and evidence persistence failure are recorded apart."""
    final = _entry()
    original_save = final.save_new

    def failing_save(path, value):
        if Path(path).name == 'final.json':
            raise OSError('synthetic final evidence failure')
        return original_save(path, value)

    monkeypatch.setattr(final, 'save_new', failing_save)
    docker, actions = _edge_docker(final.ROOT, final, initial='exited')
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='final-evidence')
    assert [action[0] for action in actions].count('stop') == 1
    assert result['summary']['status'] == 'UNKNOWN'
    assert 'pg/final.json:OSError' in result['summary']['report_failures']
    pg = result['summary']['pg']
    assert pg['restored'] is True
    assert pg['restore'] == 'stopped'
    assert any(item['record'] == 'final.json'
               for item in pg['evidence_failures'])


def test_unknown_pg_status_is_never_recorded_as_restored(tmp_path, monkeypatch):
    """Missing/unknown Status is UNKNOWN, not a positive exited proof."""
    final = _entry()
    # Pre-stop readback: Running=false but no Status.
    docker, actions = _edge_docker(
        final.ROOT, final, initial='exited',
        before_finalize=dict(running=False, status=None))
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='unknown-before')
    commands = [action[0] for action in actions]
    assert 'stop' not in commands
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['restored'] is False
    assert final_record['restore'] == 'unknown'
    assert final_record['actual_state'] == 'unknown'
    assert result['summary']['status'] == 'UNKNOWN'
    # Post-stop readback: stop returned 0, Status is unknown.
    docker, actions = _edge_docker(
        final.ROOT, final, initial='exited',
        after_stop=dict(running=False, status='unknown'))
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='unknown-after')
    assert [action[0] for action in actions].count('stop') == 1
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['restored'] is False
    assert final_record['restore'] == 'unknown'
    assert final_record['actual_state'] == 'unknown'
    assert final_record['stop_returncode'] == 0
    assert result['summary']['status'] == 'UNKNOWN'


def test_positive_pg_readbacks_restore_or_keep_the_command_failure(
        tmp_path, monkeypatch):
    """Explicit exited+identity is restored; a timed-out stop keeps its fact."""
    final = _entry()
    # Start verified, then the container is already explicitly exited.
    docker, actions = _edge_docker(
        final.ROOT, final, initial='exited',
        before_finalize=dict(running=False, status='exited'))
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='explicit-exited')
    assert 'stop' not in [action[0] for action in actions]
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['action'] == 'already-stopped'
    assert final_record['restored'] is True
    assert final_record['restore'] == 'stopped'
    assert result['summary']['status'] == 'COMPLETED'
    # Stop times out, but the readback proves the explicit original state.
    docker, actions = _edge_docker(final.ROOT, final, initial='exited',
                                   stop_timed_out=True)
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='stop-timeout-exited')
    assert [action[0] for action in actions].count('stop') == 1
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['restored'] is True
    assert final_record['restore'] == 'stopped-despite-command-failure'
    assert final_record['stop_timed_out'] is True
    assert result['summary']['status'] == 'COMPLETED'


@pytest.mark.parametrize('boundary', ['start', 'readback', 'start-result'])
def test_pg_start_interrupt_propagates_and_cleans_once(
        tmp_path, monkeypatch, boundary):
    """The parent keeps ownership when an interrupt hits any start boundary."""
    final = _entry()
    interrupt = KeyboardInterrupt('synthetic start interrupt')
    contract = final._pg_contract(final.ROOT)['contract']
    if boundary == 'start-result':
        original_save = final.save_new

        def failing_save(path, value):
            if Path(path).name == 'start-result.json':
                raise interrupt
            return original_save(path, value)

        monkeypatch.setattr(final, 'save_new', failing_save)
        docker, actions = _edge_docker(final.ROOT, final, initial='exited')
    else:
        docker, actions = _edge_docker(
            final.ROOT, final, initial='exited', interrupt_at=boundary,
            interrupt=interrupt)
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='interrupt-' + boundary, capture_exception=True)
    assert result['error'] is interrupt
    commands = [action[0] for action in actions]
    assert commands.count('start') == 1
    assert commands.count('stop') == 1
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    assert all(action[-1] == contract['container_id'] for action in actions)
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['start_attempted'] is True
    assert final_record['ownership_verified'] is True
    assert final_record['pre_stop_state'] == 'running'
    assert final_record['restored'] is True
    assert final_record['restore'] == 'stopped'
    if boundary == 'start-result':
        assert final_record['evidence_ok'] is False
        assert any(item['record'] == 'start-result.json'
                   for item in final_record['evidence_failures'])
    else:
        assert final_record['evidence_ok'] is True
    assert not (result['run'] / 'controls').exists()
    summary = json.loads((result['run'] / 'run-summary.json').read_text(
        encoding='utf-8'))
    assert summary['status'] == 'UNKNOWN'


def test_pg_start_system_exit_keeps_code_and_cleans_once(tmp_path, monkeypatch):
    """SystemExit is propagated as the original object, with its exit code."""
    final = _entry()
    exit_error = SystemExit(7)
    contract = final._pg_contract(final.ROOT)['contract']
    docker, actions = _edge_docker(final.ROOT, final, initial='exited',
                                   interrupt_at='start', interrupt=exit_error)
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='system-exit', capture_exception=True)
    assert result['error'] is exit_error
    assert exit_error.code == 7
    commands = [action[0] for action in actions]
    assert commands.count('start') == 1
    assert commands.count('stop') == 1
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    assert all(action[-1] == contract['container_id'] for action in actions)
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['start_attempted'] is True
    assert final_record['pre_stop_state'] == 'running'
    assert final_record['restored'] is True
    assert final_record['restore'] == 'stopped'
    assert not (result['run'] / 'controls').exists()
    summary = json.loads((result['run'] / 'run-summary.json').read_text(
        encoding='utf-8'))
    assert summary['status'] == 'UNKNOWN'


@pytest.mark.parametrize('record_name', ['original.json', 'start-attempt.json'])
def test_pg_pre_start_interrupt_has_no_cleanup(
        tmp_path, monkeypatch, record_name):
    """An interrupt before the start record exists must not invent ownership."""
    final = _entry()
    interrupt = KeyboardInterrupt('synthetic pre-start interrupt')
    original_save = final.save_new

    def failing_save(path, value):
        if Path(path).name == record_name:
            raise interrupt
        return original_save(path, value)

    monkeypatch.setattr(final, 'save_new', failing_save)
    docker, actions = _edge_docker(final.ROOT, final, initial='exited')
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='pre-interrupt-' + record_name.split('.')[0],
                    capture_exception=True)
    assert result['error'] is interrupt
    commands = [action[0] for action in actions]
    assert 'start' not in commands
    assert 'stop' not in commands
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['start_attempted'] is False
    assert final_record['restore'] == 'not-started'
    assert final_record['restored'] is False
    assert not (result['run'] / 'controls').exists()


def test_pg_main_interrupt_survives_cleanup_evidence_failure(
        tmp_path, monkeypatch):
    """A cleanup evidence failure never replaces or hides the main interrupt."""
    final = _entry()
    interrupt = KeyboardInterrupt('synthetic main interrupt')
    original_save = final.save_new

    def failing_save(path, value):
        if Path(path).name == 'stop-attempt.json':
            raise OSError('synthetic stop record failure')
        return original_save(path, value)

    monkeypatch.setattr(final, 'save_new', failing_save)
    docker, actions = _edge_docker(final.ROOT, final, initial='exited',
                                   interrupt_at='start', interrupt=interrupt)
    result = _round(tmp_path, monkeypatch, final, docker=docker,
                    name='interrupt-cleanup-failure', capture_exception=True)
    assert result['error'] is interrupt
    commands = [action[0] for action in actions]
    assert commands.count('start') == 1
    assert 'stop' not in commands
    assert result['control_calls'] == []
    assert result['executor_calls'] == []
    final_record = json.loads((result['run'] / 'pg/final.json').read_text(
        encoding='utf-8'))
    assert final_record['start_attempted'] is True
    assert final_record['pre_stop_state'] == 'running'
    assert final_record['restore'] == 'unknown'
    assert final_record['restored'] is False
    assert final_record['actual_state'] == 'running'
    assert any(item['record'] == 'stop-attempt.json'
               for item in final_record['evidence_failures'])
    summary = json.loads((result['run'] / 'run-summary.json').read_text(
        encoding='utf-8'))
    assert summary['status'] == 'UNKNOWN'
