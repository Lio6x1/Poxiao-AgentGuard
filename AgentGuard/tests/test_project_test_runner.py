"""Isolated project testing uses fake Docker transport and real snapshot files."""
import hashlib
import json
import threading
from pathlib import Path

import pytest


IMAGE = 'sha256:' + 'a' * 64
CID = 'b' * 64


class Docker:
    def __init__(self):
        self.calls, self.exists, self.config = [], False, None
        self.exit_code = 1
        self.bad_config = False
        self.lost_create = False
        self.cleanup_fails = False
        self.wait_error = None

    def __call__(self, argv, *, timeout, stop=None, emit=None):
        self.calls.append(list(argv))
        assert argv[0] == 'docker'
        command = argv[1]
        result = dict(returncode=0, stdout='', stderr='')
        if argv[1:3] == ['image', 'inspect']:
            result['stdout'] = json.dumps(IMAGE)
        elif command == 'info':
            result['stdout'] = str(8 * 1024 ** 3)
        elif command == 'create':
            self.exists = True
            def option(name):
                return argv[argv.index(name) + 1]
            mount = option('--mount').split(',')
            source = next(part[4:] for part in mount if part.startswith('src='))
            name = option('--name')
            labels = dict(argv[index + 1].split('=', 1) for index, item in enumerate(argv) if item == '--label')
            image_index = argv.index(IMAGE)
            self.config = dict(id=CID, image=IMAGE, name='/' + name, labels=labels,
                argv=argv[image_index + 1:], entrypoint=['python3'], cwd='/workspace', user='65534:65534',
                network='none', readonly_rootfs=True, privileged=False, cap_drop=['ALL'],
                security_opt=['no-new-privileges'], memory=512 * 1024 ** 2, pids=8,
                nano_cpus=10 ** 9, memory_swap=512 * 1024 ** 2, cap_add=None, pid_mode='', ipc_mode='private',
                tmpfs={'/tmp': 'rw,noexec,nosuid,size=134217728'}, started_at='0001-01-01T00:00:00Z',
                mounts=[dict(Type='bind', Source=source, Destination='/workspace', RW=False)],
                running=False, exit_code=0)
            if self.bad_config:
                self.config['network'] = 'host'
            Path(option('--cidfile')).write_text(CID, encoding='ascii')
            if self.lost_create:
                raise OSError('reply lost after create')
            result['stdout'] = CID
        elif command == 'inspect':
            if not self.exists:
                result.update(returncode=1, stderr='Error: No such object')
            else:
                result['stdout'] = json.dumps(self.config)
        elif command == 'start':
            self.config['running'] = True
            self.config['started_at'] = '2026-10-23T00:00:00Z'
        elif command == 'wait':
            if self.wait_error:
                raise self.wait_error
            self.config.update(running=False, exit_code=self.exit_code)
            result['stdout'] = str(self.exit_code)
        elif command == 'logs':
            result['stdout'] = 'FAILED test_add: expected 3\n<img src=x onerror=alert(1)>\n'
        elif command == 'rm':
            if self.cleanup_fails:
                result.update(returncode=1, stderr='cannot confirm cleanup')
            else:
                self.exists = False
        elif command == 'ps':
            result['stdout'] = CID if self.exists else ''
        else:
            raise AssertionError('unexpected Docker command ' + repr(argv))
        return result


def runner(tmp_path, docker=None, capacity=None):
    from agentguard.workspaces.projects import ProjectRegistry
    from agentguard.workspaces.testing import ProjectTestRunner
    root = tmp_path / 'example'
    root.mkdir()
    (root / 'tests').mkdir()
    (root / 'app.py').write_bytes(b'def add(a, b): return a - b\n')
    (root / 'tests/test_app.py').write_bytes(b'import unittest\n')
    state = tmp_path / 'state'
    registry = ProjectRegistry(state)
    project = registry.get(registry.register(str(root), allow_write=True)['id'])
    docker = docker or Docker()
    return root, project, ProjectTestRunner(project, state, cli=docker,
                     capacity=capacity or (lambda: 8 * 1024 ** 3)), docker


def prepare(instance):
    profile = instance.register_profile('python:3.11-slim', 'unittest', 'tests')
    return instance.prepare(profile['id'])


def execute(instance, project, prepared, **kwargs):
    return instance.run(prepared, request_id='request-test-one',
                        project_identity=hashlib.sha256(str(project.root).encode()).hexdigest(),
                        stop=kwargs.pop('stop', threading.Event()), emit=lambda event: None, **kwargs)


def test_edit_during_approval_requires_new_snapshot(tmp_path):
    root,project,instance,cli=runner(tmp_path)
    prepared=prepare(instance)
    (root/'app.py').write_bytes(b'changed = True\n')
    with pytest.raises(PermissionError): execute(instance,project,prepared)
    assert not any(call[1]=='create' for call in cli.calls)


def test_profile_builds_fixed_argv_pins_image_and_does_not_pull(tmp_path):
    root, project, instance, cli = runner(tmp_path)
    profile = instance.register_profile('python:3.11-slim', 'unittest', 'tests', timeout_seconds=60)
    assert profile['image_id'] == IMAGE
    assert profile['argv'] == ['python3', '-m', 'unittest', 'discover', '-s', 'tests']
    assert profile['cwd'] == '/workspace'
    assert instance.profiles()[0]['id'] == profile['id']
    assert all('pull' not in call for call in cli.calls)


@pytest.mark.parametrize('kwargs', [dict(engine='shell'), dict(test_path='../outside'),
    dict(image='--privileged'), dict(timeout_seconds=301), dict(timeout_seconds=0)])
def test_profile_cannot_become_arbitrary_command_or_escape(tmp_path, kwargs):
    root, project, instance, cli = runner(tmp_path)
    fields = dict(image='python:3.11-slim', engine='unittest', test_path='tests', timeout_seconds=60)
    fields.update(kwargs)
    with pytest.raises((ValueError, PermissionError)):
        instance.register_profile(**fields)
    assert not any(call[1] == 'create' for call in cli.calls)


def test_snapshot_exact_bytes_excludes_credentials_and_private_state(tmp_path):
    root, project, instance, cli = runner(tmp_path)
    (root / '.env').write_text('DO_NOT_READ', encoding='utf-8')
    (root / '.venv').mkdir()
    (root / '.venv/secret.txt').write_text('DO_NOT_COPY', encoding='utf-8')
    prepared = prepare(instance)
    target = Path(prepared['snapshot_dir'])
    assert (target / 'app.py').read_bytes() == b'def add(a, b): return a - b\n'
    assert not (target / '.env').exists()
    assert not (target / '.venv').exists()
    assert len(prepared['snapshot_sha256']) == 64
    assert prepared['contract']['snapshot_sha256'] == prepared['snapshot_sha256']
    (root / 'app.py').write_bytes(b'def add(a, b): return a + b\n')
    newer = instance.prepare(prepared['profile_id'])
    assert newer['snapshot_sha256'] != prepared['snapshot_sha256']


def test_snapshot_refuses_hardlinks_oversize_and_no_truncation(tmp_path):
    import os
    root, project, instance, cli = runner(tmp_path)
    os.link(root / 'app.py', root / 'linked.py')
    with pytest.raises((ValueError, PermissionError)):
        prepare(instance)
    (root / 'linked.py').unlink()
    (root / 'large.py').write_bytes(b'x' * (64 * 1024 + 1))
    with pytest.raises((ValueError, PermissionError)):
        prepare(instance)
    assert not any(call[1] == 'create' for call in cli.calls)


def test_changed_snapshot_or_contract_is_refused_before_create(tmp_path):
    root, project, instance, cli = runner(tmp_path)
    prepared = prepare(instance)
    prepared['contract']['argv'].append('--surprise')
    with pytest.raises((ValueError, PermissionError)):
        execute(instance, project, prepared)
    prepared = prepare(instance)
    (Path(prepared['snapshot_dir']) / 'app.py').write_bytes(b'changed after approval')
    with pytest.raises((ValueError, PermissionError)):
        execute(instance, project, prepared)
    assert not any(call[1] == 'create' for call in cli.calls)


def test_nonzero_test_exit_is_known_result_with_independent_observation(tmp_path):
    root, project, instance, cli = runner(tmp_path)
    prepared = prepare(instance)
    receipt = execute(instance, project, prepared)
    assert receipt['status'] == 'completed' and receipt['exit_code'] == 1
    assert receipt['cleanup_confirmed'] is True
    assert receipt['container_id'] == CID
    assert receipt['isolation']['network'] == 'none'
    assert receipt['isolation']['memory_mib'] == 512 and receipt['isolation']['pids'] == 8
    assert '<img src=x' in receipt['stdout']
    assert instance.observe(receipt['run_id'], prepared['contract']) == receipt
    assert not cli.exists
    create = next(call for call in cli.calls if call[1] == 'create')
    assert '--read-only' in create and '--cap-drop' in create and '--network' in create
    assert '--env-file' not in create and '--privileged' not in create
    assert (root / 'app.py').read_bytes() == b'def add(a, b): return a - b\n'


def test_actual_isolation_mismatch_never_starts_and_cleans_owned_container(tmp_path):
    cli = Docker()
    cli.bad_config = True
    root, project, instance, _ = runner(tmp_path, cli)
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        execute(instance, project, prepare(instance))
    assert not any(call[1] == 'start' for call in cli.calls)
    assert not cli.exists


@pytest.mark.parametrize('error,status', [(TimeoutError('limit'), 'timeout'), (InterruptedError('stop'), 'cancelled')])
def test_timeout_or_stop_removes_only_owned_container_and_reports_status(tmp_path, error, status):
    cli = Docker()
    cli.wait_error = error
    root, project, instance, _ = runner(tmp_path, cli)
    receipt = execute(instance, project, prepare(instance))
    assert receipt['status'] == status and receipt['exit_code'] is None
    assert receipt['cleanup_confirmed'] is True
    assert not cli.exists
    assert all(call[-1] == CID for call in cli.calls if call[1] == 'rm')


def test_insufficient_memory_refuses_before_create(tmp_path):
    root, project, instance, cli = runner(tmp_path, capacity=lambda: 3 * 1024 ** 3)
    with pytest.raises((ValueError, RuntimeError)):
        execute(instance, project, prepare(instance))
    assert not any(call[1] == 'create' for call in cli.calls)


def test_lost_create_reply_recovers_owned_identity_and_cleans_without_start(tmp_path):
    cli = Docker()
    cli.lost_create = True
    root, project, instance, _ = runner(tmp_path, cli)
    with pytest.raises((ValueError, RuntimeError, OSError)):
        execute(instance, project, prepare(instance))
    assert not cli.exists
    assert not any(call[1] == 'start' for call in cli.calls)


def test_uncertain_cleanup_fences_further_runs(tmp_path):
    cli = Docker()
    cli.cleanup_fails = True
    root, project, instance, _ = runner(tmp_path, cli)
    prepared = prepare(instance)
    with pytest.raises((ValueError, RuntimeError)):
        execute(instance, project, prepared)
    creates = len([call for call in cli.calls if call[1] == 'create'])
    with pytest.raises((ValueError, RuntimeError)):
        execute(instance, project, prepared)
    assert len([call for call in cli.calls if call[1] == 'create']) == creates


def test_observer_rejects_changed_private_receipt(tmp_path):
    root, project, instance, cli = runner(tmp_path)
    prepared = prepare(instance)
    receipt = execute(instance, project, prepared)
    records = list((tmp_path / 'state').rglob('*.json'))
    record = next(path for path in records if receipt['run_id'] in path.name and 'receipt' in path.read_text())
    original = json.loads(record.read_text(encoding='utf-8'))
    original['receipt']['exit_code'] = 0
    record.write_text(json.dumps(original), encoding='utf-8')
    with pytest.raises((ValueError, RuntimeError)):
        instance.observe(receipt['run_id'], prepared['contract'])
