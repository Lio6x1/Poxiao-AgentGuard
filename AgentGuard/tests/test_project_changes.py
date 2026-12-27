"""Durable project proposals use real files and an explicit host dispatch boundary."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest


def digest(body):
    return hashlib.sha256(body.encode('utf-8')).hexdigest()


def setup_store(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    from agentguard.workspaces.changes import ChangeStore
    root = tmp_path / '中文 project'
    root.mkdir()
    (root / 'a.py').write_bytes(b'value = 1\n')
    (root / 'b.py').write_bytes(b'from a import value\n')
    registry = ProjectRegistry(tmp_path / 'state')
    project = registry.get(registry.register(str(root), allow_write=True)['id'])
    return root, project, ChangeStore(tmp_path / 'state', project)


def edit(path='a.py', before='value = 1\n', after='value = 2\n'):
    return dict(path=path, expected_sha256=None if before is None else digest(before),
                new_content=after)


def local_writer(root, calls):
    # The production host supplies the guarded writer. This offline fixture
    # performs real effects to exercise journal verification and recovery.
    def write(row):
        calls.append(row['path'])
        target = root / row['path']
        if row.get('kind') == 'delete':
            target.unlink()
        else:
            target.write_bytes(row['new_content'].encode('utf-8'))
        return {'state': 'allow', 'effect_state': 'applied'}
    return write


def test_preview_two_files_and_create_has_no_effect_until_guarded_apply(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit(), edit('b.py', 'from a import value\n', 'from a import value\nassert value == 2\n'),
                              edit('new.py', None, 'print("created")\n')])
    assert proposal['state'] == 'proposed'
    assert '-value = 1' in proposal['diffs'][0]['diff']
    assert '+value = 2' in proposal['diffs'][0]['diff']
    assert not (root / 'new.py').exists()
    calls = []
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'],
                         writer=local_writer(root, calls))
    assert result['state'] == 'applied'
    assert (root / 'a.py').read_bytes() == b'value = 2\n'
    assert (root / 'b.py').read_bytes() == b'from a import value\nassert value == 2\n'
    assert (root / 'new.py').read_bytes() == b'print("created")\n'
    assert [entry['state'] for entry in result['effects']] == ['completed'] * 3
    assert all(row['change_id'] for row in store.list())


@pytest.mark.parametrize('mutation', ['content', 'identity', 'second_file'])
def test_stale_preview_rejects_entire_set_before_any_effect(tmp_path, mutation):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit(), edit('b.py', 'from a import value\n', 'updated\n')])
    if mutation == 'content':
        (root / 'a.py').write_bytes(b'concurrent user edit\n')
    elif mutation == 'identity':
        (root / 'a.py').rename(root / 'old.py')
        (root / 'a.py').write_bytes(b'value = 1\n')
    else:
        (root / 'b.py').write_bytes(b'concurrent second file\n')
    calls = []
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=local_writer(root, calls))
    assert calls == []
    assert b'value = 2' not in (root / 'a.py').read_bytes()


def test_new_file_conflict_and_wrong_approval_digest_do_not_dispatch(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit('new.py', None, 'new\n')])
    calls = []
    with pytest.raises((ValueError, PermissionError)):
        store.apply(proposal['change_id'], expected_digest='0' * 64, writer=local_writer(root, calls))
    (root / 'new.py').write_bytes(b'user created\n')
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=local_writer(root, calls))
    assert calls == []
    assert (root / 'new.py').read_bytes() == b'user created\n'


def test_applied_replay_does_not_dispatch_again_after_reload(tmp_path):
    from agentguard.workspaces.changes import ChangeStore
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    calls = []
    writer = local_writer(root, calls)
    store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=writer)
    reloaded = ChangeStore(tmp_path / 'state', project)
    assert reloaded.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=writer)['state'] == 'applied'
    assert calls == ['a.py']


def test_inverse_restores_old_bytes_and_removes_only_its_created_file(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit(), edit('new.py', None, 'new\n')])
    writer = local_writer(root, [])
    store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=writer)
    inverse = store.propose_revert(proposal['change_id'])
    assert (root / 'a.py').read_bytes() == b'value = 2\n'
    assert any(row.get('kind') == 'delete' for row in inverse['edits'])
    result = store.apply(inverse['change_id'], expected_digest=inverse['digest'], writer=writer)
    assert result['state'] == 'applied'
    assert (root / 'a.py').read_bytes() == b'value = 1\n'
    assert not (root / 'new.py').exists()


def test_inverse_refuses_to_overwrite_later_user_edit(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=local_writer(root, []))
    (root / 'a.py').write_bytes(b'later edit\n')
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.propose_revert(proposal['change_id'])
    assert (root / 'a.py').read_bytes() == b'later edit\n'


def test_second_write_failure_retains_first_effect_and_fences_restart(tmp_path):
    from agentguard.workspaces.changes import ChangeStore
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit(), edit('b.py', 'from a import value\n', 'updated\n')])
    real_write = local_writer(root, [])
    def fails_second(row):
        if row['path'] == 'b.py':
            raise OSError('lost result')
        return real_write(row)
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=fails_second)
    assert result['state'] == 'unknown'
    assert result['effects'][0]['state'] == 'completed'
    assert result['effects'][1]['state'] == 'unknown'
    assert (root / 'a.py').read_bytes() == b'value = 2\n'
    reloaded = ChangeStore(tmp_path / 'state', project)
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        reloaded.propose([edit('later.py', None, 'must not run')])


def test_process_loss_leaves_inflight_journal_and_no_automatic_replay(tmp_path):
    from agentguard.workspaces.changes import ChangeStore
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    def crash(row):
        (root / row['path']).write_bytes(row['new_content'].encode())
        raise SystemExit('simulated process termination after write')
    with pytest.raises(SystemExit):
        store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=crash)
    reloaded = ChangeStore(tmp_path / 'state', project)
    saved = reloaded.inspect(proposal['change_id'])
    assert saved['state'] in {'applying', 'unknown'}
    assert saved['effects'][0]['state'] in {'inflight', 'unknown'}
    calls = []
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        reloaded.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=local_writer(root, calls))
    assert calls == []


def test_claimed_success_with_wrong_bytes_is_unknown_and_fenced(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'],
                         writer=lambda row: {'state': 'allow', 'effect_state': 'applied'})
    assert result['state'] == 'unknown'
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.propose([edit()])


def test_stop_before_dispatch_preserves_files(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    stop = threading.Event()
    stop.set()
    calls = []
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'],
                         writer=local_writer(root, calls), stop=stop)
    assert result['state'] == 'cancelled'
    assert calls == []
    assert (root / 'a.py').read_bytes() == b'value = 1\n'


@pytest.mark.parametrize('finish', ['stop', 'refuse'])
def test_known_partial_effect_can_be_reviewed_and_reverted(tmp_path, finish):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit(), edit('b.py', 'from a import value\n', 'updated\n')])
    stop = threading.Event()
    real_write = local_writer(root, [])
    def writer(row):
        if row['path'] == 'b.py':
            return {'state': 'block', 'effect_state': 'none'}
        outcome = real_write(row)
        if finish == 'stop':
            stop.set()
        return outcome
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=writer, stop=stop)
    assert result['state'] == ('cancelled' if finish == 'stop' else 'blocked')
    assert result['effects'][0]['state'] == 'completed'
    assert (root / 'a.py').read_bytes() == b'value = 2\n'
    assert (root / 'b.py').read_bytes() == b'from a import value\n'
    inverse = store.propose_revert(proposal['change_id'])
    assert len(inverse['edits']) == 1
    store.apply(inverse['change_id'], expected_digest=inverse['digest'], writer=real_write)
    assert (root / 'a.py').read_bytes() == b'value = 1\n'


def test_another_process_cannot_dispatch_while_project_change_is_running(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    child = '''
import sys
from agentguard.workspaces.projects import ProjectRegistry
from agentguard.workspaces.changes import ChangeStore
registry = ProjectRegistry(sys.argv[1])
store = ChangeStore(sys.argv[1], registry.get(sys.argv[2]))
try:
    store.propose([dict(path='must-not-exist.py', expected_sha256=None, new_content='no')])
except RuntimeError:
    print('LOCKED')
else:
    raise SystemExit('project lock did not exclude another process')
'''
    real_write = local_writer(root, [])
    def writer(row):
        result = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-c', child,
                                 str(tmp_path / 'state'), project.id],
                                cwd=Path(__file__).resolve().parents[1], capture_output=True,
                                text=True, timeout=20)
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == 'LOCKED'
        return real_write(row)
    result = store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=writer)
    assert result['state'] == 'applied'
    assert not (root / 'must-not-exist.py').exists()


@pytest.mark.parametrize('edits', [
    [edit('x.py', None, 'x' * (64 * 1024 + 1))],
    [edit(f'x{i}.py', None, 'x') for i in range(11)],
    [edit(f'x{i}.py', None, 'x' * (64 * 1024)) for i in range(9)],
    [edit(), edit()],
    [dict(path='a.py', expected_sha256=digest('value = 1\n'), new_content=None, kind='delete')],
])
def test_oversize_duplicate_or_public_delete_proposals_are_rejected(tmp_path, edits):
    root, project, store = setup_store(tmp_path)
    with pytest.raises((ValueError, PermissionError)):
        store.propose(edits)
    assert (root / 'a.py').read_bytes() == b'value = 1\n'


def test_proposal_requires_explicit_guarded_writer(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    with pytest.raises((TypeError, ValueError)):
        store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=None)
    assert (root / 'a.py').read_bytes() == b'value = 1\n'


def test_control_records_reject_duplicate_keys_and_hardlinks(tmp_path):
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    # Find the public change ID's durable record; corrupt only our private fixture.
    records = [p for p in (tmp_path / 'state').rglob('*.json')
               if proposal['change_id'] in p.read_text(encoding='utf-8')]
    record = next(p for p in records if '"diffs"' in p.read_text(encoding='utf-8'))
    original = record.read_bytes()
    text = original.decode('utf-8')
    record.write_text('{"state":"applied",' + text[1:], encoding='utf-8')
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.inspect(proposal['change_id'])
    record.write_bytes(original)
    shadow = tmp_path / 'linked-record.json'
    os.link(record, shadow)
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.inspect(proposal['change_id'])


def test_revoked_project_cannot_apply_old_proposal(tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    root, project, store = setup_store(tmp_path)
    proposal = store.propose([edit()])
    ProjectRegistry(tmp_path / 'state').revoke(project.id)
    calls = []
    with pytest.raises((ValueError, PermissionError, RuntimeError)):
        store.apply(proposal['change_id'], expected_digest=proposal['digest'], writer=local_writer(root, calls))
    assert calls == []
