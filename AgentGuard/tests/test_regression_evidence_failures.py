"""Failure evidence survives cleanup and post-run gates; all processes are fake."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import regression as wrapper
from agentguard.core import process_tree, safety


@pytest.fixture
def fake_run(tmp_path, monkeypatch):
    helper = tmp_path / 'helper.py'
    group = tmp_path / 'group'
    helper.write_text('from pathlib import Path\n'
        f'def fresh_group_dir():\n p=Path({str(group)!r});p.mkdir();return p\n'
        'def digest_of(value):\n return {"files":len(value)}\n'
        'def compare_snapshots(a,b):\n return {"identical":a==b}\n', encoding='utf-8')
    monkeypatch.setattr(wrapper, 'ROOT', tmp_path)
    monkeypatch.setattr(wrapper, 'WRAPPER', helper)
    monkeypatch.setattr(sys, 'argv', ['wrapper', '--group', 'synthetic', '--timeout', '1'])
    monkeypatch.setattr(safety, 'capture_capacity', lambda root: SimpleNamespace(
        free_memory_bytes=20 * safety.GIB, free_disk_bytes=20 * safety.GIB))
    state = SimpleNamespace(cleanup_error=False, output=0, streams=None)

    class Kernel:
        def SetInformationJobObject(self, job, kind, pointer, size):
            if kind == 9:
                self.pids = pointer._obj.basic.active_process_limit
            else:
                self.saved = pointer._obj
            return True

        def QueryInformationJobObject(self, job, kind, pointer, size, unused):
            if kind == 15:
                pointer._obj.flags, pointer._obj.rate = self.saved.flags, self.saved.rate
            elif kind == 9:
                pointer._obj.basic.flags = 0x2208
                pointer._obj.job_memory = 3 * safety.GIB
                pointer._obj.basic.active_process_limit = getattr(self, 'pids', 8)
            return True

    class Tree:
        def __init__(self, command, **kwargs):
            self._kernel, self._job = Kernel(), 1
            self.process = SimpleNamespace(poll=lambda: 0, returncode=0)
            self.cleanup_confirmed = False
            state.environment = kwargs['env']
            state.streams = (kwargs['stdout'], kwargs['stderr'])
            kwargs['stdout'].write(b'x' * state.output)
            kwargs['stdout'].flush()

        def resource_limits(self):
            return {'memory_bytes': 3 * safety.GIB, 'pids': getattr(self._kernel, 'pids', 8), 'kill_on_close': True}

        def close(self):
            if state.cleanup_error:
                raise RuntimeError('synthetic cleanup failure')
            self.cleanup_confirmed = True

    monkeypatch.setattr(process_tree, 'ProcessTree', Tree)
    return group, state


def test_cleanup_failure_still_closes_logs_and_preserves_record(fake_run):
    group, state = fake_run
    state.cleanup_error = True
    assert wrapper.main() != 0
    record = json.loads((group / 'run.json').read_text(encoding='utf-8'))
    assert record['status'] == 'UNKNOWN' and record['cleanup_confirmed'] is False
    assert record['cleanup_failure_type'] == 'RuntimeError'
    assert record['exit_code'] == 0
    assert all(stream.closed for stream in state.streams)
    assert (group / 'allowlist-manifest.json').exists()


def test_unittest_temporary_files_are_scoped_to_this_owned_group(fake_run):
    group, state = fake_run
    assert wrapper.main() == 0
    expected = group / 'temp'
    assert state.environment['TEMP'] == state.environment['TMP'] == str(expected)
    assert expected.is_dir()


def test_fast_exit_cannot_bypass_final_output_gate(fake_run, monkeypatch):
    group, state = fake_run
    state.output = 33
    monkeypatch.setattr(wrapper, 'OUTPUT_BYTES', 32, raising=False)
    assert wrapper.main() != 0
    record = json.loads((group / 'run.json').read_text(encoding='utf-8'))
    assert record['status'] == 'BLOCKED' and record['output_bytes'] == 33


def test_post_snapshot_failure_preserves_exit_and_first_fingerprint(fake_run, monkeypatch):
    group, state = fake_run
    calls = []

    def snapshot():
        calls.append(1)
        if len(calls) == 2:
            raise ValueError('synthetic source refusal')
        return {'synthetic.py': 'a' * 64}

    monkeypatch.setattr(wrapper, 'snapshot', snapshot)
    assert wrapper.main() != 0
    record = json.loads((group / 'run.json').read_text(encoding='utf-8'))
    assert record['status'] == 'BLOCKED' and record['exit_code'] == 0
    assert record['pre']['files'] == 1 and record['post'] is None
    assert record['snapshot_failure_type'] == 'ValueError'
    assert record['cleanup_confirmed'] is True


def test_helper_link_is_refused_before_execution(tmp_path, monkeypatch):
    helper = tmp_path / 'helper.py'
    helper.write_text('raise AssertionError("helper executed")', encoding='utf-8')
    monkeypatch.setattr(wrapper, 'ROOT', tmp_path)
    monkeypatch.setattr(wrapper, 'WRAPPER', helper)
    monkeypatch.setattr(sys, 'argv', ['wrapper', '--group', 'synthetic'])
    original = Path.is_symlink
    monkeypatch.setattr(Path, 'is_symlink', lambda path: path == helper or original(path))
    with pytest.raises(ValueError, match='reparse'):
        wrapper.main()
