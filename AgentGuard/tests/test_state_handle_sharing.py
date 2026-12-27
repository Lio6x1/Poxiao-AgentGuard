"""Only host-state opens may wait for transient sharing; body is never replayed."""
from contextlib import contextmanager
import os
import pytest
from agentguard.workspaces.projects import pinned_directory,pinned_file
from agentguard.core import backend


def conflict():
    error=PermissionError('Synthetic Windows sharing conflict');error.winerror=32;return error


@pytest.mark.parametrize('state',[False,True])
def test_directory_sharing_wait_is_explicit_and_preserves_the_original_handle_rules(tmp_path,monkeypatch,state):
    original=backend._opened;calls=[];entered=[]
    @contextmanager
    def once(path,**kwargs):
        calls.append(kwargs.copy())
        if len(calls)==1:raise conflict()
        with original(path,**kwargs) as descriptor:yield descriptor
    monkeypatch.setattr(backend,'_opened',once)
    if not state:
        with pytest.raises(PermissionError):
            with pinned_directory(tmp_path):entered.append(True)
        assert len(calls)==1 and not entered
    else:
        with pinned_directory(tmp_path,private_state=True):entered.append(True)
        assert entered==[True] and all(not c.get('write') for c in calls)


def test_file_handle_conflicts_are_still_refused_without_replaying_its_body(tmp_path,monkeypatch):
    path=tmp_path/'record.json';path.write_bytes(b'Original');original=backend._opened;attempts=[];bodies=[]
    @contextmanager
    def once(target,**kwargs):
        if target==path:
            attempts.append(1)
            if len(attempts)==1:raise conflict()
        with original(target,**kwargs) as descriptor:yield descriptor
    monkeypatch.setattr(backend,'_opened',once)
    with pytest.raises(PermissionError):
        with pinned_file(path,private_state=True) as descriptor:bodies.append(os.read(descriptor,100))
    assert attempts==[1] and bodies==[]


def test_changed_private_target_between_open_attempts_is_rejected(tmp_path,monkeypatch):
    path=tmp_path/'record.json';path.write_bytes(b'Original');original=backend._opened;attempts=[]
    @contextmanager
    def changed(target,**kwargs):
        if not attempts:
            attempts.append(1);path.write_bytes(b'Changed in place before ancestor retry');raise conflict()
        with original(target,**kwargs) as descriptor:yield descriptor
    monkeypatch.setattr(backend,'_opened',changed)
    with pytest.raises((PermissionError,ValueError)):
        with pinned_file(path,private_state=True):pytest.fail('No changed object body')
    assert attempts==[1]


def test_failure_inside_a_private_context_is_never_retried(tmp_path):
    calls=[]
    with pytest.raises(PermissionError):
        with pinned_directory(tmp_path,private_state=True):calls.append(1);raise conflict()
    assert calls==[1]
