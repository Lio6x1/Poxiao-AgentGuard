"""Real local path operations remain within the accepted object snapshots."""
import hashlib
import pytest
from tests.test_project_changes import setup_store


def test_native_path_executor_mkdir_rename_delete_and_inverse(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    from agentguard.workspaces.path_execution import execute_path
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    source=root/'a.py';info=source.stat();raw=source.read_bytes()
    actions=[PathAction('mkdir',destination='new-folder'),PathAction('rename','a.py','renamed.py',(info.st_dev,info.st_ino),hashlib.sha256(raw).hexdigest())]
    proposal=store.propose_paths(actions)
    writer=lambda row:execute_path(project,row)
    result=store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer)
    assert result['state']=='applied' and (root/'renamed.py').read_bytes()==raw
    inverse=store.propose_revert(proposal['change_id'])
    assert store.apply(inverse['change_id'],expected_digest=inverse['digest'],writer=writer)['state']=='applied'
    assert source.read_bytes()==raw and not (root/'new-folder').exists()
    info=source.stat();proposal=store.propose_paths([PathAction('delete','a.py',expected_identity=(info.st_dev,info.st_ino),expected_sha256=hashlib.sha256(raw).hexdigest())])
    assert store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer)['state']=='applied'
    inverse=store.propose_revert(proposal['change_id'])
    assert store.apply(inverse['change_id'],expected_digest=inverse['digest'],writer=writer)['state']=='applied'
    assert source.read_bytes()==raw


def test_native_executor_never_overwrites_a_destination_created_after_preview(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    from agentguard.workspaces.path_execution import execute_path
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    source=root/'a.py';info=source.stat();raw=source.read_bytes();action=PathAction('rename','a.py','other.py',(info.st_dev,info.st_ino),hashlib.sha256(raw).hexdigest())
    before=store._snapshots(action);(root/'other.py').write_bytes(b'human file')
    with pytest.raises((PermissionError,ValueError,OSError)):execute_path(project,dict(action=action.__dict__,before=before))
    assert source.read_bytes()==raw and (root/'other.py').read_bytes()==b'human file'


def test_native_empty_directory_rename_and_undo(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    from agentguard.workspaces.path_execution import execute_path
    root,project,_=setup_store(tmp_path);(root/'empty').mkdir();store=PathChangeStore(project.registry.state_root,project)
    info=(root/'empty').stat();proposal=store.propose_paths([PathAction('rename','empty','moved',(info.st_dev,info.st_ino))])
    writer=lambda row:execute_path(project,row)
    assert store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer)['state']=='applied'
    inverse=store.propose_revert(proposal['change_id'])
    assert store.apply(inverse['change_id'],expected_digest=inverse['digest'],writer=writer)['state']=='applied'
    assert (root/'empty').is_dir() and not (root/'moved').exists()


def test_destination_race_at_native_rename_does_not_overwrite(tmp_path,monkeypatch):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    from agentguard.workspaces import path_execution
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    source=root/'a.py';raw=source.read_bytes();info=source.stat()
    action=PathAction('rename','a.py','other.py',(info.st_dev,info.st_ino),hashlib.sha256(raw).hexdigest())
    row=dict(action=action.__dict__,before=store._snapshots(action));native=path_execution._rename
    def race(*args):
        (root/'other.py').write_bytes(b'human wins')
        return native(*args)
    monkeypatch.setattr(path_execution,'_rename',race)
    with pytest.raises(OSError):path_execution.execute_path(project,row)
    assert source.read_bytes()==raw and (root/'other.py').read_bytes()==b'human wins'
