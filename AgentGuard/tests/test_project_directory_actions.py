"""Path proposals bind real objects, independent effects and safe inverse plans."""
import hashlib
from pathlib import Path
import pytest
from tests.test_project_changes import setup_store


def sha(raw):return hashlib.sha256(raw).hexdigest()


def writer(root):
    # Only this offline fixture bypasses the production guarded executor.
    def execute(row):
        a=row['action'];source=root/a['source'] if a['source'] else None;dest=root/a['destination'] if a['destination'] else None
        if a['kind']=='mkdir':dest.mkdir()
        elif a['kind']=='rename':source.rename(dest)
        elif a['kind']=='restore-file':dest.write_bytes(a['restore_text'].encode())
        elif source.is_dir():source.rmdir()
        else:source.unlink()
        return {'state':'allow'}
    return execute


def test_mkdir_file_rename_delete_and_exact_revert(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    info=(root/'a.py').stat();identity=(info.st_dev,info.st_ino);raw=(root/'a.py').read_bytes()
    actions=[PathAction('mkdir',destination='new-folder'),PathAction('rename','a.py','renamed.py',identity,sha(raw))]
    proposal=store.propose_paths(actions);assert not (root/'new-folder').exists()
    result=store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer(root))
    assert result['state']=='applied' and not (root/'a.py').exists() and (root/'renamed.py').read_bytes()==raw
    inverse=store.propose_revert(proposal['change_id'])
    assert store.apply(inverse['change_id'],expected_digest=inverse['digest'],writer=writer(root))['state']=='applied'
    assert not (root/'new-folder').exists() and (root/'a.py').read_bytes()==raw
    info=(root/'a.py').stat();deleted=store.propose_paths([PathAction('delete','a.py',expected_identity=(info.st_dev,info.st_ino),expected_sha256=sha(raw))])
    assert store.apply(deleted['change_id'],expected_digest=deleted['digest'],writer=writer(root))['state']=='applied'
    restored=store.propose_revert(deleted['change_id'])
    assert store.apply(restored['change_id'],expected_digest=restored['digest'],writer=writer(root))['state']=='applied'
    assert (root/'a.py').read_bytes()==raw


def test_delete_tree_is_not_implicit_and_rename_never_overwrites(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    folder=root/'folder';folder.mkdir();(folder/'child.py').write_bytes(b'child')
    info=folder.stat()
    with pytest.raises((PermissionError,ValueError)):store.propose_paths([PathAction('delete','folder',expected_identity=(info.st_dev,info.st_ino))])
    source=root/'a.py';info=source.stat()
    with pytest.raises((PermissionError,ValueError)):store.propose_paths([PathAction('rename','a.py','b.py',(info.st_dev,info.st_ino),sha(source.read_bytes()))])
    assert (folder/'child.py').read_bytes()==b'child'


def test_human_change_or_parent_replacement_blocks_all_actions(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    source=root/'a.py';info=source.stat();raw=source.read_bytes()
    proposal=store.propose_paths([PathAction('rename','a.py','new.py',(info.st_dev,info.st_ino),sha(raw))])
    source.write_bytes(b'human edit');calls=[]
    with pytest.raises((PermissionError,ValueError)):store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=lambda row:calls.append(row))
    assert not calls and source.read_bytes()==b'human edit'


def test_partial_path_effects_remain_unknown_without_replay(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    proposal=store.propose_paths([PathAction('mkdir',destination='first'),PathAction('mkdir',destination='second')])
    def partly(row):
        if row['action']['destination']=='second':raise OSError('unknown effect')
        return writer(root)(row)
    result=store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=partly)
    assert result['state']=='unknown' and [e['state'] for e in result['effects']]==['completed','unknown']
    assert store.marker.exists() and (root/'first').is_dir()
    with pytest.raises(RuntimeError):store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer(root))


def test_path_undo_cannot_delete_nonempty_new_directory(tmp_path):
    from agentguard.workspaces.path_changes import PathAction,PathChangeStore
    root,project,_=setup_store(tmp_path);store=PathChangeStore(project.registry.state_root,project)
    proposal=store.propose_paths([PathAction('mkdir',destination='folder')])
    store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer(root))
    (root/'folder'/'user.py').write_bytes(b'new human file')
    with pytest.raises((PermissionError,ValueError)):store.propose_revert(proposal['change_id'])
    assert (root/'folder'/'user.py').read_bytes()==b'new human file'
