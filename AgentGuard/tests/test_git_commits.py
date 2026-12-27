"""Exact commits in disposable repositories; no automatic branch rollback."""
import hashlib
from pathlib import Path
import pytest
from tests.test_git_tools import repo,pytestmark

AUTHOR=dict(name='Fixture Author',email='fixture@example.invalid')


def prepared(repo,paths=None):
    from agentguard.workspaces.git_changes import GitCommitStore
    root,project,git=repo;(root/'app.py').write_bytes(b'value=2\n')
    store=GitCommitStore(project)
    return store,store.prepare_commit(paths or ['app.py'],'fix the selected source',AUTHOR)


def test_preparation_changes_no_original_objects_index_or_head(repo):
    root,project,git=repo
    inventory=lambda:{p.relative_to(root/'.git').as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (root/'.git').rglob('*') if p.is_file()}
    before=inventory();store,proposal=prepared(repo)
    assert inventory()==before and proposal['head_oid']==git('rev-parse','HEAD').strip().decode()
    assert 'value=2' in proposal['diff'] and proposal['files'][0]['path']=='app.py'


def test_commit_has_real_parent_selected_tree_and_leaves_other_changes(repo):
    root,project,git=repo;old=git('rev-parse','HEAD').strip().decode()
    (root/'other.txt').write_bytes(b'leave this untracked\n')
    store,proposal=prepared(repo)
    with pytest.raises(PermissionError):store.commit(proposal['id'],approval='wrong')
    result=store.commit(proposal['id'],approval=proposal['digest'])
    assert result['status']=='completed' and result['commit_oid']==proposal['commit_oid']
    assert git('rev-parse','HEAD^').strip().decode()==old
    assert git('show','HEAD:app.py')==b'value=2\n'
    assert git('diff','--cached','--name-only')==b''
    assert 'other.txt' in git('status','--porcelain').decode()
    assert not store.marker.exists() and not (root/'.git/index.lock').exists()
    project.require_resolved()
    with pytest.raises(ValueError):store.commit(proposal['id'],approval=proposal['digest'])


@pytest.mark.parametrize('change',['source','index','head'])
def test_post_preview_change_refuses_before_ref_update(repo,change):
    root,project,git=repo;store,proposal=prepared(repo)
    if change=='source':(root/'app.py').write_bytes(b'manual=99\n')
    elif change=='index':git('add','--','app.py')
    else:git('commit','--allow-empty','-m','another actor')
    current=git('rev-parse','HEAD')
    with pytest.raises((ValueError,PermissionError)):store.commit(proposal['id'],approval=proposal['digest'])
    assert git('rev-parse','HEAD')==current and not store.marker.exists()


def test_existing_staged_changes_are_never_reset_or_included(repo):
    from agentguard.workspaces.git_changes import GitCommitStore
    root,project,git=repo;(root/'staged.txt').write_bytes(b'staged by human\n');git('add','--','staged.txt')
    original=(root/'.git/index').read_bytes()
    with pytest.raises(ValueError):GitCommitStore(project).prepare_commit(['app.py'],'do not include staged',AUTHOR)
    assert (root/'.git/index').read_bytes()==original


def test_ref_updated_but_index_failure_keeps_real_fact_and_unknown_fence(repo,monkeypatch):
    root,project,git=repo;store,proposal=prepared(repo);original_index=(root/'.git/index').read_bytes()
    monkeypatch.setattr(store,'_replace_index',lambda *a:(_ for _ in ()).throw(OSError('lost index update')))
    with pytest.raises(RuntimeError):store.commit(proposal['id'],approval=proposal['digest'])
    assert git('rev-parse','HEAD').strip().decode()==proposal['commit_oid']
    assert (root/'.git/index').read_bytes()==original_index and store.marker.exists()
    row=store.store.read(proposal['id']+'.json')
    assert row['state']=='unknown' and row['phase']=='ref_updated'
    from agentguard.core.chat_stream import ChatStreamError
    with pytest.raises(ChatStreamError):project.require_resolved()


def test_created_and_deleted_paths_are_exactly_selected(repo):
    root,project,git=repo;(root/'app.py').unlink();(root/'new.py').write_bytes('print("新文件")\n'.encode())
    from agentguard.workspaces.git_changes import GitCommitStore
    store=GitCommitStore(project);proposal=store.prepare_commit(['app.py','new.py'],'replace selected file',AUTHOR)
    assert store.commit(proposal['id'],approval=proposal['digest'])['status']=='completed'
    assert git('ls-tree','--name-only','HEAD').splitlines()==[b'new.py']


def test_completed_commit_has_independent_current_readback(repo):
    root,project,git=repo;store,proposal=prepared(repo)
    receipt=store.commit(proposal['id'],approval=proposal['digest'])
    assert store.observe(proposal['id'])==receipt
    git('commit','--allow-empty','-m','later manual commit')
    with pytest.raises(ValueError):store.observe(proposal['id'])
