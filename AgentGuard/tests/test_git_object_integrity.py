"""Do not trust a loose object's filename as proof of approved source bytes."""
import hashlib
import sys
import zlib
import pytest
from tests.test_git_tools import repo,pytestmark
from tests.test_git_commits import prepared


def corrupt_blob(root,raw):
    oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\x00'+raw).hexdigest()
    path=root/'.git/objects'/oid[:2]/oid[2:];path.parent.mkdir(exist_ok=True)
    if path.exists():
        import stat
        path.chmod(stat.S_IREAD|stat.S_IWRITE)
    path.write_bytes(zlib.compress(b'blob 7\x00WRONG!\n'))
    return oid


def test_preseeded_corrupt_blob_is_refused_before_branch_update(repo):
    root,project,git=repo;store,p=prepared(repo);head=git('rev-parse','HEAD')
    corrupt_blob(root,b'value=2\n')
    with pytest.raises(RuntimeError):store.commit(p['id'],approval=p['digest'])
    assert git('rev-parse','HEAD')==head and store.marker.exists()


def test_later_blob_corruption_invalidates_independent_readback(repo):
    root,project,git=repo;store,p=prepared(repo);store.commit(p['id'],approval=p['digest'])
    corrupt_blob(root,b'value=2\n')
    with pytest.raises((ValueError,RuntimeError)):store.observe(p['id'])


def test_large_selected_source_uses_separate_bound_without_widening_old_cli(repo):
    from agentguard.core.execution import BoundedCLI
    from agentguard.workspaces.git_changes import GitCommitStore
    root,project,git=repo;raw=b'# stable line\n'*24000+b'value=1\n'
    (root/'app.py').write_bytes(raw);git('add','--','app.py');git('commit','-m','large baseline')
    updated=raw[:-2]+b'2\n';(root/'app.py').write_bytes(updated)
    store=GitCommitStore(project);p=store.prepare_commit(['app.py'],'small edit in large source',dict(name='Fixture',email='fixture@example.invalid'))
    assert store.commit(p['id'],approval=p['digest'])['status']=='completed'
    assert git('show','HEAD:app.py')==updated
    with pytest.raises(ValueError):BoundedCLI(sys.executable).run(['--version'],output_bytes=1024*1024)
