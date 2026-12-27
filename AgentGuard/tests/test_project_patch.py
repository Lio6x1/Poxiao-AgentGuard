"""Byte patches retain original encodings and old write limits."""
import hashlib
import pytest
from tests.test_project_changes import setup_store,local_writer


def sha(raw):return hashlib.sha256(raw).hexdigest()


def test_patch_requires_exact_base_and_utf8_boundary():
    from agentguard.workspaces.patches import TextEdit,apply_edits
    raw='α\r\nvalue=1\r\n'.encode()
    edit=TextEdit('a.py',sha(raw),10,11,'2')
    assert apply_edits(raw,[edit])=='α\r\nvalue=2\r\n'.encode()
    for change in (TextEdit('a.py','0'*64,0,2,'x'),TextEdit('a.py',sha(raw),1,2,'x')):
        with pytest.raises((ValueError,PermissionError)):apply_edits(raw,[change])


def test_overlapping_edits_refused_and_modification_bytes_bounded():
    from agentguard.workspaces.patches import TextEdit,apply_edits
    raw=b'hello world'
    with pytest.raises(ValueError):apply_edits(raw,[TextEdit('a.py',sha(raw),0,3,'x'),TextEdit('a.py',sha(raw),2,4,'y')])
    with pytest.raises(ValueError):apply_edits(raw,[TextEdit('a.py',sha(raw),0,1,'x'*(512*1024))])


@pytest.mark.parametrize('second',['','X'])
def test_adjacent_deletions_or_replacement_can_be_reverted(second):
    from agentguard.workspaces.patches import TextEdit,apply_edits,inverse_edits
    raw=b'abcd';edits=[TextEdit('a.py',sha(raw),0,1,''),TextEdit('a.py',sha(raw),1,2,second)]
    after=apply_edits(raw,edits)
    assert apply_edits(after,inverse_edits(raw,edits))==raw


def test_three_file_patch_matches_preview_and_keeps_legacy_cap(tmp_path):
    from agentguard.workspaces.patches import PatchChangeStore,TextEdit
    root,project,old=setup_store(tmp_path)
    large=b'# padding\r\n'*9000+b'answer = 1\r\n';(root/'large.py').write_bytes(large)
    store=PatchChangeStore(project.registry.state_root,project)
    original={'a.py':(root/'a.py').read_bytes(),'b.py':(root/'b.py').read_bytes(),'large.py':large}
    edits=[TextEdit(path,sha(raw),raw.index(b'1') if b'1' in raw else 0,raw.index(b'1')+1 if b'1' in raw else 0,'2' if b'1' in raw else '# note\n') for path,raw in original.items()]
    proposal=store.propose_patch(edits);assert proposal['state']=='proposed'
    assert all((root/path).read_bytes()==raw for path,raw in original.items())
    result=store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=local_writer(root,[]))
    assert result['state']=='applied' and len(result['effects'])==3
    assert (root/'large.py').read_bytes()==large.replace(b'answer = 1',b'answer = 2')
    with pytest.raises(ValueError):project.path('large.py',write=True)
    inverse=store.propose_revert(proposal['change_id'])
    assert store.apply(inverse['change_id'],expected_digest=inverse['digest'],writer=local_writer(root,[]))['state']=='applied'
    assert all((root/path).read_bytes()==raw for path,raw in original.items())


def test_patch_human_edit_invalidates_approval_before_any_write(tmp_path):
    from agentguard.workspaces.patches import PatchChangeStore,TextEdit
    root,project,_=setup_store(tmp_path);raw=(root/'a.py').read_bytes()
    store=PatchChangeStore(project.registry.state_root,project)
    proposal=store.propose_patch([TextEdit('a.py',sha(raw),8,9,'2')])
    (root/'a.py').write_bytes(b'human edit\n');calls=[]
    with pytest.raises((ValueError,PermissionError)):store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=local_writer(root,calls))
    assert not calls and (root/'a.py').read_bytes()==b'human edit\n'


def test_patch_partial_apply_receipts_and_undo_preserve_later_edit(tmp_path):
    from agentguard.workspaces.patches import PatchChangeStore,TextEdit
    root,project,_=setup_store(tmp_path);store=PatchChangeStore(project.registry.state_root,project)
    edits=[TextEdit(p,sha((root/p).read_bytes()),0,0,'# change\n') for p in ('a.py','b.py')]
    proposal=store.propose_patch(edits)
    def writer(row):
        if row['path']=='b.py':raise RuntimeError('unknown effect')
        return local_writer(root,[])(row)
    result=store.apply(proposal['change_id'],expected_digest=proposal['digest'],writer=writer)
    assert result['state']=='unknown' and [e['state'] for e in result['effects']]==['completed','unknown']
    assert store.marker.exists()
