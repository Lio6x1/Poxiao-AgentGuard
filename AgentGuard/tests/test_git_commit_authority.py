"""A local commit needs the original binding, root authority and exact consent."""
import pytest
from tests.test_git_tools import repo,pytestmark
from tests.test_project_guarded_ranges import make_host
from tests.test_project_obligations import restricted

AUTHOR=dict(name='Fixture Author',email='fixture@example.invalid')


def test_commit_requires_exact_human_consent_and_original_binding(repo):
    root,project,git=repo;(root/'app.py').write_bytes(b'value=2\n');host=make_host(project);previews=[]
    host.user_confirm=lambda p:previews.append(p) or True
    try:
        proposal=host.prepare_git_commit(['app.py'],'fix selected source',AUTHOR)
        result=host.run_git_commit(proposal['id'],proposal['digest'])
        assert result['ok'] and result['git_commit']['commit_oid']==proposal['commit_oid']
        assert previews and previews[0]['tool']=='commit_project_changes' and previews[0]['diff']==proposal['diff']
        assert any(r.request.tool=='project.git_commit' and r.status=='completed' for r in host.runtime._call_records.values())
        from agentguard.core.guarded_operations import GuardedOperationError
        with pytest.raises(GuardedOperationError):host.runtime.call('project.git_commit',{})
        project.require_resolved()
    finally:host.close()


def test_decline_changes_no_branch_or_real_index(repo):
    root,project,git=repo;(root/'app.py').write_bytes(b'value=2\n');head=git('rev-parse','HEAD');index=(root/'.git/index').read_bytes()
    host=make_host(project);host.user_confirm=lambda p:False
    try:
        proposal=host.prepare_git_commit(['app.py'],'declined commit',AUTHOR)
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.run_git_commit(proposal['id'],proposal['digest'])
        assert git('rev-parse','HEAD')==head and (root/'.git/index').read_bytes()==index
        assert not host._git_changes().marker.exists()
    finally:host.close()


def test_lost_independent_commit_observation_keeps_core_unknown(repo,monkeypatch):
    root,project,git=repo;(root/'app.py').write_bytes(b'value=2\n');host=make_host(project)
    monkeypatch.setattr(host,'_observe_git_commit',lambda *a:(_ for _ in ()).throw(OSError('lost readback')))
    try:
        proposal=host.prepare_git_commit(['app.py'],'keep real partial fact',AUTHOR)
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.run_git_commit(proposal['id'],proposal['digest'])
        assert git('rev-parse','HEAD').strip().decode()==proposal['commit_oid']
        with pytest.raises(ChatStreamError):project.require_resolved()
    finally:host.close()


def test_git_metadata_restores_original_commit_sources_after_new_host(repo):
    root,project,git=repo;(root/'app.py').write_bytes(b'value=2\n');first=make_host(project)
    restricted(first,'commit source that is not a file-write dependency','confidential')
    try:
        proposal=first.prepare_git_commit(['app.py'],'restricted derived metadata',AUTHOR)
        assert first.run_git_commit(proposal['id'],proposal['digest'])['ok']
    finally:first.close()
    # A later human commit must not erase the ancestry of an observed commit.
    git('commit','--allow-empty','-m','manual follow-up')
    second=make_host(project)
    try:
        result=second.git_query('log',limit=1)
        assert result['ok']
        assert any(s.text=='commit source that is not a file-write dependency' and 'confidential' in s.labels for s in second.ledger.records())
        assert any('confidential' in second.ledger.get(sid).labels for sid in second.sources)
    finally:second.close()
