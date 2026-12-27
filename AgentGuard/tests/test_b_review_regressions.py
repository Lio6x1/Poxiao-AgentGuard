"""Concrete whole-B review cases; temporary repositories only."""
import hashlib
import pytest
from tests.test_project_ranges import project,context
from tests.test_git_tools import repo
from tests.test_git_commits import AUTHOR


def test_unselected_stage_arriving_between_check_and_snapshot_is_not_committed(repo,monkeypatch):
    from agentguard.workspaces.git_changes import GitCommitStore
    root,workspace,git=repo;(root/'app.py').write_bytes(b'value=2\n');(root/'b.txt').write_bytes(b'other human work\n')
    store=GitCommitStore(workspace);original=store.tools._run;injected=False;before=git('rev-parse','HEAD')
    def race(argv,**kwargs):
        nonlocal injected
        result=original(argv,**kwargs)
        if not injected and argv[:2]==['diff','--cached']:
            injected=True;git('add','--','b.txt')
        return result
    monkeypatch.setattr(store.tools,'_run',race)
    try:proposal=store.prepare_commit(['app.py'],'selected source',AUTHOR)
    except (ValueError,PermissionError):
        assert git('rev-parse','HEAD')==before and git('diff','--cached','--name-only').strip()==b'b.txt';return
    receipt=store.commit(proposal['id'],approval=proposal['digest'])
    assert receipt['status']=='completed'
    assert git('diff-tree','--no-commit-id','--name-only','-r','HEAD').splitlines()==[b'app.py']


def test_commit_preview_exposes_raw_crlf_change_hidden_by_worktree_normalization(repo):
    from agentguard.workspaces.git_changes import GitCommitStore
    root,workspace,git=repo;git('config','core.autocrlf','true');(root/'app.py').write_bytes(b'value=1\r\n')
    store=GitCommitStore(workspace);proposal=store.prepare_commit(['app.py'],'raw newline change',AUTHOR)
    assert '-value=1\n' in proposal['diff'] and '+value=1\r\n' in proposal['diff']
    receipt=store.commit(proposal['id'],approval=proposal['digest']);assert receipt['status']=='completed'
    assert git('show','HEAD:app.py')==b'value=1\r\n'


def test_over_page_budget_source_is_skipped_and_later_match_is_reachable(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    with (project.root/'a.py').open('wb') as stream:stream.truncate(16*1024*1024+1)
    (project.root/'b.py').write_bytes(b'needle\n')
    result=ProjectSearch(project,context=context(),state_root=tmp_path/'index').search(context(),'needle')
    assert result.skipped_files==1 and [r['path'] for r in result.hits]==['b.py'] and result.next_cursor is None


def test_twenty_kib_patch_uses_bound_body_and_does_not_leave_false_unknown(project):
    from tests.test_project_guarded_ranges import make_host
    raw=b'a\n';path=project.root/'app.py';path.write_bytes(raw);host=make_host(project)
    try:
        result=host.call('patch_project_files',dict(edits=[dict(path='app.py',base_sha256=hashlib.sha256(raw).hexdigest(),
            start_byte=0,end_byte=1,replacement_utf8='b'*20480)]))
        assert result['ok'] and path.read_bytes()==b'b'*20480+b'\n'
        project.require_resolved()
        request=next(r.request for r in host.runtime._call_records.values() if r.request.tool=='project.patch')
        assert len(request.arguments()['patch_contract'].encode())<=16384
        assert any('b'*20480 in source.text for source in host.ledger.records())
        import json
        assert 'b'*20480 in json.dumps(host.reviewer.expanded,ensure_ascii=False)
    finally:host.close()
