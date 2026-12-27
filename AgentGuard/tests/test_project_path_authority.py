"""Path operations traverse approval, native effects and durable provenance."""
import hashlib
import pytest
from tests.test_project_ranges import project
from tests.test_project_guarded_ranges import make_host,arguments
from tests.test_project_obligations import restricted


def action(kind,source=None,destination=None,raw=None):
    return dict(kind=kind,source=source,destination=destination,expected_sha256=None if raw is None else hashlib.sha256(raw).hexdigest())


def test_guarded_paths_are_confirmed_observed_and_revertible(project):
    raw=b'answer=1\n';(project.root/'source.py').write_bytes(raw)
    host=make_host(project);confirm=[];host.user_confirm=lambda p:confirm.append(p) or True
    try:
        result=host.call('change_project_paths',dict(actions=[action('mkdir',destination='folder'),action('rename','source.py','moved.py',raw)]))
        assert result['ok'] and not (project.root/'source.py').exists() and (project.root/'moved.py').read_bytes()==raw
        assert confirm and len(confirm[0]['diffs'])==2
        assert any(row.request.tool=='project.path_action' and row.status=='completed' for row in host.runtime._call_records.values())
        assert host.revert(result['change_id'])['ok'] and (project.root/'source.py').read_bytes()==raw
        assert not (project.root/'folder').exists()
        project.require_resolved()
    finally:host.close()


def test_rename_keeps_file_responsibility_in_new_host_and_old_name_is_not_untracked(project):
    raw=b'answer=1\n';(project.root/'source.py').write_bytes(raw)
    first=make_host(project);restricted(first,'confidential origin for moved content','confidential')
    try:
        assert first.call('patch_project_files',dict(edits=[dict(path='source.py',base_sha256=hashlib.sha256(raw).hexdigest(),start_byte=7,end_byte=8,replacement_utf8='2')]))['ok']
        raw=(project.root/'source.py').read_bytes()
        assert first.call('change_project_paths',dict(actions=[action('rename','source.py','moved.py',raw)]))['ok']
    finally:first.close()
    second=make_host(project)
    try:
        assert second.call('read_project_range',arguments(path='moved.py',start_line=1))['ok']
        assert any(s.text=='confidential origin for moved content' and 'confidential' in s.labels for s in second.ledger.records())
        assert second.call('propose_project_changes',dict(edits=[dict(path='source.py',expected_sha256=None,new_content='new content\n')]))['ok']
        assert any(s.text=='confidential origin for moved content' and 'confidential' in s.labels for s in second.ledger.records())
    finally:second.close()


def test_declined_directory_or_delete_has_no_effect(project):
    from agentguard.core.chat_stream import ChatStreamError
    raw=b'keep\n';(project.root/'keep.py').write_bytes(raw);host=make_host(project);host.user_confirm=lambda p:False
    try:
        with pytest.raises(ChatStreamError):host.call('change_project_paths',dict(actions=[action('delete','keep.py',raw=raw)]))
        assert (project.root/'keep.py').read_bytes()==raw
    finally:host.close()


def test_nonempty_directory_refusal_is_a_known_block_not_an_unknown_dispatch(project):
    folder=project.root/'folder';folder.mkdir();(folder/'child.py').write_bytes(b'user data')
    host=make_host(project)
    try:
        result=host.call('change_project_paths',dict(actions=[action('delete','folder')]))
        assert result['ok'] is False and result['state']=='block'
        assert (folder/'child.py').read_bytes()==b'user data'
        assert not host.path_changes.marker.exists() and not host.obligations.pending_path.exists()
    finally:host.close()


def test_root_resource_resolve_does_not_index_excluded_dependency_tree(project):
    from agentguard.tools.project_host import ensure_project_runtime
    folder=project.root/'node_modules';folder.mkdir()
    for number in range(4100):(folder/f'f-{number}.js').write_bytes(b'excluded dependency')
    host=make_host(project)
    try:
        runtime=ensure_project_runtime(host,'.');root=runtime.authority.objects.resolve('file','.')
        assert root.locator==str(project.root) and root.owner=='user'
        assert project.root not in runtime.authority.objects._paths
    finally:host.close()


def test_path_observation_loss_keeps_effect_and_blocks_replay(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    host=make_host(project)
    def lost(*args):raise OSError('Synthetic path observation loss')
    monkeypatch.setattr(host,'_observe_path',lost)
    try:
        with pytest.raises(ChatStreamError):host.call('change_project_paths',dict(actions=[action('mkdir',destination='created')]))
        assert (project.root/'created').is_dir()
        assert host.path_changes.marker.exists() and host.obligations.pending_path.exists()
        with pytest.raises(ChatStreamError):project.require_resolved()
    finally:host.close()


def test_root_grant_does_not_grant_source_delete_or_destination_write(project):
    from agentguard.core.project_paths import validate_secondary_grants,contract_for
    from agentguard.core.project_reads import canonical
    from agentguard.tools.project_host import ensure_project_runtime
    from agentguard.workspaces.path_changes import PathAction
    (project.root/'source.py').write_bytes(b'keep');host=make_host(project)
    try:
        runtime=ensure_project_runtime(host,'.')
        source=host.path_changes.snapshot('source.py')
        plan=host.path_changes.propose_paths([PathAction('rename','source.py','dest.py',tuple(source['identity']),source['sha256'])])
        record=host.path_changes._read(plan['change_id'])
        row=dict(action=record['actions'][0],before=record['before'][0],change_id=record['change_id'],digest=record['digest'],reverts=record['reverts'],root_identity=record['root_identity'])
        with pytest.raises(PermissionError):validate_secondary_grants(runtime,dict(project='.',path_contract=canonical(contract_for(row))))
    finally:host.close()


def test_path_publication_capacity_is_reserved_before_pending_or_effect(project,monkeypatch):
    from types import SimpleNamespace
    from agentguard.core.project_paths import contract_for
    from agentguard.core.project_reads import canonical
    from agentguard.core.authority import ToolRequest
    from agentguard.tools.project_host import ensure_project_runtime
    from agentguard.workspaces.path_changes import PathAction
    host=make_host(project)
    try:
        runtime=ensure_project_runtime(host,'.')
        plan=host.path_changes.propose_paths([PathAction('mkdir',destination='folder')]);row=host.path_changes._read(plan['change_id'])
        item=dict(action=row['actions'][0],before=row['before'][0],change_id=row['change_id'],digest=row['digest'],reverts=row['reverts'],root_identity=row['root_identity'])
        host.obligations.resolve(runtime.authority.objects.resolve('file','folder'),host.ledger)
        original=host.obligations._open
        def small_store():
            store=original();store.max_bytes=4096;return store
        monkeypatch.setattr(host.obligations,'_open',small_store)
        request=ToolRequest.make('capacity-before-path','project.path_action',dict(project='.',path_contract=canonical(contract_for(item))))
        with pytest.raises(ValueError):host.obligations.reserve_paths(SimpleNamespace(request=request,source_ids=tuple(runtime.context_sources)))
        assert not host.obligations.pending_path.exists() and not (project.root/'folder').exists()
    finally:host.close()
