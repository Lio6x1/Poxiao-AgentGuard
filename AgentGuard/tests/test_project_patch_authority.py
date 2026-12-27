"""New bounded byte patches use exact host bindings and durable evidence."""
import hashlib
import pytest
from tests.test_project_guarded_ranges import make_host,arguments
from tests.test_project_ranges import project


def patch(path,raw,start,end,new):
    return dict(path=path,base_sha256=hashlib.sha256(raw).hexdigest(),start_byte=start,end_byte=end,replacement_utf8=new)


def test_model_large_patch_confirmation_observation_and_responsibility_survive_read(project):
    raw=b'line\n'*20000+b'answer = 1\r\n';(project.root/'large.py').write_bytes(raw)
    host=make_host(project);confirmed=[];host.user_confirm=lambda p:confirmed.append(p) or True
    try:
        pos=raw.index(b'answer = 1')+9
        result=host.call('patch_project_files',dict(edits=[patch('large.py',raw,pos,pos+1,'2')]))
        assert result['ok'] and (project.root/'large.py').read_bytes()==raw[:pos]+b'2'+raw[pos+1:]
        assert confirmed and confirmed[0]['diffs']
        assert any(row.request.tool=='project.patch' and row.status=='completed' for row in host.runtime._call_records.values())
        assert host.call('read_project_range',arguments(start_line=20001))['ok']
        assert host.runtime.file_responsibilities.tracks_path(str(project.root/'large.py'))
        project.require_resolved()
        with pytest.raises((ValueError,PermissionError)):project.path('large.py',write=True)
    finally:host.close()


def test_rejected_patch_never_dispatches(project):
    raw=b'line\n'*16000;(project.root/'large.py').write_bytes(raw)
    host=make_host(project);host.user_confirm=lambda p:False
    try:
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.call('patch_project_files',dict(edits=[patch('large.py',raw,0,4,'next')]))
        assert (project.root/'large.py').read_bytes()==raw
        assert not host.runtime.executors.for_tool('project.patch') or not any(row.request.tool=='project.patch' and row.status=='completed' for row in host.runtime._call_records.values())
    finally:host.close()


def test_patch_observer_failure_keeps_actual_effect_and_replay_fence(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    raw=b'line\n'*16000;(project.root/'large.py').write_bytes(raw);host=make_host(project)
    def lost_observation(*args):raise OSError('Synthetic independent observation failure')
    monkeypatch.setattr(host,'_observe_patch',lost_observation)
    try:
        with pytest.raises(ChatStreamError):host.call('patch_project_files',dict(edits=[patch('large.py',raw,0,4,'next')]))
        assert (project.root/'large.py').read_bytes()==b'next'+raw[4:]
        with pytest.raises(ChatStreamError):project.require_resolved()
        with pytest.raises(ChatStreamError):host.call('patch_project_files',dict(edits=[patch('large.py',raw,0,4,'next')]))
        assert host.patch_changes.marker.exists()
    finally:host.close()


def test_project_patch_refuses_missing_original_binding(project):
    from agentguard.core.guarded_operations import GuardedOperationError
    (project.root/'large.py').write_bytes(b'line\n'*16000);host=make_host(project)
    try:
        host.call('read_project_range',arguments(start_line=1))
        with pytest.raises(GuardedOperationError):host.runtime.call('project.patch',{})
    finally:host.close()


def test_large_file_obligation_is_an_exact_byte_receipt_not_unseen_model_input(project):
    from agentguard.core.provenance import SourceLedger
    from agentguard.core.memory import FileResponsibilities
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.project_patches import observe_source
    raw=b'line\n'*20000;(project.root/'large.py').write_bytes(raw)
    ledger=SourceLedger();parent=ledger.register('source of the requested patch','user','test://request',labels=('confidential',))
    resource=ObjectRegistry(project.root,owner='user').register_path('large.py',owner='user')
    project.prepare();store=FileResponsibilities(project.control,ledger);actual=observe_source(project.root,resource)
    source=store.record_source(resource,actual,(parent.source_id,))
    assert len(source.text.encode())<2048 and source.text!=raw.decode()
    assert 'confidential' in source.labels
    restored=store.lookup_source(resource,actual)
    assert restored.sha256==source.sha256 and restored.labels==source.labels
    with pytest.raises(ValueError):store.record(resource,actual,(parent.source_id,))
    changed=dict(actual,body='different',sha256=hashlib.sha256(b'different').hexdigest(),size=9)
    with pytest.raises(ValueError):store.lookup_source(resource,changed)


def test_small_source_patch_still_works_with_original_legacy_read_tool(project):
    raw=b'answer=1\n';(project.root/'small.py').write_bytes(raw);host=make_host(project)
    try:
        assert host.call('patch_project_files',dict(edits=[patch('small.py',raw,7,8,'2')]))['ok']
        result=host.call('read_project_file',dict(path='small.py',start_line=1,max_lines=5))
        assert result['ok'] and result['content']=='answer=2\n'
    finally:host.close()


def test_one_mib_original_patch_uses_registered_host_capacity_without_widening_old_writer(project):
    raw=b'#\n'*(512*1024-5)+b'answer=1\n';assert len(raw)<=1024*1024
    (project.root/'large.py').write_bytes(raw);host=make_host(project)
    try:
        assert host.call('patch_project_files',dict(edits=[patch('large.py',raw,len(raw)-2,len(raw)-1,'2')]))['ok']
        assert (project.root/'large.py').read_bytes()==raw[:-2]+b'2\n'
        assert host.call('read_project_range',arguments(start_line=1))['ok']
        with pytest.raises(ValueError):project.path('large.py',write=True)
    finally:host.close()


def test_tracked_small_file_cannot_silently_lose_responsibility_when_it_grows(project):
    host=make_host(project)
    try:
        assert host.call('propose_project_changes',dict(edits=[dict(path='tracked.py',expected_sha256=None,new_content='value=1\n')]))['ok']
        (project.root/'tracked.py').write_bytes(b'manual\n'*16000)
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.call('read_project_range',arguments(path='tracked.py',start_line=1))
    finally:host.close()
