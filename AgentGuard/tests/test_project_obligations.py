"""Project provenance must survive a new host, not merely one runtime."""
import hashlib
import pytest
from tests.test_project_ranges import project
from tests.test_project_guarded_ranges import make_host,arguments
from tests.test_project_patch_authority import patch


def restricted(host,text,label):
    source=host.ledger.register(text,'document','test://material/'+label,labels=(label,),purposes=('chat-files',),recipients=('user',))
    host.sources.append(source.source_id)


def test_new_host_read_and_second_patch_keep_prior_restricted_sources(project):
    raw=b'line\n'*16000+b'answer=1\n';(project.root/'large.py').write_bytes(raw)
    first=make_host(project);restricted(first,'unique origin A','confidential')
    try:assert first.call('patch_project_files',dict(edits=[patch('large.py',raw,len(raw)-2,len(raw)-1,'2')]))['ok']
    finally:first.close()
    second=make_host(project)
    try:
        assert second.call('read_project_range',arguments(start_line=16001))['ok']
        assert any(s.text=='unique origin A' and 'confidential' in s.labels for s in second.ledger.records())
        restricted(second,'unique origin B','pii');raw=(project.root/'large.py').read_bytes()
        assert second.call('patch_project_files',dict(edits=[patch('large.py',raw,len(raw)-2,len(raw)-1,'3')]))['ok']
    finally:second.close()
    third=make_host(project)
    try:
        assert third.call('read_project_range',arguments(start_line=16001))['ok']
        assert any(s.text=='unique origin A' and 'confidential' in s.labels for s in third.ledger.records())
        assert any(s.text=='unique origin B' and 'pii' in s.labels for s in third.ledger.records())
    finally:third.close()


def test_known_write_without_index_publication_stays_fenced_after_new_host(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    raw=b'value=1\n';(project.root/'value.py').write_bytes(raw);first=make_host(project)
    monkeypatch.setattr(first.obligations,'publish',lambda *a:(_ for _ in ()).throw(OSError('Lost publication')))
    try:
        with pytest.raises(ChatStreamError):first.call('patch_project_files',dict(edits=[patch('value.py',raw,6,7,'2')]))
        assert (project.root/'value.py').read_bytes()==b'value=2\n'
    finally:first.close()
    second=make_host(project)
    try:
        with pytest.raises(ChatStreamError):second.call('read_project_range',arguments(path='value.py',start_line=1))
        assert second.obligations.pending_path.exists()
    finally:second.close()


@pytest.mark.parametrize('target',['index','anchor','receipt'])
def test_project_index_cannot_be_reopened_after_evidence_tamper(project,target):
    from agentguard.core.chat_stream import ChatStreamError
    raw=b'value=1\n';(project.root/'value.py').write_bytes(raw);first=make_host(project)
    try:assert first.call('patch_project_files',dict(edits=[patch('value.py',raw,6,7,'2')]))['ok']
    finally:first.close()
    if target=='index':path=project.control/'project-obligations.json'
    elif target=='anchor':path=project.control/'project-obligations.json.trusted-head'
    else:path=next(project.control.glob('file-*/effect-receipt-*.json'))
    path.write_bytes(b'tampered')
    second=make_host(project)
    try:
        with pytest.raises(ChatStreamError):second.call('read_project_range',arguments(path='value.py',start_line=1))
    finally:second.close()


def test_legacy_completed_store_can_migrate_without_reading_unrelated_business_file(project,monkeypatch):
    from agentguard.core.provenance import SourceLedger
    first=make_host(project);restricted(first,'legacy source','confidential')
    try:assert first.call('propose_project_changes',dict(edits=[dict(path='small.py',expected_sha256=None,new_content='answer=1\n')]))['ok']
    finally:first.close()
    # Offline fixture simulates a pre-index installation, keeping original sealed evidence.
    (project.control/'project-obligations.json').unlink();(project.control/'project-obligations.json.trusted-head').unlink()
    (project.root/'unrelated.py').write_bytes(b'not requested')
    original=project.read_source;reads=[]
    def recorded(path):reads.append(path);return original(path)
    monkeypatch.setattr(project,'read_source',recorded)
    second=make_host(project)
    try:
        assert second.call('read_project_range',arguments(path='small.py',start_line=1))['ok']
        assert 'unrelated.py' not in reads
        assert any(s.text=='legacy source' and 'confidential' in s.labels for s in second.ledger.records())
    finally:second.close()


def test_generation_reservation_refuses_preflight_from_before_other_host_write(project):
    from types import SimpleNamespace
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.authority import ToolRequest
    raw=b'value=1\n';(project.root/'value.py').write_bytes(raw)
    stale=make_host(project);other=make_host(project)
    try:
        resource=ObjectRegistry(project.root,owner='user').register_path('value.py',owner='user')
        assert stale.obligations.resolve(resource,stale.ledger) is None
        assert other.call('propose_project_changes',dict(edits=[dict(path='new.py',expected_sha256=None,new_content='new=1\n')]))['ok']
        request=ToolRequest.make('stale-write','fs.write',dict(path='value.py',content='value=2\n'))
        with pytest.raises(ValueError):stale.obligations.begin(SimpleNamespace(resource=resource,request=request))
        assert (project.root/'value.py').read_bytes()==raw and not stale.obligations.pending_path.exists()
    finally:stale.close();other.close()


def test_full_responsibility_index_refuses_new_path_before_pending_or_effect(project):
    import copy
    from types import SimpleNamespace
    from agentguard.core.objects import ObjectRegistry
    from agentguard.core.authority import ToolRequest
    host=make_host(project)
    try:
        assert host.call('propose_project_changes',dict(edits=[dict(path='first.py',expected_sha256=None,new_content='first=1\n')]))['ok']
        # Trusted fixture fills only catalog slots; it grants no business effects.
        with host.obligations._transaction() as (store,state):
            entry=copy.deepcopy(state['paths']['first.py'])
            state['paths']={f'slot-{n}.py':copy.deepcopy(entry) for n in range(128)}
            store._commit_locked({'state':state});store._save_private_head_locked()
        resource=ObjectRegistry(project.root,owner='user').register_path('new.py',owner='user')
        assert host.obligations.resolve(resource,host.ledger) is None
        request=ToolRequest.make('full-index','fs.write',dict(path='new.py',content='new=1\n'))
        with pytest.raises(ValueError):host.obligations.begin(SimpleNamespace(resource=resource,request=request))
        assert not host.obligations.pending_path.exists() and not (project.root/'new.py').exists()
    finally:host.close()


def test_proof_operation_cannot_escape_project_private_controls(project):
    import copy
    host=make_host(project)
    try:
        assert host.call('propose_project_changes',dict(edits=[dict(path='first.py',expected_sha256=None,new_content='first=1\n')]))['ok']
        with host.obligations._transaction() as (_,state):value=copy.deepcopy(state)
        value['paths']['first.py']['proof']['operation']='../foreign-control'
        with pytest.raises(ValueError):host.obligations._validate_state(value)
    finally:host.close()


@pytest.mark.parametrize('mutation',['content','same-content-new-inode'])
def test_new_host_cannot_treat_modified_tracked_path_as_public(project,mutation):
    from agentguard.core.chat_stream import ChatStreamError
    first=make_host(project);restricted(first,'private origin','confidential')
    try:assert first.call('propose_project_changes',dict(edits=[dict(path='small.py',expected_sha256=None,new_content='answer=1\n')]))['ok']
    finally:first.close()
    path=project.root/'small.py'
    if mutation=='content':path.write_bytes(b'answer=99\n')
    else:path.rename(project.root/'other.py');path.write_bytes(b'answer=1\n')
    second=make_host(project)
    try:
        with pytest.raises(ChatStreamError):second.call('read_project_range',arguments(path='small.py',start_line=1))
    finally:second.close()
