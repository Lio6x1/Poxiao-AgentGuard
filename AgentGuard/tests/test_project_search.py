"""Opaque project search cursors bind the query, real identity and host scope."""
import threading
import pytest
from tests.test_project_ranges import project,context


def test_find_symbol_in_1mib_file(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    raw=b'ordinary line\n'*70000+b'needle_at_end()\r\n';(project.root/'large.py').write_bytes(raw)
    result=ProjectSearch(project,context=context(),state_root=tmp_path/'index').search(context(),'needle_at_end')
    assert [(h['path'],h['line']) for h in result.hits]==[('large.py',70001)]
    assert result.scanned_files==1 and result.next_cursor is None


def test_partial_file_cursor_pins_bytes_even_if_inode_size_and_mtime_unchanged(project,tmp_path):
    import os
    from agentguard.tools.project_search import ProjectSearch
    path=project.root/'matches.py';path.write_bytes(b'needle A\n'*60)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    first=search.search(context(),'needle');info=path.stat()
    assert len(first.hits)==50 and first.next_cursor
    path.write_bytes(b'needle B\n'*60);os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns))
    with pytest.raises((PermissionError,ValueError)):search.search(context(),'needle',cursor=first.next_cursor)


def test_cursor_rejects_other_query_or_project_or_session(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    (project.root/'matches.py').write_text('needle\n'*60,encoding='utf-8')
    engine=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    first=engine.search(context(),'needle');assert len(first.hits)==50 and first.next_cursor
    second=ProjectSearch(project,context=context(),state_root=tmp_path/'index').search(context(),'needle',cursor=first.next_cursor)
    assert [h['line'] for h in second.hits]==list(range(51,61)) and second.next_cursor is None
    for ctx,query in ((context(),'different'),(context('another'),'needle')):
        with pytest.raises((PermissionError,ValueError)):engine.search(ctx,query,cursor=first.next_cursor)
    from agentguard.workspaces.projects import ProjectRegistry
    other=tmp_path/'another';other.mkdir();(other/'matches.py').write_text('needle\n'*60)
    registry=ProjectRegistry(tmp_path/'other-state');workspace=registry.get(registry.register(str(other))['id'])
    with pytest.raises((PermissionError,ValueError)):
        ProjectSearch(workspace,context=context(),state_root=tmp_path/'index').search(context(),'needle',cursor=first.next_cursor)


def test_scan_has_budget_and_continuation(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    for n in range(201):(project.root/f'file-{n:03}.py').write_bytes(b'needle\n' if n==200 else b'no match\n')
    engine=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    first=engine.search(context(),'needle');assert first.scanned_files==200 and first.next_cursor and first.truncated
    second=engine.search(context(),'needle',cursor=first.next_cursor)
    assert second.scanned_files==1 and second.hits[0]['path']=='file-200.py'


def test_ignored_and_private_paths_never_read(project,tmp_path,monkeypatch):
    from agentguard.tools.project_search import ProjectSearch
    for name in ('allowed.py','skip.py','.env','sealed-materials/data.txt','node_modules/library.py'):
        path=project.root/name;path.parent.mkdir(exist_ok=True);path.write_bytes(b'needle')
    reads=[];original=project.read_source
    def reader(path):reads.append(path);assert path=='allowed.py';return original(path)
    monkeypatch.setattr(project,'read_source',reader)
    engine=ProjectSearch(project,context=context(),state_root=tmp_path/'index',ignored=('skip.py',))
    assert engine.search(context(),'needle').hits[0]['path']=='allowed.py'
    assert reads==['allowed.py']


def test_stop_and_changed_manifest_do_not_continue_old_cursor(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    from agentguard.core.chat_stream import ChatStreamError
    path=project.root/'matches.py';path.write_bytes(b'needle\n'*60)
    stop=threading.Event();engine=ProjectSearch(project,context=context(),state_root=tmp_path/'index',stop=stop)
    first=engine.search(context(),'needle');path.write_bytes(b'changed\n'*60)
    with pytest.raises((ValueError,PermissionError)):engine.search(context(),'needle',cursor=first.next_cursor)
    stop.set()
    with pytest.raises(ChatStreamError):engine.search(context(),'needle')


def test_reviewer_budget_cut_keeps_matches_and_first_unread_file(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch,source_projection
    from agentguard.agent.budget import BudgetExceeded
    for name in ('a.py','b.py','c.py'):(project.root/name).write_bytes(b'needle\n')
    calls=[]
    def reader(ctx,path,contract):
        calls.append(path)
        if path=='b.py':raise BudgetExceeded('actual shared API limit')
        return source_projection(project.read_source(path),contract)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index',reader=reader)
    page=search.search(context(),'needle')
    assert calls==['a.py','b.py'] and page.budget_limited and page.next_cursor
    assert page.hits[0]['path']=='a.py'
    resumed=ProjectSearch(project,context=context(),state_root=tmp_path/'index').search(context(),'needle',cursor=page.next_cursor)
    assert [h['path'] for h in resumed.hits]==['b.py','c.py']


def test_oversize_source_is_reported_without_reading(project,tmp_path,monkeypatch):
    from agentguard.tools.project_search import ProjectSearch
    (project.root/'big.py').write_bytes(b'x'*(1024*1024+1))
    monkeypatch.setattr(project,'read_source',lambda path:pytest.fail('Oversize source content must not be read.'))
    page=ProjectSearch(project,context=context(),state_root=tmp_path/'index').search(context(),'needle')
    assert page.truncated and page.skipped_files==1 and page.errors


def test_expired_cursor_cache_is_pruned_before_capacity_refusal(project,tmp_path,monkeypatch):
    import agentguard.tools.project_search as module
    monkeypatch.setattr(module,'MAX_CURSORS',1,raising=False)
    (project.root/'source.py').write_bytes(b'needle\n'*60)
    search=module.ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    first=search.search(context(),'needle');name=first.next_cursor+'.json'
    with search.storage.locked():
        row=search.storage.read(name);row['expires']=0;search.storage.write(name,row)
    second=search.search(context(),'needle')
    assert second.next_cursor!=first.next_cursor
    assert not search.storage.path(name).exists()


@pytest.mark.parametrize('code',['cancelled','rejected','file_unknown'])
def test_host_stop_rejection_or_unknown_never_becomes_a_skipped_file(project,tmp_path,code):
    from agentguard.tools.project_search import ProjectSearch,source_projection
    from agentguard.core.chat_stream import ChatStreamError
    for name in ('a.py','b.py','c.py'):(project.root/name).write_bytes(b'needle\n')
    reads=[]
    def reader(ctx,path,contract):
        reads.append(path)
        if path=='b.py':raise ChatStreamError(code)
        return source_projection(project.read_source(path),contract)
    with pytest.raises(ChatStreamError) as error:
        ProjectSearch(project,context=context(),state_root=tmp_path/'index',reader=reader).search(context(),'needle')
    assert error.value.code==code and reads==['a.py','b.py']
