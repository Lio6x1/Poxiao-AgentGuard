"""A reusable cache never substitutes for the current guarded source read."""
import hashlib
import threading

import pytest


def scope(task='a', target='project-a', owner='owner', authorization='d'):
    from agentguard.agent.contracts import TaskContext
    from agentguard.agent.index import IndexScope
    context=TaskContext(owner,'session','task-'+task*24,'task-'+task*24,'c'*64)
    return IndexScope(context,target,authorization*64)


def source(path, text, *, source_ref='src-current', sha=None):
    return dict(ref_id=path,path=path,text=text,sha256=sha or hashlib.sha256(text.encode()).hexdigest(),
                size=len(text.encode()),location={'line':1},source_refs=[source_ref],extraction_version='utf8-v1')


class Reader:
    def __init__(self, current_scope, rows):self.scope=current_scope;self.rows=rows;self.calls=[]
    def __call__(self, context, ref_id):
        assert context==self.scope.context
        self.calls.append(ref_id)
        row=self.rows[ref_id]
        if isinstance(row,Exception):raise row
        return dict(row)


def test_current_read_is_required_and_cache_shares_only_stable_host_scope(tmp_path):
    from agentguard.agent.index import IndexStore
    initial=scope();rows={'same.txt':source('same.txt','needle original')};reader=Reader(initial,rows)
    store=IndexStore(tmp_path/'private',initial)
    report=store.refresh(list(rows),reader)
    assert report.indexed_files==1 and report.complete
    current=scope(task='b');current_reader=Reader(current,{'same.txt':source('same.txt','needle original',source_ref='src-new-task')})
    reopened=IndexStore(tmp_path/'private',current,reader=current_reader)
    page=reopened.search('needle')
    assert page.hits[0]['source_refs']==['src-new-task'] and current_reader.calls==['same.txt']
    assert page.hits[0]['sha256']==hashlib.sha256(b'needle original').hexdigest()
    for other in (scope(target='project-b'),scope(owner='other'),scope(authorization='e')):
        assert not IndexStore(tmp_path/'private',other,reader=Reader(other,rows)).search('needle').hits
    with pytest.raises(PermissionError):IndexStore(tmp_path/'private',current).search('needle')


@pytest.mark.parametrize('replacement',[source('same.txt','needle replaced'),FileNotFoundError(),PermissionError('revoked'),source('different.txt','needle original')])
def test_replaced_deleted_revoked_or_wrong_ref_is_never_served_from_cache(tmp_path,replacement):
    from agentguard.agent.index import IndexStore
    current=scope();rows={'same.txt':source('same.txt','needle original')};reader=Reader(current,rows)
    store=IndexStore(tmp_path/'private',current);store.refresh(list(rows),reader)
    rows['same.txt']=replacement
    page=store.search('needle')
    assert not page.hits and page.stale_files==1


def test_refresh_removes_absent_refs_and_remove_is_durable(tmp_path):
    from agentguard.agent.index import IndexStore
    current=scope();rows={name:source(name,'needle') for name in ('a','b')};reader=Reader(current,rows)
    store=IndexStore(tmp_path/'private',current);store.refresh(list(rows),reader)
    store.refresh(['a'],reader)
    assert [h['ref_id'] for h in store.search('needle').hits]==['a']
    store.remove('a')
    assert not IndexStore(tmp_path/'private',current,reader=reader).search('needle').hits


def test_sql_and_fts_are_literal_and_output_is_bounded(tmp_path):
    from agentguard.agent.index import IndexStore
    current=scope();query='" OR needle* --';rows={str(i):source(str(i),query+' x'*50000) for i in range(12)}
    reader=Reader(current,rows);store=IndexStore(tmp_path/'private',current);store.refresh(list(rows),reader)
    page=store.search(query,limit=999)
    assert len(page.hits)==8 and all(query in hit['text'] for hit in page.hits)
    from agentguard.agent.serialization import encoded
    assert len(encoded(page.hits))<=32768
    assert not store.search('needle OR absent').hits
    for bad in ('','x'*201,'two\nlines'):
        with pytest.raises(ValueError):store.search(bad)


def test_corrupt_cache_rebuilds_without_touching_other_host_records(tmp_path):
    from agentguard.agent.index import IndexStore
    private=tmp_path/'private';private.mkdir();journal=private/'safety-ledger.json';journal.write_bytes(b'preserve this receipt')
    current=scope();rows={'a':source('a','needle')};reader=Reader(current,rows)
    store=IndexStore(private,current);store.refresh(['a'],reader)
    store.database_path.write_bytes(b'not sqlite')
    rebuilt=IndexStore(private,current,reader=reader)
    assert not rebuilt.search('needle').hits
    assert rebuilt.refresh(['a'],reader).indexed_files==1
    assert rebuilt.search('needle').hits and journal.read_bytes()==b'preserve this receipt'


def test_stop_keeps_partial_counts_and_does_not_claim_full_coverage(tmp_path):
    from agentguard.agent.index import IndexStore
    current=scope();stop=threading.Event();rows={name:source(name,'needle') for name in ('a','b')}
    class StoppingReader(Reader):
        def __call__(self,ctx,ref):
            result=super().__call__(ctx,ref);stop.set();return result
    store=IndexStore(tmp_path/'private',current)
    report=store.refresh(['a','b'],StoppingReader(current,rows),stop)
    assert report.stopped and not report.complete and report.indexed_files==1 and report.scanned_files==1
    page=store.search('needle',stop=stop)
    assert page.stopped and not page.hits


def test_file_and_text_limits_report_skips_without_indexing_oversize(tmp_path,monkeypatch):
    import agentguard.agent.index as module
    monkeypatch.setattr(module,'MAX_FILES',2);monkeypatch.setattr(module,'MAX_TEXT_BYTES',10)
    current=scope();rows={name:source(name,'needle') for name in ('a','b','c')};reader=Reader(current,rows)
    store=module.IndexStore(tmp_path/'private',current);report=store.refresh(['a','b','c'],reader)
    assert not report.complete and report.indexed_files==1 and report.skipped_files>=1
    assert len(store.search('needle').hits)==1


def test_no_fts_has_explicit_bounded_literal_scan(tmp_path,monkeypatch):
    import agentguard.agent.index as module
    monkeypatch.setattr(module.IndexStore,'_create_fts',lambda self,connection:False)
    current=scope();rows={'a':source('a','中文 needle substring')};reader=Reader(current,rows)
    store=module.IndexStore(tmp_path/'private',current);store.refresh(['a'],reader)
    page=store.search('文 needle')
    assert page.mode=='literal_scan' and page.hits[0]['ref_id']=='a'


def test_guarded_reader_terminal_rejection_is_never_hidden_as_cache_miss(tmp_path):
    from agentguard.agent.index import IndexStore
    from agentguard.core.chat_stream import ChatStreamError
    current=scope();rows={'a':source('a','needle')};reader=Reader(current,rows)
    store=IndexStore(tmp_path/'private',current);store.refresh(['a'],reader)
    rows['a']=ChatStreamError('rejected')
    with pytest.raises(ChatStreamError):store.search('needle')
