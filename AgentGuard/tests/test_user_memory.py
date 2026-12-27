"""Explicit revision-checked managed updates/deletes retain source responsibility."""
from pathlib import Path
import pytest
from agentguard.core.deepagents_memory import GuardedMemoryStore,ManagedMemoryError,_payload_digest
from agentguard.core.local_memory import LocalMemoryRows,LexicalProvider
from agentguard.core.provenance import SourceLedger


def managed(root):
    root.mkdir(exist_ok=True,parents=True);control=root/'seal';control.mkdir(exist_ok=True)
    ledger=SourceLedger();provider=LexicalProvider();namespace=('agentguard','owner','user')
    rows=LocalMemoryRows(root/'rows',namespace)
    store=GuardedMemoryStore.open_managed(control,ledger,store=rows,namespace=namespace,
        embedding_identity=provider.identity,provider=provider)
    source=ledger.register('Remember this explicit user preference.','user','fixture://user')
    return store,rows,source


def test_checked_update_and_delete_are_durable_and_leave_no_current_value(tmp_path):
    store,rows,source=managed(tmp_path)
    assert store.revision('preference')=='absent'
    record=store.write_checked('preference','Prefer Chinese output.',dict(source_ids=[source.source_id],kind='memory'),expected_revision='absent')
    revision=store.revision('preference');assert revision==rows.get_row('preference')['row_sha256']
    assert record.kind=='memory' and record.parent_ids
    store,rows,source=managed(tmp_path)
    store.write_checked('preference','Prefer exact citations.',dict(source_ids=[source.source_id],kind='memory'),expected_revision=revision)
    assert store.body('preference')['text']=='Prefer exact citations.'
    new_revision=store.revision('preference');assert new_revision!=revision
    receipt=store.delete_checked('preference',expected_revision=new_revision)
    assert receipt==dict(key='preference',deleted=True,previous_revision=new_revision)
    assert rows.get_row('preference') is None and store.body('preference') is None
    fresh,rows,_=managed(tmp_path)
    assert fresh.revision('preference')=='absent' and not fresh.retrieve_hits('citations')


def test_changed_revision_is_refused_before_either_body_or_seal_changes(tmp_path):
    store,rows,source=managed(tmp_path)
    metadata=dict(source_ids=[source.source_id],kind='memory')
    store.write_checked('note','Original note.',metadata,expected_revision='absent');revision=store.revision('note')
    store.write_checked('note','Current note.',metadata,expected_revision=revision)
    body=rows.database_path.read_bytes();seal=store.path.read_bytes()
    for operation in (lambda:store.write_checked('note','Stale edit.',metadata,expected_revision=revision),
            lambda:store.delete_checked('note',expected_revision=revision)):
        with pytest.raises((ValueError,ManagedMemoryError)):operation()
        assert rows.database_path.read_bytes()==body and store.path.read_bytes()==seal


def test_body_seal_contradiction_is_not_repaired_by_edit_or_delete(tmp_path):
    store,rows,source=managed(tmp_path);metadata=dict(source_ids=[source.source_id],kind='memory')
    store.write_checked('note','Original note.',metadata,expected_revision='absent')
    revision=store.revision('note');value=rows.get_row('note')
    value['text']='Unsealed changed note.'
    import hashlib
    value['text_sha256']=hashlib.sha256(value['text'].encode()).hexdigest();value['chunks']=LexicalProvider().chunk_map(value['text'])
    value['row_sha256']=_payload_digest(value);rows.put_row('note',value)
    body=rows.database_path.read_bytes();seal=store.path.read_bytes()
    for operation in (lambda:store.revision('note'),lambda:store.write_checked('note','Overwrite contradiction.',metadata,expected_revision=revision),
            lambda:store.delete_checked('note',expected_revision=revision)):
        with pytest.raises((ValueError,ManagedMemoryError)):operation()
        assert rows.database_path.read_bytes()==body and store.path.read_bytes()==seal
