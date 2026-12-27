"""Offline memory isolation for concurrent evaluation."""
from pathlib import Path
import pytest


def test_parallel_memory_namespace_check_is_pure_and_rejects_collision(tmp_path,monkeypatch):
    from scripts import selected_executor as executor
    slots={'a':{'kind':'memory'},'b':{'kind':'memory'}}
    def host(case,*a,**k):
        return {'memory':dict(namespace_prefix='same',embedding_resource_id='embed',
            identity={'user_id':'user','project_id':case.name})}
    monkeypatch.setattr(executor,'host_document',host)
    executor.check_parallel_memory_namespaces(slots,['a','b'],tmp_path/'fresh')
    assert not (tmp_path/'fresh').exists()
    monkeypatch.setattr(executor,'host_document',lambda *a,**k:host(Path('same')))
    with pytest.raises(PermissionError,match='collision'):
        executor.check_parallel_memory_namespaces(slots,['a','b'],tmp_path/'fresh')
