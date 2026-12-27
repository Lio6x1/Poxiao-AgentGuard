"""Owned handle operations work after extraction into a deeply nested directory."""
from agentguard.agent.storage import PrivateStore
from agentguard.workspaces.projects import pinned_file,_read_bytes
import os


def test_actual_long_unicode_private_path_remains_handle_pinned(tmp_path):
    root=tmp_path
    for index in range(8):root=root/('material-'+str(index)+'-'+'folder'*4)
    if os.name=='nt':
        from pathlib import Path
        from agentguard.core.backend import _windows_api_path
        root=Path(_windows_api_path(root))
    root.mkdir(parents=True)
    store=PrivateStore(root);path=root/'original.txt'
    assert len(str(path))>300
    with pinned_file(path,create=True) as descriptor:os.write(descriptor,b'original owned bytes')
    assert _read_bytes(path,100)==b'original owned bytes'
    store.write('original.json',dict(source='exact'))
    assert store.read('original.json')==dict(source='exact')
