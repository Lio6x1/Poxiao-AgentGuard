"""The one owned file family has fixed native limits before any model task."""
import os
import pytest
from agentguard.core.transport import MCPTransport


@pytest.mark.skipif(os.name!='nt',reason='Native component ownership currently verified on Windows only')
def test_file_family_transport_uses_two_real_bounded_native_services_and_closes(tmp_path):
    transport=MCPTransport(tmp_path,native_profile='component-v1');clients=list(transport.clients.values())
    try:
        assert len(clients)==2 and set(transport.clients)=={'filesystem','operations'}
        for client in clients:
            limits=client._process_tree.resource_limits()
            assert limits['memory_bytes']==256*1024**2 and limits['pids']==4 and limits['kill_on_close']
        assert any(row['name']=='fs.read' for row in transport.catalog)
    finally:transport.close()
    assert all(c._cleanup_complete and c._process_tree.cleanup_confirmed for c in clients)


@pytest.mark.parametrize('options',[{'native_profile':'unknown'},{'native_profile':'component-v1','transport':'http-json'},
    {'native_profile':'component-v1','transport':'http-sse'}])
def test_native_profile_is_not_an_arbitrary_or_unbounded_http_override(tmp_path,options):
    with pytest.raises(ValueError):MCPTransport(tmp_path,**options)
