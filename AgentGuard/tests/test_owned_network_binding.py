import pytest
from test_owned_network_runtime import FakeCLI,session,IMAGE
from agentguard.core.safety import container_argv,RunLimits,ExecutionLease,ResourceSafetyError

def test_only_live_host_binding_selects_container_namespace_with_payload_cap_zero(tmp_path):
    value=session(tmp_path,FakeCLI())
    try:
        binding=value.prepare()
        argv=container_argv('unused',lab_root=tmp_path,mounts=(),image_id=IMAGE,
            name='agentguard-v5-'+'1'*32,limits=RunLimits(),owned_receiver=binding)
        assert argv[argv.index('--network')+1]=='container:'+binding.holder_cid
        assert '--cap-add' not in argv and argv[argv.index('--cap-drop')+1]=='ALL'
    finally: value.close()
    with pytest.raises((ValueError,ResourceSafetyError)):
        container_argv('unused',lab_root=tmp_path,mounts=(),image_id=IMAGE,
            name='agentguard-v5-'+'1'*32,limits=RunLimits(),owned_receiver=binding)

@pytest.mark.parametrize('binding',['bridge','host',{},'container:'+'1'*64])
def test_string_or_payload_mapping_never_selects_network(tmp_path,binding):
    with pytest.raises((ValueError,ResourceSafetyError)):
        container_argv('unused',lab_root=tmp_path,mounts=(),image_id=IMAGE,
            name='agentguard-v5-'+'1'*32,limits=RunLimits(),owned_receiver=binding)

def test_payload_borrows_exact_current_lease_once_and_never_releases_it(tmp_path):
    value=session(tmp_path,FakeCLI())
    try:
        binding=value.prepare()
        with value.borrow_payload(binding) as lease:
            assert lease is value._lease
            with pytest.raises(ResourceSafetyError):
                with ExecutionLease(): pass
        with pytest.raises(ResourceSafetyError):
            with ExecutionLease(): pass
        with pytest.raises(ResourceSafetyError):
            with value.borrow_payload(binding): pass
    finally: value.close()
    with ExecutionLease(): pass
