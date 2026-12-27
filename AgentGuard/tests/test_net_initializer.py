"""Pure metadata gates; never invoke the privileged entry or nft."""
import importlib.util
from pathlib import Path
import pytest


def validator():
    path=Path(__file__).resolve().parents[1]/'deploy/codex-net-init/init_helper.py'
    assert path.is_file(), 'fixed namespace initializer is not implemented'
    spec=importlib.util.spec_from_file_location('finite_net_init_metadata',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.check_boundary


STATUS='''Uid:\t0 0 0 0
Gid:\t0 0 0 0
CapInh:\t0000000000000000
CapPrm:\t0000000000001000
CapEff:\t0000000000001000
CapBnd:\t0000000000001000
CapAmb:\t0000000000000000
NoNewPrivs:\t1
'''


def test_only_exact_cap_net_admin_and_owned_readonly_namespace_can_initialize():
    assert validator()(STATUS,0,0,(4,123),(4,123),True,True) is None


@pytest.mark.parametrize('status', [
    STATUS.replace('CapEff:\t0000000000001000','CapEff:\t0000000000003000'),
    STATUS.replace('CapBnd:\t0000000000001000','CapBnd:\t000001ffffffffff'),
    STATUS.replace('CapPrm:\t0000000000001000','CapPrm:\t0000000000000000'),
    STATUS.replace('NoNewPrivs:\t1','NoNewPrivs:\t0'),
    STATUS.replace('Uid:\t0 0 0 0','Uid:\t1000 1000 1000 1000'),
    STATUS+'CapEff:\t0000000000001000\n',
])
def test_extra_or_missing_privileges_and_ambiguous_kernel_fields_refuse(status):
    check=validator()
    with pytest.raises(ValueError): check(status,0,0,(4,123),(4,123),True,True)


@pytest.mark.parametrize('uid,gid,actual,expected,runner,root', [
    (1000,0,(4,123),(4,123),True,True), (0,1000,(4,123),(4,123),True,True),
    (0,0,(4,124),(4,123),True,True), (0,0,(4,123),(4,123),False,True),
    (0,0,(4,123),(4,123),True,False), (0,0,(4,123),(4.0,123),True,True),
])
def test_foreign_namespace_or_writable_control_plane_stops_before_any_nft(uid,gid,actual,expected,runner,root):
    check=validator()
    with pytest.raises(ValueError): check(STATUS,uid,gid,actual,expected,runner,root)
