"""Read-only IPAM and child gate fixtures; never real Docker/network."""
from agentguard.infrastructure.resources import resource_path
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import pytest

HERE=resource_path(Path(__file__).resolve().parents[1], 'docs/history/v5/evidence/codex-sdk-network-20261016')


def load(name,monkeypatch):
    import importlib
    selected={'components':'sdk_network_components','runner':'sdk_network_runner'}[name]
    return importlib.import_module('scripts.validation.'+selected)


@pytest.mark.parametrize('driver,accepted',[('host',True),('null',True),('bridge',False),('unknown',False)])
def test_null_ipam_only_accepted_for_actual_host_or_null_driver(tmp_path,monkeypatch,driver,accepted):
    module=load('components',monkeypatch);events=[];cid='a'*64
    class CLI:
        def run(self,args,**options):
            actual=args[4:]
            assert actual[:2] in (['network','ls'],['network','inspect'])
            body=cid.encode() if actual[:2]==['network','ls'] else json.dumps(dict(Id=cid,Driver=driver,Config=None)).encode()
            return SimpleNamespace(state='completed',returncode=0,stderr=b'',stdout=body)
    if accepted:module.preflight(tmp_path,CLI(),events)
    else:
        with pytest.raises(module.ResourceSafetyError):module.preflight(tmp_path,CLI(),events)


def test_direct_child_without_saved_authorization_refuses_before_component(tmp_path,monkeypatch):
    module=load('runner',monkeypatch);monkeypatch.setattr(module,'HERE',tmp_path)
    with pytest.raises(FileNotFoundError):
        module.authorized(SimpleNamespace(child=True,case=1),tmp_path/'component-1')
