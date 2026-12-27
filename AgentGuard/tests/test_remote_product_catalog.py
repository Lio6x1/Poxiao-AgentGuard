"""Authenticated local project advertisements bind identity without exposing paths."""
import copy
import hashlib
import threading
from pathlib import Path

import pytest

from agentguard.remote import RelayState,Connector
from agentguard.agent.contracts import HostContext,ExecutionTarget
from agentguard.agent.targets import TargetRouter
from agentguard.workspaces.projects import ProjectRegistry


def advertised():
    return {'identity':'a'*64,'projects':[{'id':'project-'+'b'*24,'label':'Example',
        'identity':'c'*64,'catalog_digest':'d'*64,'capabilities':['list','read']}]}


def test_product_catalog_is_paired_and_rotation_changes_invalidate_selected_scope(tmp_path):
    state=RelayState();account=state.provision_account('alice');catalog=advertised()
    device,token=state.pair(state.issue_pair(account)['code'],[catalog['projects'][0]['id']],['tool'],product=catalog)
    def directory(host):
        return [dict(id=d['id'],owner_id=d['owner'],label=d['label'],online=d['online'],revoked=d['revoked'],
            **d['product']) for d in state.list_devices(account)]
    router=TargetRouter(tmp_path/'targets',devices=directory);host=HostContext('alice','session','identity')
    target=ExecutionTarget('remote_project',catalog['projects'][0]['id'],device['id'])
    selected=router.select(host,device['id'],target.project_id)
    assert router.resolve(host,target)==selected
    changed=copy.deepcopy(catalog);changed['projects'][0]['identity']='e'*64
    new=state.rotate_device(device['id'],token,[target.project_id],['tool'],product=changed)
    state.confirm_rotation(device['id'],new)
    with pytest.raises(PermissionError):router.resolve(host,target)
    assert state.list_devices(account)[0]['product']==changed
    assert not any(k in str(state.list_devices(account)) for k in ('token_hash','pending_hash'))


@pytest.mark.parametrize('mutate',[
    lambda c:c.update(identity='bad'),
    lambda c:c['projects'][0].update(root='C:/private'),
    lambda c:c['projects'][0].update(capabilities=['shell']),
    lambda c:c['projects'][0].update(id='project-'+'f'*24),
    lambda c:c['projects'].append(copy.deepcopy(c['projects'][0])),
])
def test_product_advertisement_rejects_paths_bad_identity_or_ungranted_projects(mutate):
    state=RelayState();account=state.provision_account('alice');catalog=advertised()
    grants=[catalog['projects'][0]['id']];mutate(catalog)
    with pytest.raises((ValueError,PermissionError)):
        state.pair(state.issue_pair(account)['code'],grants,['tool'],product=catalog)
    assert state.list_devices(account)==[]


def test_connector_without_product_adapter_cannot_take_product_tool_job(tmp_path):
    root=tmp_path/'project';root.mkdir();(root/'a.txt').write_text('untouched')
    registry=ProjectRegistry(tmp_path/'registry');p=registry.get(registry.register(str(root))['id'])
    connector=Connector('ws://127.0.0.1:1',tmp_path/'device',{p.id:p},confirmed=True,allow_insecure_loopback=True)
    assert 'tool' not in connector.capabilities
    with pytest.raises(PermissionError):
        connector.execute(dict(id='job',owner='alice',device_id='one',project_id=p.id,session_id='s',task_id='t',
            action='tool',args={},expires_at=__import__('time').time()+10),threading.Event())
    assert (root/'a.txt').read_text()=='untouched'
