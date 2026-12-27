"""Host-only opaque identities never expand the business file namespace."""
import json
import pytest
from agentguard.core.objects import ObjectRegistry

TOKEN='office_outputs/output-'+'a'*24+'.pdf'


def test_artifact_snapshot_restores_id_but_requires_fresh_host_metadata(tmp_path):
    objects=ObjectRegistry(tmp_path)
    resource=objects.register_artifact(TOKEN,identity='a'*64,owner='user')
    snapshot=json.loads(json.dumps(objects.export_bindings()))
    fresh=ObjectRegistry(tmp_path);fresh.restore_bindings(snapshot)
    with pytest.raises((ValueError,PermissionError)):fresh.resolve('artifact',TOKEN)
    rebound=fresh.register_artifact(TOKEN,identity='a'*64,owner='user')
    assert rebound==resource and rebound.locator==TOKEN and rebound.kind=='artifact'
    assert not (tmp_path/'office_outputs').exists()


@pytest.mark.parametrize('token',[TOKEN.replace('office_outputs/','../'),'/tmp/report.pdf',
    'office_outputs/output-'+'a'*24+'.exe',TOKEN.replace('/','\\'),TOKEN.upper()])
def test_artifact_registration_accepts_only_allocated_opaque_tokens(tmp_path,token):
    with pytest.raises(ValueError):ObjectRegistry(tmp_path).register_artifact(token,identity='a'*64,owner='user')


def test_artifact_registration_does_not_change_file_or_network_resolution(tmp_path):
    objects=ObjectRegistry(tmp_path)
    path=tmp_path/'source.txt';path.write_text('original',encoding='utf-8')
    file=objects.register_path('source.txt',owner='user')
    network=objects.register_endpoint('https://example.test/path',owner='user',recipient='user',trusted=True)
    objects.register_artifact(TOKEN,identity='a'*64,owner='user')
    assert objects.resolve('file','source.txt')==file
    assert objects.resolve('network','https://example.test/path')==network
    for kind in ('directory','process','other'):
        with pytest.raises(ValueError):objects.resolve(kind,TOKEN)


def test_changed_preparation_cannot_inherit_exact_artifact_grant_id(tmp_path):
    objects=ObjectRegistry(tmp_path)
    original=objects.register_artifact(TOKEN,identity='a'*64,owner='user')
    fresh=ObjectRegistry(tmp_path);fresh.restore_bindings(objects.export_bindings())
    changed=fresh.register_artifact(TOKEN,identity='b'*64,owner='user')
    assert changed.resource_id!=original.resource_id and changed.identity!='a'*64
