"""Portable deployment preserves exact owned identities; no real Docker here."""
import copy
import json
from pathlib import Path

import pytest


def local_manifest(port=55434):
    from agentguard.core.local_pg import new_contract
    return new_contract('a'*64, 'b'*32, port=port, network_id='c'*64,
        network_ipam=[dict(Subnet='172.29.0.0/16', Gateway='172.29.0.1')])


def test_new_local_contract_pins_image_names_loopback_and_its_own_port():
    from agentguard.core.local_pg import manifest_contract
    from scripts.codex_startup import expected_container, validate_container
    manifest=local_manifest()
    assert manifest_contract(manifest)==manifest
    proof=expected_container(manifest)
    assert proof['HostConfig']['PortBindings']['5432/tcp'][0] == dict(HostIp='127.0.0.1',HostPort='55434')
    validate_container(manifest,proof)
    broken=copy.deepcopy(proof);broken['HostConfig']['PidsLimit']=0
    with pytest.raises(ValueError):validate_container(manifest,broken)


@pytest.mark.parametrize('key,value', [('host','0.0.0.0'),('port',True),('port',0),
    ('image','sha256:'+'0'*64),('container_name','somebody-elses-pg'),('owner_nonce','z'*32)])
def test_local_manifest_rejects_target_or_identity_substitution(key,value):
    from agentguard.core.local_pg import manifest_contract
    manifest=local_manifest();manifest[key]=value
    with pytest.raises(ValueError):manifest_contract(manifest)


def test_legacy_contract_is_unchanged_and_network_recreation_is_rejected():
    from agentguard.core.local_pg import manifest_contract, validate_local_network
    from scripts.codex_startup import resource_contract
    legacy=resource_contract('a'*64,'b'*32)
    assert manifest_contract(legacy)==legacy
    m=local_manifest()
    proof=dict(Id=m['network_id'],Name=m['network'],Internal=False,Driver='bridge',
        Labels={'agentguard.core.round':m['round'],'agentguard.core.owner_nonce':m['owner_nonce']},
        Options={'com.docker.network.bridge.host_binding_ipv4':'127.0.0.1'},IPAM=m['network_ipam'])
    validate_local_network(m,proof)
    proof['Id']='d'*64
    with pytest.raises(ValueError):validate_local_network(m,proof)


def test_legacy_prepared_resource_version_keeps_frozen_fields_and_ignores_metadata():
    from agentguard.core.local_pg import manifest_contract
    from scripts.codex_startup import resource_contract
    expected=resource_contract('a'*64,'b'*32)
    historical=dict(expected,schema_version='agentguard-owned-test-resources-v1',
        status='PREPARED_NOT_ACCEPTED',operations=[{'exit_code':0}])
    assert manifest_contract(historical)==expected
    historical['port']=55434
    with pytest.raises(ValueError):manifest_contract(historical)
    historical=dict(expected,schema_version='unexpected-version')
    with pytest.raises(ValueError):manifest_contract(historical)


def test_local_dsn_uses_verified_port_and_does_not_expose_password(monkeypatch):
    from scripts import codex_startup as startup
    monkeypatch.setattr(startup,'verified_resources',local_manifest)
    monkeypatch.setattr(startup,'decrypt_password',lambda:'SYNTHETIC_PASSWORD')
    env,report=startup.prepared_environment('components',{})
    assert 'port=55434' in env['AGENTGUARD_MEMORY_DSN']
    assert 'SYNTHETIC_PASSWORD' not in json.dumps(report)


def test_relative_cli_paths_are_anchored_at_project_root(tmp_path,monkeypatch):
    from judge_ui.__main__ import project_path
    monkeypatch.chdir(tmp_path.parent)
    assert project_path(tmp_path,Path('.agentguard-private/keys.env')) == tmp_path/'.agentguard-private/keys.env'
    absolute=tmp_path/'outside.env'
    assert project_path(tmp_path,absolute)==absolute


def test_deployment_plan_never_runs_docker_and_port_conflict_precedes_creation(tmp_path,monkeypatch):
    from scripts import prepare_components as deploy
    monkeypatch.setattr(deploy.subprocess,'run',lambda *a,**k:pytest.fail('plan contacted Docker'))
    plan=deploy.preparation_plan(tmp_path,port=55434)
    assert plan['port']==55434 and plan['model_api_calls']==0
    import socket
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));s.listen()
        with pytest.raises(deploy.PreparationError,match='port'):
            deploy.require_free_port(s.getsockname()[1])


def test_docker_failure_does_not_expose_stdin_or_stderr(tmp_path,monkeypatch):
    from scripts import prepare_components as deploy
    from types import SimpleNamespace
    monkeypatch.setattr(deploy.subprocess,'run',lambda *a,**k:SimpleNamespace(
        returncode=1,stdout=b'',stderr=b'SYNTHETIC_PASSWORD'))
    cli=deploy.Docker('synthetic.exe')
    with pytest.raises(deploy.PreparationError) as caught:
        cli.run(['exec','synthetic'],stdin='SYNTHETIC_PASSWORD')
    assert 'SYNTHETIC_PASSWORD' not in str(caught.value)


def test_deployment_refuses_overwriting_registration_before_resource_operations(tmp_path):
    from scripts import prepare_components as deploy
    private=tmp_path/'.agentguard-private';private.mkdir()
    (private/'local-components.json').write_text('{}')
    class Forbidden:
        def run(self,*a,**k):pytest.fail('existing registration was touched')
    with pytest.raises(deploy.PreparationError,match='registration'):
        deploy.initialize(tmp_path,private=private,embedding=tmp_path/'model',port=55434,docker=Forbidden())


def test_interrupted_initialization_cleans_only_new_resources_and_keeps_primary(tmp_path,monkeypatch):
    from scripts import prepare_components as deploy
    from agentguard.core import embedding_provider
    monkeypatch.setattr(embedding_provider,'verify_resource',lambda *a:{})
    monkeypatch.setattr(deploy,'require_capacity',lambda *a:None)
    monkeypatch.setattr(deploy,'require_free_port',lambda *a:None)
    monkeypatch.setattr(deploy,'choose_subnet',lambda *a:'172.29.0.0/16')
    monkeypatch.setattr(deploy,'secure_directory',lambda p:p.mkdir(parents=True,exist_ok=True))
    monkeypatch.setattr(deploy,'protect_secret',lambda password,p:p.write_bytes(b'ENCRYPTED_SYNTHETIC'))
    original=KeyboardInterrupt('synthetic interrupt')
    seen=[]
    class Fake:
        def run(self,argv,**kwargs):
            seen.append(argv)
            if argv[:2]==['image','inspect']:return deploy.IMAGE
            if argv[:2]==['network','create']:
                self.nonce=argv[argv.index('--label')+3].split('=',1)[-1]
                return 'c'*64
            if argv[0]=='create':return 'a'*64
            if argv[0]=='start':raise original
            return ''
        def inspect(self,kind,identity,projection):
            if kind=='network' and len(seen)<6:return {'IPAM':[dict(Subnet='172.29.0.0/16',Gateway='172.29.0.1')]}
            return {'Id':'a'*64 if kind=='container' else 'c'*64,'Name':('/' if kind=='container' else '')+identity,'State':{'Running':False},'Config':{'Labels':{
                'agentguard.core.owner_nonce':self.nonce,'agentguard.core.round':deploy.ROUND}},
                'Labels':{'agentguard.core.owner_nonce':self.nonce,'agentguard.core.round':deploy.ROUND}}
    private=tmp_path/'.agentguard-private'
    with pytest.raises(KeyboardInterrupt) as caught:
        deploy.initialize(tmp_path,private=private,embedding=tmp_path/'model',port=55434,docker=Fake())
    assert caught.value is original
    assert ['rm','a'*64] in seen
    assert not (private/'local-components.json').exists()
    assert not (private/'pg/initialization.env').exists()
    assert (private/'pg/preparation-failed.json').is_file()
    assert not any('prune' in argv for argv in seen)


def test_network_range_avoids_existing_docker_and_host_routes(monkeypatch):
    from scripts import prepare_components as deploy
    from types import SimpleNamespace
    monkeypatch.setattr(deploy.subprocess,'run',lambda *a,**k:SimpleNamespace(
        returncode=0,stdout=b'10.240.0.0 255.255.0.0 10.0.0.1 10.0.0.2 1\n'))
    class Inventory:
        def run(self,argv):
            if argv[1]=='ls':return 'a'*12
            return '[{"Subnet":"10.241.0.0/16","Gateway":"10.241.0.1"}]'
    chosen=deploy.choose_subnet(Inventory())
    assert chosen.startswith('192.168.') if deploy.os.name=='nt' else chosen.startswith('10.240.')


def test_image_archive_binding_failure_precedes_any_docker_load(tmp_path):
    from scripts import prepare_components as deploy
    images={name:dict(image_id=image,file=name+'.tar',bytes=1,sha256='0'*64) for name,image in deploy.IMAGES.items()}
    (tmp_path/'images.json').write_text(json.dumps(dict(schema='agentguard-fixed-images-v1',images=images)))
    for name in images:(tmp_path/(name+'.tar')).write_bytes(b'x')
    class Forbidden:
        def run(self,*a,**k):pytest.fail('invalid image imported')
    with pytest.raises(deploy.PreparationError,match='SHA-256'):
        deploy.import_images(tmp_path,docker=Forbidden())


@pytest.mark.parametrize('kind', ['network','volume','container'])
def test_creation_interrupt_reconciles_owned_name_before_cleanup(tmp_path,monkeypatch,kind):
    from scripts import prepare_components as deploy
    from agentguard.core import embedding_provider
    monkeypatch.setattr(embedding_provider,'verify_resource',lambda *a:{})
    for name in ('require_capacity','require_free_port'):
        monkeypatch.setattr(deploy,name,lambda *a:None)
    monkeypatch.setattr(deploy,'choose_subnet',lambda *a:'172.29.0.0/16')
    monkeypatch.setattr(deploy,'secure_directory',lambda p:p.mkdir(parents=True,exist_ok=True))
    monkeypatch.setattr(deploy,'protect_secret',lambda password,p:p.write_bytes(b'SYNTHETIC'))
    original=KeyboardInterrupt('created but CLI interrupted');seen=[]
    private=tmp_path/'.agentguard-private'
    class Fake:
        def run(self,argv,**kwargs):
            seen.append(argv)
            if argv[:2]==['image','inspect']:return deploy.IMAGE
            creating='container' if argv[0]=='create' else argv[0] if len(argv)>1 and argv[1]=='create' else None
            if creating:
                nonce=next(x.split('=',1)[1] for x in argv if x.startswith('agentguard.core.owner_nonce='))
                self.nonce=nonce
                # The durable intent must precede the external side effect.
                intents=list((private/'pg').glob('resource-attempt-*.json'))
                assert any(json.loads(p.read_text())['kind']==creating for p in intents)
                if creating==kind:raise original
                return 'c'*64 if creating=='network' else 'a'*64 if creating=='container' else ''
            return ''
        def inspect(self,k,identity,projection):
            return dict(Id='a'*64 if k=='container' else 'c'*64,Name=('/' if k=='container' else '')+'agv7-'+self.nonce[:16]+{'network':'-net','volume':'-data','container':'-pg'}[k],
                State={'Running':False},IPAM=[dict(Subnet='172.29.0.0/16',Gateway='172.29.0.1')],
                Config={'Labels':{'agentguard.core.owner_nonce':self.nonce,'agentguard.core.round':deploy.ROUND}},
                Labels={'agentguard.core.owner_nonce':self.nonce,'agentguard.core.round':deploy.ROUND})
    with pytest.raises(KeyboardInterrupt) as caught:
        deploy.initialize(tmp_path,private=private,embedding=tmp_path/'model',port=55434,docker=Fake())
    assert caught.value is original
    receipt=json.loads((private/'pg/preparation-failed.json').read_text())
    assert receipt['cleanup_confirmed'] is True
    assert any(argv[0]=='rm' if kind=='container' else argv[:2]==[kind,'rm'] for argv in seen)


def test_unresolved_cleanup_never_claims_confirmed():
    from scripts import prepare_components as deploy
    class Unavailable:
        def inspect(self,*a):raise deploy.PreparationError('unavailable')
        def run(self,*a):raise deploy.PreparationError('unavailable')
    assert deploy.cleanup_created(Unavailable(),[('network','agv7-'+('b'*16)+'-net')],'b'*32)['cleanup_confirmed'] is False


def test_inflight_creation_cannot_be_proven_absent_by_one_inventory():
    from scripts import prepare_components as deploy
    class StillCreating:
        def inspect(self,*a):raise deploy.PreparationError('not visible yet')
        def run(self,*a):return ''  # daemon may commit the create later
    result=deploy.cleanup_created(StillCreating(),[('network','agv7-'+('b'*16)+'-net')],'b'*32)
    assert result['cleanup_confirmed'] is False
    assert result['failures']


def test_private_acl_is_protected_and_has_only_current_user():
    from scripts import prepare_components as deploy
    assert deploy.private_dacl('S-1-5-21-123')=='D:P(A;OICI;FA;;;S-1-5-21-123)'
    with pytest.raises(deploy.PreparationError):deploy.private_dacl('Everyone')


def test_registration_cleanup_failure_preserves_primary(tmp_path,monkeypatch):
    from scripts import prepare_components as deploy
    original=KeyboardInterrupt('primary');path=tmp_path/'local-components.json';path.write_text('{}')
    unlink=Path.unlink
    def denied(p,*a,**k):
        if p==path:raise PermissionError('secondary')
        return unlink(p,*a,**k)
    monkeypatch.setattr(Path,'unlink',denied)
    facts=deploy.remove_failed_registration(path,original)
    assert facts['removed'] is False and facts['error_type']=='PermissionError'
    assert any('PermissionError' in note for note in original.__notes__)


def test_pull_uses_verified_registry_reference_then_checks_local_identity():
    from scripts import prepare_components as deploy
    calls=[]
    class Fake:
        def run(self,argv,**k):
            calls.append(argv)
            return deploy.IMAGE if argv[:2]==['image','inspect'] else ''
    deploy.pull_postgres(Fake())
    assert calls==[['pull',deploy.POSTGRES_REPOSITORY_DIGEST],['image','inspect','--format','{{.Id}}',deploy.POSTGRES_REPOSITORY_DIGEST]]
