"""Explicit per-machine resources, not developer paths baked into a release."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path

import pytest


def fixture(tmp_path):
    from scripts.codex_startup import resource_contract
    folder = tmp_path / 'machine'
    folder.mkdir()
    (folder / 'model').mkdir()
    (folder / 'pg.json').write_text(json.dumps(resource_contract('a'*64, 'b'*32)), encoding='utf-8')
    # Only existence is checked here; no credential content should be read.
    (folder / 'pg.dpapi').write_bytes(b'SYNTHETIC_ENCRYPTED_OBJECT')
    settings = dict(schema='agentguard-local-components-v1', embedding_directory='model',
                    pg_resource_manifest='pg.json', pg_credential_file='pg.dpapi')
    path = folder / 'components.json'
    path.write_text(json.dumps(settings), encoding='utf-8')
    return folder, path, settings


def test_relative_machine_paths_resolve_at_the_config_not_working_directory(tmp_path, monkeypatch):
    from agentguard.core.local_components import load_components
    folder, path, _ = fixture(tmp_path)
    monkeypatch.chdir(tmp_path)
    result = load_components(path)
    assert result['embedding_directory'] == folder / 'model'
    assert result['pg_resource_manifest'] == folder / 'pg.json'
    assert result['pg_credential_file'] == folder / 'pg.dpapi'
    assert result['container_id'] == 'a'*64


@pytest.mark.parametrize('extra', [{'password':'SYNTHETIC'}, {'schema':'unknown'}, {'pg_resource_manifest':'absent'}])
def test_bad_machine_settings_refuse_without_reading_a_secret(tmp_path, extra):
    from agentguard.core.local_components import load_components
    _, path, settings = fixture(tmp_path)
    path.write_text(json.dumps(dict(settings, **extra)), encoding='utf-8')
    with pytest.raises(ValueError):
        load_components(path)


def test_manifest_cannot_change_the_registered_target_or_limits(tmp_path):
    from agentguard.core.local_components import load_components
    folder, path, _ = fixture(tmp_path)
    manifest = json.loads((folder/'pg.json').read_text())
    manifest['port'] = 5432
    (folder/'pg.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError):
        load_components(path)


def test_loading_settings_never_reads_the_credential_or_connects_docker(tmp_path, monkeypatch):
    from agentguard.core.local_components import load_components
    import subprocess
    folder, path, _ = fixture(tmp_path)
    read = Path.read_bytes
    def guarded(self):
        if self == folder/'pg.dpapi':
            pytest.fail('credential was read while loading settings')
        return read(self)
    monkeypatch.setattr(Path, 'read_bytes', guarded)
    monkeypatch.setattr(subprocess,'run',lambda *a,**k:pytest.fail('Docker was contacted'))
    load_components(path)


def test_startup_uses_explicit_machine_paths_and_legacy_defaults_stay_available(tmp_path, monkeypatch):
    from scripts import codex_startup as startup
    folder, path, _ = fixture(tmp_path)
    monkeypatch.setenv('AGENTGUARD_COMPONENTS_CONFIG', str(path))
    assert startup.owned_resource_paths() == (folder/'pg.json', folder/'pg.dpapi')
    monkeypatch.delenv('AGENTGUARD_COMPONENTS_CONFIG')
    assert startup.owned_resource_paths() == (startup.EVIDENCE/'real-resources-v2.json', startup.PRIVATE/'test-postgres.dpapi')


def test_memory_child_receives_only_the_explicit_component_inputs(tmp_path):
    from scripts.selected_executor import _memory_child_environment
    folder, path, _ = fixture(tmp_path)
    root=tmp_path/'project';(resource_path(root, 'data')).mkdir(parents=True)
    (resource_path(root, 'data/v5_agent_host.codex.json')).write_text(json.dumps({'memory':{'dsn_env':'AGENTGUARD_MEMORY_DSN'}}))
    result=_memory_child_environment({'PATH':'synthetic'},root=root,source={
        'AGENTGUARD_MEMORY_DSN':'SYNTHETIC_DSN','AGENTGUARD_COMPONENTS_CONFIG':str(path),
        'UNRELATED_SECRET':'NO_COPY','AGENTGUARD_CHECKPOINT_DSN':'NO_COPY',
        'AGENTGUARD_EMBEDDING_MODEL_DIR':'untrusted-other-model'})
    assert result['AGENTGUARD_MEMORY_DSN']=='SYNTHETIC_DSN'
    assert result['AGENTGUARD_COMPONENTS_CONFIG']==str(path)
    assert result['AGENTGUARD_EMBEDDING_MODEL_DIR']==str(folder/'model')
    assert 'UNRELATED_SECRET' not in result and 'AGENTGUARD_CHECKPOINT_DSN' not in result


def test_symlinked_configuration_is_rejected_before_loading(tmp_path):
    from agentguard.core.local_components import load_components
    _, path, _=fixture(tmp_path)
    link=tmp_path/'link.json'
    try: link.symlink_to(path)
    except OSError: pytest.skip('symlink creation unavailable')
    with pytest.raises(ValueError): load_components(link)


def test_existing_pg_lifecycle_accepts_an_explicit_local_manifest_without_docker(tmp_path, monkeypatch):
    from scripts import final_run as pg
    seen=[]
    def unavailable(root, *, file):
        seen.append((root,file))
        raise ValueError('synthetic missing local identity')
    monkeypatch.setattr(pg,'_pg_contract',unavailable)
    monkeypatch.setattr(pg,'_docker',lambda *a,**k:pytest.fail('unverified identity started Docker'))
    selected=tmp_path/'resource.json'
    life=pg._pg_lifecycle()
    pg._pg_begin(root=tmp_path,run_root=tmp_path/'prepare',lifecycle=life,resource_file=selected)
    assert seen==[(tmp_path,selected)]
    assert life['blocked'] and life['start_attempted'] is False


def test_cli_installs_component_locations_before_binding_but_never_starts_pg(tmp_path, monkeypatch):
    import os
    import sys
    from types import SimpleNamespace
    from judge_ui import __main__ as cli
    from agentguard.core import local_components as components
    seen=[]
    def environment(path, *, verify_model):
        assert path == tmp_path/'settings.json' and verify_model is True
        return {'AGENTGUARD_COMPONENTS_CONFIG':str(path)}
    monkeypatch.setattr(components,'component_environment',environment)
    monkeypatch.setattr(sys,'argv',['judge_ui','--components-config',str(tmp_path/'settings.json')])
    monkeypatch.setenv('AGENTGUARD_COMPONENTS_CONFIG','initial')
    monkeypatch.setattr(cli,'build_catalog',lambda *a,**k:seen.append(os.environ['AGENTGUARD_COMPONENTS_CONFIG']) or {})
    monkeypatch.setattr(cli,'create_server',lambda *a,**k:SimpleNamespace(
        server_port=12345,job_thread=None,serve_forever=lambda:None,server_close=lambda:None))
    cli.main()
    assert seen==[str(tmp_path/'settings.json')]


def test_default_settings_are_project_local_and_offline_regression_never_loads_them(tmp_path, monkeypatch):
    from judge_ui.__main__ import default_components_config
    folder=tmp_path/'.agentguard-private';folder.mkdir()
    selected=folder/'local-components.json';selected.write_text('{}')
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API',raising=False)
    assert default_components_config(tmp_path)==selected
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API','1')
    assert default_components_config(tmp_path) is None
