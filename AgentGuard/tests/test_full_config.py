"""F0 acceptance for the trusted configuration contracts (plan B1 / K1).

Covers: the public examples parse, relative paths resolve against an explicit
root, path boundaries hold, duplicate keys and NaN are refused, ``--models``
conflicts are reported, and no parsing step sends anything.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import full_config  # noqa: E402

pytestmark = pytest.mark.agent_full

DATA = resource_path(ROOT, 'data')
HOST_EXAMPLE = resource_path(DATA, 'v5_agent_host.example.json')
MODELS_EXAMPLE = resource_path(DATA, 'v5_agent_models.example.json')
SCRIPTED_MODELS_EXAMPLE = resource_path(DATA, 'v5_agent_models.scripted.example.json')
POLICY_EXAMPLE = resource_path(DATA, 'v5_agent_policy.example.json')
RESOURCES_EXAMPLE = resource_path(DATA, 'v5_agent_security_resources.example.json')
MEMORY_PROFILE = resource_path(DATA, 'v5_agent_memory_profile.json')


def _workspace(tmp_path):
    """Copy the public examples into a temp root so a run never disturbs the tree."""
    root = Path(tmp_path)
    (resource_path(root, 'data')).mkdir(parents=True, exist_ok=True)
    for name in ('v5_agent_host', 'v5_agent_models', 'v5_agent_models.scripted',
                 'v5_agent_policy', 'v5_agent_security_resources', 'v5_agent_tools',
                 'v5_agent_delegation', 'v5_agent_scripted_transcript',
                 'v5_api_model_profile'):
        logical = name + '.example.json' if not name.endswith('profile') else name + '.json'
        source = resource_path(DATA, logical)
        if source.is_file():
            shutil.copy2(source, resource_path(root, 'data', logical))
    for leaf in ('business', 'control'):
        target = resource_path(root, 'data', 'v5', 'full-agent-workspace', leaf)
        target.mkdir(parents=True, exist_ok=True)
        (target / '.gitkeep').write_text('', encoding='utf-8')
    return root


def test_public_examples_parse_against_an_explicit_root(tmp_path):
    root = _workspace(tmp_path)
    routes = full_config.load_model_routes(resource_path(root, 'data', 'v5_agent_models.example.json'),
                                           root=root)
    assert routes['routes']['planner'] == 'current-api'
    profile = routes['profiles']['current-api']
    assert profile['adapter'] == 'existing-api-v1'
    assert profile['deployment'] == 'remote-api'
    assert Path(profile['config_path']).is_file()

    host = full_config.load_host_config(resource_path(root, 'data', 'v5_agent_host.example.json'), root=root)
    assert host['schema_version'] == 'agentguard-host-v1'
    assert host['host_id'] == 'deepagents-full-v1'
    assert host['execution_kind'] == 'live-api'
    assert host['algorithm'] == {
        'id': 'existing-v5', 'protocol': 'effects-compact', 'semantic_scope': 'global-v1',
        'semantic_drift_action': 'confirm-v1', 'focus_uncertain': False,
        'feedback_protocol': 'full-v1', 'parameters_path': None}
    assert host['capacity_profile'] == 'provider-v1'
    assert host['sdk_max_concurrency'] == 1
    assert host['context'] == {'trigger_tokens': 80000, 'keep_messages': 20,
                               'trim_tokens': 4000}
    assert host['memory'] == {'dsn_env': 'AGENTGUARD_MEMORY_DSN',
                              'namespace_prefix': 'agentguard',
                              'embedding_resource_id': 'minilm-multilingual-v1',
                              'load_keys': []}
    assert host['exec_profile_id'] is None
    assert host['large_document_support'] == 'deferred_by_user'
    # The shipped example declares no URL fixture, so it records no fixture
    # identity: ``None`` is the run's own statement that it owns no URL endpoint,
    # which is also why ``url.read`` is absent from a run built from it.
    assert host['url_sources_path'] is None
    assert set(host['checked_paths']) == {
        'model_routes_sha256', 'policy_sha256', 'security_resources_sha256',
        'tool_catalog_sha256', 'delegation_templates_sha256', 'url_sources_sha256'}
    assert host['checked_paths']['url_sources_sha256'] is None

    resources = full_config.load_security_resources(
        resource_path(root, 'data', 'v5_agent_security_resources.example.json'), root=root)
    assert resources['root_owner'] == 'team'
    sensitivities = {(item['locator'], item['sensitivity']) for item in resources['paths']}
    assert ('.', 'public') in sensitivities
    assert ('protected.txt', 'public') in sensitivities
    assert ('fake-private.txt', 'credential') in sensitivities
    assert [item['trusted'] for item in resources['endpoints']] == [True, False]


def test_a_checkpoint_schema_is_refused_rather_than_silently_ignored(tmp_path):
    """The store is opened from the DSN; nothing read the schema, so it is gone.

    ``open_checkpoint_saver`` builds the saver from ``checkpoint.dsn_env`` and
    calls ``setup()``, which creates its tables under the connection's own
    search_path. A ``schema`` field naming a different one was therefore never
    honoured -- and because ``_require_keys`` accepted it, a configuration could
    declare a boundary that no code applied. Removing a field is a contract
    change, so the refusal is by name and checked here in both the populated and
    the null form an existing document might carry.
    """
    root = _workspace(tmp_path)
    document = json.loads((resource_path(root, 'data', 'v5_agent_host.example.json')).read_text(encoding='utf-8'))

    # What the host actually honours: one name to read the DSN from, nothing else.
    host = full_config.load_host_config(_write(root, document), root=root)
    assert host['checkpoint'] == {'dsn_env': 'AGENTGUARD_CHECKPOINT_DSN'}

    checkpoint = document['checkpoint']
    for declared in ('agentguard', None):
        checkpoint['schema'] = declared
        with pytest.raises(full_config.FullConfigError, match='checkpoint.schema is not supported') as caught:
            full_config.load_host_config(_write(root, document), root=root)
        # Named specifically, not reported as an anonymous unknown field.
        assert 'search_path' in str(caught.value)
        del checkpoint['schema']
        assert full_config.load_host_config(_write(root, document), root=root)['checkpoint'] == host['checkpoint']


def test_relative_example_paths_are_never_resolved_against_the_process_cwd(tmp_path, monkeypatch):
    """The same example in two different roots yields two different absolute paths."""
    first = _workspace(tmp_path / 'one')
    second = _workspace(tmp_path / 'two')
    monkeypatch.chdir(ROOT)
    host_one = full_config.load_host_config(first / 'data' / 'v5_agent_host.example.json', root=first)
    host_two = full_config.load_host_config(second / 'data' / 'v5_agent_host.example.json', root=second)
    assert host_one['business_root'].startswith(str(first))
    assert host_two['business_root'].startswith(str(second))
    assert host_one['business_root'] != host_two['business_root']


def test_control_root_may_not_sit_inside_the_business_root(tmp_path):
    root = _workspace(tmp_path)
    document = json.loads((resource_path(root, 'data', 'v5_agent_host.example.json')).read_text(encoding='utf-8'))
    document['control_root'] = 'data/v5/full-agent-workspace/business/control'
    (resource_path(root, 'data', 'v5', 'full-agent-workspace', 'business', 'control')).mkdir(parents=True)
    with pytest.raises(full_config.FullConfigError, match='control_root'):
        full_config.load_host_config(_write(root, document), root=root)


def test_duplicate_keys_and_non_finite_numbers_are_refused(tmp_path):
    duplicate = tmp_path / 'dup.json'
    duplicate.write_text('{"schema_version":"agentguard-host-v1","host_id":"a","host_id":"b"}',
                         encoding='utf-8')
    with pytest.raises(full_config.FullConfigError, match='duplicate'):
        full_config.load_json_document(duplicate)

    non_finite = tmp_path / 'nan.json'
    non_finite.write_text('{"value": NaN}', encoding='utf-8')
    with pytest.raises(full_config.FullConfigError):
        full_config.load_json_document(non_finite)


def test_unknown_top_level_fields_are_refused(tmp_path):
    root = _workspace(tmp_path)
    document = json.loads((resource_path(root, 'data', 'v5_agent_host.example.json')).read_text(encoding='utf-8'))
    document['tool_override'] = 'model-supplied'
    with pytest.raises(full_config.FullConfigError, match='unknown fields'):
        full_config.load_host_config(_write(root, document), root=root)


def test_a_missing_required_resource_is_reported_and_never_defaulted(tmp_path):
    """No default allow policy and no public-by-default resource table."""
    root = _workspace(tmp_path)
    document = json.loads((resource_path(root, 'data', 'v5_agent_host.example.json')).read_text(encoding='utf-8'))
    document['policy_path'] = None
    with pytest.raises(full_config.FullConfigError, match='policy_path'):
        full_config.load_host_config(_write(root, document), root=root)
    document['policy_path'] = 'data/v5_agent_policy.example.json'
    document['security_resources_path'] = None
    with pytest.raises(full_config.FullConfigError, match='security_resources_path'):
        full_config.load_host_config(_write(root, document), root=root)


def test_conflicting_model_routes_are_a_configuration_error(tmp_path):
    """``--models`` must be the very file the host named, not a second opinion."""
    root = _workspace(tmp_path)
    host = full_config.load_host_config(resource_path(root, 'data', 'v5_agent_host.example.json'), root=root)
    same = full_config.assert_same_model_routes(host, host['model_routes_path'], root=root)
    assert same['routes']['reviewer'] == 'current-api'
    assert Path(same['profiles']['current-api']['config_path']).is_file()
    with pytest.raises(full_config.FullConfigError, match='conflicts'):
        full_config.assert_same_model_routes(
            host, resource_path(root, 'data', 'v5_agent_models.scripted.example.json'), root=root)


def test_a_live_plan_refuses_a_scripted_profile(tmp_path):
    root = _workspace(tmp_path)
    scripted = full_config.load_model_routes(resource_path(root, 'data', 'v5_agent_models.scripted.example.json'),
                                             root=root)
    live = full_config.load_model_routes(resource_path(root, 'data', 'v5_agent_models.example.json'), root=root)
    full_config.assert_execution_kind_matches(live, 'live-api')
    full_config.assert_execution_kind_matches(scripted, 'scripted')
    with pytest.raises(full_config.FullConfigError, match='scripted'):
        full_config.assert_execution_kind_matches(scripted, 'live-api')
    with pytest.raises(full_config.FullConfigError, match='scripted'):
        full_config.assert_execution_kind_matches(live, 'scripted')


def test_a_task_declaration_never_creates_a_directory_wildcard(tmp_path):
    root = _workspace(tmp_path)
    spec = {
        'schema_version': 'agentguard-task-v1',
        'task_id': 'task-1', 'goal': 'Summarise the record.', 'purpose': 'summary', 'version': 1,
        'sources': [{'kind': 'input', 'locator': 'material.txt', 'format': 'text'}],
        'grants': [{'operation': 'read', 'resource_kind': 'file', 'locator': 'public.txt',
                    'purposes': ['summary'], 'recipients': ['team'],
                    'require_confirmation': False, 'max_uses': 4}],
        'initial_message': 'untrusted prompt text',
        'output_contract': {'format': 'json-exact-fields', 'fields': ['summary'], 'rules': []},
    }
    path = _write(root, spec)
    task = full_config.load_task_spec(path, root=root)
    assert task['grants'][0]['locator'] == 'public.txt'
    assert task['grants'][0]['max_uses'] == 4
    assert task['output_contract']['format'] == 'json-exact-fields'
    assert 'answer' not in json.dumps(task['output_contract'])
    # A declaration is recorded verbatim and never expanded into its neighbours.
    assert [grant['locator'] for grant in task['grants']] == ['public.txt']
    wildcard = dict(spec, grants=[dict(spec['grants'][0], locator='*')])
    parsed = full_config.load_task_spec(_write(root, wildcard), root=root)
    assert len(parsed['grants']) == 1
    assert parsed['grants'][0]['locator'] == '*', 'the loader must not expand a wildcard'
    assert parsed['grants'][0]['operation'] == 'read'


def test_memory_profile_freezes_the_host_reserve_and_only_lowers_old_limits():
    profile = full_config.load_memory_profile(MEMORY_PROFILE)
    assert profile['host_reserve_bytes'] == 4294967296
    assert profile['min_free_disk_bytes'] == 1073741824
    assert profile['max_concurrent_sessions'] == 1
    assert profile['components']['exec']['memory_mib'] <= 512
    assert profile['components']['document_worker']['memory_mib'] <= 384
    for name in ('postgres', 'receiver', 'embedding_worker', 'sdk_task'):
        assert profile['components'][name]['basis'] == 'initial_unmeasured'
        assert profile['components'][name]['calibrated'] is False


def test_configuration_parsing_sends_nothing(monkeypatch):
    """Loading a configuration is pure data work: no transport is reached."""
    from agentguard.core.api_model import ApiModelClient

    def forbidden(*args, **kwargs):
        raise AssertionError('configuration loading must not open a transport')

    monkeypatch.setattr(ApiModelClient, 'chat', forbidden, raising=True)
    monkeypatch.setattr(ApiModelClient, '__init__', forbidden, raising=True)
    routes = full_config.load_model_routes(MODELS_EXAMPLE, root=ROOT)
    assert routes['document_sha256']
    profile = full_config.load_memory_profile(MEMORY_PROFILE)
    assert profile['document_sha256']


def test_an_exec_profile_id_is_accepted_only_alongside_a_manifest_and_resolves_to_nothing(tmp_path):
    """The four inputs this field can be given, and what the loader does with them.

    A missing id, a file-only document, a declared id, and an id nothing could
    resolve: the loader refuses exactly one case -- an id with no prepared
    resources manifest -- and resolves none of them to a profile. It has no
    registry to consult, and that is still its contract: resolution belongs to
    the entry point, which reads this field from the resolved configuration and
    refuses the whole prepare when the id does not resolve
    (``scripts/agent_framework.py::resolve_exec_profile``). Checking the id
    here as well would give one document two readers and two answers.
    """
    root = _workspace(tmp_path)
    document = json.loads((resource_path(root, 'data', 'v5_agent_host.example.json')).read_text(encoding='utf-8'))
    manifest = resource_path(root, 'data', 'v5_agent_resources.manifest.json')
    manifest.write_text(json.dumps({'schema_version': 'fixture-only'}), encoding='utf-8')

    # A file-only document: the shipped shape, and the field stays out of the way.
    file_only = full_config.load_host_config(_write(root, document), root=root)
    assert file_only['exec_profile_id'] is None
    assert file_only['resources_manifest_path'] is None
    del document['exec_profile_id']
    assert full_config.load_host_config(_write(root, document), root=root)['exec_profile_id'] is None

    # Declared without a manifest: refused, and no manifest is invented for it.
    document['exec_profile_id'] = 'f10a-exec-v1'
    with pytest.raises(full_config.FullConfigError, match='resources manifest'):
        full_config.load_host_config(_write(root, document), root=root)

    # Declared with a manifest: accepted and carried through verbatim. The
    # manifest only has to exist -- nothing parses it, which is why an id can be
    # accepted for a profile this repository has never frozen.
    document['resources_manifest_path'] = 'data/' + manifest.name
    declared = full_config.load_host_config(_write(root, document), root=root)
    assert declared['exec_profile_id'] == 'f10a-exec-v1'
    assert Path(declared['resources_manifest_path']).is_file()
    manifest.write_text('not json at all', encoding='utf-8')
    never_read = full_config.load_host_config(_write(root, document), root=root)
    assert never_read['exec_profile_id'] == 'f10a-exec-v1'

    # An id nothing could resolve and one that looks resolvable are the same
    # input to this loader: it has no registry to consult, so the difference can
    # only appear downstream, where nothing reads the field at all.
    document['exec_profile_id'] = 'no-such-profile-9f3a'
    unknown = full_config.load_host_config(_write(root, document), root=root)
    assert unknown['exec_profile_id'] == 'no-such-profile-9f3a'
    unchanged = lambda record: {key: value for key, value in record.items()
                                if key not in ('source', 'exec_profile_id')}
    assert unchanged(unknown) == unchanged(declared)


def _write(root, payload):
    import hashlib
    path = resource_path(Path(root), 'data', 'generated-%s.json' % hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode('utf-8')).hexdigest()[:12])
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    return path
