"""Configuration contract tests for the v6.3 source extensions.

The default must be exactly the v6.2 behaviour (both extensions off); values are
fixed identifiers, never module paths or expressions.
"""
import hashlib
import json

import pytest

from agentguard.provenance.config import (
    INTERNAL_LINEAGE,
    RETURN_BRIDGE,
    SCHEMA,
    SourceExtensionConfigError,
    extension_enabled,
    normalize_source_extensions,
    require_resume_compatible,
    source_extension_code_identity,
    source_extensions_identity,
)


def test_missing_field_and_missing_keys_default_to_off():
    expected = {'return_bridge': 'off', 'internal_lineage': 'off'}
    assert normalize_source_extensions(None) == expected
    assert normalize_source_extensions({}) == expected
    assert normalize_source_extensions({'return_bridge': 'off'}) == expected
    assert normalize_source_extensions({'internal_lineage': 'off'}) == expected


def test_supported_combinations_are_preserved_and_fixed_shape():
    for bridge in ('off', 'team3-v1'):
        for lineage in ('off', 'team3-v2'):
            result = normalize_source_extensions(
                {'internal_lineage': lineage, 'return_bridge': bridge})
            assert result == {RETURN_BRIDGE: bridge, INTERNAL_LINEAGE: lineage}
            assert list(result) == [RETURN_BRIDGE, INTERNAL_LINEAGE]


def test_normalisation_returns_a_new_mapping():
    raw = {'return_bridge': 'team3-v1'}
    result = normalize_source_extensions(raw)
    result['return_bridge'] = 'off'
    assert raw == {'return_bridge': 'team3-v1'}
    assert normalize_source_extensions(raw)['return_bridge'] == 'team3-v1'


@pytest.mark.parametrize('raw', [
    {'plugin': 'off'},
    {'return_bridge': 'off', 'internal_lineage': 'off', 'extra': 'off'},
    {'return_bridge': 'off', 'nested': {'internal_lineage': 'team3-v2'}},
    {'return_bridge': 'off', 'return_bridge ': 'off'},
])
def test_unknown_keys_are_refused(raw):
    with pytest.raises(SourceExtensionConfigError, match='unknown fields'):
        normalize_source_extensions(raw)


@pytest.mark.parametrize('raw', [
    [],
    'off',
    1,
    True,
    ('off', 'off'),
])
def test_non_object_shapes_are_refused(raw):
    with pytest.raises(SourceExtensionConfigError, match='must be an object'):
        normalize_source_extensions(raw)


@pytest.mark.parametrize('value', [
    'on', 'ON', 'Off', ' team3-v2', 'team3-v2 ', '', 'true', '1',
    'agentguard.provenance.internal_lineage', 'agentguard.provenance.internal_lineage:install',
    'off or team3-v2', 'team2-v1', 'team3-v3',
    None, True, False, 0, 1, ['team3-v2'], {'name': 'team3-v2'},
])
def test_internal_lineage_values_are_fixed(value):
    with pytest.raises(SourceExtensionConfigError,
                       match='source_extensions.internal_lineage'):
        normalize_source_extensions({'internal_lineage': value})


@pytest.mark.parametrize('value', [
    'on', 'team3-v2', 'team3-v3', 'return-bridge', '', None, True, 1,
    'agentguard.provenance.return_bridge', ['team3-v1'],
])
def test_return_bridge_values_are_fixed(value):
    with pytest.raises(SourceExtensionConfigError,
                       match='source_extensions.return_bridge'):
        normalize_source_extensions({'return_bridge': value})


def test_identity_is_schema_tagged_and_changes_with_selection():
    off = source_extensions_identity(None)
    assert off == {'schema': SCHEMA,
                   'values': {'return_bridge': 'off', 'internal_lineage': 'off'}}
    lineage = source_extensions_identity({'internal_lineage': 'team3-v2'})
    bridge = source_extensions_identity({'return_bridge': 'team3-v1'})
    assert lineage != off and bridge != off and lineage != bridge
    assert lineage['values']['return_bridge'] == 'off'


def test_extension_enabled_reads_normalised_values():
    assert extension_enabled(None, 'internal_lineage') is False
    assert extension_enabled({'internal_lineage': 'team3-v2'}, 'internal_lineage') is True
    assert extension_enabled({'return_bridge': 'team3-v1'}, 'return_bridge') is True
    with pytest.raises(SourceExtensionConfigError, match='unknown source extension'):
        extension_enabled(None, 'module_path')


def test_resume_is_refused_only_when_internal_lineage_is_enabled():
    assert require_resume_compatible(None, resume={'document': {}}) == {
        'return_bridge': 'off', 'internal_lineage': 'off'}
    # The return bridge is a separate decision and is not refused here.
    assert require_resume_compatible({'return_bridge': 'team3-v1'},
                                     resume={'document': {}})['return_bridge'] == 'team3-v1'
    with pytest.raises(SourceExtensionConfigError, match='resumed session'):
        require_resume_compatible({'internal_lineage': 'team3-v2'},
                                  resume={'document': {}})


def test_plan_identity_payload_changes_through_canonical_form():
    from agentguard.core import full_config
    off = full_config.canonical_bytes(
        {'resolved_host_config': {'source_extensions': normalize_source_extensions(None)}})
    on = full_config.canonical_bytes(
        {'resolved_host_config': {'source_extensions': normalize_source_extensions(
            {'internal_lineage': 'team3-v2'})}})
    assert off != on
    assert b'"internal_lineage":"team3-v2"' in on


def test_code_identity_is_deterministic_and_hashes_every_extension_module():
    first = source_extension_code_identity()
    second = source_extension_code_identity()
    assert first == second
    assert first['schema'] == 'agentguard-source-extension-code-v1'
    assert set(first['files']) == {
        'internal_lineage.py', 'internal_lineage_audit.py', 'sdk_audit.py',
        'host_export.py', 'config.py'}
    for digest in first['files'].values():
        assert len(digest) == 64
        int(digest, 16)
    canonical = json.dumps(first['files'], ensure_ascii=False, sort_keys=True,
                           separators=(',', ':')).encode('utf-8')
    assert first['sha256'] == hashlib.sha256(canonical).hexdigest()


def test_full_config_wiring_contract_when_present():
    """The main agent owns full_config.py; this checks the wired contract.

    The accepted values must be identical to this module's fixed table and the
    normalised mapping must be part of the validated host document, which is
    what carries it into ``resolved-config.json`` and the frozen plan.
    """
    from agentguard.core import full_config
    if 'source_extensions' not in getattr(full_config, '_HOST_FIELDS', ()):
        pytest.skip('full_config source_extensions wiring is owned by the main agent')
    assert full_config._SOURCE_EXTENSION_FIELDS == {'return_bridge', 'internal_lineage'}
    assert {name: set(values) for name, values in
            full_config._SOURCE_EXTENSION_VALUES.items()} == {
        RETURN_BRIDGE: {'off', 'team3-v1'},
        INTERNAL_LINEAGE: {'off', 'team3-v2'}}
    import inspect
    text = inspect.getsource(full_config.validate_full_config)
    assert "'source_extensions': source_extensions" in text


def test_host_build_refuses_bad_or_resumed_extension_before_resources(tmp_path):
    from agentguard.core import deepagents_host
    build = getattr(deepagents_host, '_build_agent_session', None)
    if build is None:  # pragma: no cover - public build delegates to it today
        pytest.skip('private composition root is unavailable')
    source = __import__('inspect').getsource(build)
    if 'source_extensions' not in source:
        pytest.skip('deepagents_host source_extensions wiring is owned by the main agent')
    assert 'require_resume_compatible' in source
    from agentguard.provenance.config import SourceExtensionConfigError
    config = {'business_root': str(tmp_path),
              'source_extensions': {'internal_lineage': 'team3-v2'}}
    with pytest.raises(SourceExtensionConfigError, match='resumed session'):
        deepagents_host._build_agent_session(
            config, gateway=None, directory=tmp_path, resume={'document': {}})
    bad = {'business_root': str(tmp_path),
           'source_extensions': {'internal_lineage': 'on'}}
    with pytest.raises(ValueError, match='source_extensions.internal_lineage'):
        deepagents_host._build_agent_session(bad, gateway=None, directory=tmp_path)


def test_validated_host_document_records_default_off_and_selected_values(tmp_path):
    from agentguard.core import full_config
    if 'source_extensions' not in getattr(full_config, '_HOST_FIELDS', ()):
        pytest.skip('full_config source_extensions wiring is owned by the main agent')
    from tests.full_test_support import full_workspace
    workspace = full_workspace(tmp_path)
    default = workspace.host()
    assert default['source_extensions'] == {'return_bridge': 'off',
                                            'internal_lineage': 'off'}
    selected = workspace.host(source_extensions={'internal_lineage': 'team3-v2'})
    assert selected['source_extensions'] == {'return_bridge': 'off',
                                             'internal_lineage': 'team3-v2'}
    with pytest.raises(full_config.FullConfigError,
                       match='source_extensions.internal_lineage'):
        workspace.host(source_extensions={'internal_lineage': 'on'})
    with pytest.raises(full_config.FullConfigError, match='unknown fields'):
        workspace.host(source_extensions={'module': 'agentguard.provenance.internal_lineage'})
