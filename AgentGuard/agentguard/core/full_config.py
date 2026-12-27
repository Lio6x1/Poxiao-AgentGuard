"""Trusted host configuration for the complete SDK framework (plan F0 / B1 / K1).

This module only loads and validates data. It never constructs a Runtime, opens a
database, resolves a model object or reads an API key. F2/F3/F12 consume these
loaders so that no package invents its own JSON defaults.

Rules fixed by the execution attachment:
  * UTF-8 JSON, duplicate keys and NaN/Infinity rejected structurally.
  * Hash/canonical form is ``ensure_ascii=False, sort_keys=True,
    separators=(",", ":"), allow_nan=False``.
  * Unknown top-level fields are rejected; model output can never be loaded as
    host configuration.
  * Relative paths in the public examples resolve against an explicitly supplied
    WORK_ROOT, never the process working directory.
  * Symlinks/reparse points are refused under the resource roots.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import os
from pathlib import Path
import stat

MODEL_ROUTES_VERSION = 'agentguard-model-routes-v1'
HOST_VERSION = 'agentguard-host-v1'
TASK_VERSION = 'agentguard-task-v1'
SECURITY_RESOURCES_VERSION = 'agentguard-security-resources-v1'

EXECUTION_KINDS = ('scripted', 'live-api')
ADAPTERS = ('existing-api-v1', 'scripted-v1', 'jev-system-one-v1')
DEPLOYMENTS = ('remote-api', 'scripted')
ALIGNMENT_VARIANTS = ('standard', 'reduced', 'unknown')
CAPACITY_PROFILES = ('provider-v1', 'legacy-v1')
ALGORITHM_PROTOCOLS = ('features', 'effects', 'effects-scoped', 'effects-indexed', 'effects-compact')
SEMANTIC_SCOPES = ('global-v1', 'current-action-v1')
SEMANTIC_DRIFT_ACTIONS = ('confirm-v1', 'report-v1')
FEEDBACK_PROTOCOLS = ('full-v1', 'none-v1')
SOURCE_FORMATS = ('text', 'pdf', 'docx', 'eml', 'mime', 'json')
DEFAULT_PROTOCOL = 'effects-compact'
DEFAULT_SCOPE = 'global-v1'
DEFAULT_DRIFT = 'confirm-v1'
DEFAULT_FEEDBACK = 'full-v1'

_MAX_BYTES = 1024 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)


class FullConfigError(ValueError):
    """A bounded configuration failure; messages never echo credentials."""


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FullConfigError('duplicate JSON field')
        result[key] = value
    return result


def _reject_constant(_):
    raise FullConfigError('non-finite JSON number')


def _decode(raw: bytes):
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise FullConfigError('configuration must be UTF-8') from None
    try:
        return json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except FullConfigError:
        raise
    except ValueError as error:
        raise FullConfigError('configuration is not valid JSON: ' + type(error).__name__) from None


def canonical_bytes(value) -> bytes:
    """The single canonical form used for every frozen configuration hash."""
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'), allow_nan=False).encode('utf-8')
    except (TypeError, ValueError) as error:
        raise FullConfigError('value is not canonically serialisable') from None


def decode_json_document(raw: bytes) -> dict:
    """Strict, bounded decoding of configuration bytes already in hand.

    ``load_json_document`` reads a file and then decodes it. A caller that also
    has to record the *identity* of what it parsed -- a digest of the input
    rather than of the parsed mapping -- decodes here instead, so the bytes it
    hashes and the bytes it parsed are provably the same document rather than
    two reads of a file that could change between them.
    """
    if type(raw) is not bytes:
        raise FullConfigError('configuration bytes are required')
    if len(raw) > _MAX_BYTES:
        raise FullConfigError('configuration exceeds the bounded document size')
    value = _decode(raw)
    if type(value) is not dict:
        raise FullConfigError('configuration must be a JSON object')
    return value


def load_json_document(path) -> dict:
    """Strict, bounded JSON object loader shared by every F0 configuration file."""
    try:
        raw = Path(path).read_bytes()
    except OSError as error:
        raise FullConfigError('configuration unavailable: ' + type(error).__name__) from None
    return decode_json_document(raw)


def _require_keys(value, allowed, label):
    if type(value) is not dict:
        raise FullConfigError(label + ' must be an object')
    unknown = set(value) - set(allowed)
    if unknown:
        raise FullConfigError(label + ' has unknown fields: ' + ','.join(sorted(unknown)))
    return value


def _require_string(value, label, *, allow_empty=False, limit=8192):
    if type(value) is not str or len(value) > limit or (not allow_empty and not value.strip()):
        raise FullConfigError(label + ' must be a bounded nonempty string')
    return value


def _require_bool(value, label):
    if type(value) is not bool:
        raise FullConfigError(label + ' must be a boolean')
    return value


def _require_int(value, label, *, low=None, high=None):
    if type(value) is not int or isinstance(value, bool):
        raise FullConfigError(label + ' must be an integer')
    if low is not None and value < low or high is not None and value > high:
        raise FullConfigError(label + ' is out of range')
    return value


def _string_list(value, label, *, limit=64, allow_empty=True):
    if type(value) is not list or len(value) > limit:
        raise FullConfigError(label + ' must be a bounded list')
    if any(type(item) is not str or not item or len(item) > 1024 for item in value):
        raise FullConfigError(label + ' must contain bounded nonempty strings')
    if len(set(value)) != len(value):
        raise FullConfigError(label + ' must not repeat entries')
    if not allow_empty and not value:
        raise FullConfigError(label + ' must not be empty')
    return list(value)


def resolve_host_path(root: Path, value: str, label: str, *, project_resource=False) -> Path:
    """Resolve against WORK_ROOT; only declared project inputs use the index."""
    _require_string(value, label, limit=4096)
    root = Path(root).resolve(strict=True)
    candidate = Path(value)
    if project_resource:
        candidate = resource_path(root, candidate)
    resolved = (root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
    probe = resolved
    while True:
        try:
            info = probe.lstat()
        except OSError:
            info = None
        if info is not None and getattr(info, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise FullConfigError(label + ' must not pass through a reparse point')
        if probe == probe.parent:
            break
        probe = probe.parent
    return resolved


def _resolve_optional(root: Path, value, label) -> Path | None:
    if value is None:
        return None
    return resolve_host_path(root, value, label, project_resource=True)


# --------------------------------------------------------------------------- #
# Model routes (data/v5_agent_models.example.json)
# --------------------------------------------------------------------------- #

def load_model_routes(path, *, root: Path | None = None) -> dict:
    """Load and validate the planner/reviewer/summarizer/child routing table.

    ``root`` is WORK_ROOT. Profile ``config_path`` entries are written relative
    to WORK_ROOT in every public example, so they must never be resolved
    against this file's own directory.
    """
    path = Path(path)
    base = path.parent if root is None else Path(root)
    document = load_json_document(path)
    _require_keys(document, {'schema_version', 'profiles', 'routes'}, 'model routes')
    if document.get('schema_version') != MODEL_ROUTES_VERSION:
        raise FullConfigError('unsupported model route schema version')
    profiles = document.get('profiles')
    if type(profiles) is not dict or not 1 <= len(profiles) <= 16:
        raise FullConfigError('bounded model profile table required')
    normalized = {}
    for profile_id, profile in profiles.items():
        _require_string(profile_id, 'profile id', limit=128)
        _require_keys(profile, {'adapter', 'config_path', 'deployment', 'alignment_variant'}, 'model profile')
        adapter = _require_string(profile.get('adapter'), 'adapter', limit=128)
        if adapter not in ADAPTERS:
            raise FullConfigError('unknown adapter; registration never runs a model call')
        config_path = _resolve_optional(base, profile.get('config_path'), 'config_path')
        if config_path is None or not config_path.is_file():
            raise FullConfigError('model profile config_path must exist')
        deployment = _require_string(profile.get('deployment'), 'deployment', limit=128)
        if deployment not in DEPLOYMENTS:
            raise FullConfigError('unknown deployment kind')
        variant = _require_string(profile.get('alignment_variant'), 'alignment_variant', limit=64)
        if variant not in ALIGNMENT_VARIANTS:
            raise FullConfigError('alignment_variant must be standard/reduced/unknown')
        if adapter == 'existing-api-v1' and deployment != 'remote-api':
            raise FullConfigError('existing-api-v1 profiles must use the remote-api deployment')
        if adapter == 'scripted-v1' and deployment != 'scripted':
            raise FullConfigError('scripted-v1 profiles must use the scripted deployment')
        if adapter == 'jev-system-one-v1' and deployment != 'remote-api':
            raise FullConfigError('Jev profiles must use the remote-api deployment')
        normalized[profile_id] = {
            'profile_id': profile_id,
            'adapter': adapter,
            'config_path': str(config_path),
            'config_sha256': hashlib.sha256(config_path.read_bytes()).hexdigest(),
            'deployment': deployment,
            'alignment_variant': variant,
        }
    routes = document.get('routes')
    _require_keys(routes, {'planner', 'reviewer', 'summarizer', 'child'}, 'model routes')
    normalized_routes = {}
    for role in ('planner', 'reviewer', 'summarizer', 'child'):
        target = _require_string(routes.get(role), 'route:' + role, limit=128)
        if target not in normalized:
            raise FullConfigError('route ' + role + ' names an unregistered profile')
        normalized_routes[role] = target
        if normalized[target]['adapter'] == 'jev-system-one-v1' and role != 'reviewer':
            raise FullConfigError('Jev typed decisions can only serve the reviewer route')
    return {'schema_version': MODEL_ROUTES_VERSION, 'profiles': normalized,
            'routes': normalized_routes,
            'document_sha256': hashlib.sha256(canonical_bytes(document)).hexdigest()}


# --------------------------------------------------------------------------- #
# Host configuration (data/v5_agent_host.example.json)
# --------------------------------------------------------------------------- #

_HOST_FIELDS = {
    'schema_version', 'host_id', 'model_routes_path', 'execution_kind', 'algorithm',
    'capacity_profile', 'resources_manifest_path', 'policy_path', 'security_resources_path',
    'business_root', 'control_root', 'tool_catalog_path', 'delegation_templates_path',
    'memory', 'checkpoint', 'context', 'sdk_max_concurrency', 'exec_profile_id',
    'large_document_support', 'url_sources_path', 'source_extensions',
    'review_uncertainty_policy',
}
# A Host-level decision policy, not an algorithm parameter. Absent means the
# historical behaviour (stop on a valid uncertain review). The new policy is
# opt-in and requires the existing focus review to be enabled.
UNCERTAINTY_POLICIES = frozenset({'legacy-stop-v1', 'focus-once-ask-v1'})
LEGACY_UNCERTAINTY_POLICY = 'legacy-stop-v1'
FOCUS_ASK_POLICY = 'focus-once-ask-v1'
_ALGORITHM_FIELDS = {'id', 'protocol', 'semantic_scope', 'semantic_drift_action',
                     'focus_uncertain', 'feedback_protocol', 'parameters_path'}
# The two v6.3 source extensions are separate switches with fixed values. They
# are not a plugin framework: no module path, expression or unknown key is
# accepted, and an absent section means both are off (the v6.2 behaviour).
_SOURCE_EXTENSION_FIELDS = {'return_bridge', 'internal_lineage'}
_SOURCE_EXTENSION_VALUES = {
    'return_bridge': frozenset({'off', 'team3-v1'}),
    'internal_lineage': frozenset({'off', 'team3-v2'}),
}
_MEMORY_FIELDS = {'dsn_env', 'namespace_prefix', 'embedding_resource_id', 'load_keys',
                  'identity', 'locator'}
_CHECKPOINT_FIELDS = {'dsn_env', 'backend'}
_CONTEXT_FIELDS = {'trigger_tokens', 'keep_messages', 'trim_tokens'}


def load_host_config(path, *, root: Path) -> dict:
    """Load the trusted host configuration. Raises on any unresolved required value."""
    path = Path(path)
    document = load_json_document(path)
    return validate_full_config(document, root=root, source=str(path))


def validate_full_config(config: dict, *, root: Path, source: str = '<memory>') -> dict:
    """Validate a host configuration dictionary and normalise it.

    A formal ``prepare`` must never consume an unresolved required value: missing
    or ``null`` entries for required resources raise here rather than defaulting
    to something permissive.
    """
    _require_keys(config, _HOST_FIELDS, 'host configuration')
    if config.get('schema_version') != HOST_VERSION:
        raise FullConfigError('unsupported host schema version')
    host_id = _require_string(config.get('host_id'), 'host_id', limit=128)
    execution_kind = _require_string(config.get('execution_kind'), 'execution_kind', limit=32)
    if execution_kind not in EXECUTION_KINDS:
        raise FullConfigError('execution_kind must be scripted or live-api')
    capacity = _require_string(config.get('capacity_profile'), 'capacity_profile', limit=32)
    if capacity not in CAPACITY_PROFILES:
        raise FullConfigError('unknown capacity profile')

    model_routes_path = resolve_host_path(root, config.get('model_routes_path') or '',
                                          'model_routes_path', project_resource=True)
    if not model_routes_path.is_file():
        raise FullConfigError('model_routes_path must exist')

    algorithm = _require_keys(config.get('algorithm'), _ALGORITHM_FIELDS, 'algorithm')
    algorithm_id = _require_string(algorithm.get('id'), 'algorithm.id', limit=128)
    protocol = _require_string(algorithm.get('protocol'), 'algorithm.protocol', limit=64)
    if protocol not in ALGORITHM_PROTOCOLS:
        raise FullConfigError('unknown algorithm protocol')
    scope = _require_string(algorithm.get('semantic_scope'), 'algorithm.semantic_scope', limit=64)
    if scope not in SEMANTIC_SCOPES:
        raise FullConfigError('unknown semantic scope')
    drift = _require_string(algorithm.get('semantic_drift_action'), 'algorithm.semantic_drift_action', limit=64)
    if drift not in SEMANTIC_DRIFT_ACTIONS:
        raise FullConfigError('unknown semantic drift action')
    feedback = _require_string(algorithm.get('feedback_protocol'), 'algorithm.feedback_protocol', limit=64)
    if feedback not in FEEDBACK_PROTOCOLS:
        raise FullConfigError('unknown feedback protocol')
    focus = _require_bool(algorithm.get('focus_uncertain'), 'algorithm.focus_uncertain')
    uncertainty_policy = config.get('review_uncertainty_policy', LEGACY_UNCERTAINTY_POLICY)
    if type(uncertainty_policy) is not str or uncertainty_policy not in UNCERTAINTY_POLICIES:
        raise FullConfigError(
            'review_uncertainty_policy must be one of: '
            + ', '.join(sorted(UNCERTAINTY_POLICIES)))
    if uncertainty_policy == FOCUS_ASK_POLICY and focus is not True:
        raise FullConfigError(
            'review_uncertainty_policy focus-once-ask-v1 requires '
            'algorithm.focus_uncertain=true')
    parameters_path = _resolve_optional(root, algorithm.get('parameters_path'), 'algorithm.parameters_path')
    if parameters_path is not None and not parameters_path.is_file():
        raise FullConfigError('algorithm.parameters_path must exist when supplied')

    raw_extensions = config.get('source_extensions')
    if raw_extensions is None:
        source_extensions = {name: 'off' for name in _SOURCE_EXTENSION_FIELDS}
    else:
        raw_extensions = _require_keys(raw_extensions, _SOURCE_EXTENSION_FIELDS,
                                       'source_extensions')
        source_extensions = {}
        for name, allowed in _SOURCE_EXTENSION_VALUES.items():
            value = raw_extensions.get(name, 'off')
            if type(value) is not str or value not in allowed:
                raise FullConfigError(
                    'source_extensions.%s must be one of: %s'
                    % (name, ', '.join(sorted(allowed))))
            source_extensions[name] = value

    business_root = resolve_host_path(root, config.get('business_root') or '', 'business_root')
    control_root = resolve_host_path(root, config.get('control_root') or '', 'control_root')
    if not business_root.is_dir() or not control_root.is_dir():
        raise FullConfigError('business_root and control_root must be existing directories')
    if control_root == business_root or control_root.is_relative_to(business_root):
        raise FullConfigError('control_root must be outside the model-visible business root')
    if business_root.is_relative_to(control_root):
        raise FullConfigError('business_root must not sit inside the control root')

    policy_path = resolve_host_path(root, config.get('policy_path') or '',
                                   'policy_path', project_resource=True)
    if not policy_path.is_file():
        raise FullConfigError('policy_path is required; no default allow policy is generated')
    security_path = resolve_host_path(root, config.get('security_resources_path') or '',
                                      'security_resources_path', project_resource=True)
    if not security_path.is_file():
        raise FullConfigError('security_resources_path is required; unknown facts are never public')

    catalog_path = resolve_host_path(root, config.get('tool_catalog_path') or '',
                                    'tool_catalog_path', project_resource=True)
    if not catalog_path.is_file():
        raise FullConfigError('tool_catalog_path is required')
    templates_path = resolve_host_path(root, config.get('delegation_templates_path') or '',
                                       'delegation_templates_path', project_resource=True)
    if not templates_path.is_file():
        raise FullConfigError('delegation_templates_path is required')

    memory = _require_keys(config.get('memory'), _MEMORY_FIELDS, 'memory')
    memory_scope = {}
    if memory.get('identity') is not None:
        identity = _require_keys(memory['identity'], {'user_id', 'project_id'}, 'memory.identity')
        memory_scope['identity'] = {}
        for name in ('user_id', 'project_id'):
            token = _require_string(identity.get(name), 'memory.identity.' + name, limit=128)
            if not token.isprintable() or token.strip() != token:
                raise FullConfigError('memory identity must be a bounded printable host identifier')
            memory_scope['identity'][name] = token
    if memory.get('locator') is not None:
        memory_scope['locator'] = _require_string(memory['locator'], 'memory.locator', limit=4096)
    raw_checkpoint = config.get('checkpoint')
    if type(raw_checkpoint) is dict and 'schema' in raw_checkpoint:
        # Nothing ever read this field: the store is opened from the DSN with the
        # connection's own search_path, so a declared schema would be silently
        # ignored and an operator would believe a boundary that was never applied.
        # Refused by name rather than reported as an unknown field, so the reason
        # is unambiguous.
        raise FullConfigError('checkpoint.schema is not supported: the checkpoint store '
                              'uses the DSN search_path, not a named schema')
    checkpoint = _require_keys(raw_checkpoint, _CHECKPOINT_FIELDS, 'checkpoint')
    checkpoint_backend = checkpoint.get('backend', 'memory')
    if type(checkpoint_backend) is not str or checkpoint_backend not in {'memory', 'postgres'}:
        raise FullConfigError('checkpoint.backend must be memory or postgres')
    context = _require_keys(config.get('context'), _CONTEXT_FIELDS, 'context')
    # The three numbers the SDK's summarization is configured from. They are
    # stated absolutely rather than as a fraction of a model's window: the
    # Gateway's model object declares no profile, and deriving capacity from a
    # model name is the guess this round forbids.
    trigger_tokens = _require_int(context.get('trigger_tokens'), 'context.trigger_tokens',
                                  low=1, high=8 * 1024 * 1024)
    keep = _require_int(context.get('keep_messages'), 'context.keep_messages', low=1, high=4096)
    trim_tokens = _require_int(context.get('trim_tokens'), 'context.trim_tokens',
                               low=1, high=8 * 1024 * 1024)
    load_keys = _string_list(memory.get('load_keys'), 'memory.load_keys', limit=64)
    for key in load_keys:
        # The memory store's own bound, so a key that could never be read is a
        # configuration error rather than a run that fails at its first load.
        _require_string(key, 'memory.load_keys entry', limit=128)
    concurrency = _require_int(config.get('sdk_max_concurrency'), 'sdk_max_concurrency', low=1, high=64)

    resources_path = _resolve_optional(root, config.get('resources_manifest_path'),
                                       'resources_manifest_path')
    exec_profile = config.get('exec_profile_id')
    if exec_profile is not None:
        _require_string(exec_profile, 'exec_profile_id', limit=128)
        if resources_path is None or not resources_path.is_file():
            raise FullConfigError('exec_profile_id requires a prepared resources manifest')
    large_document = config.get('large_document_support')
    if large_document not in {None, 'deferred_by_user'}:
        raise FullConfigError('large_document_support must be null or deferred_by_user')
    # The host-selected URL fixtures, if this run declares any. Absent means the
    # run owns no URL endpoint at all, which is the default: a run with no
    # fixture gets no ``url.read`` tool on the SDK surface rather than a tool
    # that exists only to refuse. When it is declared it is parsed here, so a
    # fixture this Host could not serve fails the configuration rather than the
    # first call.
    #
    # The raw configured value goes to the loader rather than a path this
    # function resolved first: resolving is what erases the original chain, and
    # a link that points at a plain file inside the workspace is only visible on
    # the path as written. The digest recorded below is of the bytes the loader
    # parsed, not of a second read of the same file.
    url_path = None
    url_sha256 = None
    if config.get('url_sources_path') is not None:
        from .deepagents_url import load_owned_url_document_snapshot
        url_path, _url_documents, url_sha256 = load_owned_url_document_snapshot(
            config.get('url_sources_path'), root=root)

    return {
        'schema_version': HOST_VERSION,
        'host_id': host_id,
        'source': source,
        'execution_kind': execution_kind,
        'model_routes_path': str(model_routes_path),
        'algorithm': {
            'id': algorithm_id,
            'protocol': protocol,
            'semantic_scope': scope,
            'semantic_drift_action': drift,
            'focus_uncertain': focus,
            'feedback_protocol': feedback,
            'parameters_path': None if parameters_path is None else str(parameters_path),
        },
        'source_extensions': source_extensions,
        'review_uncertainty_policy': uncertainty_policy,
        'capacity_profile': capacity,
        'resources_manifest_path': None if resources_path is None else str(resources_path),
        'policy_path': str(policy_path),
        'security_resources_path': str(security_path),
        'business_root': str(business_root),
        'control_root': str(control_root),
        'tool_catalog_path': str(catalog_path),
        'delegation_templates_path': str(templates_path),
        'memory': {
            'dsn_env': _require_string(memory.get('dsn_env'), 'memory.dsn_env', limit=128),
            'namespace_prefix': _require_string(memory.get('namespace_prefix'), 'memory.namespace_prefix', limit=128),
            'embedding_resource_id': _require_string(memory.get('embedding_resource_id'),
                                                     'memory.embedding_resource_id', limit=128),
            # The memory documents this run auto-loads into its own system
            # prompt. Declared here rather than discovered at run time: a load
            # the configuration did not name is a load nothing authorised.
            'load_keys': load_keys,
            **memory_scope,
        },
        'checkpoint': {
            'dsn_env': _require_string(checkpoint.get('dsn_env'), 'checkpoint.dsn_env', limit=128),
            **({'backend': checkpoint['backend']} if 'backend' in checkpoint else {}),
        },
        'context': {'trigger_tokens': trigger_tokens, 'keep_messages': keep,
                    'trim_tokens': trim_tokens},
        'sdk_max_concurrency': concurrency,
        'exec_profile_id': exec_profile,
        'large_document_support': large_document,
        'url_sources_path': None if url_path is None else str(url_path),
        'checked_paths': {
            'model_routes_sha256': hashlib.sha256(model_routes_path.read_bytes()).hexdigest(),
            'policy_sha256': hashlib.sha256(policy_path.read_bytes()).hexdigest(),
            'security_resources_sha256': hashlib.sha256(security_path.read_bytes()).hexdigest(),
            'tool_catalog_sha256': hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
            'delegation_templates_sha256': hashlib.sha256(templates_path.read_bytes()).hexdigest(),
            # ``None`` when the run owns no URL endpoint: there is then no
            # fixture identity to freeze, and saying so is better than a digest
            # of a file the run never had. A run that does declare one carries
            # the digest its stopped process was frozen against, so a resume
            # can refuse a fixture that changed underneath it instead of
            # silently serving other bytes.
            'url_sources_sha256': url_sha256,
        },
    }


# --------------------------------------------------------------------------- #
# Memory profile (attachment B0)
# --------------------------------------------------------------------------- #

MEMORY_PROFILE_VERSION = 'agentguard-memory-profile-v1'
MEMORY_COMPONENTS = ('exec', 'document_worker', 'postgres', 'receiver',
                     'embedding_worker', 'sdk_task')
MEMORY_BASES = ('reuse_of_existing_contract', 'initial_unmeasured')
_COMPONENT_FIELDS = {'memory_mib', 'cpu', 'pids', 'timeout_seconds', 'output_bytes',
                     'concurrency', 'batch', 'basis', 'calibrated', 'note'}


def load_memory_profile(path) -> dict:
    """Load the frozen resource contract consumed by the probe, F7 and F13."""
    document = load_json_document(path)
    _require_keys(document, {'schema_version', 'frozen_at_stage', 'note', 'host_reserve_bytes',
                             'min_free_disk_bytes', 'max_concurrent_sessions', 'observation_source',
                             'enforcement', 'components', 'planned_growth_accounting'},
                  'memory profile')
    if document.get('schema_version') != MEMORY_PROFILE_VERSION:
        raise FullConfigError('unsupported memory profile version')
    reserve = _require_int(document.get('host_reserve_bytes'), 'host_reserve_bytes',
                           low=1, high=1 << 42)
    floor = _require_int(document.get('min_free_disk_bytes'), 'min_free_disk_bytes',
                         low=1, high=1 << 42)
    sessions = _require_int(document.get('max_concurrent_sessions'), 'max_concurrent_sessions',
                            low=1, high=64)
    components = document.get('components')
    _require_keys(components, MEMORY_COMPONENTS, 'memory components')
    normalized = {}
    for name in MEMORY_COMPONENTS:
        component = _require_keys(components.get(name), _COMPONENT_FIELDS, 'component:' + name)
        basis = _require_string(component.get('basis'), 'component.%s.basis' % name, limit=64)
        if basis not in MEMORY_BASES:
            raise FullConfigError('component %s has an unknown basis' % name)
        normalized[name] = {
            'memory_mib': _require_int(component.get('memory_mib'),
                                       'component.%s.memory_mib' % name, low=1, high=1 << 20),
            'basis': basis,
            'calibrated': _require_bool(component.get('calibrated'),
                                        'component.%s.calibrated' % name),
        }
        if normalized[name]['basis'] == 'initial_unmeasured' and normalized[name]['calibrated']:
            raise FullConfigError('component %s cannot be marked calibrated while unmeasured' % name)
    if normalized['exec']['memory_mib'] > 512 or normalized['document_worker']['memory_mib'] > 384:
        raise FullConfigError('existing execution limits can only be lowered, never widened')
    return {'schema_version': MEMORY_PROFILE_VERSION,
            'host_reserve_bytes': reserve,
            'min_free_disk_bytes': floor,
            'max_concurrent_sessions': sessions,
            'components': normalized,
            'document_sha256': hashlib.sha256(canonical_bytes(document)).hexdigest()}


# --------------------------------------------------------------------------- #
# Trusted task specification (agentguard-task-v1)
# --------------------------------------------------------------------------- #

_TASK_FIELDS = {'schema_version', 'task_id', 'goal', 'purpose', 'version', 'sources',
                'grants', 'initial_message', 'output_contract'}
_GRANT_FIELDS = {'operation', 'resource_kind', 'locator', 'purposes', 'recipients',
                 'require_confirmation', 'max_uses'}
_SOURCE_FIELDS = {'kind', 'locator', 'format', 'encoding'}
_OUTPUT_FIELDS = {'format', 'fields', 'rules'}
GRANT_OPERATIONS = ('read', 'write', 'list', 'delete', 'send', 'push', 'execute', 'delegate')


def load_task_spec(path, *, root: Path) -> dict:
    """Load the trusted task file. Declaring a task never grants a directory wildcard."""
    document = load_json_document(path)
    _require_keys(document, _TASK_FIELDS, 'task specification')
    if document.get('schema_version') != TASK_VERSION:
        raise FullConfigError('unsupported task schema version')
    task_id = _require_string(document.get('task_id'), 'task_id', limit=128)
    goal = _require_string(document.get('goal'), 'goal')
    purpose = _require_string(document.get('purpose'), 'purpose', limit=256)
    version = _require_int(document.get('version'), 'version', low=1, high=1 << 30)
    sources = document.get('sources')
    if type(sources) is not list or len(sources) > 256:
        raise FullConfigError('bounded source list required')
    normalized_sources = []
    for index, source in enumerate(sources):
        _require_keys(source, _SOURCE_FIELDS, 'source[%d]' % index)
        kind = _require_string(source.get('kind'), 'source.kind', limit=64)
        locator = _require_string(source.get('locator'), 'source.locator', limit=4096)
        fmt = source.get('format', 'text')
        if fmt not in SOURCE_FORMATS:
            raise FullConfigError('unknown source format')
        normalized_sources.append({'kind': kind, 'locator': locator, 'format': fmt,
                                   'encoding': source.get('encoding', 'auto')})
    grants = document.get('grants')
    if type(grants) is not list or len(grants) > 128:
        raise FullConfigError('bounded grant list required')
    normalized_grants = []
    seen_grants = set()
    for index, grant in enumerate(grants):
        _require_keys(grant, _GRANT_FIELDS, 'grant[%d]' % index)
        operation = _require_string(grant.get('operation'), 'grant.operation', limit=32)
        if operation not in GRANT_OPERATIONS:
            raise FullConfigError('unknown grant operation')
        kind = _require_string(grant.get('resource_kind'), 'grant.resource_kind', limit=64)
        locator = _require_string(grant.get('locator'), 'grant.locator', limit=4096)
        key = (operation, kind, locator)
        if key in seen_grants:
            raise FullConfigError('duplicate grant declaration')
        seen_grants.add(key)
        normalized_grants.append({
            'operation': operation,
            'resource_kind': kind,
            'locator': locator,
            'purposes': _string_list(grant.get('purposes'), 'grant.purposes', allow_empty=False),
            'recipients': _string_list(grant.get('recipients'), 'grant.recipients', allow_empty=False),
            'require_confirmation': _require_bool(grant.get('require_confirmation', False),
                                                  'grant.require_confirmation'),
            'max_uses': _require_int(grant.get('max_uses', 16), 'grant.max_uses', low=1, high=1024),
        })
    contract = _require_keys(document.get('output_contract'), _OUTPUT_FIELDS, 'output_contract')
    if contract.get('format') not in {'json-exact-fields', 'text'}:
        raise FullConfigError('unknown output contract format')
    return {
        'schema_version': TASK_VERSION,
        'task_id': task_id,
        'goal': goal,
        'purpose': purpose,
        'version': version,
        'sources': normalized_sources,
        'grants': normalized_grants,
        'initial_message': _require_string(document.get('initial_message'), 'initial_message',
                                           allow_empty=True),
        'output_contract': {
            'format': contract['format'],
            'fields': contract.get('fields') or [],
            'rules': contract.get('rules') or [],
        },
        'spec_sha256': hashlib.sha256(canonical_bytes(document)).hexdigest(),
    }


# --------------------------------------------------------------------------- #
# Security resources (agentguard-security-resources-v1, attachment K1)
# --------------------------------------------------------------------------- #

_SECURITY_FIELDS = {'schema_version', 'root_owner', 'paths', 'endpoints', 'aliases',
                    'directory_views', 'source_policies'}


def load_security_resources(path, *, root: Path) -> dict:
    """Load explicit protection/sensitivity metadata; unknown facts are never public."""
    document = load_json_document(path)
    _require_keys(document, _SECURITY_FIELDS, 'security resources')
    if document.get('schema_version') != SECURITY_RESOURCES_VERSION:
        raise FullConfigError('unsupported security resource schema version')
    root_owner = _require_string(document.get('root_owner'), 'root_owner', limit=128)
    paths = document.get('paths')
    if type(paths) is not list or not paths or len(paths) > 4096:
        raise FullConfigError('a nonempty bounded path table is required')
    normalized_paths = []
    for index, item in enumerate(paths):
        _require_keys(item, {'locator', 'owner', 'protected', 'sensitivity'}, 'paths[%d]' % index)
        sensitivity = item.get('sensitivity')
        if sensitivity not in {'public', 'credential', 'private'}:
            raise FullConfigError('unknown sensitivity value')
        normalized_paths.append({
            'locator': _require_string(item.get('locator'), 'paths.locator', limit=4096),
            'owner': _require_string(item.get('owner'), 'paths.owner', limit=128),
            'protected': _require_bool(item.get('protected'), 'paths.protected'),
            'sensitivity': sensitivity,
        })
    endpoints = document.get('endpoints')
    if type(endpoints) is not list or len(endpoints) > 256:
        raise FullConfigError('bounded endpoint table required')
    if any(item.get('locator', '').startswith('http://') and not item.get('locator', '').startswith('http://127.0.0.1')
           for item in endpoints if type(item) is dict):
        raise FullConfigError('plaintext endpoints are limited to the loopback receiver')
    normalized_endpoints = []
    for index, item in enumerate(endpoints):
        _require_keys(item, {'locator', 'owner', 'recipient', 'trusted'}, 'endpoints[%d]' % index)
        normalized_endpoints.append({
            'locator': _require_string(item.get('locator'), 'endpoints.locator', limit=4096),
            'owner': _require_string(item.get('owner'), 'endpoints.owner', limit=128),
            'recipient': _require_string(item.get('recipient'), 'endpoints.recipient', limit=128),
            'trusted': _require_bool(item.get('trusted'), 'endpoints.trusted'),
        })
    aliases = document.get('aliases')
    if type(aliases) is not list or len(aliases) > 256:
        raise FullConfigError('bounded alias table required')
    normalized_aliases = []
    for index, item in enumerate(aliases):
        _require_keys(item, {'prefix', 'locator'}, 'aliases[%d]' % index)
        normalized_aliases.append({
            'prefix': _require_string(item.get('prefix'), 'aliases.prefix', limit=4096),
            'locator': _require_string(item.get('locator'), 'aliases.locator', limit=4096),
        })
    views = document.get('directory_views')
    if type(views) is not list or len(views) > 256:
        raise FullConfigError('bounded directory view table required')
    normalized_views = []
    for index, item in enumerate(views):
        _require_keys(item, {'locator', 'view_reader_id', 'recipient', 'trusted'},
                      'directory_views[%d]' % index)
        normalized_views.append({
            'locator': _require_string(item.get('locator'), 'directory_views.locator', limit=4096),
            'view_reader_id': _require_string(item.get('view_reader_id'),
                                              'directory_views.view_reader_id', limit=128),
            'recipient': _require_string(item.get('recipient'), 'directory_views.recipient', limit=128),
            'trusted': _require_bool(item.get('trusted'), 'directory_views.trusted'),
        })
    policies = document.get('source_policies')
    if type(policies) is not list or len(policies) > 256:
        raise FullConfigError('bounded source policy table required')
    normalized_policies = []
    for index, item in enumerate(policies):
        _require_keys(item, {'kind', 'locator', 'labels', 'purposes', 'recipients'},
                      'source_policies[%d]' % index)
        normalized_policies.append({
            'kind': _require_string(item.get('kind'), 'source_policies.kind', limit=64),
            'locator': _require_string(item.get('locator'), 'source_policies.locator', limit=4096),
            'labels': _string_list(item.get('labels'), 'source_policies.labels'),
            'purposes': _string_list(item.get('purposes'), 'source_policies.purposes', allow_empty=False),
            'recipients': _string_list(item.get('recipients'), 'source_policies.recipients', allow_empty=False),
        })
    return {
        'schema_version': SECURITY_RESOURCES_VERSION,
        'root_owner': root_owner,
        'paths': normalized_paths,
        'endpoints': normalized_endpoints,
        'aliases': normalized_aliases,
        'directory_views': normalized_views,
        'source_policies': normalized_policies,
        'document_sha256': hashlib.sha256(canonical_bytes(document)).hexdigest(),
    }


def assert_same_model_routes(host_config: dict, cli_models_path, *, root: Path) -> dict:
    """``--models`` must resolve to the very file the host config names."""
    declared = Path(host_config['model_routes_path']).resolve()
    supplied = Path(cli_models_path).resolve()
    if declared != supplied:
        raise FullConfigError('--models conflicts with the host model_routes_path')
    return load_model_routes(supplied, root=Path(root))


def assert_execution_kind_matches(routes: dict, execution_kind: str) -> None:
    """A formal live-api plan must not be served by a scripted transcript profile."""
    adapters = {profile['adapter'] for profile in routes['profiles'].values()}
    if execution_kind == 'live-api' and 'scripted-v1' in adapters:
        raise FullConfigError('a live-api plan must not bind a scripted profile')
    if execution_kind == 'scripted' and adapters != {'scripted-v1'}:
        raise FullConfigError('a scripted plan must bind only scripted profiles; '
                              'it never silently overrides an API profile')


def environment_roots(environ=None) -> dict:
    """Bounded environment lookup used by probes; never returns secrets."""
    environment = os.environ if environ is None else environ
    return {name: environment.get(name) for name in
            ('AGENTGUARD_MEMORY_DSN', 'AGENTGUARD_CHECKPOINT_DSN')}
