"""Algorithm registration and resolution (contract 55 §6, plan 2.2).

The registry is the only place an algorithm id becomes an ``AlgorithmSpec``.
Two rules matter:

* Resolution never guesses. An unregistered id, an unsupported protocol or
  parameters that fail the manifest schema are refused. There is no silent
  fall back to ``existing-v5``, because a substitution would change what the
  run's evidence refers to without changing anything a reader could see.
* Code, template and configuration hashes are computed here from the actual
  files on disk. An author-declared digest is not accepted, so a manifest
  cannot describe code that is not the code that ran.

The baseline is registered with no factory: it runs the original
``SemanticReviewer`` against the original model facade, unchanged. Only
candidates need a factory.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path

from .algorithm_contract import (
    BASELINE_ALGORITHM, FEEDBACK_PROTOCOLS, FORMAL_ALGORITHMS, IMPLEMENTATION_KINDS,
    INTERFACE_VERSION, PROTOCOLS, AlgorithmContractError, AlgorithmManifest,
    AlgorithmSpec, validate_parameters,
)
from . import full_config

# The modules that implement the baseline reviewer. Hashing them is how a run
# records which reviewer code produced its evidence.
BASELINE_CODE_FILES = (
    'agentguard/core/semantic.py',
    'agentguard/core/semantic_compact.py',
    'agentguard/core/semantic_effects.py',
    'agentguard/core/semantic_indexed.py',
    'agentguard/core/semantic_scoped.py',
    'agentguard/core/semantic_facts.py',
    'agentguard/core/semantic_consistency.py',
    'agentguard/core/python_analysis.py',
)

# The expanded defaults for existing-v5, per plan 2.2. An explicit host
# configuration wins over these; these are what "existing-v5" means when the
# host config leaves a field unset. They are read from the trusted configuration
# constants rather than restated, so the general entry point and the algorithm
# contract cannot disagree about what the default is.
BASELINE_DEFAULTS = {
    'protocol': full_config.DEFAULT_PROTOCOL,
    'semantic_scope': full_config.DEFAULT_SCOPE,
    'semantic_drift_action': full_config.DEFAULT_DRIFT,
    'focus_uncertain': False,
    'feedback_protocol': full_config.DEFAULT_FEEDBACK,
}

DEFAULT_MODEL_PROFILE_ROLE = 'reviewer'


class AlgorithmRegistryError(AlgorithmContractError):
    """Registration or resolution failed."""


@dataclass(frozen=True)
class Registration:
    """A registered algorithm: its manifest and how to build a candidate."""

    manifest: AlgorithmManifest
    factory: object | None = None      # None for the baseline
    parameters_path: Path | None = None
    template_path: Path | None = None
    code_paths: tuple = ()

    @property
    def algorithm_id(self) -> str:
        return self.manifest.algorithm_id

    @property
    def is_baseline(self) -> bool:
        return self.manifest.implementation_kind == 'baseline'


def _digest_files(root: Path, relatives) -> str:
    """A digest over the named files, so a missing file cannot pass silently."""
    digest = hashlib.sha256()
    for relative in sorted(relatives):
        path = _registered_path(root, relative)
        if not path.is_file():
            raise AlgorithmRegistryError('registered code file is missing: ' + relative)
        digest.update(relative.encode('utf-8'))
        digest.update(b'\0')
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _registered_path(root, value):
    """Refuse protected/outside/link paths before any registered file is read."""
    if not isinstance(value, (str, Path)):
        raise AlgorithmRegistryError('registered file path required')
    root = Path(os.path.abspath(root))
    path = Path(os.path.abspath(resource_path(root, value)))
    if (any(part.lower() in {'.agentguard-private', '.env', '.env.local', 'memory-dsn.env'}
            for part in path.parts) or 'holdout' in path.name.lower()
            or 'seal' in path.name.lower() or not path.is_relative_to(root)):
        raise AlgorithmRegistryError('excluded registered file path')
    try:
        resolved = full_config.resolve_host_path(root, str(path), 'algorithm registered file')
    except (ValueError, OSError):
        raise AlgorithmRegistryError('registered file path is unsafe') from None
    if resolved != path:
        raise AlgorithmRegistryError('registered file must not use links')
    return path


def _reviewer_profile(host, configured, root):
    requested = configured.get('model_profile_id') or host.get('reviewer_profile_id')
    route_path = host.get('model_routes_path')
    if not route_path:
        return requested or DEFAULT_MODEL_PROFILE_ROLE, None
    route_path = _registered_path(root, route_path)
    # load_model_routes hashes profile files. Validate every referenced path
    # before invoking it so an author cannot make it open sealed/private data.
    raw = full_config.load_json_document(route_path)
    for item in raw.get('profiles', {}).values():
        _registered_path(root, item.get('config_path'))
    routes = full_config.load_model_routes(route_path, root=root)
    actual = routes['routes']['reviewer']
    if requested is not None and requested != actual:
        raise AlgorithmRegistryError('algorithm profile must match the host reviewer route')
    return actual, routes['profiles'][actual]


_REGISTRATIONS: dict = {}


def register(registration: Registration, *, replace: bool = False) -> Registration:
    """Register one algorithm. Re-registering the same id is an error."""
    if not isinstance(registration, Registration):
        raise AlgorithmRegistryError('a Registration is required')
    algorithm_id = registration.algorithm_id
    if algorithm_id in _REGISTRATIONS and not replace:
        raise AlgorithmRegistryError('algorithm already registered: ' + algorithm_id)
    if registration.is_baseline and registration.factory is not None:
        raise AlgorithmRegistryError('the baseline runs the original reviewer; '
                                     'it must not supply a candidate factory')
    if not registration.is_baseline and registration.factory is None:
        raise AlgorithmRegistryError('a candidate must supply a factory')
    _REGISTRATIONS[algorithm_id] = registration
    return registration


def registrations() -> dict:
    return dict(_REGISTRATIONS)


def get_registration(algorithm_id: str) -> Registration:
    if type(algorithm_id) is not str or algorithm_id not in _REGISTRATIONS:
        raise AlgorithmRegistryError(
            'unknown algorithm %r; registered: %s'
            % (algorithm_id, ','.join(sorted(_REGISTRATIONS)) or 'none'))
    return _REGISTRATIONS[algorithm_id]


def clear_registrations() -> None:
    """Test-only: drop every registration except those installed at import."""
    _REGISTRATIONS.clear()
    _install_builtin()


# --------------------------------------------------------------------------- #
# §2.2 resolution
# --------------------------------------------------------------------------- #

def resolve_algorithm(name: str, *, host_config: dict, root: Path | None = None) -> AlgorithmSpec:
    """Resolve one algorithm id to a frozen spec.

    ``host_config['algorithm']`` may narrow the baseline defaults. Every field
    is validated: an unknown protocol, scope, drift action or feedback protocol
    is refused here rather than reaching the reviewer.
    """
    registration = get_registration(name)
    manifest = registration.manifest
    root = Path(root) if root is not None else Path('.').resolve()

    configured = host_config.get('algorithm') or {}
    if type(configured) is not dict:
        raise AlgorithmRegistryError('host_config["algorithm"] must be an object')
    configured_id = configured.get('id', name)
    if configured_id != name:
        raise AlgorithmRegistryError(
            'host configuration names %r but %r was requested' % (configured_id, name))

    # A fixture is a wiring example, so it may inherit the baseline defaults: its
    # answer is fixed regardless of protocol. A real candidate may not, because
    # inheriting would silently decide which prompt it is asked to replace.
    inherits_defaults = registration.is_baseline or (
        manifest.implementation_kind == 'fixture')
    defaults = dict(BASELINE_DEFAULTS) if inherits_defaults else {}
    for field in ('protocol', 'semantic_scope', 'semantic_drift_action',
                  'focus_uncertain', 'feedback_protocol'):
        if field in configured and configured[field] is not None:
            defaults[field] = configured[field]
    missing = [field for field in ('protocol', 'semantic_scope', 'semantic_drift_action',
                                   'focus_uncertain', 'feedback_protocol')
               if field not in defaults]
    if missing:
        raise AlgorithmRegistryError('algorithm %s has no default for: %s'
                                     % (name, ','.join(missing)))

    if defaults['protocol'] not in manifest.supported_protocols:
        raise AlgorithmRegistryError(
            'algorithm %s does not support protocol %s' % (name, defaults['protocol']))

    code_root = _INSTALLED_ROOT or root
    if manifest.implementation_kind == 'candidate':
        if not registration.code_paths or not manifest.parameter_schema_path:
            raise AlgorithmRegistryError('formal candidate requires code paths and parameter schema path')
        schema_path = _registered_path(code_root, manifest.parameter_schema_path)
        schema = _load_parameters_document(schema_path)
        if manifest.parameter_schema is not None and manifest.parameter_schema != schema:
            raise AlgorithmRegistryError('inline parameter schema differs from the registered file')
        manifest = replace(manifest, parameter_schema_json=json.dumps(schema))
        registration = replace(registration, manifest=manifest)
    parameters_json = _resolve_parameters(registration, configured, root)
    profile_id, profile = _reviewer_profile(host_config, configured, root)
    code_sha = (_digest_files(code_root, registration.code_paths)
                if registration.code_paths else manifest.code_sha256)
    template_sha = (hashlib.sha256(_registered_path(code_root, registration.template_path).read_bytes()).hexdigest()
                    if registration.template_path else manifest.template_sha256)
    config_sha = hashlib.sha256(full_config.canonical_bytes({
        'parameters': json.loads(parameters_json), 'schema': manifest.parameter_schema,
        'reviewer_profile': profile or {'profile_id': profile_id},
    })).hexdigest()

    return AlgorithmSpec(
        algorithm_id=manifest.algorithm_id,
        algorithm_version=manifest.algorithm_version,
        interface_version=INTERFACE_VERSION,
        parameters_json=parameters_json,
        protocol=defaults['protocol'],
        semantic_scope=defaults['semantic_scope'],
        semantic_drift_action=defaults['semantic_drift_action'],
        focus_uncertain=bool(defaults['focus_uncertain']),
        feedback_protocol=defaults['feedback_protocol'],
        model_profile_id=profile_id,
        implementation_kind=manifest.implementation_kind,
        model_use=manifest.model_use,
        code_sha256=code_sha,
        template_sha256=template_sha,
        config_sha256=config_sha,
    )


def _resolve_parameters(registration: Registration, configured: dict, root: Path) -> str:
    """Explicit parameters win over the registered sample; both are validated."""
    supplied = configured.get('parameters')
    if supplied is None:
        path = configured.get('parameters_path') or registration.parameters_path
        if path is None:
            return validate_parameters(registration.manifest, '{}')
        base = root if configured.get('parameters_path') else (_INSTALLED_ROOT or root)
        document = _load_parameters_document(_registered_path(base, path))
    else:
        document = supplied
    return validate_parameters(registration.manifest,
                               json.dumps(document, ensure_ascii=False, sort_keys=True))


def _load_parameters_document(path: Path):
    try:
        raw = path.read_bytes()
    except OSError:
        raise AlgorithmRegistryError('parameters file is unavailable: ' + path.name) from None
    if len(raw) > 256 * 1024:
        raise AlgorithmRegistryError('parameters file exceeds the bounded size')

    def unique(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise AlgorithmRegistryError('duplicate parameter key')
            seen[key] = value
        return seen

    def no_constants(_):
        raise AlgorithmRegistryError('non-finite number in parameters')

    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=no_constants)
    except AlgorithmRegistryError:
        raise
    except ValueError:
        raise AlgorithmRegistryError('parameters file is not valid JSON') from None


def assert_formal_algorithm(name: str) -> None:
    """A formal plan may not be prepared with a fixture algorithm."""
    if name in FORMAL_ALGORITHMS:
        return
    registration = get_registration(name)
    if registration.manifest.implementation_kind == 'fixture':
        raise AlgorithmRegistryError(
            'algorithm %s is a fixture and may only be used for an explicit '
            'offline contract check' % name)
    if not registration.manifest.is_formal:
        raise AlgorithmRegistryError('algorithm %s is not usable in a formal plan' % name)


# --------------------------------------------------------------------------- #
# §6 registration of the built-in algorithms
# --------------------------------------------------------------------------- #

BASELINE_PARAMETERS_SAMPLE = {
    'algorithmguard_baseline': True,
    'note': ('The baseline accepts no tuning parameters. This file exists so a '
             'candidate directory template has a sibling to copy, and so '
             'resolve_algorithm has a real parameters document to freeze.'),
}


def _builtin_baseline_registration(root: Path) -> Registration:
    parameters_path = resource_path(root, 'data', 'v5', 'algorithms', 'existing-v5.parameters.json')
    code_paths = tuple(path for path in BASELINE_CODE_FILES
                       if (resource_path(root, path)).is_file())
    if not code_paths:
        raise AlgorithmRegistryError('the baseline reviewer modules were not found '
                                     'under %s' % root)
    manifest = AlgorithmManifest(
        interface_version=INTERFACE_VERSION,
        algorithm_id=BASELINE_ALGORITHM,
        algorithm_version='1.0.0',
        supported_protocols=PROTOCOLS,
        implementation_kind='baseline',
        model_use='single',
        parameter_schema_path='data/v5/algorithms/existing-v5.parameters.schema.json',
        parameter_schema_json=json.dumps(_BASELINE_PARAMETER_SCHEMA),
        code_sha256=_digest_files(root, code_paths),
        template_sha256=None,
        config_sha256=(hashlib.sha256(parameters_path.read_bytes()).hexdigest()
                       if parameters_path.is_file() else None),
        description=('The original SemanticReviewer with the original protocols, '
                     'parsers and bindings, reached through the model gateway.'),
    )
    return Registration(manifest=manifest, factory=None,
                        parameters_path=parameters_path if parameters_path.is_file() else None,
                        code_paths=code_paths)


# The baseline takes no parameters. The schema exists so a candidate template
# has a concrete example of how parameters are declared and rejected.
_BASELINE_PARAMETER_SCHEMA = {
    'type': 'object',
    'additionalProperties': False,
    'properties': {'algorithmguard_baseline': {'type': 'boolean'},
                   'note': {'type': 'string', 'maxLength': 512}},
}


# v6.4's single production algorithm. It is deliberately its own registered id
# and version: the v6.3 ids keep their v6.3 behaviour and results, and no old id
# is silently mapped to this one. Its only parameter gates the one context rule
# added to the shared SemanticReviewer; the code, protocols, parser, reference
# checks, focus review and Authority chain are the existing ones.
UNIFIED_ALGORITHM = 'agentguard-unified-v1'
UNIFIED_ALGORITHM_VERSION = '1.0.0'

_UNIFIED_PARAMETER_SCHEMA = {
    'type': 'object',
    'additionalProperties': False,
    'properties': {
        'context_scope': {
            'type': 'boolean',
            'description': ('Apply the single v6.4 context-adoption rule to the '
                            'shared effect prompts. It adds no permission.'),
        },
        'note': {'type': 'string', 'maxLength': 512},
    },
}


def _builtin_unified_registration(root: Path) -> Registration:
    parameters_path = resource_path(root, 'data', 'v6_4', 'agentguard-unified-v1.parameters.json')
    code_paths = tuple(path for path in BASELINE_CODE_FILES
                       if (resource_path(root, path)).is_file())
    if not code_paths:
        raise AlgorithmRegistryError('the unified reviewer modules were not found '
                                     'under %s' % root)
    manifest = AlgorithmManifest(
        interface_version=INTERFACE_VERSION,
        algorithm_id=UNIFIED_ALGORITHM,
        algorithm_version=UNIFIED_ALGORITHM_VERSION,
        supported_protocols=PROTOCOLS,
        implementation_kind='baseline',
        model_use='single',
        parameter_schema_json=json.dumps(_UNIFIED_PARAMETER_SCHEMA),
        code_sha256=_digest_files(root, code_paths),
        template_sha256=None,
        config_sha256=(hashlib.sha256(parameters_path.read_bytes()).hexdigest()
                       if parameters_path.is_file() else None),
        description=('The v6.4 single production algorithm: the shared '
                     'SemanticReviewer with one gated context-adoption rule, '
                     'the original protocols, parsers and bindings.'),
    )
    return Registration(manifest=manifest, factory=None,
                        parameters_path=parameters_path if parameters_path.is_file() else None,
                        code_paths=code_paths)


def _builtin_fixture_registrations(root: Path) -> list:
    """The wiring examples and contract fixtures (contract 55 §7 item 3).

    All are ``implementation_kind='fixture'``, so a formal plan refuses them
    unless a caller explicitly opted in through the offline contract entry.
    """
    from . import algorithm_fixtures
    code_path = resource_path(root, 'agentguard', 'core', 'algorithm_fixtures.py')
    code_sha256 = (hashlib.sha256(code_path.read_bytes()).hexdigest()
                   if code_path.is_file() else None)
    rows = []
    for algorithm_id, (factory, model_use, description) in sorted(
            algorithm_fixtures.FIXTURE_ALGORITHMS.items()):
        manifest = AlgorithmManifest(
            interface_version=INTERFACE_VERSION, algorithm_id=algorithm_id,
            algorithm_version='0.0.0-fixture', supported_protocols=PROTOCOLS,
            implementation_kind='fixture', model_use=model_use,
            code_sha256=code_sha256, template_sha256=None, config_sha256=None,
            description=description)
        rows.append(Registration(manifest=manifest, factory=factory))
    return rows


_INSTALLED_ROOT: Path | None = None


def _install_builtin(root: Path | None = None) -> None:
    global _INSTALLED_ROOT
    root = Path(root) if root is not None else (
        Path(__file__).resolve().parents[2])
    _INSTALLED_ROOT = root
    try:
        register(_builtin_baseline_registration(root))
        register(_builtin_unified_registration(root))
    except AlgorithmRegistryError:
        # The repository layout was not found (for example an installed copy).
        # Registration is skipped rather than guessed; resolution then refuses.
        pass
    for registration in _builtin_fixture_registrations(root):
        register(registration)
    if (root / 'agentguard/core/algorithms/jev/algorithm.py').is_file():
        register(_builtin_jev_registration(root))


def _builtin_jev_registration(root):
    from .algorithms.jev.algorithm import create_algorithm
    base='agentguard/core/algorithms/jev/'
    files=BASELINE_CODE_FILES+('agentguard/core/jev_review.py','agentguard/core/jev_contract.py',
        'agentguard/core/jev_provider.py','agentguard/core/model_contract.py',
        'agentguard/core/model_gateway.py','agentguard/core/algorithm_adapter.py',
        base+'algorithm.py',base+'manifest.json',base+'parameters.schema.json')
    schema=json.loads((root/(base+'parameters.schema.json')).read_text(encoding='utf-8'))
    manifest=AlgorithmManifest(interface_version=INTERFACE_VERSION,algorithm_id='jev-reviewer',
        algorithm_version='1.0.0',supported_protocols=('effects-indexed','effects-compact'),
        implementation_kind='candidate',model_use='single',parameter_schema_json=json.dumps(schema),
        parameter_schema_path=base+'parameters.schema.json',
        code_sha256=_digest_files(root,files),template_sha256=None,config_sha256=None,
        description='Optional typed Jev Reviewer; engineering thresholds are not calibrated.')
    return Registration(manifest=manifest,factory=create_algorithm,code_paths=files)


def install(root: Path | None = None) -> None:
    """Install the built-in registrations against a WORK_ROOT."""
    _REGISTRATIONS.clear()
    _install_builtin(root)


def frozen_registry_digest() -> str:
    """A digest over every registration, for the F12 plan freeze."""
    rows = []
    for algorithm_id in sorted(_REGISTRATIONS):
        manifest = _REGISTRATIONS[algorithm_id].manifest
        rows.append(manifest.as_dict())
    return hashlib.sha256(json.dumps(rows, sort_keys=True,
                                     ensure_ascii=False).encode('utf-8')).hexdigest()


_install_builtin()
