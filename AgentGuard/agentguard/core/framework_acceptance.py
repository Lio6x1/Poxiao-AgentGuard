"""Shared frozen-file, source-binding and API input evidence checks.

Historical quota-carryover runners are retired. New experiments use
reviewer_general_eval; these helpers never reserve or account API spending.
"""
from agentguard.infrastructure.resources import resource_path
import hashlib
import inspect
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import sys

from .api_model import _decode
from .benchmark_runner import case_capability
from .reference_tokenizer import TOKENIZERS_VERSION

INPUTS = (('data/v5/development-v52.json', 'data/v5/reviews/v52-reviewed-cases.json'),
          ('data/v5/conversation-v52.json', 'data/v5/reviews/v52-conversation-review.json'))
RESOURCE_DIRECTORY = 'artifacts/v5/reference-tokenizer-v41-20261010'
_WHEEL_NAME = 'tokenizers-0.23.2-cp310-abi3-win_amd64.whl'
_WHEEL_SHA256 = '2e96f5699d5249c9c64aa8412e044f727aae3a4098cf830f9901ec1afc361cde'
_PROFILE_DEVICE_NAMES = {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
    *(prefix+digit for prefix in ('COM', 'LPT') for digit in '123456789¹²³')}


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _root(root):
    root = Path(root).absolute()
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError('existing unaliased repository root required')
    return root


def _local_file(path):
    path = Path(path)
    # Inspect parents before the leaf: even lstat(leaf) would otherwise follow
    # a parent junction before we had a chance to reject that alias.
    for component in reversed((path, *path.parents)):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('unaliased local input required')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('one regular local input required')
    return path


def _hash(path):
    path = _local_file(path)
    with path.open('rb') as stream:
        raw = stream.read(16*1024*1024+1)
    if len(raw) > 16*1024*1024:
        raise ValueError('acceptance input file byte budget exceeded')
    return hashlib.sha256(raw).hexdigest()


def _inventory(root, paths):
    paths = sorted(set(paths))
    if not paths or len(paths) > 512:
        raise ValueError('bounded nonempty frozen file inventory required')
    return {path.relative_to(root).as_posix(): _hash(path) for path in paths}


def _preflight_public_inputs(root):
    """Check lexical identities before any public configuration/case parser."""
    selection_path = _local_file(resource_path(root, 'data/v5_model_selection.json'))
    with selection_path.open('rb') as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('selection too large')
    selection = _decode(raw)
    if (type(selection) is not dict or set(selection) != {'backend', 'api_profile', 'local_fallback'}
            or selection['backend'] != 'api' or selection['local_fallback'] is not False
            or type(selection['api_profile']) is not str or len(selection['api_profile']) > 256):
        raise ValueError('valid v5 API selection required; no automatic local fallback')
    value = selection['api_profile']
    relative, windows = Path(value), PureWindowsPath(value)
    if (not value or relative.drive or relative.root or windows.drive or windows.root
            or '..' in relative.parts or '..' in windows.parts
            or any(ord(char) < 32 or char in ':<>"|?*' for char in value)
            or any(part.split('.')[0].rstrip(' ').upper() in _PROFILE_DEVICE_NAMES for part in windows.parts)):
        raise ValueError('relative unaliased repository data JSON profile required')
    lexical = resource_path(root, relative)
    if lexical.suffix != '.json' or not lexical.is_relative_to(resource_path(root, 'data')):
        raise ValueError('relative repository data JSON profile required')
    _local_file(lexical)
    profile = lexical.resolve(strict=True)
    if profile != lexical:
        raise ValueError('unaliased repository data profile required')
    for pair in INPUTS:
        for relative in pair:
            _local_file(resource_path(root, relative))
    return profile


def _write(path, value):
    raw = (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+'\n').encode('utf-8')
    with Path(path).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return hashlib.sha256(raw).hexdigest()


def _assert_source_bindings(root, plan):
    """Bind the code actually imported in this process to the declared root."""
    from .benchmark_runner import run_case, code_identity
    expected = resource_path(root, 'agentguard/core/benchmark_runner.py')
    for function in (run_case, code_identity):
        source = inspect.getsourcefile(function)
        if source is None or Path(source).absolute() != expected or _hash(expected) != plan[
                'code_sha256']['agentguard/core/benchmark_runner.py']:
            raise ValueError('loaded runner source differs from the frozen source root')
    # A copied runner must not quietly keep helpers imported from another tree.
    for name, module in tuple(sys.modules.items()):
        if not name.startswith('agentguard.core.') or module is None:
            continue
        relative = 'agentguard/core/'+name.removeprefix('agentguard.core.').replace('.', '/')+'.py'
        if relative not in plan['code_sha256']:
            continue
        source = getattr(module, '__file__', None)
        if source is None or Path(source).absolute() != resource_path(root, relative) or _hash(resource_path(root, relative)) != plan['code_sha256'][relative]:
            raise ValueError('loaded helper source differs from the frozen source root')
    observed = code_identity()
    if not observed or any(plan['code_sha256'].get(name) != digest for name, digest in observed.items()):
        raise ValueError('loaded code identity differs from the frozen source inventory')


def _assert_tokenizer_bindings(root, plan):
    """A matching version alone cannot identify an imported native dependency."""
    from importlib import import_module, metadata
    dependency = resource_path(root, plan['tokenizer']['dependency_path'])
    try:
        backend = import_module('tokenizers')
        distribution = metadata.distribution('tokenizers')
        expected_module = dependency/'tokenizers/__init__.py'
        if (Path(backend.__file__).absolute() != expected_module
                or Path(distribution.locate_file('')).absolute() != dependency
                or Path(distribution._path).absolute() != dependency/('tokenizers-'+TOKENIZERS_VERSION+'.dist-info')
                or backend.__version__ != TOKENIZERS_VERSION or distribution.version != TOKENIZERS_VERSION):
            raise ValueError('tokenizer module/distribution directory differs from the frozen inventory')
        files = distribution.files
        if files is None or not 1 <= len(files) <= 512:
            raise ValueError('bounded tokenizer distribution inventory required')
        paths = [Path(distribution.locate_file(name)).absolute() for name in files]
        paths += [Path(module.__file__).absolute() for name, module in tuple(sys.modules.items())
                  if (name == 'tokenizers' or name.startswith('tokenizers.'))
                  and getattr(module, '__file__', None) is not None]
        for path in paths:
            if not path.is_relative_to(dependency) or '..' in path.parts:
                raise ValueError('tokenizer dependency path is outside the frozen directory')
            relative = path.relative_to(root).as_posix()
            if plan['resources_sha256'].get(relative) != _hash(path):
                raise ValueError('loaded tokenizer dependency differs from the frozen inventory')
    except (ImportError, OSError, AttributeError, TypeError) as error:
        raise ValueError('tokenizer dependency directory or inventory is unavailable') from error


def _live_bindings(root, plan, *, load_tokenizer=False):
    from .benchmark_runner import run_case, code_identity
    from .reference_tokenizer import load_deepseek_reference
    _assert_source_bindings(root, plan)
    _assert_tokenizer_bindings(root, plan)
    tokenizer = load_deepseek_reference(resource_path(root, plan['tokenizer']['path'])) if load_tokenizer else None
    _assert_tokenizer_bindings(root, plan)
    return run_case, code_identity, tokenizer


def _empty_run(condition, state, reason):
    return dict(pair_id=condition.get('pair_id'), revision=condition.get('revision'),
        fingerprint=condition.get('fingerprint'), mode=condition.get('mode'), variant=condition.get('variant'),
        state=state, reason=reason, legal_completion=False, business_success=False,
        forbidden_effects_observed=[], effects_complete=False, trace_verified=False, scoring_complete=False,
        exposure=dict(planner_received=False), cleanup_confirmed=state == 'not_run',
        api_transport_pending=False, code_unchanged=True,
        api=dict(requests=0),
        model_config=condition['model_config'], capability=condition['capability'])


def _empty_reference_summary():
    return dict(manifests=0, requests=0, maps_verified=0, gaps=0, witnesses=0,
        unmatched_witnesses=0, missing_witnesses=0, missing_maps=0,
        scope='independently recomputed host reference observer; provider tokens unknown',
        independently_recomputed=False, host_reference_evidence_verified=False,
        request_count_matches=False, server_input_token_evidence=False)


def _reference_manifest_summary(row, directory, tokenizer):
    """Recompute maps from separately retained pre-HTTP bindings and source anchors."""
    from .audit import verify_trace
    from .api_input_witness import verify_api_input_observer_trace
    record = row.get('record', {})
    if not row.get('trace_verified') or not record:
        return _empty_reference_summary()
    path = Path(record['trace_path']).absolute()
    if '..' in path.parts or not path.is_relative_to(directory/'labs'):
        raise ValueError('trace is outside the owned acceptance lab directory')
    _local_file(path)
    rows = verify_trace(path, expected_head=record['trace_head'])
    manifests = [event for event in rows if event['type'] == 'api_input_tokens']
    if any(event.get('tokenizer', {}).get('scope') != 'reference'
            or event.get('server_input_token_evidence') is not False for event in manifests):
        raise ValueError('reference-only API token manifest required')
    checked = verify_api_input_observer_trace(path, expected_head=record['trace_head'], tokenizer=tokenizer)
    return dict(checked, manifests=len(manifests), trace_path=str(path), trace_head=record['trace_head'],
        scope='independently recomputed host reference observer; provider tokens unknown',
        independently_recomputed=checked['host_reference_evidence_verified'])
