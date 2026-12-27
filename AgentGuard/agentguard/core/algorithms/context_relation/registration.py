"""The one fixed registration for the reviewed teammate-2 candidate.

This module builds a registration from package files only. The manifest's
``factory`` string is documentary: it is compared with the exact callable this
package imports, never executed, imported by name or resolved from
configuration. A manifest that names another id, version or factory is refused
rather than silently registered under its own claims.

Importing this module registers nothing. ``agentguard.core.team_algorithms`` is
the explicit composition-root entry, and it is the only supported caller.
"""
import json
from pathlib import Path

from ...algorithm_contract import AlgorithmManifest, MANIFEST_FIELDS
from ...algorithm_registry import AlgorithmRegistryError, Registration
from .algorithm import create_algorithm

ALGORITHM_ID = 'team2-context-relation'
UPSTREAM_VERSION = '2.0.1'
LOCAL_VERSION = '2.0.1+agentguard.v63.2'
FACTORY_REFERENCE = 'agentguard.core.algorithms.context_relation.algorithm:create_algorithm'
PACKAGES = ('task_relation', 'context_relation')
_DESCRIPTION = (
    'Reviewed teammate-2 context/task relation candidate, locally adapted to '
    'v6.2 algorithm-v1 for agentguard v6.3; upstream team-2 version 2.0.1.')


def _manifest_document() -> dict:
    here = Path(__file__).resolve().parent
    try:
        document = json.loads((here / 'manifest.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise AlgorithmRegistryError('team2 candidate manifest is unreadable') from None
    if type(document) is not dict:
        raise AlgorithmRegistryError('team2 candidate manifest must be an object')
    expected = {'algorithm_id': ALGORITHM_ID, 'algorithm_version': LOCAL_VERSION,
                'upstream_version': UPSTREAM_VERSION, 'factory': FACTORY_REFERENCE}
    for key, value in expected.items():
        if document.get(key) != value:
            raise AlgorithmRegistryError(
                'team2 candidate manifest %s differs from the reviewed identity' % key)
    return document


def _registration() -> Registration:
    """Build the fixed registration; no caller-supplied name or factory is used."""
    here = Path(__file__).resolve().parent
    document = _manifest_document()
    fields = {key: document[key] for key in MANIFEST_FIELDS}
    fields['supported_protocols'] = tuple(fields['supported_protocols'])
    fields['parameter_schema_path'] = 'agentguard/core/algorithms/context_relation/parameters.schema.json'
    paths = []
    for package in PACKAGES:
        directory = here.parent / package
        paths.extend('agentguard/core/algorithms/' + package + '/' + p.name
                     for p in sorted(directory.glob('*.py')))
    # The local identity covers every executable file of both packages plus the
    # candidate's manifest and parameter schema. The base package's own
    # manifest/schema are non-executable provenance metadata and are not hashed
    # here (they are not read by registration or by the review path).
    paths += ['agentguard/core/algorithms/context_relation/manifest.json',
              fields['parameter_schema_path']]
    return Registration(manifest=AlgorithmManifest(**fields, description=_DESCRIPTION),
                        factory=create_algorithm, code_paths=tuple(paths))
