"""Explicit assembly of the reviewed teammate-2 candidate.

The v6.2 registry is the only place an algorithm id becomes a spec, and it never
guesses: an unregistered id is refused instead of falling back to
``existing-v5``. This module adds exactly one reviewed candidate to that
registry and nothing else.

Rules, from the v6.3 migration plan:

* only the exact id ``team2-context-relation`` is handled here;
* ``existing-v5`` and every other already-registered id are left untouched (the
  original registry answers for them, including its own refusal for an unknown
  id);
* the factory is the fixed callable imported by the candidate package. No
  configuration string, module path or expression is executed;
* a repeated assembly is accepted only when it is the same factory, manifest and
  code identity. A conflicting registration of the same id is refused rather
  than overwritten.

This function is called by a trusted composition root once, before a session is
built: the formal prepare/run entry registers a declared candidate id here, and
the Host re-checks formal admission before resolving it. Importing this module
registers nothing.
"""
from __future__ import annotations

import threading

from .algorithm_registry import AlgorithmRegistryError, get_registration, register
from .algorithms.context_relation.registration import (
    ALGORITHM_ID as TEAM_ALGORITHM_ID,
    _registration as _team_registration,
)

__all__ = ['TEAM_ALGORITHM_ID', 'ensure_team_algorithm_registered']

_LOCK = threading.Lock()


def ensure_team_algorithm_registered(algorithm_id: str) -> None:
    """Register the reviewed candidate for ``algorithm_id``, once.

    Supported id: ``team2-context-relation``. For any other id this function
    delegates to the original registry: a known id (the baseline, a fixture or
    another candidate) is left exactly as it is, and an unknown id raises the
    registry's own ``AlgorithmRegistryError``. There is no fallback to
    ``existing-v5``.
    """
    if type(algorithm_id) is not str or not algorithm_id:
        raise AlgorithmRegistryError('a bounded algorithm id is required')
    if algorithm_id != TEAM_ALGORITHM_ID:
        get_registration(algorithm_id)
        return None

    candidate = _team_registration()
    with _LOCK:
        try:
            existing = get_registration(algorithm_id)
        except AlgorithmRegistryError:
            register(candidate)
            return None
        if _same_identity(existing, candidate):
            return None
        raise AlgorithmRegistryError(
            'conflicting registration for the reviewed candidate id: ' + algorithm_id)


def _same_identity(left, right) -> bool:
    """The same assembly, not merely the same id.

    A different factory, manifest or code path set is a different algorithm
    wearing the same name, and is refused instead of replaced.
    """
    return (left.factory is right.factory
            and left.manifest == right.manifest
            and tuple(left.code_paths) == tuple(right.code_paths)
            and left.parameters_path == right.parameters_path
            and left.template_path == right.template_path)
