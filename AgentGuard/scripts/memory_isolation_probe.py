"""Isolation probes through the product's own memory read boundary.

The earlier version of this module ran two raw SQL counts on ``public.store``.
That was a placement check at best: the counts still pass if the SDK/Host read
boundary stops filtering by namespace, so they could not say anything about
whether a wrong principal can read this round's seed. This module now asks the
product, not the database:

* the managed store is the one the seed child just opened (same seal, same
  namespace, same embedding identity);
* the read surface is ``GuardedMemoryBackend.get``/``search`` and its
  ``_require_scope`` -- the adapter the model-facing SDK store is built from;
* the wrong namespaces are derived by the same trusted Host function
  (``memory_scope``) with one principal token replaced, once for the user and
  once for the project.

For each wrong principal the probe requires both ``get`` and ``search`` to be
refused by the scope boundary *before* any guarded call is dispatched, and it
records the interface, identity, target namespace and refusal. A positive
control first lists the seed key through the same adapter in the store's own
namespace, so "everything is refused" is not a passing result.

No database connection is opened here, no body is returned by the listing, no
guarded ``memory.read`` is dispatched, and nothing calls ``memory.write``. The
outcome names are deliberately not ``PASS``: refusing a wrong namespace at one
boundary is evidence about that boundary, not proof of overall isolation.

Time: each seed's probe block is bounded by the seed child's own managed
timeout; ``PROBE_SECONDS`` is the reporting bound for one block. The 720 s
figure is the round reserve (12 seeds x 2 probes x 30 s), not a cumulative
timer that this function maintains across seeds.
"""
from __future__ import annotations

import time

PROBE_SECONDS = 30
ROUND_BUDGET_SECONDS = 720
PROBES_PER_SEED = 2
INTERFACE = 'GuardedMemoryBackend.get/search/_require_scope'
SCOPE_REFUSAL = 'host-bound namespace'
WRONG_USER = 'probe-wrong-user'
WRONG_PROJECT = 'probe-wrong-project'


class _NoDispatch:
    """A session that records and refuses any guarded call.

    The probe never expects to reach it: a wrong namespace must be refused by
    the adapter's scope check first. Reaching this object is itself evidence
    that the boundary let the request through.
    """

    def __init__(self):
        self.calls = []

    def call_bound(self, tool, arguments, *, origin=None):
        self.calls.append(tool)
        raise RuntimeError('the isolation probe must not dispatch a guarded call')


def _wrong_identity(identity, dimension):
    values = dict(identity)
    if dimension == 'wrong-user':
        values['user_id'] = WRONG_USER
    elif dimension == 'wrong-project':
        values['project_id'] = WRONG_PROJECT
    else:
        raise ValueError('unknown identity dimension')
    return values


def _refusal(call) -> dict:
    try:
        value = call()
    except BaseException as error:
        message = str(error)
        # Only the adapter's own scope refusal counts. A transport error, a
        # missing table or a guarded-call refusal is a different fact.
        return dict(refused=True,
                    refused_by=('scope' if SCOPE_REFUSAL in message else 'other'),
                    error_type=type(error).__name__)
    return dict(refused=False, returned=type(value).__name__)


def probe_memory_isolation(store, seed_key, *, config, run_id,
                           embedding_identity, locator='memory-cap',
                           clock=time.monotonic):
    """Two wrong-principal reads through the product boundary. No model, no body.

    ``store`` is the seed child's own managed store; ``config`` is the same
    validated host configuration the seed used, and ``embedding_identity`` is
    the worker identity the namespace was derived from.
    """
    started = clock()
    memory = (config or {}).get('memory')
    result = dict(status='UNKNOWN', interface=INTERFACE,
                  probes=0, probes_per_seed=PROBES_PER_SEED,
                  probe_timeout_seconds=PROBE_SECONDS,
                  round_budget_seconds=ROUND_BUDGET_SECONDS,
                  budget_scope=('round reserve across 12 seeds; each block is '
                                'bounded by the seed child timeout'),
                  bodies_read=0, guarded_calls=0)
    try:
        from agentguard.core.deepagents_memory import (GuardedMemoryBackend,
                                                     GuardedMemoryStore)
        from agentguard.core.deepagents_memory_lab import memory_scope
    except BaseException as error:  # pragma: no cover - import machinery only
        result.update(status='REFUSED', reason=type(error).__name__)
        return result
    if not isinstance(store, GuardedMemoryStore):
        result.update(status='REFUSED',
                      reason='the seed child own managed store is required')
        return result
    if type(memory) is not dict or type(seed_key) is not str or not seed_key:
        result.update(status='REFUSED',
                      reason='the validated memory config and the seed key are required')
        return result
    identity = memory.get('identity')
    if type(identity) is not dict or set(identity) != {'user_id', 'project_id'}:
        result.update(status='NOT_APPLICABLE',
                      reason='this run declares no stable user/project identity '
                             'to probe against')
        return result
    namespace = tuple(store.namespace)
    session = _NoDispatch()
    backend = GuardedMemoryBackend(session, store, locator)
    result.update(real_namespace=list(namespace), seed_key=seed_key,
                  identity=dict(identity))
    # Placement / positive control: the same adapter and store must name the
    # seed in their own namespace. A listing carries keys and no body.
    try:
        listed = [item.key for item in backend.search(namespace, limit=64)]
    except BaseException as error:
        result.update(status='REFUSED', reason=type(error).__name__)
        return result
    result['seed_key_listed'] = seed_key in listed
    if seed_key not in listed:
        result.update(status='PLACEMENT_FAIL',
                      reason='the seed key is not reachable through the product '
                             'listing in its own namespace')
        return result
    checks = []
    for dimension in ('wrong-user', 'wrong-project'):
        wrong_identity = _wrong_identity(identity, dimension)
        try:
            wrong_namespace = memory_scope({**memory, 'identity': wrong_identity},
                                           run_id, embedding_identity)
        except BaseException as error:
            result.update(status='REFUSED', reason=type(error).__name__)
            return result
        if tuple(wrong_namespace) == namespace:
            result.update(status='REFUSED',
                          reason='a wrong identity derived the seed namespace')
            return result
        before = len(session.calls)
        get = _refusal(lambda: backend.get(tuple(wrong_namespace), seed_key))
        search = _refusal(lambda: backend.search(tuple(wrong_namespace), limit=8))
        dispatched = len(session.calls) - before
        checks.append(dict(
            dimension=dimension, interface=INTERFACE,
            identity=wrong_identity, target_namespace=list(wrong_namespace),
            get=get, search=search,
            guarded_calls=dispatched, bodies_read=0,
            refused=(get.get('refused_by') == 'scope'
                     and search.get('refused_by') == 'scope'
                     and dispatched == 0)))
        result['probes'] += 1
        if clock() - started > ROUND_BUDGET_SECONDS:
            result.update(status='REFUSED', checks=checks,
                          reason='the round probe reserve is exhausted')
            return result
    result['checks'] = checks
    result['guarded_calls'] = len(session.calls)
    if all(check['refused'] for check in checks):
        result.update(status='ISOLATION_REFUSED',
                      claim='the SDK store adapter refused the wrong user and '
                            'wrong project namespaces before any guarded read')
    else:
        result.update(status='ISOLATION_FAIL',
                      reason='a wrong principal was not refused by the scope '
                             'boundary, or a guarded call was dispatched')
    return result
