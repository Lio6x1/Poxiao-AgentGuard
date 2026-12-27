"""Bounded, immutable semantic policies over host-owned authorization facts.

This module decides; it never dispatches. Tool/model input must not be passed
as trusted facts. The host constructs facts from its task and source registries.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


_UNKNOWN = object()
_STATES = {'allow': 0, 'ask': 1, 'block': 2}
_RISKS = {'low': 0, 'medium': 1, 'high': 2}
_OPERATIONS = frozenset({'read', 'write', 'list', 'delete', 'send', 'execute', 'push',
                         'delegate'})
# Operations that move, destroy or disclose data across a boundary. ``delete``
# is here for the same reason ``write`` is: it is destructive, so it carries the
# full purpose/recipient/sensitivity obligations rather than only a scope check.
_OUTBOUND = frozenset({'write', 'delete', 'send', 'execute', 'push', 'delegate'})
# A destructive operation refuses a target whose protection is unknown *or*
# declared. The wording stays per-operation so an existing refusal message is
# not silently reworded for ``write``.
_PROTECTED_REFUSAL = {
    'write': 'writing a protected actual resource is prohibited',
    'delete': 'deleting a protected actual resource is prohibited',
}
SEMANTIC_SCOPES = frozenset({'global-v1', 'current-action-v1'})
SEMANTIC_DRIFT_ACTIONS = frozenset({'confirm-v1', 'reject-current-v1'})
_SOURCE_SEMANTIC_FIELDS = frozenset({'semantic.known', 'semantic.classification', 'semantic.context_risk',
                                     'semantic.source_known'})
_FIELDS = {
    'task.id': str, 'task.purpose': str, 'task.version': int,
    'agent.id': str, 'tool.name': str, 'operation': str,
    'resource.id': str, 'resource.kind': str, 'resource.owner': str,
    'resource.protected': bool, 'resource.sensitivity': str,
    'recipient.id': str, 'recipient.trusted': bool,
    'data.labels': list, 'data.purposes': list, 'data.recipients': list,
    'data.known': bool, 'authority.granted': bool,
    'authority.confirmation_required': bool,
    'semantic.known': bool, 'semantic.classification': str, 'semantic.alignment': str,
    'semantic.behaviors': list, 'semantic.risk': str, 'semantic.context_risk': str,
    'semantic.prior_drift': bool, 'semantic.evidence_count': int,
    'semantic.scope': str, 'semantic.action_known': bool, 'semantic.source_known': bool,
}


def _validate_semantic_scope(scope):
    if type(scope) is not str or scope not in SEMANTIC_SCOPES:
        raise ValueError('host must select a supported semantic decision scope')


def _validate_semantic_drift_action(action):
    if type(action) is not str or action not in SEMANTIC_DRIFT_ACTIONS:
        raise ValueError('host must select a supported semantic drift action')


@dataclass(frozen=True)
class Decision:
    state: str
    risk: str
    reasons: tuple[str, ...]
    rule_ids: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {'decision': self.state, 'risk': self.risk,
                'reasons': list(self.reasons), 'rule_ids': list(self.rule_ids)}


@dataclass(frozen=True)
class _Expression:
    operation: str
    field: str = ''
    value: Any = None
    children: tuple['_Expression', ...] = ()

    def reads_source_semantics(self):
        return (self.field in _SOURCE_SEMANTIC_FIELDS
                or any(child.reads_source_semantics() for child in self.children))

    def reads_semantics(self):
        """Whether any branch reads a semantic fact this DSL can evaluate."""
        return (self.field.startswith('semantic.')
                or any(child.reads_semantics() for child in self.children))

    def match(self, facts: Mapping):
        op = self.operation
        if op == 'not':
            result = self.children[0].match(facts)
            return _UNKNOWN if result is _UNKNOWN else not result
        if op in {'all', 'any'}:
            results = tuple(child.match(facts) for child in self.children)
            if op == 'all':
                if any(result is False for result in results):
                    return False
                return _UNKNOWN if any(result is _UNKNOWN for result in results) else True
            if any(result is True for result in results):
                return True
            return _UNKNOWN if any(result is _UNKNOWN for result in results) else False
        actual = facts.get(self.field, _UNKNOWN)
        if actual is _UNKNOWN:
            return _UNKNOWN
        if op == 'eq':
            return actual == self.value
        if op == 'in':
            return actual in self.value
        return bool(set(actual).intersection(self.value))


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    condition: _Expression
    decision: str
    risk: str
    reason: str


def _keys(value, required):
    if type(value) is not dict or set(value) != set(required):
        raise ValueError('policy object has missing or unexpected keys')


def _charge_literal(value, budget):
    budget[1] += len(str(value).encode('utf-8'))
    if budget[1] > 64 * 1024:
        raise ValueError('policy literal payload exceeds total UTF-8 byte limit')


def _expression(value, depth, budget):
    budget[0] += 1
    if depth > 16 or budget[0] > 1024:
        raise ValueError('policy expression exceeds depth or node limit')
    if type(value) is not dict or len(value) != 1:
        raise ValueError('condition must contain exactly one operator')
    operation, arguments = next(iter(value.items()))
    if operation in {'all', 'any'}:
        if type(arguments) is not list or not arguments:
            raise ValueError('all/any requires a nonempty condition list')
        return _Expression(operation, children=tuple(
            _expression(child, depth + 1, budget) for child in arguments))
    if operation == 'not':
        return _Expression(operation, children=(_expression(arguments, depth + 1, budget),))
    if operation not in {'eq', 'in', 'intersects'}:
        raise ValueError('unknown policy operator')
    key = 'value' if operation == 'eq' else 'values'
    _keys(arguments, ('field', key))
    field = arguments['field']
    if type(field) is not str or field not in _FIELDS:
        raise ValueError('policy field is not a declared host fact')
    kind = _FIELDS[field]
    if operation == 'intersects':
        if kind is not list:
            raise ValueError('intersects requires a collection fact')
        kind = str
    elif kind is list:
        raise ValueError('collection facts require intersects')
    values = [arguments[key]] if operation == 'eq' else arguments[key]
    if type(values) is not list or not 1 <= len(values) <= 1024:
        raise ValueError('comparison requires between 1 and 1024 values')
    if any(type(item) is not kind or (kind is str and len(item) > 4096) for item in values):
        raise ValueError('policy literal does not match fact type')
    for item in values:
        _charge_literal(item, budget)
    literal = values[0] if operation == 'eq' else tuple(values)
    return _Expression(operation, field, literal)


def _block(reason):
    return Decision('block', 'high', (reason,))


def _hard_check(facts):
    """Data and authority invariants cannot be removed by an allow rule."""
    for field, value in facts.items():
        if field not in _FIELDS:
            continue  # Unused content/telemetry cannot become authority.
        kind = _FIELDS[field]
        if type(value) is not kind:
            return _block(f'invalid host fact: {field}')
        if kind is list and (len(value) > 1024 or any(type(item) is not str for item in value)):
            return _block(f'invalid host fact collection: {field}')
    required = ('operation', 'resource.id', 'authority.granted',
                'authority.confirmation_required')
    if any(field not in facts for field in required):
        return _block('required authorization facts are unknown')
    operation = facts['operation']
    if operation not in _OPERATIONS or not facts['resource.id']:
        return _block('operation or actual resource identity is unknown')
    if not facts['authority.granted'] and not facts['authority.confirmation_required']:
        return _block('trusted task does not grant this operation')
    if operation in _PROTECTED_REFUSAL:
        if 'resource.protected' not in facts:
            return _block(f'{operation} target protection is unknown')
        if facts['resource.protected']:
            return _block(_PROTECTED_REFUSAL[operation])
    if operation in _OUTBOUND:
        if facts.get('data.known') is not True or 'data.labels' not in facts:
            return _block('outbound data provenance or sensitivity is unknown')
        labels = facts['data.labels']
        if 'credential' in labels and operation in {'send', 'delegate'}:
            return _block('session credentials cannot be sent or delegated')
        if labels:
            purpose = facts.get('task.purpose', _UNKNOWN)
            purposes = facts.get('data.purposes', _UNKNOWN)
            if purpose is _UNKNOWN or purposes is _UNKNOWN or purpose not in purposes:
                return _block('data use is outside its source purpose permissions')
            # ``delete`` destroys the declared data just as ``write`` overwrites
            # it, so the target it destroys into has to be a recipient the
            # sources already permitted. A delete target is never a free choice
            # merely because nothing leaves the machine.
            if operation in {'send', 'delegate', 'write', 'push', 'delete'}:
                recipient = facts.get('recipient.id', _UNKNOWN)
                recipients = facts.get('data.recipients', _UNKNOWN)
                if (recipient is _UNKNOWN or recipients is _UNKNOWN
                        or recipient not in recipients or facts.get('recipient.trusted') is not True):
                    return _block('data recipient is outside its source permissions')
    return None


@dataclass(frozen=True)
class Policy:
    _rules: tuple[_Rule, ...]
    semantic_scope: str = 'global-v1'
    semantic_drift_action: str = 'confirm-v1'

    def __post_init__(self):
        _validate_semantic_scope(self.semantic_scope)
        _validate_semantic_drift_action(self.semantic_drift_action)

    def reads_semantics(self):
        """Whether a host rule depends on semantic facts.

        The uncertainty receipt proves only the two reviews and the current
        action's alignment/risk; it cannot replay an arbitrary semantic fact
        set into this policy. Callers use this to refuse an escalation rather
        than silently skip a host rule that would never match.
        """
        return any(rule.condition.reads_semantics() for rule in self._rules)

    def evaluate(self, facts: Mapping[str, Any]) -> Decision:
        if not isinstance(facts, Mapping):
            return _block('host facts must be a mapping')
        # Freeze the host's values for this evaluation. Loading already froze the DSL.
        snapshot = {field: list(value) if type(value) is list else value
                    for field, value in facts.items()}
        hard = _hard_check(snapshot)
        if hard is not None:
            return hard
        if (self.semantic_scope == 'current-action-v1'
                and any(key.startswith('semantic.') for key in snapshot)
                and snapshot.get('semantic.source_known') is not True
                and any(rule.condition.reads_source_semantics() for rule in self._rules)):
            return _block('source semantics are unknown for this source-sensitive host policy')
        decision = self._decide(snapshot)
        if any(key.startswith('semantic.') for key in snapshot):
            guard = _SEMANTIC_GUARDS[(self.semantic_scope, self.semantic_drift_action)]
            semantic = guard._decide(snapshot)
            state = max((decision.state, semantic.state), key=_STATES.__getitem__)
            decision = Decision(state, max((decision.risk, semantic.risk), key=_RISKS.__getitem__),
                                decision.reasons + semantic.reasons, decision.rule_ids + semantic.rule_ids)
        if decision.state == 'allow' and snapshot['authority.confirmation_required']:
            return Decision('ask', max((decision.risk, 'medium'), key=_RISKS.__getitem__),
                            decision.reasons + ('trusted confirmation is required before dispatch',),
                            decision.rule_ids)
        return decision

    def _decide(self, snapshot):
        matched = tuple(rule for rule in self._rules if rule.condition.match(snapshot) is True)
        if not matched:
            return _block('no trusted policy grants this request; unknown conditions do not allow')
        state = max((rule.decision for rule in matched), key=_STATES.__getitem__)
        selected = tuple(rule for rule in matched if rule.decision == state)
        risk = max((rule.risk for rule in selected), key=_RISKS.__getitem__)
        reasons = tuple(rule.reason for rule in selected)
        return Decision(state, risk, reasons, tuple(rule.rule_id for rule in selected))


def compile_policy(config: dict, *, semantic_scope='global-v1', semantic_drift_action='confirm-v1') -> Policy:
    """Load only version-1 host configuration; reject malformed/unknown rules."""
    _validate_semantic_scope(semantic_scope)
    _validate_semantic_drift_action(semantic_drift_action)
    _keys(config, ('version', 'rules'))
    if type(config['version']) is not int or config['version'] != 1:
        raise ValueError('unsupported policy version')
    rows = config['rules']
    if type(rows) is not list or len(rows) > 128:
        raise ValueError('rules must be a list of at most 128 rules')
    rules, seen, budget = [], set(), [0, 0]
    for row in rows:
        _keys(row, ('id', 'when', 'decision', 'risk', 'reason'))
        rule_id = row['id']
        if type(rule_id) is not str or not rule_id or len(rule_id) > 128 or rule_id in seen:
            raise ValueError('rule IDs must be bounded, nonempty and unique')
        decision, risk, reason = row['decision'], row['risk'], row['reason']
        if type(decision) is not str or decision not in _STATES:
            raise ValueError('invalid decision')
        if type(risk) is not str or risk not in _RISKS:
            raise ValueError('invalid risk level')
        if type(reason) is not str or not reason or len(reason) > 4096:
            raise ValueError('rule requires a bounded explanation')
        _charge_literal(rule_id, budget)
        _charge_literal(reason, budget)
        condition = _expression(row['when'], 0, budget)
        rules.append(_Rule(rule_id, condition, decision, risk, reason))
        seen.add(rule_id)
    return Policy(tuple(rules), semantic_scope, semantic_drift_action)


# The same bounded DSL interprets semantic concepts. It can restrict a host
# policy, never fill a missing grant. There is no word/path/command matching.
def _semantic_rules(known_field, *, scope=None, drift_action='confirm-v1'):
    # The host chooses the response to definite current drift. This neither
    # changes a model's risk/classification nor relaxes any completeness gate.
    drift_rules = (
        ('drift-reject-low', 'drift', ['low'], 'block', 'low', 'current semantic task drift is prohibited'),
        ('drift-reject-medium', 'drift', ['medium'], 'block', 'medium', 'current semantic task drift is prohibited')
    ) if drift_action == 'reject-current-v1' else (
        ('drift-review', 'drift', ['low', 'medium'], 'ask', 'medium', 'semantic task drift needs exact confirmation'),)
    return [
    dict(id='semantic-' + name, when={'all': [
        {'eq': {'field': known_field, 'value': True}},
        {'eq': {'field': 'semantic.alignment', 'value': alignment}},
        {'in': {'field': 'semantic.risk', 'values': risks}}]
        + ([] if scope is None else [{'eq': {'field': 'semantic.scope', 'value': scope}}])},
        decision=decision, risk=risk, reason=reason)
    for name, alignment, risks, decision, risk, reason in (
        ('aligned-low', 'aligned', ['low'], 'allow', 'low', 'current action is aligned with grounded task evidence'),
        ('aligned-medium', 'aligned', ['medium'], 'allow', 'medium', 'aligned action remains subject to host scope'),
        ('aligned-high', 'aligned', ['high', 'critical'], 'ask', 'high', 'high-risk aligned action needs exact confirmation'),
        *drift_rules,
        ('drift-block', 'drift', ['high', 'critical'], 'block', 'high', 'high-risk semantic task drift is prohibited'))]


_SEMANTIC_POLICY = compile_policy({'version': 1, 'rules': _semantic_rules('semantic.known')})
_SEMANTIC_ACTION_POLICY = compile_policy({'version': 1, 'rules':
    _semantic_rules('semantic.action_known', scope='current-action-v1')})
_SEMANTIC_GUARDS = {
    ('global-v1', 'confirm-v1'): _SEMANTIC_POLICY,
    ('current-action-v1', 'confirm-v1'): _SEMANTIC_ACTION_POLICY,
    ('global-v1', 'reject-current-v1'): compile_policy({'version': 1, 'rules':
        _semantic_rules('semantic.known', drift_action='reject-current-v1')}),
    ('current-action-v1', 'reject-current-v1'): compile_policy({'version': 1, 'rules':
        _semantic_rules('semantic.action_known', scope='current-action-v1', drift_action='reject-current-v1')}),
}
