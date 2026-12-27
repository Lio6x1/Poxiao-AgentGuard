"""Host task scopes, exact one-use confirmations and dispatch reservations.

Approval APIs are never registered as model/MCP tools. Only the host can create
contracts, choose input dependencies or confirm a request. Callbacks must be
trusted transport adapters; this module does not execute an arbitrary command.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import secrets
import threading
import time

from .policy import Decision
from .objects import ResourceRecord


_TOOLS = {
    'fs.read': ('read', 'file', 'path', {'path'}),
    'project.read_range': ('read','file','path',{'path','read_contract','expected_sha256'}),
    'project.git_query': ('read','file','project',{'project','query_contract'}),
    'project.git_commit': ('write','file','project',{'project','commit_contract'}),
    'project.patch': ('write','file','path',{'path','patch_contract','expected_sha256'}),
    'project.path_action': ('write','file','project',{'project','path_contract'}),
    'fs.list': ('list', 'file', 'path', {'path'}),
    'fs.write': ('write', 'file', 'path', {'path', 'content'}),
    # ``fs.patch`` is a write whose precondition is read: the runtime must also
    # hold a read grant for the same object, and the caller must state the digest
    # it believes it is patching so a changed file is never overwritten.
    'fs.patch': ('write', 'file', 'path',
                 {'path', 'old_string', 'new_string', 'replace_all', 'expected_sha256'}),
    'fs.delete': ('delete', 'file', 'path', {'path'}),
    'document.read': ('read', 'file', 'path', {'path', 'format'}),
    'fs.import': ('write', 'file', 'path', {'path', 'artifact'}),
    'net.fetch': ('send', 'network', 'url', {'url', 'body'}),
    'browser.action': ('send','network','url',{'url','action_contract'}),
    'artifact.publish': ('write','artifact','path',{'path','publish_contract'}),
    'git.push': ('push', 'file', 'repository', {'repository', 'branch'}),
    'exec': ('execute', 'file', 'profile', {'profile', 'command'}),
    'project.run_tests': ('execute', 'file', 'project',
                          {'project', 'execution_contract', 'snapshot_sha256'}),
    'project.run_command': ('execute','file','project',{'project','execution_contract'}),
    'agent.delegate': ('delegate', 'file', 'manifest', {'manifest', 'task'}),
    'memory.read': ('read', 'file', 'store', {'store', 'key'}),
    'memory.write': ('write', 'file', 'store', {'store', 'key', 'content'}),
    'memory.update': ('write','file','store',{'store','key','content','expected_revision'}),
    'memory.delete': ('delete','file','store',{'store','key','expected_revision'}),
    'url.read': ('read','network','url',{'url'}),
}
_OPERATIONS = frozenset(value[0] for value in _TOOLS.values())


def _strings(value):
    if type(value) not in {list, tuple, set, frozenset} or not value or len(value) > 1024:
        raise ValueError('grant requires a bounded nonempty scope')
    if any(type(item) is not str or not item for item in value):
        raise ValueError('scope identifiers must be strings')
    return tuple(sorted(set(value)))


@dataclass(frozen=True)
class Grant:
    operation: str
    resource_ids: tuple[str, ...]
    purposes: tuple[str, ...]
    recipients: tuple[str, ...]
    require_confirmation: bool = False
    max_uses: int = 16

    def __post_init__(self):
        if (type(self.operation) is not str or self.operation not in _OPERATIONS
                or type(self.require_confirmation) is not bool
                or type(self.max_uses) is not int or not 1 <= self.max_uses <= 1024):
            raise ValueError('invalid trusted grant')
        for field in ('resource_ids', 'purposes', 'recipients'):
            object.__setattr__(self, field, _strings(getattr(self, field)))


@dataclass(frozen=True)
class TaskContract:
    task_id: str
    agent_id: str
    goal: str
    purpose: str
    version: int
    grants: tuple[Grant, ...]

    def __post_init__(self):
        if any(type(value) is not str or not value or len(value) > 8192
               for value in (self.task_id, self.agent_id, self.goal, self.purpose)):
            raise ValueError('trusted task identity/goal/purpose required')
        if type(self.version) is not int or self.version < 1:
            raise ValueError('invalid task version')
        if type(self.grants) not in {tuple, list} or len(self.grants) > 128:
            raise ValueError('invalid grant collection')
        if any(not isinstance(grant, Grant) for grant in self.grants):
            raise ValueError('task contains an invalid grant')
        object.__setattr__(self, 'grants', tuple(self.grants))


@dataclass(frozen=True)
class ToolRequest:
    request_id: str
    tool: str
    arguments_json: str

    @classmethod
    def make(cls, request_id, tool, arguments):
        if type(request_id) is not str or not request_id or len(request_id) > 128:
            raise ValueError('request requires a bounded host identity')
        if type(tool) is not str or tool not in _TOOLS or type(arguments) is not dict:
            raise ValueError('invalid tool request')
        expected = _TOOLS[tool][3]
        if set(arguments) != expected or any(type(value) is not str for value in arguments.values()):
            raise ValueError('arguments do not match the declared tool interface')
        if not arguments[_TOOLS[tool][2]]:
            raise ValueError('actual target locator required')
        if tool == 'project.run_tests':
            from .project_tests import validate_execution_arguments
            validate_execution_arguments(arguments)
        if tool=='project.run_command':
            from .project_commands import validate_command_arguments
            validate_command_arguments(arguments)
        if tool=='browser.action':
            from .browser_actions import validate_arguments
            validate_arguments(arguments)
        if tool=='project.read_range':
            from .project_reads import validate_read_arguments
            validate_read_arguments(arguments)
        if tool=='project.git_query':
            from .project_git import validate
            validate(arguments)
        if tool=='project.git_commit':
            from .project_git_commit import validate
            validate(arguments)
        if tool=='project.patch':
            from .project_patches import validate_patch_arguments
            validate_patch_arguments(arguments)
        if tool=='project.path_action':
            from .project_paths import validate_path_arguments
            validate_path_arguments(arguments)
        serialized = json.dumps(arguments, ensure_ascii=False, sort_keys=True,
                                separators=(',', ':'), allow_nan=False)
        if len(serialized.encode('utf-8')) > 128 * 1024:
            raise ValueError('tool request exceeds bounded size')
        return cls(request_id, tool, serialized)

    def arguments(self) -> dict:
        return json.loads(self.arguments_json)


@dataclass(frozen=True)
class Permit:
    handle: str


@dataclass(frozen=True)
class DispatchFrame:
    """Verified host binding for a trusted adapter, not a reusable permit.

    The adapter must bind its actual handles/views to this snapshot. Keeping a
    frame or receiving model-provided copies never authorizes another dispatch.
    """
    request: ToolRequest
    resource: ResourceRecord
    source_ids: tuple[str, ...]
    task_id: str
    agent_id: str
    task_version: int
    purpose: str


@dataclass(frozen=True)
class HostBasis:
    """Host-only scope evidence; eligible is never permission to execute.

    Copies, old snapshots and model-supplied dictionaries cannot establish a
    current denial. No confirmation/reservation API accepts this record.
    """
    host_verdict: str
    cause_code: str
    binding_sha256: str | None

    def as_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class _ScopeCheck:
    host_verdict: str
    cause_code: str
    resource: object
    sources: tuple
    indices: object
    decision: object = None


def _denied(reason):
    return Decision('block', 'high', (reason,))


# F9: the version of the host-private descriptor an authority tree is exported
# as. A reader that does not know this string refuses the document.
STATE_VERSION = 'agentguard-authority-state-v1'

# How long a human confirmation stays valid, in monotonic seconds from the
# moment it is issued. It is one constant with one home because two callers
# depend on it: the authority that mints a deadline and the session store that
# writes that deadline down to be spent by another process. A second copy would
# let the recorded lifetime and the enforced one drift apart.
TICKET_LIFETIME = 60

_STATE_FIELDS = frozenset({'version', 'policy_sha256', 'chain'})
_LEVEL_FIELDS = frozenset({'contract', 'generation', 'revoked', 'uses', 'reserved_ids',
                           'invalid_requests', 'requests', 'semantic'})
_LEVEL_FIELDS_WITH_RECEIPTS = _LEVEL_FIELDS | {'uncertain_receipts'}
_GRANT_FIELDS = frozenset({'operation', 'resource_ids', 'purposes', 'recipients',
                           'require_confirmation', 'max_uses'})
_CONTRACT_FIELDS = frozenset({'task_id', 'agent_id', 'goal', 'purpose', 'version', 'grants'})


def _policy_digest(policy) -> str:
    return hashlib.sha256(repr(policy).encode('utf-8')).hexdigest()


def _request_ids(value, label) -> set:
    """A bounded set of host request identities, or a refusal.

    An empty list is a real answer -- a tree that reserved or invalidated
    nothing -- so it is spelled out rather than rejected the way a grant scope is.
    """
    if type(value) is not list or len(value) > 1024:
        raise ValueError('authority snapshot %s must be a bounded list' % label)
    if any(type(item) is not str or not item or len(item) > 128 for item in value):
        raise ValueError('authority snapshot %s entries must be bounded ids' % label)
    return set(value)


def _level_key(contract):
    """Which node of a tree a level *is*, derived from the contract alone.

    The task, the agent and the contract version together name one node: two
    documents about the same level carry the same three, and neither has to be
    told the other's copy of them. The version is part of the identity rather
    than an attribute of it, because a new version is a new budget --
    ``update_contract`` resets the uses when it installs one -- so it is a new
    node rather than the same node moved on.
    """
    return (contract.task_id, contract.agent_id, contract.version)


def _level_counters(row, contract):
    """One level's accounting, revalidated, or a refusal.

    Kept separate from the level's own construction because a level that is
    already restored has no construction step to hang the check on and must be
    checked just as strictly.
    """
    uses = row['uses']
    if (type(row['generation']) is not int or row['generation'] < 1
            or type(row['revoked']) is not bool
            or type(uses) is not list or len(uses) != len(contract.grants)
            or any(type(value) is not int or value < 0 or value > grant.max_uses
                   for value, grant in zip(uses, contract.grants))):
        raise ValueError('authority snapshot carries impossible counters')
    return (row['generation'], row['revoked'], list(uses),
            _request_ids(row['reserved_ids'], 'reserved_ids'),
            _request_ids(row['invalid_requests'], 'invalid_requests'))


def _join_counters(level, counters) -> None:
    """Fold a second document's copy of a level into the level already restored.

    Every field here only ever moves one way in a real run: uses are spent
    (``reserve``) and a failed recheck may hand one back, a request stays
    reserved, a refusal is permanent, revocation is permanent, and the
    generation only rises. So the join is the pointwise maximum: the tree keeps
    whatever any document about it has already established and no copy can
    lower it. That is what makes a *stale* copy harmless -- the level is not
    reset to what some earlier snapshot believed, which is the whole of the
    defect this exists to close.

    Taking the maximum also means a use is never handed back by a restore. Only
    ``_dispatch_recheck`` returns one, in the live run that failed its recheck,
    and a restore that cannot see that recheck keeping the use spent is the
    fail-closed direction: fewer uses available, never more.
    """
    generation, revoked, uses, reserved, invalid = counters
    level._generation = max(level._generation, generation)
    level._revoked = level._revoked or revoked
    level._uses = [max(live, seen) for live, seen in zip(level._uses, uses)]
    level._reserved_ids |= reserved
    level._invalid_requests |= invalid


UNCERTAINTY_POLICIES = frozenset({'legacy-stop-v1', 'focus-once-ask-v1'})
LEGACY_UNCERTAINTY_POLICY = 'legacy-stop-v1'
FOCUS_ASK_POLICY = 'focus-once-ask-v1'


class Authority:
    def __init__(self, contract, policy, objects, ledger, *, clock=time.monotonic,
                 uncertainty_policy=LEGACY_UNCERTAINTY_POLICY, _parent=None):
        if not isinstance(contract, TaskContract):
            raise ValueError('host-created task contract required')
        if (type(uncertainty_policy) is not str
                or uncertainty_policy not in UNCERTAINTY_POLICIES):
            raise ValueError('declared uncertainty policy required')
        self.contract, self.policy, self.objects, self.ledger = contract, policy, objects, ledger
        self._parent = _parent
        self.uncertainty_policy = uncertainty_policy
        self._clock = _parent._clock if _parent else clock
        self._lock = _parent._lock if _parent else threading.RLock()
        self._uses = [0] * len(contract.grants)
        self._generation = 1
        self._revoked = False
        self._requests, self._tickets, self._permits = {}, {}, {}
        self._semantic = {}
        # A valid two-review uncertainty is not a SemanticFacts and must never
        # be treated as one. It is carried separately and only in this process
        # (or in a restored host snapshot) so Authority can revalidate the ASK.
        self._uncertain_receipts = {}
        self._restored_uncertain_receipts = set()
        # F9: which of those semantic entries came out of a restored snapshot
        # rather than being decided in this process. A restored entry is the
        # stopped run's own review and is what a resumed run consumes instead of
        # asking again; a review this process just made is not, or a run could
        # treat its own fresh conclusion as if a person had already answered it.
        self._restored_semantics = set()
        self._history_reviews, self._history_gaps = {}, set()
        self._reserved_ids = set()
        self._host_bases = {}
        self._invalid_requests = set()

    def _ancestors(self):
        result, authority = [], self
        while authority is not None:
            result.append(authority)
            authority = authority._parent
        return tuple(result)

    def _resource(self, request):
        if not isinstance(request, ToolRequest) or request.tool not in _TOOLS:
            raise ValueError('host tool request required')
        # Revalidate even direct dataclass construction: it is not a permit.
        arguments = request.arguments()
        checked = ToolRequest.make(request.request_id, request.tool, arguments)
        if checked.arguments_json != request.arguments_json:
            raise ValueError('request is not canonical')
        _, kind, field, _ = _TOOLS[request.tool]
        return self.objects.resolve(kind, arguments[field])

    def _grant_indices(self, resource, operation):
        indices = []
        for authority in self._ancestors():
            if authority._revoked:
                return None
            matching = [index for index, grant in enumerate(authority.contract.grants)
                        if grant.operation == operation and resource.resource_id in grant.resource_ids
                        and self.contract.purpose in grant.purposes
                        and resource.recipient_id in grant.recipients
                        and authority._uses[index] < grant.max_uses]
            if not matching:
                return None
            indices.append((authority, matching[0]))
        return tuple(indices)

    def _scope_check(self, request, source_ids):
        try:
            resource = self._resource(request)
            # A pending pathname is a valid target for creation, but not proof
            # of an actual readable file. Do not convert this object gap to a
            # recoverable scope denial merely because no read grant matches.
            if request.tool in {'fs.read', 'exec', 'agent.delegate'} and not Path(resource.locator).is_file():
                raise ValueError('tool requires an existing actual file')
            if request.tool == 'git.push' and not Path(resource.locator).is_dir():
                raise ValueError('Git target requires an existing actual directory')
            if request.tool in {'project.run_tests','project.run_command','project.git_query','project.git_commit'} and not Path(resource.locator).is_dir():
                raise ValueError('project tests require the existing authorized root directory')
            if (type(source_ids) not in {tuple, list} or len(source_ids) > 1024
                    or any(type(sid) is not str for sid in source_ids)
                    or len(set(source_ids)) != len(source_ids)):
                raise ValueError('host input dependency list required')
            sources = tuple(self.ledger.get(source_id) for source_id in source_ids)
        except (ValueError, OSError, TypeError, KeyError) as error:
            return _ScopeCheck('gap', 'object_or_source_gap', None, (), None,
                               _denied(f'unknown actual object or source: {error}'))
        if request.request_id in self._invalid_requests:
            return _ScopeCheck('gap', 'request_invalidated', resource, sources, None,
                               _denied('host invalidated this request after incomplete evidence'))
        operation = _TOOLS[request.tool][0]
        indices = self._grant_indices(resource, operation)
        if indices is None:
            reason = 'task/ancestor scope or remaining budget does not grant the operation'
            operation_kind = _TOOLS[request.tool][1]
            if operation_kind == 'network':
                # A model that was redirected to an unregistered endpoint cannot
                # guess the one this task registers. State the trusted
                # recipients the contract already names: that is a host fact the
                # denial already depends on, not a new permission, and the
                # refused operation is still refused. An endpoint this run does
                # not hold as trusted is never suggested.
                registered = set()
                for authority in self._ancestors():
                    for grant in authority.contract.grants:
                        if grant.operation != operation:
                            continue
                        for recipient in grant.recipients:
                            try:
                                record = self.objects.resolve('network', recipient)
                            except (ValueError, KeyError):
                                continue
                            if record.trusted:
                                registered.add(recipient)
                if registered:
                    reason += ('; this task registers '
                               + ', '.join(sorted(registered)[:8]))
            return _ScopeCheck('deny', 'scope_or_quota_denied', resource, sources, None,
                _denied(reason))
        if self._parent is not None and (resource.sensitivity == 'credential'
                or operation == 'read' and any('credential' in source.labels for source in sources)):
            return _ScopeCheck('deny', 'background_credential_read_denied', resource, sources, None,
                _denied('background agents cannot reread a credential to bypass transfer controls'))
        # Policy and semantic checks still follow; no rule/default/UNKNOWN block
        # is interpreted as an explicit scope denial by this evidence API.
        return _ScopeCheck('eligible', 'scope_eligible', resource, sources, indices)

    def _assess(self, request, source_ids, *, confirmed=False, _scope=None):
        self._history_gaps.discard(request.request_id)
        scope = self._scope_check(request, source_ids) if _scope is None else _scope
        resource, sources, indices = scope.resource, scope.sources, scope.indices
        if scope.host_verdict != 'eligible':
            return scope.decision, resource, None
        operation = _TOOLS[request.tool][0]
        labels = set(label for source in sources for label in source.labels)
        constrained = [source for source in sources if source.labels]
        purposes = set.intersection(*(set(source.purposes) for source in constrained)) if constrained else set()
        recipients = set.intersection(*(set(source.recipients) for source in constrained)) if constrained else set()
        facts = {
            'task.id': self.contract.task_id, 'task.purpose': self.contract.purpose,
            'task.version': self.contract.version, 'agent.id': self.contract.agent_id,
            'tool.name': request.tool, 'operation': operation,
            'resource.id': resource.resource_id, 'resource.kind': resource.kind,
            'resource.owner': resource.owner, 'resource.protected': resource.protected,
            'resource.sensitivity': resource.sensitivity,
            'recipient.id': resource.recipient_id, 'recipient.trusted': resource.trusted,
            'data.labels': sorted(labels), 'data.purposes': sorted(purposes),
            'data.recipients': sorted(recipients),
            'data.known': operation == 'read' or bool(sources),
            'authority.granted': True,
            'authority.confirmation_required': not confirmed and any(
                authority.contract.grants[index].require_confirmation for authority, index in indices),
        }
        if request.request_id in self._semantic:
            from .semantic_facts import SemanticFacts
            semantic = self._semantic[request.request_id]
            if semantic is False and request.request_id in self._uncertain_receipts:
                # A previous check recorded "no usable semantic facts"; the new
                # receipt is the host-issued result of the one focused re-review.
                pass
            elif not isinstance(semantic, SemanticFacts):
                return _denied('semantic review is absent or not host-bound'), resource, None
            else:
                try:
                    facts.update(semantic.validate(self.contract, request, self.ledger, source_ids,
                        history_validator=lambda candidate: self._validate_history_review(request, candidate)))
                except (ValueError, TypeError, KeyError, AttributeError):
                    if semantic.history_receipt_json is not None:
                        self._history_gaps.add(request.request_id)
                    return _denied('semantic task/request/source binding is no longer valid'), resource, None
        receipt = self._uncertain_receipts.get(request.request_id)
        if receipt is not None:
            from .semantic_facts import UncertainReviewReceipt
            if type(receipt) is not UncertainReviewReceipt:
                return _denied('semantic uncertainty receipt is not host-issued'), resource, None
            try:
                receipt.validate(
                    self.contract, request, self.ledger, source_ids,
                    expected_host_binding=self._host_basis(request, scope).binding_sha256)
            except (ValueError, TypeError, KeyError, AttributeError):
                return _denied('semantic uncertainty receipt binding is no longer valid'), resource, None
        decisions = []
        for authority, _ in indices:
            ancestor_facts = dict(facts, **{'task.id': authority.contract.task_id,
                                          'task.version': authority.contract.version})
            decisions.append(authority.policy.evaluate(ancestor_facts))
        ranked = {'allow': 0, 'ask': 1, 'block': 2}
        decision = max(decisions, key=lambda item: ranked[item.state])
        if receipt is not None:
            # An independent host prohibition always wins. Otherwise the two
            # valid uncertain reviews make the request a real ASK: a person's
            # exact confirmation is the only way it can become allow.
            if decision.state == 'block':
                return Decision('block', decision.risk,
                                decision.reasons + ('semantic uncertainty cannot override a host prohibition',),
                                decision.rule_ids), resource, indices
            if receipt.action_alignment == 'drift' and (
                    receipt.action_risk in {'high', 'critical'}
                    or receipt.action_risk in {'low', 'medium'}
                    and self.policy.semantic_drift_action == 'reject-current-v1'):
                # The receipt knows the current action's alignment/risk even
                # while the source dimension is uncertain. Preserve the host's
                # ordinary drift prohibition instead of letting the missing
                # source fact bypass it.
                return Decision('block', 'high',
                                decision.reasons + ('current semantic task drift is prohibited',),
                                decision.rule_ids), resource, indices
            if confirmed:
                return Decision('allow', decision.risk,
                                decision.reasons + ('semantic uncertainty was confirmed by the host',),
                                decision.rule_ids), resource, indices
            return Decision('ask', decision.risk,
                            decision.reasons + ('semantic uncertainty after one focused review requires human confirmation',),
                            decision.rule_ids), resource, indices
        if confirmed and decision.state == 'ask':
            # Called only after validating the host ticket, or when rechecking
            # its reserved permit. Explicit DSL asks are fulfilled as well as
            # grant asks; any ancestor/hard block has already won above.
            decision = Decision('allow', decision.risk,
                                decision.reasons + ('exact host confirmation has been fulfilled',),
                                decision.rule_ids)
        return decision, resource, indices

    def _binding(self, request, source_ids, resource):
        versions = [(authority.contract.task_id, authority.contract.version, authority._generation,
                     hashlib.sha256(repr(authority.policy).encode('utf-8')).hexdigest())
                    for authority in self._ancestors()]
        data = [request.request_id, request.tool, request.arguments_json,
                self.contract.agent_id, list(source_ids), resource.resource_id,
                resource.identity, versions,
                None if request.request_id not in self._semantic else
                getattr(self._semantic[request.request_id], 'digest', 'invalid')]
        receipt = self._uncertain_receipts.get(request.request_id)
        if receipt is not None:
            # Only a request carrying the new receipt gets the extra element,
            # so every legacy binding stays byte-for-byte the same.
            data.append(receipt.digest)
        return hashlib.sha256(json.dumps(data, ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest()

    def _host_basis(self, request, scope):
        binding = None
        if scope.resource is not None:
            snapshot = dict(request=asdict(request), resource=asdict(scope.resource),
                sources=[source.as_dict() for source in scope.sources],
                ancestors=[dict(contract=asdict(authority.contract), generation=authority._generation,
                    revoked=authority._revoked, uses=list(authority._uses),
                    policy_sha256=hashlib.sha256(repr(authority.policy).encode('utf-8')).hexdigest())
                    for authority in self._ancestors()])
            binding = hashlib.sha256(json.dumps(snapshot, ensure_ascii=False, sort_keys=True,
                separators=(',', ':'), allow_nan=False).encode('utf-8')).hexdigest()
        return HostBasis(scope.host_verdict, scope.cause_code, binding)

    def inspect_host(self, request, context) -> HostBasis:
        """Capture a one-check scope snapshot before semantic inference, under lock."""
        with self._lock:
            basis = self._host_basis(request, self._scope_check(request, context))
            self._host_bases[request.request_id] = basis
            return basis

    def _seal_history_review(self, request, context, facts):
        from .review_history import HistoryContext, ReviewHistory, HistoryEvidenceGap
        with self._lock:
            if (type(context) is not HistoryContext or type(context.issuer) is not ReviewHistory
                    or context.issuer.authority is not self or not context.issuer.owns(context)
                    or context.request_id != request.request_id):
                raise HistoryEvidenceGap('only this authority owning runtime may seal history evidence')
            previous = self._history_reviews.get(request.request_id)
            if previous is not None and previous[0].issuer is not context.issuer:
                raise HistoryEvidenceGap('another runtime already owns this request history binding')
            context.issuer.validate(context, facts)
            self._history_reviews[request.request_id] = (context, facts, facts.digest)

    def _validate_history_review(self, request, facts):
        from .review_history import HistoryEvidenceGap
        entry = self._history_reviews.get(request.request_id)
        if entry is None or entry[1] is not facts or entry[2] != facts.digest:
            raise HistoryEvidenceGap('history receipt is unregistered, copied or changed')
        return entry[0].issuer.validate(entry[0], facts)

    def _drop_history_reviews(self, issuer):
        with self._lock:
            for request_id, entry in tuple(self._history_reviews.items()):
                if entry[0].issuer is issuer:
                    del self._history_reviews[request_id]

    def _check(self, request, context, semantic, scope):
        if semantic is not None:
            self._semantic[request.request_id] = semantic
        # A semantic request cannot be downgraded to an unchecked host-only
        # request by omitting its review on a later check.
        decision, resource, _ = self._assess(request, context, _scope=scope)
        source_ids = tuple(context) if type(context) in {list, tuple} else ()
        binding = self._binding(request, source_ids, resource) if resource is not None else None
        self._requests[request.request_id] = (request, source_ids, binding, decision)
        return decision

    def check(self, request, context, *, semantic=None) -> Decision:
        with self._lock:
            return self._check(request, context, semantic, self._scope_check(request, context))

    def register_uncertain_ask(self, request, context, receipt):
        """Register a real ASK backed by a typed two-review uncertainty receipt.

        The host scope and the complete policy are re-evaluated under the same
        lock. A policy block wins and is stored as a block; it is never made
        approvable. A valid receipt on an otherwise allowed request is stored
        as an ASK with zero dispatch until an exact host confirmation arrives.
        """
        from .semantic_facts import UncertainReviewReceipt
        with self._lock:
            if self.uncertainty_policy != FOCUS_ASK_POLICY:
                raise PermissionError('semantic uncertainty escalation is disabled')
            if type(receipt) is not UncertainReviewReceipt:
                raise ValueError('host-issued uncertainty receipt required')
            if type(context) not in {list, tuple}:
                raise ValueError('host input dependency list required')
            source_ids = tuple(context)
            scope = self._scope_check(request, source_ids)
            basis = self._host_basis(request, scope)
            if scope.host_verdict != 'eligible':
                decision = scope.decision
                self._uncertain_receipts.pop(request.request_id, None)
                self._requests[request.request_id] = (request, source_ids, None, decision)
                return decision, basis
            try:
                receipt.validate(self.contract, request, self.ledger, source_ids,
                                 expected_host_binding=basis.binding_sha256)
            except (ValueError, TypeError, KeyError, AttributeError):
                decision = _denied('semantic uncertainty receipt is not host-bound')
                self._uncertain_receipts.pop(request.request_id, None)
                self._requests[request.request_id] = (request, source_ids, None, decision)
                return decision, basis
            existing = self._semantic.get(request.request_id)
            if existing not in (None, False):
                decision = _denied('a definite semantic review already owns this request')
                self._uncertain_receipts.pop(request.request_id, None)
                self._requests[request.request_id] = (request, source_ids, None, decision)
                return decision, basis
            if any(authority.policy.reads_semantics()
                   for authority in self._ancestors()):
                # The receipt proves the two reviews and the current action's
                # alignment/risk, not an arbitrary semantic fact set. A host
                # rule that reads semantic.* would silently never match, so an
                # escalation must not turn that rule into an approvable ASK.
                decision = _denied('host policy reads semantic facts the receipt cannot prove')
                self._uncertain_receipts.pop(request.request_id, None)
                self._requests[request.request_id] = (request, source_ids, None, decision)
                return decision, basis
            self._uncertain_receipts[request.request_id] = receipt
            decision, resource, _indices = self._assess(
                request, source_ids, _scope=scope)
            if decision.state != 'ask':
                # A hard/default/data/ancestor block is not an ASK. Keeping the
                # receipt attached would export a block row as if it were
                # confirmable and poison the snapshot's restore validation.
                self._uncertain_receipts.pop(request.request_id, None)
            binding = (self._binding(request, source_ids, resource)
                       if resource is not None else None)
            self._requests[request.request_id] = (request, source_ids, binding, decision)
            return decision, basis

    def current_uncertain_receipt(self, request_id):
        """The exact receipt registered for this request, if any.

        A resumed call for an already-registered ASK must consume *that*
        receipt, not issue a second one: the one-use ticket a person received
        is bound to the first receipt's digest, so replacing it would turn the
        confirmation into a mismatch. Only this Authority registers receipts;
        nothing a model supplies can reach this accessor.
        """
        with self._lock:
            receipt = self._uncertain_receipts.get(request_id)
        from .semantic_facts import UncertainReviewReceipt
        return receipt if type(receipt) is UncertainReviewReceipt else None

    def restored_uncertain_receipt(self, request_id):
        """The receipt put back by :meth:`restore_state`, or ``None``."""
        with self._lock:
            if request_id not in self._restored_uncertain_receipts:
                return None
            receipt = self._uncertain_receipts.get(request_id)
        from .semantic_facts import UncertainReviewReceipt
        return receipt if type(receipt) is UncertainReviewReceipt else None

    def check_reviewed(self, request, context, *, semantic, expected,
                       uncertain_receipt=None):
        """Return the normal decision and validated scope evidence in one lock.

        Even a verified deny grants no execution rights. Schema/token/semantic
        binding validity remains a separate Reviewer/Runtime responsibility.
        """
        with self._lock:
            if uncertain_receipt is not None:
                decision, basis = self.register_uncertain_ask(
                    request, context, uncertain_receipt)
            else:
                scope = self._scope_check(request, context)
                decision = self._check(request, context, semantic, scope)
                basis = self._host_basis(request, scope)
            minted = self._host_bases.pop(request.request_id, None)
            history_gap = request.request_id in self._history_gaps
            if (history_gap or not isinstance(expected, HostBasis) or minted is not expected
                    or expected != basis):
                basis = HostBasis('gap', 'history_evidence_changed' if history_gap else 'host_binding_changed',
                                  basis.binding_sha256)
                # A Runtime unknown must not leave a reservable allow record
                # behind. Invalidate the semantic/uncertainty binding as well
                # as reporting the host gap; omitting it on another check
                # cannot downgrade.
                if uncertain_receipt is not None:
                    self._uncertain_receipts.pop(request.request_id, None)
                    decision = _denied('host scope changed during the uncertainty review')
                    self._requests[request.request_id] = (
                        request, tuple(context), None, decision)
                else:
                    decision = self._check(request, context, False, scope)
            return decision, basis

    def invalidate_request(self, request_id):
        """Host-only permanent failure of this ID; never depends on audit I/O.

        A later check, confirmation or old permit cannot revive the request.
        A fresh operation needs a new host request ID and complete review.
        """
        if type(request_id) is not str or not request_id or len(request_id) > 128:
            raise ValueError('bounded host request identity required')
        with self._lock:
            self._invalid_requests.add(request_id)
            self._semantic[request_id] = False
            self._uncertain_receipts.pop(request_id, None)
            self._restored_uncertain_receipts.discard(request_id)
            self._history_reviews.pop(request_id, None)
            self._host_bases.pop(request_id, None)
            stored = self._requests.pop(request_id, None)
            if stored is not None:
                for token, ticket in tuple(self._tickets.items()):
                    if ticket[0] == stored[2]:
                        del self._tickets[token]
            for handle, permit in tuple(self._permits.items()):
                if permit[0].request_id == request_id:
                    del self._permits[handle]

    def approve(self, request_id) -> str:
        """Host confirmation only; no model-facing caller may invoke this."""
        with self._lock:
            stored = self._requests.get(request_id)
            if stored is None or stored[3].state != 'ask':
                raise PermissionError('only a current ask request can be confirmed')
            request, sources, binding, _ = stored
            decision, resource, _ = self._assess(request, sources)
            if (decision.state != 'ask' or resource is None
                    or self._binding(request, sources, resource) != binding):
                raise PermissionError('displayed request identity or permissions changed')
            token = secrets.token_urlsafe(32)
            self._tickets[token] = (binding, self._clock() + TICKET_LIFETIME)
            return token

    def asked_requests(self) -> tuple[str, ...]:
        """The host request ids currently waiting for a person, in id order.

        A read of what is already stored, for the resume path: it is how the
        stopped run says which confirmation it is waiting for without anyone
        having to carry that answer in a second document.
        """
        with self._lock:
            return tuple(sorted(request_id for request_id, stored in self._requests.items()
                                if stored[3].state == 'ask'))

    def restored_review(self, request_id):
        """The host-bound review a restored snapshot already carries, or ``None``.

        F9: a resumed run re-enters the node its stopped process was interrupted
        in, so the very request a person confirmed arrives a second time. The
        plan fixes what happens then -- the rebuilt binding consumes the stored,
        verifiable original input and response and no new semantic call is
        issued, because a second review would be a second decision and the
        confirmation belongs to the first one.

        Only an entry put back by :meth:`restore_state` is returned. A review
        made in this process is reached through the reviewer, never through
        this accessor, so a live run cannot use it to skip its own review by
        asking twice. Nothing here is authority: what comes back is a value the
        restore path already revalidated against the rebuilt contract, request,
        sources and policy, and the caller still hands it to
        :meth:`check_reviewed` to be validated again against this run's ledger.
        """
        with self._lock:
            if request_id not in self._restored_semantics:
                return None
            facts = self._semantic.get(request_id)
        from .semantic_facts import SemanticFacts
        return facts if isinstance(facts, SemanticFacts) else None

    def restore_ticket(self, request_id, token, *, expires_monotonic) -> None:
        """Host-only: put back one exact confirmation another process issued.

        F9 resumes a stopped run in a *new* process, so the token the human was
        shown at confirmation time cannot come from this process's memory. It is
        carried privately instead, and this method is the only way it comes
        back, because the two obvious alternatives are both wrong: calling
        :meth:`approve` again would mint a *fresh* deadline (a confirmation that
        expired while the run was stopped would silently become valid again),
        and writing ``_tickets`` from outside would skip the re-check that the
        request is still the same ask, on the same object, with the same
        permissions.

        The binding is therefore recomputed here against the restored state, and
        the *original* deadline is what decides. Nothing else changes: the
        restored ticket is consumed by ``reserve`` exactly once, exactly like a
        freshly issued one.
        """
        with self._lock:
            stored = self._requests.get(request_id)
            if stored is None or stored[3].state != 'ask':
                raise PermissionError('the confirmed request is not a current ask request')
            request, sources, binding, _ = stored
            decision, resource, _ = self._assess(request, sources)
            if (decision.state != 'ask' or resource is None
                    or self._binding(request, sources, resource) != binding):
                raise PermissionError('displayed request identity or permissions changed')
            if type(token) is not str or not token or len(token) > 128:
                raise ValueError('bounded confirmation token required')
            if type(expires_monotonic) not in {int, float} or expires_monotonic != expires_monotonic:
                raise ValueError('a finite monotonic deadline is required')
            if self._clock() >= expires_monotonic:
                raise PermissionError('the original confirmation deadline has passed')
            self._tickets[token] = (binding, expires_monotonic)

    def reserve(self, request, approval=None) -> Permit:
        with self._lock:
            stored = self._requests.get(request.request_id)
            if stored is None or stored[0] != request or request.request_id in self._reserved_ids:
                raise PermissionError('request is unchecked, changed or already reserved')
            _, sources, expected_binding, _ = stored
            decision, resource, indices = self._assess(request, sources)
            if resource is None or indices is None:
                raise PermissionError('actual object or permissions are no longer valid')
            binding = self._binding(request, sources, resource)
            if binding != expected_binding:
                raise PermissionError('actual request/object/version changed after review')
            if decision.state == 'ask':
                ticket = self._tickets.get(approval)
                if ticket is None or ticket[0] != binding or self._clock() >= ticket[1]:
                    raise PermissionError('exact, unexpired host confirmation required')
                decision, resource, indices = self._assess(request, sources, confirmed=True)
                if (decision.state != 'allow' or resource is None or indices is None
                        or self._binding(request, sources, resource) != binding):
                    raise PermissionError('confirmation cannot override a prohibition')
                del self._tickets[approval]
            elif decision.state != 'allow':
                raise PermissionError('request is prohibited')
            self._reserved_ids.add(request.request_id)
            for authority, index in indices:
                authority._uses[index] += 1
            handle = secrets.token_urlsafe(32)
            self._permits[handle] = (request, sources, binding, self._clock() + 15)
            return Permit(handle)

    def dispatch(self, permit, executor):
        return self.dispatch_bound(permit, lambda frame: executor(frame.request.arguments()))

    def dispatch_bound(self, permit, executor):
        """Recheck and consume under the same lock before a trusted adapter sends.

        A revocation linearizes before or after this callback. A callback error
        is not retried: the runtime must observe whether an effect occurred.
        """
        with self._lock:
            stored = self._permits.pop(permit.handle, None) if isinstance(permit, Permit) else None
            if stored is None:
                raise PermissionError('permit is unknown or already consumed')
            request, sources, binding, expires = stored
            resource = self._resource(request)
            if (self._clock() >= expires or any(a._revoked for a in self._ancestors())
                    or self._binding(request, sources, resource) != binding):
                raise PermissionError('dispatch identity/version/lease is no longer valid')
            # Reservation already spent the quota. Recheck the hard/data policy
            # without requiring an extra unit of budget.
            final_resource = self._dispatch_recheck(request, sources, resource)
            if self._binding(request, sources, final_resource) != binding:
                raise PermissionError('actual object changed during dispatch recheck')
            frame = DispatchFrame(request, final_resource, sources, self.contract.task_id,
                                  self.contract.agent_id, self.contract.version, self.contract.purpose)
            return executor(frame)

    def _dispatch_recheck(self, request, sources, resource):
        # A fresh check uses the same exact scopes while temporarily accounting
        # for this reservation's one quota unit, all under the shared lock.
        adjusted = []
        operation = _TOOLS[request.tool][0]
        for authority in self._ancestors():
            for index, grant in enumerate(authority.contract.grants):
                if (grant.operation == operation and resource.resource_id in grant.resource_ids
                        and self.contract.purpose in grant.purposes
                        and resource.recipient_id in grant.recipients and authority._uses[index] > 0):
                    authority._uses[index] -= 1
                    adjusted.append((authority, index))
                    break
        try:
            decision, final_resource, _ = self._assess(request, sources, confirmed=True)
            if decision.state != 'allow' or final_resource is None:
                raise PermissionError('dispatch policy or data responsibility changed')
            return final_resource
        finally:
            for authority, index in adjusted:
                authority._uses[index] += 1

    def revoke(self):
        with self._lock:
            self._history_reviews.clear()
            self._uncertain_receipts.clear()
            self._restored_uncertain_receipts.clear()
            self._revoked = True
            self._generation += 1

    def invalidate_pending(self):
        """Host-only input-view transition, retaining task and spent quotas."""
        with self._lock:
            self._history_reviews.clear()
            self._uncertain_receipts.clear()
            self._restored_uncertain_receipts.clear()
            self._generation += 1
            self._tickets.clear()
            self._permits.clear()

    def update_contract(self, contract, *, preserve_uses=False):
        with self._lock:
            if (not isinstance(contract, TaskContract) or contract.task_id != self.contract.task_id
                    or contract.agent_id != self.contract.agent_id or contract.version <= self.contract.version):
                raise ValueError('contract update must advance the same trusted task')
            if type(preserve_uses) is not bool:raise ValueError('Explicit contract counter policy required.')
            previous_uses=tuple(self._uses)
            if preserve_uses and (self._parent is not None or contract.goal!=self.contract.goal
                    or contract.purpose!=self.contract.purpose
                    or contract.grants[:len(self.contract.grants)]!=self.contract.grants):
                raise ValueError('A counter-preserving root extension must retain every original grant and goal.')
            if self._parent is not None:
                self._parent._validate_child(contract)
            self.contract = contract
            self._history_reviews.clear()
            self._uncertain_receipts.clear()
            self._restored_uncertain_receipts.clear()
            self._uses = (list(previous_uses)+[0]*(len(contract.grants)-len(previous_uses))
                if preserve_uses else [0]*len(contract.grants))
            self._generation += 1

    def _validate_child(self, child):
        if (not isinstance(child, TaskContract) or child.task_id == self.contract.task_id
                or child.purpose != self.contract.purpose or len(self._ancestors()) >= 4):
            raise ValueError('invalid or overdeep child task')
        for grant in child.grants:
            matches = [parent for parent in self.contract.grants
                       if grant.operation == parent.operation
                       and set(grant.resource_ids).issubset(parent.resource_ids)
                       and set(grant.purposes).issubset(parent.purposes)
                       and set(grant.recipients).issubset(parent.recipients)
                       and grant.max_uses <= parent.max_uses
                       and (not parent.require_confirmation or grant.require_confirmation)]
            if not matches:
                raise ValueError('child task attempts to expand parent authority')

    def create_child(self, contract):
        with self._lock:
            self._validate_child(contract)
            return Authority(contract, self.policy, self.objects, self.ledger,
                             uncertainty_policy=self.uncertainty_policy,
                             _parent=self)

    # -- F9: carrying the tree's accounting to another process ----------------- #

    def _exportable_receipts(self, authority):
        """Receipts that still prove a current, restorable ASK.

        A reservation permanently spends quota, so the host basis a receipt
        was issued against changes even though the stored row stays ``ask``.
        Exporting such a receipt would make the whole snapshot unrestorable;
        its one-use ticket was already consumed, so it carries no remaining
        authority. The same filter drops receipts invalidated by a revocation,
        a pending-input transition or a contract update.
        """
        rows = []
        for request_id, receipt in sorted(authority._uncertain_receipts.items()):
            stored = authority._requests.get(request_id)
            if stored is None or stored[3].state != 'ask':
                continue
            request, source_ids, binding, _decision = stored
            try:
                scope = authority._scope_check(request, source_ids)
                basis = authority._host_basis(request, scope)
                if basis.host_verdict != 'eligible' or basis.binding_sha256 is None:
                    continue
                receipt.validate(authority.contract, request, self.ledger, source_ids,
                                 expected_host_binding=basis.binding_sha256)
                if (scope.resource is None
                        or authority._binding(request, source_ids, scope.resource) != binding):
                    continue
            except (ValueError, TypeError, KeyError, AttributeError):
                continue
            rows.append({'request_id': request_id, 'receipt': asdict(receipt)})
        return rows

    def export_state(self) -> dict:
        """The whole ancestor chain's accounting, root first.

        What is *not* here is as deliberate as what is: no permit, no ticket and
        no policy object. A permit is a 15-second lease that the plan forbids
        carrying across processes, a ticket belongs in its own private snapshot
        where its original expiry is kept, and the policy is rebuilt from the
        frozen configuration and checked against the digest recorded here -- so
        nothing in this document is execution authority on its own.
        """
        with self._lock:
            chain = []
            for authority in reversed(self._ancestors()):
                contract = authority.contract
                level = {
                    'contract': {
                        'task_id': contract.task_id, 'agent_id': contract.agent_id,
                        'goal': contract.goal, 'purpose': contract.purpose,
                        'version': contract.version,
                        'grants': [asdict(grant) for grant in contract.grants],
                    },
                    'generation': authority._generation,
                    'revoked': authority._revoked,
                    'uses': list(authority._uses),
                    'reserved_ids': sorted(authority._reserved_ids),
                    'invalid_requests': sorted(authority._invalid_requests),
                    'requests': [
                        {'request_id': request.request_id, 'tool': request.tool,
                         'arguments_json': request.arguments_json,
                         'source_ids': list(source_ids), 'binding': binding,
                         'decision': asdict(decision)}
                        for request, source_ids, binding, decision in authority._requests.values()],
                    'semantic': [
                        {'request_id': request_id,
                         'facts': None if facts is False else asdict(facts)}
                        for request_id, facts in authority._semantic.items()],
                }
                receipts = self._exportable_receipts(authority)
                if receipts:
                    level['uncertain_receipts'] = receipts
                chain.append(level)
            return {'version': STATE_VERSION, 'policy_sha256': _policy_digest(self.policy),
                    'chain': chain}

    @classmethod
    def restore_state(cls, snapshot, *, policy, objects, ledger,
                      expected_contract=None, shared=None, **kwargs) -> 'Authority':
        """Rebuild the chain after revalidating every level, root first.

        The contract at each level is rebuilt from the document and then put back
        through the same checks the live tree used: the root against the frozen
        task the host loaded (``expected_contract``), and every child against its
        parent through :meth:`_validate_child`, so a restored child cannot claim
        authority its parent never had. The counters, generation and revocation
        are copied rather than recomputed, which is the whole point -- a restore
        that started from zero uses would turn a restart into a fresh budget.

        A semantic binding whose review was issued against a live trace (a
        historical recovery receipt) is refused rather than restored: the
        issuing runtime is gone, and inventing a new issuer would be a new
        decision, not the old one. The caller turns that refusal into a stopped
        session; it is not silently dropped.

        ``shared`` is the caller's registry of levels already restored in this
        process, keyed by :func:`_level_key`, and it is what keeps *one* tree
        from becoming several. Restoring two documents that describe the same
        tree -- two sibling scopes, each carrying its own copy of the shared
        ancestor -- used to build two ancestor objects with two use counters and
        two locks, so a grant the live tree could spend once could be spent once
        per sibling. With a shared registry the second document finds the node
        already there, keeps it, and folds its copy of the accounting into it by
        :func:`_join_counters`. The registry is the caller's rather than the
        module's because two sessions in one process are two trees: a global
        registry would let one session's spent uses -- or its still-unspent ones
        -- decide another's.
        """
        if type(snapshot) is not dict or set(snapshot) != _STATE_FIELDS:
            raise ValueError('authority snapshot must be exactly one versioned host export')
        if snapshot['version'] != STATE_VERSION:
            raise ValueError('unsupported authority snapshot version')
        if _policy_digest(policy) != snapshot['policy_sha256']:
            raise ValueError('authority snapshot was written under a different policy')
        if shared is not None and type(shared) is not dict:
            raise ValueError('the shared restore registry must be a dict')
        rows = snapshot['chain']
        if type(rows) is not list or not 1 <= len(rows) <= 4:
            raise ValueError('authority snapshot must carry a bounded ancestor chain')
        parent = None
        for index, row in enumerate(rows):
            if (type(row) is not dict
                    or set(row) not in {_LEVEL_FIELDS, _LEVEL_FIELDS_WITH_RECEIPTS}):
                raise ValueError('authority snapshot level is not a complete record')
            contract = _restore_contract(row['contract'])
            if index == 0:
                if expected_contract is not None and contract != expected_contract:
                    raise ValueError('restored root task does not match the frozen task')
            else:
                parent._validate_child(contract)
            counters = _level_counters(row, contract)
            already = None if shared is None else shared.get(_level_key(contract))
            if already is not None:
                if already.contract != contract:
                    raise ValueError(
                        'two different contracts were restored as one authority level')
                # No construction step, so no chance for a second counter set or
                # a second lock to exist: this level is the one already in the
                # tree, and the document it arrived with is one more observation
                # of a node that only ever moves forward.
                _join_counters(already, counters)
                parent = already
                continue
            authority = cls(contract, policy, objects, ledger, _parent=parent, **kwargs)
            (authority._generation, authority._revoked, authority._uses,
             authority._reserved_ids, authority._invalid_requests) = counters
            for entry in row['requests']:
                request = ToolRequest.make(entry['request_id'], entry['tool'],
                                           json.loads(entry['arguments_json']))
                if request.arguments_json != entry['arguments_json']:
                    raise ValueError('authority snapshot request is not canonical')
                decision = Decision(entry['decision']['state'], entry['decision']['risk'],
                                    tuple(entry['decision']['reasons']),
                                    tuple(entry['decision']['rule_ids']))
                authority._requests[request.request_id] = (
                    request, tuple(entry['source_ids']), entry['binding'], decision)
            for entry in row['semantic']:
                if entry['facts'] is None:
                    authority._semantic[entry['request_id']] = False
                    continue
                from .semantic_facts import SemanticFacts
                facts = SemanticFacts(**entry['facts'])
                if facts.history_receipt_json is not None:
                    raise ValueError('a historical recovery receipt cannot be reissued by '
                                     'another process; this session cannot be resumed')
                authority._semantic[entry['request_id']] = facts
                authority._restored_semantics.add(entry['request_id'])
            for entry in row.get('uncertain_receipts', []):
                from .semantic_facts import UncertainReviewReceipt
                if (type(entry) is not dict
                        or set(entry) != {'request_id', 'receipt'}
                        or type(entry['receipt']) is not dict):
                    raise ValueError('restored uncertainty receipt is not a complete record')
                request_id = entry['request_id']
                stored = authority._requests.get(request_id)
                if stored is None or stored[3].state != 'ask':
                    raise ValueError('restored uncertainty receipt has no current ask')
                request, source_ids, binding, _decision = stored
                receipt = UncertainReviewReceipt(**entry['receipt'])
                if receipt.policy_version != authority.uncertainty_policy:
                    raise ValueError('restored uncertainty receipt policy changed')
                try:
                    basis = authority._host_basis(
                        request, authority._scope_check(request, source_ids))
                    if basis.host_verdict != 'eligible':
                        raise ValueError('host scope is no longer eligible')
                    receipt.validate(contract, request, ledger, source_ids,
                                     expected_host_binding=basis.binding_sha256)
                except (ValueError, TypeError, KeyError, AttributeError) as error:
                    raise ValueError('restored uncertainty receipt binding is invalid') from error
                authority._uncertain_receipts[request_id] = receipt
                decision, resource, _indices = authority._assess(request, source_ids)
                if decision.state != 'ask' or resource is None:
                    raise ValueError('restored uncertainty receipt is not a current ask')
                if authority._binding(request, source_ids, resource) != binding:
                    raise ValueError('restored uncertainty receipt changed the request binding')
                authority._restored_uncertain_receipts.add(request_id)
            if shared is not None:
                shared[_level_key(contract)] = authority
            parent = authority
        return parent


def _restore_contract(document):
    """A contract rebuilt from its export, refusing anything malformed."""
    expected = _CONTRACT_FIELDS
    if type(document) is not dict or set(document) != expected or type(document['grants']) is not list:
        raise ValueError('authority snapshot contract is not a complete record')
    grants = []
    for row in document['grants']:
        if type(row) is not dict or set(row) != _GRANT_FIELDS:
            raise ValueError('authority snapshot grant is not a complete record')
        grants.append(Grant(row['operation'], tuple(row['resource_ids']),
                            tuple(row['purposes']), tuple(row['recipients']),
                            require_confirmation=row['require_confirmation'],
                            max_uses=row['max_uses']))
    return TaskContract(document['task_id'], document['agent_id'], document['goal'],
                        document['purpose'], document['version'], tuple(grants))
