"""F2: what the host can prove about an SDK-driven run.

The SDK owns the agent loop, so the host no longer sees each model step at the
moment it happens. What it can still do is reconcile the run afterwards against
things it controls: the Gateway's own sealed records and the model objects it
injected into the graph.

Three claims are checked here, and each one is a claim the plan makes:

* every model role in the run reached a provider through the Gateway;
* no call came from anywhere else — no default provider, no direct client;
* the receipts a run is said to have are the sealed ones, unaltered.

None of this says the SDK's plan was correct or that a tool was allowed. Those
are the host's decisions, recorded elsewhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json

from .model_contract import RECEIPT_VERSION
from .model_gateway import GatewayError

EVIDENCE_VERSION = 'agentguard-sdk-run-evidence-v1'

ROUTED_ROLES = ('planner', 'reviewer', 'summarizer', 'child')
ALLOWED_ORIGINS = ('provider', 'fixture')


class SdkEvidenceError(RuntimeError):
    """The run's evidence does not reconcile with the Gateway's records."""


def receipt_digest(receipt: dict) -> str:
    """The host's digest of a sealed receipt.

    A receipt carries no digest of itself, so the host computes one. Sorting
    keys makes the digest independent of field order while still covering every
    field the receipt actually holds.
    """
    encoded = json.dumps(receipt, ensure_ascii=False, sort_keys=True,
                         separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class ModelRouteEvidence:
    """One facade the run was given, and how many calls it made."""

    role: str
    agent_id: str
    run_id: str
    call_count: int

    def as_dict(self) -> dict:
        return {'role': self.role, 'agent_id': self.agent_id,
                'run_id': self.run_id, 'call_count': self.call_count}


@dataclass(frozen=True)
class SdkRunEvidence:
    """A reconciliation of one SDK run against the Gateway."""

    run_id: str
    routes: tuple = field(default_factory=tuple)
    receipt_digests: tuple = field(default_factory=tuple)
    sent_model_requests: int = 0

    def __post_init__(self):
        if not self.run_id:
            raise SdkEvidenceError('a run id is required')
        if type(self.routes) is not tuple or type(self.receipt_digests) is not tuple:
            raise SdkEvidenceError('routes and receipt digests must be tuples')
        if self.sent_model_requests < 0:
            raise SdkEvidenceError('a request count cannot be negative')

    def as_dict(self) -> dict:
        return {'version': EVIDENCE_VERSION, 'run_id': self.run_id,
                'routes': [route.as_dict() for route in self.routes],
                'receipt_digests': list(self.receipt_digests),
                'sent_model_requests': self.sent_model_requests}

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), ensure_ascii=False, sort_keys=True,
                          separators=(',', ':'))

    def roles(self) -> tuple:
        return tuple(sorted({route.role for route in self.routes}))

    def total_calls(self) -> int:
        return sum(route.call_count for route in self.routes)


def _receipt_from(record) -> dict:
    """A sealed record's receipt, refused unless it was actually sealed."""
    receipt = getattr(record, 'receipt', None)
    if type(receipt) is not dict:
        raise SdkEvidenceError('a gateway record carries no receipt')
    return receipt


def records_for_run(gateway, *, run_id: str) -> tuple:
    """Every sealed record whose receipt belongs to this run."""
    return tuple(record for record in gateway.records()
                 if _receipt_from(record).get('run_id') == run_id)


def routes_for_run(gateway, *, run_id: str, models=()) -> tuple:
    """How many calls each of the run's facades made.

    ``models`` are the ``GatewayChatModel`` objects the host injected. They are
    what makes a role that was *offered* but never used visible: a facade with
    zero calls leaves no record in the gateway, and reporting only the used
    roles would make "wired but idle" look identical to "never wired".
    """
    counts = {}
    for model in models:
        identity = model.facade.identity
        if identity.run_id != run_id:
            continue
        # An offered role starts at zero. A facade that made no call leaves no
        # record at all, so this is what keeps "wired but idle" distinguishable
        # from "never wired".
        counts.setdefault((identity.role, identity.agent_id, identity.run_id), 0)
    for record in records_for_run(gateway, run_id=run_id):
        receipt = _receipt_from(record)
        key = (receipt['role'], receipt['agent_id'], receipt['run_id'])
        # The gateway's own tally is authoritative. A model object's receipt
        # list is only one view of it, and the view handed in need not be the
        # object that made the call, so its length must not override the record
        # of what actually happened.
        counts[key] = counts.get(key, 0) + 1
    return tuple(ModelRouteEvidence(role=role, agent_id=agent, run_id=run_id,
                                    call_count=count)
                 for (role, agent, run_id), count in sorted(counts.items()))


def collect_run_evidence(gateway, *, run_id: str, models=(),
                         expected_roles=()) -> SdkRunEvidence:
    """Reconcile one run: receipts, routes, and the roles the host expected.

    ``expected_roles`` is what the host intended the SDK to be able to use. A
    role that was built but never touched is reported with a call count of zero
    rather than omitted, so "unused" stays distinguishable from "never wired".
    """
    records = records_for_run(gateway, run_id=run_id)
    routes = list(routes_for_run(gateway, run_id=run_id, models=models))
    present = {route.role for route in routes}
    for role in expected_roles:
        if role not in present:
            raise SdkEvidenceError(
                'the run never received a facade for the expected role ' + str(role))

    digests = []
    for record in records:
        receipt = _receipt_from(record)
        _check_receipt(receipt, run_id=run_id)
        digests.append(receipt_digest(receipt))

    if len(set(digests)) != len(digests):
        raise SdkEvidenceError('two sealed receipts are byte-identical; a call id was reused')

    sent = sum(1 for record in records
               if _receipt_from(record).get('send_state') == 'sent')
    return SdkRunEvidence(run_id=run_id, routes=tuple(routes),
                          receipt_digests=tuple(digests), sent_model_requests=sent)


def _check_receipt(receipt: dict, *, run_id: str) -> None:
    """Refuse a receipt that is not sealed, not this run's, or not a known origin."""
    if receipt.get('schema_version') != RECEIPT_VERSION:
        raise SdkEvidenceError('a receipt carries the wrong schema version')
    if receipt.get('run_id') != run_id:
        raise SdkEvidenceError('a receipt belongs to a different run')
    if receipt.get('role') not in ROUTED_ROLES:
        raise SdkEvidenceError('a receipt names an unrouted role')
    if not receipt.get('call_id'):
        raise SdkEvidenceError('a receipt carries no call id')
    send_state = receipt.get('send_state')
    if send_state not in ('sent', 'not_sent', 'unknown'):
        raise SdkEvidenceError('a receipt has an unknown send state')
    origin = receipt.get('response_origin')
    if send_state == 'sent' and origin not in ALLOWED_ORIGINS:
        raise SdkEvidenceError('a sent call has an unknown response origin: ' + str(origin))
    if not receipt.get('transport_closed'):
        raise SdkEvidenceError('a receipt was sealed before its transport closed')


def assert_no_foreign_model_calls(gateway, *, run_id: str, models=()) -> None:
    """Prove nothing but the injected adapters produced this run's receipts.

    The sum of the injected models' receipt counts must equal the gateway's
    record count for the run. A record no adapter owns would mean a second model
    object existed — exactly the default-provider failure this guards against.
    """
    owned = 0
    for model in models:
        # ``receipts`` is a property that returns this facade's tuple, so an
        # object that merely happens to be callable there is not accepted.
        receipts = getattr(model, 'receipts', None)
        if not isinstance(receipts, tuple):
            raise GatewayError('an injected model object has no receipt list')
        owned += len(receipts)
    total = len(records_for_run(gateway, run_id=run_id))
    if owned != total:
        raise GatewayError(
            'model receipts do not reconcile with the injected adapters: '
            '%d owned by adapters, %d recorded for the run' % (owned, total))


def summarise(evidence: SdkRunEvidence) -> str:
    """A one-line, credential-free summary for the stage log."""
    return ('run %s: roles=%s calls=%d sent=%d'
            % (evidence.run_id, ','.join(evidence.roles()) or 'none',
               evidence.total_calls(), evidence.sent_model_requests))
