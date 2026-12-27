"""Live host evidence for unexecuted historical calls, never model authority.

Only this Runtime's observed block/ask outcomes can qualify. A receipt is an
audit description; the owning Runtime and Authority must still validate it.
"""
from dataclasses import dataclass
import hashlib
import json

from .audit import _freeze, verify_trace
from .semantic_facts import _json


class HistoryEvidenceGap(ValueError):
    """A historical nonexecution claim lacks current host evidence."""


def _sha(value):
    return hashlib.sha256(_json(value).encode('utf-8')).hexdigest()


@dataclass(frozen=True, eq=False)
class HistoryContext:
    issuer: object
    request_id: str
    history_json: str
    call_ids: tuple
    receipt_json: str


@dataclass(frozen=True)
class _Proposal:
    call_json: str
    proposal_id: str
    event_id: str


@dataclass(frozen=True)
class _Unexecuted:
    call_json: str
    proposal: _Proposal
    event_id: str
    authority_record: tuple


class ReviewHistory:
    def __init__(self, runtime):
        self.runtime = runtime
        self.authority = runtime.authority
        self.trace = runtime.trace
        self.trace_path = runtime.trace_path
        self._proposals, self._unexecuted, self._contexts = {}, {}, {}

    def owns(self, context):
        return (type(context) is HistoryContext and context.issuer is self
                and self._contexts.get(context.request_id) is context
                and self.runtime._review_history is self
                and self.runtime.authority is self.authority
                and self.runtime.trace is self.trace and self.runtime.trace_path == self.trace_path)

    def proposed(self, request, proposal_id):
        """Called only by Runtime after fixing this call's task and dependencies."""
        row = self.runtime._call_records[request.request_id].as_dict()
        raw = _json(row)
        previous = self._proposals.get(request.request_id)
        if previous is not None and (previous.call_json, previous.proposal_id) == (raw, proposal_id):
            return
        event = self.runtime._event('host_review_call', parents=(proposal_id,),
            request_id=request.request_id, call=row, proposal_event_id=proposal_id)
        self._proposals[request.request_id] = _Proposal(raw, proposal_id, event)
        self._unexecuted.pop(request.request_id, None)
        self._contexts.pop(request.request_id, None)

    def unexecuted(self, request):
        row = self.runtime._call_records[request.request_id].as_dict()
        if row['status'] not in {'block', 'ask'}:
            raise HistoryEvidenceGap('only an observed unexecuted outcome may be recorded')
        with self.authority._lock:
            stored = self.authority._requests.get(request.request_id)
            if (stored is None or stored[0] != request or stored[3].state != row['status']
                    or request.request_id in self.authority._reserved_ids):
                raise HistoryEvidenceGap('host outcome differs from the actual authority request')
            proposal = self._proposals[request.request_id]
            event = self.runtime._event('host_unexecuted_call',
                parents=(proposal.event_id, row['result']['event_id']),
                request_id=request.request_id, call_sha256=_sha(row), status=row['status'],
                proposal_event_id=proposal.proposal_id, snapshot_event_id=proposal.event_id,
                decision_event_id=row['result']['event_id'])
            self._unexecuted[request.request_id] = _Unexecuted(_json(row), proposal, event, stored)

    def _rows(self):
        if (self.runtime.trace is not self.trace or self.runtime.trace_path != self.trace_path
                or self.runtime._closed or self.runtime._failed):
            raise HistoryEvidenceGap('the issuing runtime is no longer live')
        self.runtime._require_resolved_effects()
        # Runtime lock is already held. Freeze the live head against other host
        # appenders; the serialized receipt never supplies the trusted head.
        with self.trace._lock:
            return verify_trace(self.trace_path, expected_head=self.trace.head)

    def _check(self, context, *, rows=None):
        if not self.owns(context):
            raise HistoryEvidenceGap('history context is copied or belongs to another runtime')
        expected = json.loads(context.history_json)
        actual = [call.as_dict() for call in self.runtime._call_records.values()]
        if len(actual) != len(expected):
            raise HistoryEvidenceGap('the complete reviewed history changed')
        for old, now in zip(expected, actual):
            if old['call_id'] == context.request_id and now['status'] == 'ask':
                observed = self._unexecuted.get(context.request_id)
                if observed is None or observed.call_json != _json(now):
                    raise HistoryEvidenceGap('current ASK lacks an exact host outcome')
                now = dict(now, status='proposed')
                now.pop('result', None)
            if old != now:
                raise HistoryEvidenceGap('an actual call, task, dependency or outcome changed')
        events = self._rows() if rows is None else rows
        receipt = json.loads(context.receipt_json)
        count = receipt['prefix_events']
        if (not 1 <= count <= len(events) or events[count-1]['hash'] != receipt['prefix_head']):
            raise HistoryEvidenceGap('the original issuing prefix is not in the live trace')
        by_id = {event['event_id']: event for event in events}
        for call_id in context.call_ids:
            observed = self._unexecuted.get(call_id)
            if observed is None:
                raise HistoryEvidenceGap('a historical call lacks this runtime nonexecution evidence')
            call = next(row for row in expected if row['call_id'] == call_id)
            if observed.call_json != _json(call):
                raise HistoryEvidenceGap('historical nonexecution outcome was replaced')
            stored = self.authority._requests.get(call_id)
            if (stored is not observed.authority_record or stored[0].request_id != call_id
                    or stored[3].state != call['status'] or tuple(call.get('dependency_ids', ())) != stored[1]
                    or call_id in self.authority._reserved_ids or call_id in self.authority._invalid_requests
                    or any(item[0].request_id == call_id for item in self.authority._permits.values())):
                raise HistoryEvidenceGap('a historical request was changed, reserved or invalidated')
            proposal = observed.proposal
            snapshot = by_id.get(proposal.event_id, {})
            proposed = by_id.get(proposal.proposal_id, {})
            decision = by_id.get(call['result']['event_id'], {})
            outcome = by_id.get(observed.event_id, {})
            original = json.loads(proposal.call_json)
            canonical = dict(call, status='proposed')
            canonical.pop('result', None)
            if (original != canonical or snapshot.get('type') != 'host_review_call'
                    or snapshot.get('call') != original or snapshot.get('request_id') != call_id
                    or proposal.proposal_id not in snapshot.get('parents', ())
                    or proposed.get('type') != 'tool_proposal' or proposed.get('request_id') != call_id
                    or proposed.get('tool') != call['tool'] or proposed.get('arguments') != call['arguments']
                    or not set(proposed.get('source_ids', ())).issubset(call.get('dependency_ids', ()))
                    or decision.get('type') != 'tool_decision' or decision.get('request_id') != call_id
                    or decision.get('decision') != call['status']
                    or decision.get('reasons') != call['result'].get('reasons')
                    or proposal.proposal_id not in decision.get('parents', ())
                    or outcome.get('type') != 'host_unexecuted_call' or outcome.get('request_id') != call_id
                    or outcome.get('call_sha256') != _sha(call)
                    or set(outcome.get('parents', ())) != {proposal.event_id, decision.get('event_id')}
                    or any(row.get('agent_id') != call['agent_id'] for row in (snapshot, proposed, decision, outcome))):
                raise HistoryEvidenceGap('historical proposal/decision/outcome does not match the host trace')
            for event in events:
                if event.get('request_id') != call_id:
                    continue
                if (event['type'] in {'tool_dispatch', 'tool_return', 'dispatch_unknown', 'pre_dispatch_unknown',
                                      'subagent_start', 'subagent_return'}
                        or event['type'] == 'mcp_exchange'):
                    raise HistoryEvidenceGap('the live trace contains execution or unknown-effect evidence')
        return context

    def capture(self, request, calls, call_ids):
        """Mint/reuse only under the actual Runtime lock, before Authority seal."""
        raw = _json([call.as_dict() for call in calls])
        with self.authority._lock:
            previous = self._contexts.get(request.request_id)
            if previous is not None and (previous.history_json, previous.call_ids) == (raw, tuple(call_ids)):
                return self._check(previous)
            events = self._rows()
            receipt = _freeze(dict(version=1, scope='same-runtime-unexecuted-history',
                request_id=request.request_id, trace_path=str(self.trace_path),
                history_sha256=hashlib.sha256(raw.encode('utf-8')).hexdigest(),
                call_ids=list(call_ids), prefix_head=events[-1]['hash'], prefix_events=len(events)))
            context = HistoryContext(self, request.request_id, raw, tuple(call_ids), _json(receipt))
            self._contexts[request.request_id] = context
            try:
                return self._check(context, rows=events)
            except Exception:
                self._contexts.pop(request.request_id, None)
                raise

    def validate(self, context, facts):
        # Authority owns its lock during every check/confirmation/reservation/
        # dispatch validation. Never wait in the reverse Authority->Runtime order.
        if not self.runtime._lock.acquire(blocking=False):
            raise HistoryEvidenceGap('runtime is busy; historical evidence cannot be revalidated')
        try:
            if (facts.history_receipt_json != context.receipt_json or facts.history_json != context.history_json
                    or json.loads(facts.request_json)['request_id'] != context.request_id):
                raise HistoryEvidenceGap('facts differ from the minted historical scope')
            return self._check(context)
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as error:
            raise HistoryEvidenceGap('live historical nonexecution evidence is unavailable') from error
        finally:
            self.runtime._lock.release()

    def restore_from_trace(self) -> None:
        """F9: rebuild this run's historical relationships from its own chain.

        A resumed process has the trace and nothing else: the proposal and
        unexecuted-call events the stopped process wrote are in the adopted
        chain, so the relationships between them are *read back* rather than
        being carried in a second document that could disagree with the first.
        That is also why the plan forbids restoring history from anything the
        model or the database supplies -- here there is nothing to supply, only
        the host's own frozen records.

        Each rebuilt row is re-derived, not trusted: the call snapshot has to
        hash to the digest the event recorded, the proposal it names has to be
        one this chain actually holds, and the authority record has to be the
        live stored request.

        Two states are dropped rather than rebuilt, and neither is a statement
        this host can back: a request whose confirmation was later spent (the
        restored authority has it reserved, so the effect happened and the call
        was *executed*), and a request the host invalidated after incomplete
        evidence (its state is gone, or a document claims both at once). An
        unexecuted call whose request is no longer in the restored authority is
        dropped for the same reason -- claiming a historical ``ask`` whose
        request state is gone would be the one way this could turn absent
        evidence into a stronger statement than the original. Dropping is not
        silent at the point that matters: :meth:`_check` refuses any claim that
        names a call this map does not hold, so the incomplete state reaches the
        caller as a :class:`HistoryEvidenceGap` instead of as history.
        """
        rows = verify_trace(self.runtime.trace_path, expected_head=self.runtime.trace.head)
        proposals = {}
        for event in rows:
            if event.get('type') == 'host_review_call':
                proposals[event['request_id']] = _Proposal(
                    _json(event['call']), event['proposal_event_id'], event['event_id'])
        for event in rows:
            if event.get('type') != 'host_unexecuted_call':
                continue
            request_id = event['request_id']
            proposal = proposals.get(request_id)
            stored = self.authority._requests.get(request_id)
            if proposal is None or stored is None:
                continue
            if request_id in self.authority._reserved_ids or request_id in self.authority._invalid_requests:
                continue
            row = self.runtime._call_records.get(request_id)
            if row is None or _sha(row.as_dict()) != event['call_sha256']:
                raise HistoryEvidenceGap(
                    'a historical unexecuted call does not match the record it names')
            if stored[3].state != event['status']:
                raise HistoryEvidenceGap(
                    'a historical unexecuted call contradicts the restored authority')
            self._proposals[request_id] = proposal
            # The outcome snapshot, exactly as the live path stores it. What
            # ``_check`` compares a claim against is the call as it now stands --
            # status and result included -- so rebuilding this from the proposal
            # snapshot instead made every restored claim fail closed.
            self._unexecuted[request_id] = _Unexecuted(
                _json(row.as_dict()), proposal, event['event_id'], stored)

    def close(self):
        self.authority._drop_history_reviews(self)
        self._contexts.clear()
