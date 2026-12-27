"""F4/F5/F2: the host-side surface the SDK is built on.

One session owns one :class:`AgentRuntime` and one frozen executor registry, and it
is the only place an :class:`OperationContext` is minted for an SDK-internal
call. Everything the SDK is allowed to reach -- the file backend, the host
tools, the middleware that reads and writes artifacts -- is handed this object
and reaches the guarded path through it.

The class is deliberately small. What it adds is not a feature but a boundary:
a caller holding a session can perform guarded operations and nothing else. It
holds no control-root path, no backend, no transport and no model, so a
component handed a session cannot take a second route to an effect even by
accident. The larger session (checkpoints, resume, the confirmation CLI) is
layered on top of this one in F9; it must not mint contexts itself.

Two id spaces meet here (execution-details L1). The SDK names a tool call with
its own ``tool_call_id``; the host names the operation it authorises with a
``request_id`` it mints. Neither is derivable from the other, and a run's
evidence is only meaningful if the run can say which host request a given SDK
tool call became. :meth:`GuardedSession.bound_sdk_tool_call` is what states that
association, and it is also where the plan's "one proposal, at most one
dispatch" is enforced: the claim is taken under the SDK's own id before the
handler runs, so a second execution of the same call is refused rather than
being reconciled afterwards.
"""
from __future__ import annotations

import contextlib
import contextvars
import threading
from dataclasses import dataclass

from . import host_executors
from .guarded_operations import GuardedOperationError
from .model_contract import digest_json

# The SDK tool call the operation currently in flight belongs to. Set by the
# middleware around the handler it wraps, so a backend or tool wrapper invoked
# from inside that handler can find the context the host minted for the call
# rather than minting an unrelated second one.
_BOUND_CALL = contextvars.ContextVar('agentguard-bound-sdk-call', default=None)

# Outcomes that stop the run. ``block`` is a refusal the model may work around;
# ``ask`` waits for a human decision and an ``unknown`` whose effect is not
# proven zero means the host cannot say whether an effect happened, so neither
# may be followed by further effects. A pre-dispatch ``unknown`` is the one
# exception: it is a review/decision refusal reached before any dispatch, its
# effect state is known to be none, and it reaches the model as the tool error
# for that one call. Later calls are reviewed on their own evidence.
_STOPPING_STATES = ('ask', 'unknown')


def _stops_run(outcome):
    """Whether this outcome must fence the session, judged on effect evidence."""
    state = outcome.get('state')
    if state not in _STOPPING_STATES:
        return False
    if (state == 'unknown' and outcome.get('pre_dispatch_refusal') is True
            and outcome.get('effect_state') == 'none'):
        return False
    return True


@dataclass(frozen=True)
class BoundSdkCall:
    """One SDK tool call and the host context minted for it."""

    sdk_call_id: str
    tool: str
    context: object


def bound_call():
    """The SDK tool call in flight on this thread, or ``None``.

    Read by a registered executor that has to know which call it is serving --
    the delegation adapter needs the context of the ``task`` call whose permit
    it is consuming -- and by nothing that decides an authorisation: the frame
    the runtime hands an executor already carries the verified permit.
    """
    return _BOUND_CALL.get()


class SessionFenced(GuardedOperationError):
    """The session stopped, and this caller was about to dispatch anyway.

    Raised where the caller can turn it into a decision the model can read --
    the tool hook returns a refusal rather than unwinding the graph -- so a
    stopped run is reported to the loop instead of looking like a crash.
    """


class GuardedSession:
    """A runtime plus its frozen executor table, and nothing else."""

    def __init__(self, runtime, *, agent_id=None, delegation=None):
        if runtime is None:
            raise ValueError('a guarded session requires a runtime')
        self.runtime = runtime
        self.agent_id = agent_id or runtime.authority.contract.agent_id
        if self.agent_id != runtime.authority.contract.agent_id:
            raise GuardedOperationError('a session may only serve its own agent')
        # F6: the runtime carries the delegation manager before the executor
        # table is built, because the table is where the ``agent.delegate``
        # adapter is registered -- an id resolved after the table froze would be
        # an executor nothing could look up. A session with no delegation clears
        # it, so a child that may not delegate again cannot inherit its parent's.
        runtime.delegation = delegation
        self.delegation = delegation
        runtime.executors = host_executors.build_executor_registry(runtime, freeze=False)
        runtime.executors.register(*self._peer_executor_bindings())
        runtime.executors.freeze()
        self._calls = 0
        self._closed = False
        self._open_claims = set()
        self._dispatched = set()
        self._contexts = {}
        self._requests = {}
        self._sdk_calls = {}
        self._outcomes = {}
        self._order = []
        self._fence_reason = None
        self._resolved_asks = set()
        self._live_reentry = None
        self._live_pause_history = {}
        self._live_answers = {}
        # F9: how this session stops a graph when a person has to decide. Left
        # unset for every run without a private store; see ``attach_pause``.
        self._pause = None
        # One guarded operation at a time, for the whole session. The SDK
        # dispatches a multi-tool reply in parallel threads, so without this a
        # call that ends ``ask`` or ``unknown`` would stop nothing: its siblings
        # are already inside their own handlers and would each dispatch under an
        # authorisation the run has just withdrawn. Serialising here is what
        # makes the fence a guarantee instead of a race, and it is why the plan
        # fixes the first round at one call at a time rather than trusting the
        # provider's ``parallel_tool_calls`` flag.
        #
        # Re-entrant because a bound SDK tool call dispatches through
        # :meth:`call_bound` on the same thread; a plain lock would deadlock
        # there. Delegation is the one path that must not sit inside it -- it
        # enters a child graph while holding no ancestor lock -- and the
        # middleware keeps ``task`` outside this region for that reason.
        self._dispatch_lock = threading.RLock()

    def _peer_executor_bindings(self):
        """The MCP peer adapters, taken from the transport's own frozen table.

        Reading the table from the transport is what keeps the two from
        disagreeing: an executor is registered for exactly the bindings the
        transport will accept, so a call cannot be routed to a peer the host did
        not register, and a registered peer cannot end up without an executor.
        """
        rows = getattr(self.runtime.transport, 'bindings', None)
        if not rows:
            return ()
        from . import deepagents_mcp
        return deepagents_mcp.peer_executor_bindings(self.runtime, bindings=tuple(rows.values()))

    # -- call boundaries ------------------------------------------------------ #

    def mint_context(self, *, origin='model_tool', parent_event_id=None):
        """Mint and register the context for one SDK-internal call boundary.

        The id is a host counter, not anything the model wrote: a model that
        names a call id in a message cannot make one exist, and the runtime
        refuses a context it did not mint even when every field matches.
        """
        if self._closed:
            raise GuardedOperationError('the session is closed')
        parent = parent_event_id or self._head() or 'session-start'
        context = self.runtime.mint_operation_context(
            sdk_call_id=self._next_call_id(), agent_id=self.agent_id, origin=origin,
            parent_event_id=parent, source_ids=tuple(self.runtime.context_sources))
        return context

    @contextlib.contextmanager
    def serialised(self):
        """One guarded operation at a time. See ``_dispatch_lock``.

        Held across the SDK's handler rather than only across the dispatch, so
        that the decision a call reaches is visible to the next one in its batch
        before that one starts. The handler is where the outcome is decided; a
        lock taken only around the effect would let the decision and the effect
        of two siblings interleave.

        Scope, stated exactly: this is a thread lock, which is what the SDK's
        batch dispatch uses -- a multi-tool reply is run on
        ``ThreadPoolExecutor`` threads, and those are serialised here. A caller
        that interleaves two dispatches on *one* thread without either reaching
        a host boundary would not be separated by it, so the guarantee this
        provides is "no second dispatch starts before the first is decided" for
        thread-dispatched work, not a claim about every possible caller. F2's
        first round is one call at a time at the model, which is what keeps that
        distinction from mattering here.
        """
        if self._closed:
            raise GuardedOperationError('the session is closed')
        with self._dispatch_lock:
            yield self

    @contextlib.contextmanager
    def bound_sdk_tool_call(self, sdk_call_id, *, tool, origin='model_tool'):
        """Name the SDK tool call the operations inside this block belong to.

        Entering claims the SDK's own id. A second claim while the first is
        still open -- the SDK re-entering the same tool call inside its own
        handler -- is refused here rather than being reconciled afterwards,
        because the second entry would dispatch a second effect under an
        authorisation that was written down once.

        ``tool`` is the name the *SDK* uses. It is recorded for the run's
        evidence and never resolved into an executor here: which host operation
        a call becomes is decided by the component that performs it (the
        backend, or the tool wrapper that names its own binding), and a second
        place deciding it would be a second route to the same effect.

        The block is held under :meth:`serialised` for its whole length, so the
        decision a call reaches is settled before the next call in its batch is
        allowed to look. That is what makes the fence reach a sibling the SDK
        had already started: the sibling waits, is refused here, and reports the
        host's decision back to the loop.
        """
        if self._closed:
            raise GuardedOperationError('the session is closed')
        if (type(sdk_call_id) is not str or not sdk_call_id or len(sdk_call_id) > 256
                or type(tool) is not str or not tool or len(tool) > 256):
            raise GuardedOperationError(
                'an SDK tool call must carry a bounded id and tool name')
        with self.serialised():
            self._refuse_if_fenced()
            reentry = self._live_reentry
            if (reentry is not None and not reentry['consumed']
                    and sdk_call_id != reentry['key'][0]):
                raise GuardedOperationError('the checkpoint must first answer its interrupted SDK call')
            if sdk_call_id in self._open_claims:
                raise GuardedOperationError(
                    'this SDK tool call is already executing: ' + sdk_call_id)
            self._open_claims.add(sdk_call_id)
            context = self.mint_context(origin=origin)
            self._contexts[sdk_call_id] = context
            token = _BOUND_CALL.set(BoundSdkCall(sdk_call_id=sdk_call_id, tool=tool,
                                                 context=context))
            try:
                yield context
            finally:
                _BOUND_CALL.reset(token)
                self._open_claims.discard(sdk_call_id)

    # -- the one route to an effect ------------------------------------------- #

    def call_bound(self, tool, arguments, *, executor_id=None, origin='model_tool',
                   approval=None):
        """One guarded operation, on the context bound to the call in flight.

        Called from inside a bound SDK tool call it uses that call's context, so
        the operation's request id is linked to the SDK's own tool call id.
        Called outside one -- a host-internal operation, or a direct test -- it
        mints a context of its own, which is what keeps the backend usable
        without the SDK's middleware in front of it.

        Every dispatch runs under :meth:`serialised`, so the fence decided by one
        operation is in force before the next one starts. Called from inside a
        bound SDK tool call -- the ordinary path -- this is the same lock the
        caller already holds.
        """
        with self.serialised():
            self._refuse_if_fenced()
            return self._dispatch_bound(tool, arguments, executor_id=executor_id,
                                        origin=origin, approval=approval)

    def _dispatch_bound(self, tool, arguments, *, executor_id, origin, approval):
        """The dispatch itself, with the session's lock already held."""
        bound = _BOUND_CALL.get()
        if bound is None:
            context, sdk_call_id = self.mint_context(origin=origin), None
        else:
            context, sdk_call_id = bound.context, bound.sdk_call_id
        key = (sdk_call_id, tool, digest_json(arguments))
        reentry = getattr(self, '_live_reentry', None)
        if (reentry is not None and not reentry['consumed']
                and key != reentry['key'] and key not in reentry['receipts']):
            raise GuardedOperationError('the interrupted operation arguments changed')
        if sdk_call_id is not None:
            if key in self._dispatched:
                reentry = getattr(self, '_live_reentry', None)
                if reentry is not None and key == reentry['key'] and not reentry['consumed']:
                    # Keeper authorised one re-entry of this exact unanswered
                    # operation. The original claim and ASK evidence stay put.
                    reentry['consumed'] = True
                elif (reentry is not None and key in reentry['receipts']
                      and key not in reentry['replayed']):
                    # A compound SDK tool may have completed reads before ASK.
                    # Re-enter its node using verified receipts, never effects.
                    reentry['replayed'].add(key)
                    return dict(reentry['receipts'][key])
                else:
                    # One authorisation, one effect. Key by operation because
                    # one SDK grep can legitimately read several different files.
                    raise GuardedOperationError(
                        'this SDK tool call already dispatched %s: %s' % (tool, sdk_call_id))
            self._dispatched.add(key)
        if executor_id is None:
            executor_id = host_executors.executor_id_for(tool)
        # F9: the claim above is this process's. A stopped run resumed by
        # another process starts with an empty claim set, and LangGraph re-enters
        # the node it was interrupted in -- so the same logical call can arrive
        # here twice, in two processes, with nothing in memory to say so. The
        # journal is what says so, and both answers it can give are refusals to
        # act: reuse the sealed receipt verbatim, or stop, but never dispatch a
        # second time on the strength of state this process cannot see.
        journal = getattr(self.runtime, 'journal', None)
        identity = (self.agent_id, tool, digest_json(arguments))
        if journal is not None and approval is None:
            reused = journal.reusable(identity, call=sdk_call_id,
                                      sources=tuple(self.runtime.context_sources))
            if reused is not None:
                self._record(sdk_call_id, tool, reused)
                return reused
            journal.require_no_unresolved(identity, call=sdk_call_id)
        if approval is None:
            # The confirmation a resumed run was stopped for. It is looked up
            # against the request this exact operation was already reviewed as,
            # so an approval can never be attached to different arguments.
            approval = self.runtime.resume_approval(tool, arguments)
        try:
            outcome = self.runtime.call_bound_operation(
                tool, arguments, context=context, executor_id=executor_id,
                approval=approval)
        except BaseException:
            if sdk_call_id is not None:
                # The dispatch was attempted and its outcome is not knowable
                # here, so the call stays claimed and the session stops.
                self._fence('an operation raised before it reported an outcome')
            raise
        self._record(sdk_call_id, tool, outcome)
        if journal is not None:
            try:
                journal.record_outcome(identity, call=sdk_call_id,
                                       request_id=outcome.get('request_id'), outcome=outcome,
                                       sources=tuple(self.runtime.context_sources))
            except Exception as error:
                # The outcome row is necessary cross-process evidence. Its loss
                # must not replace the tool result the model already earned, but
                # it does stop the run: a later dispatch cannot be justified from
                # an incomplete journal. Do not retry the append (a partial final
                # line is deliberately fatal) and do not re-record the outcome.
                reason = ('journal outcome write failed on %s: %s'
                          % (outcome.get('request_id') or tool, type(error).__name__))
                self._fence(reason)
                outcome['fenced'] = True
                outcome['fence_reason'] = self._fence_reason
                outcome['evidence_incomplete'] = True
                outcome['journal_record_error_type'] = type(error).__name__
                if hasattr(self.runtime, '_failed'):
                    self.runtime._failed = True
                return outcome
        return outcome

    def _refuse_if_fenced(self) -> None:
        """Refuse to dispatch once the run has stopped, in the caller's terms.

        ``SessionFenced`` rather than the plain error because the refusal is
        still a decision the model may read: the tool hook turns it into a
        structured refusal for the call that followed, and only an uncaught
        fence -- nothing left to report to -- unwinds.
        """
        if self._fence_reason is not None:
            raise SessionFenced(
                'the session stopped after %s; no further effect may be dispatched'
                % self._fence_reason)

    def call(self, tool, arguments, *, executor_id=None, origin='model_tool', approval=None):
        """One guarded operation, on a freshly minted context.

        The executor defaults to the host's file adapter for the tool. A caller
        may name another one -- the peer tools do -- but only an id the host
        registered for *this* tool survives: the runtime resolves the pair
        against the frozen registry before the operation is reserved, so naming
        a peer's executor for a different operation is refused rather than
        routed.
        """
        if executor_id is None:
            executor_id = host_executors.executor_id_for(tool)
        return self.call_bound(tool, arguments, executor_id=executor_id, origin=origin,
                               approval=approval)

    def _record(self, sdk_call_id, tool, outcome) -> None:
        """Link the SDK tool call to the host request, and stop the run if asked."""
        request_id = outcome.get('request_id')
        state = outcome.get('state')
        if sdk_call_id is not None:
            self._outcomes.setdefault(sdk_call_id, []).append(dict(outcome))
            if request_id:
                self._requests[sdk_call_id] = request_id
                self._sdk_calls[request_id] = sdk_call_id
                self._order.append((sdk_call_id, tool, request_id, state))
        if _stops_run(outcome):
            self._fence('%s on %s' % (state, request_id or tool))
        elif outcome.get('fenced') is True:
            # A refusal whose necessary evidence could not be written is not an
            # ordinary ``block`` the model may work around: ``block`` stays the
            # tool outcome (the known-zero effect is not rewritten as unknown),
            # while the explicit fence stops every later dispatch.
            self._fence(outcome.get('fence_reason')
                        or 'evidence recording failed on %s' % (request_id or tool))

    def _fence(self, reason: str) -> None:
        """Stop the session's remaining work, keeping the first reason."""
        if self._fence_reason is None:
            self._fence_reason = reason

    # -- the two id spaces ---------------------------------------------------- #

    def request_for(self, sdk_call_id):
        """The host request one SDK tool call became, if it dispatched at all."""
        return self._requests.get(sdk_call_id)

    def sdk_call_for(self, request_id):
        """The SDK tool call a host request came from, if it came from one."""
        return self._sdk_calls.get(request_id)

    def links(self) -> tuple:
        """One row per dispatch: the SDK call, the tool, the host request, state.

        In dispatch order, so a run's record of what it did is the order it did
        it in rather than something re-derived from two dictionaries.
        """
        return tuple(self._order)

    def outcomes_for(self, sdk_call_id) -> tuple:
        """Every outcome the operations under one SDK tool call reported."""
        return tuple(self._outcomes.get(sdk_call_id, ()))

    def dispatched(self, sdk_call_id) -> tuple:
        """The tools that actually dispatched under one SDK tool call.

        One SDK tool call may legitimately become several host operations (the
        SDK's ``grep`` lists the tree and then reads each file it found), so the
        answer is the distinct tools that dispatched, in name order.
        """
        return tuple(sorted({tool for call, tool, _ in self._dispatched
                             if call == sdk_call_id}))

    # -- the session fence ---------------------------------------------------- #

    def attach_pause(self, handler) -> None:
        """F9: name what happens when this run has to stop for a person.

        Set by the F9 session keeper once the graph exists, and ``None`` for
        every run that has no private store -- a run that cannot carry its state
        to another process must not pretend to stop for one, so the hook is the
        thing whose presence decides whether the graph is stopped at all.
        """
        self._pause = handler

    def asked(self, sdk_call_id):
        """The ``ask`` one SDK tool call reached, or ``None``.

        Read from the outcomes this session already recorded: the host decided
        in the guarded path, and this only says that it did, so a caller can
        stop the graph on that decision rather than inferring one of its own.
        """
        for outcome in self._outcomes.get(sdk_call_id, ()):
            if (outcome.get('state') == 'ask'
                    and outcome.get('request_id') not in self._resolved_asks):
                return outcome
        return None

    def check_live_ask(self, request_id):
        """Validate the exact stopped SDK node without releasing its fence."""
        if (self._closed or self.runtime._closed or self.runtime._failed
                or self._open_claims or self._live_reentry is not None
                or self._fence_reason != 'ask on ' + request_id):
            raise GuardedOperationError('only an idle, complete ASK fence may continue')
        pending = self.runtime.pending_request()
        if pending is None or pending['request_id'] != request_id:
            raise GuardedOperationError('the live run is not waiting on that ASK')
        call = self.sdk_call_for(request_id)
        asked = self.asked(call)
        if call is None or asked is None or asked.get('request_id') != request_id:
            raise GuardedOperationError('the ASK has no exact SDK interruption binding')
        pauses = self._live_pause_history.get(call, ())
        if (not pauses or pauses[-1].get('request_id') != request_id
                or any(pause.get('request_id') not in self._live_answers for pause in pauses[:-1])):
            raise GuardedOperationError('the SDK interrupt history does not match its answered ASKs')
        request = self.runtime._pending[request_id][0]
        key = (call, request.tool, digest_json(request.arguments()))
        if key not in self._dispatched:
            raise GuardedOperationError('the interrupted operation has no live claim')
        journal = self.runtime.journal
        if journal is None:
            raise GuardedOperationError('live continuation requires its execution journal')
        attempts = journal._project_attempts()
        if any(att['unknown'] or (att['dispatched'] and not att['sealed'])
               for att in attempts.values()):
            raise GuardedOperationError('an unknown or unresolved effect cannot continue')
        receipts, checked = {}, set()
        for sdk_id, tool, previous_id, state in self._order:
            if sdk_id != call or previous_id == request_id:
                continue
            if state == 'ask' and previous_id not in self._resolved_asks:
                raise GuardedOperationError('the compound SDK call still has another unanswered ASK')
            if previous_id in checked:
                continue
            checked.add(previous_id)
            previous = self.runtime._call_records.get(previous_id)
            att = attempts.get(previous_id)
            if (previous is None or att is None or att['outcome'] is None
                    or previous.status not in {'completed', 'block'}
                    or att['outcome'].get('state') not in {'allow', 'block'}
                    or (att['outcome']['state'] == 'allow' and not att['sealed'])
                    or previous.as_dict().get('result') != att['outcome']):
                raise GuardedOperationError('an interrupted compound tool lacks a sealed receipt')
            previous_key = (call, tool, digest_json(previous.request.arguments()))
            if previous_key in receipts:
                raise GuardedOperationError('ambiguous compound tool replay')
            receipts[previous_key] = dict(att['outcome'])
        if {item for item in self._dispatched if item[0] == call} != {key, *receipts}:
            raise GuardedOperationError('the interrupted SDK call has incomplete outcomes')
        return dict(key=key, receipts=receipts, replayed=set(), consumed=False)

    def begin_live_ask(self, request_id, reentry, *, answer):
        """Keeper-only release, after the exact answer has been made durable."""
        if (self._closed or self._open_claims or self._live_reentry is not None
                or self._fence_reason != 'ask on ' + request_id
                or reentry['key'][0] != self.sdk_call_for(request_id)):
            raise GuardedOperationError('the live ASK changed before continuation')
        self._live_reentry = reentry
        self._live_answers[request_id] = dict(answer)
        self._resolved_asks.add(request_id)
        self._fence_reason = None

    def live_ask_interrupts(self, sdk_call_id):
        """The original interrupt positions this live SDK node must consume."""
        reentry = self._live_reentry
        if reentry is None or reentry['key'][0] != sdk_call_id:
            return ()
        return tuple(dict(pause) for pause in self._live_pause_history.get(sdk_call_id, ()))

    def check_live_interrupt_answer(self, pause, answer):
        """A resumed SDK value must be the answer the Keeper already bound."""
        expected = self._live_answers.get(pause.get('request_id'))
        if expected is None or type(answer) is not dict or answer != expected:
            self._fence('the SDK resumed with another ASK answer')
            raise GuardedOperationError('the SDK resumed with another ASK answer')

    def finish_live_ask(self):
        """Remove the one-entry allowance, retaining every historic claim."""
        reentry, self._live_reentry = self._live_reentry, None
        if reentry is not None and not reentry['consumed']:
            self._fence('the checkpoint did not re-enter its answered ASK')
            raise GuardedOperationError('the checkpoint did not re-enter its answered ASK')

    def pause_request(self, sdk_call_id, *, tool_call=None):
        """Persist the stopped run and return what the interrupt should carry.

        ``None`` when this call did not ask, or when this session has no durable
        store. The payload names the request and what the person is deciding
        about; it never carries the confirmation itself, which stays in the
        private store and is spent by the authority, not by the model loop.
        """
        if self._pause is None:
            return None
        asked = self.asked(sdk_call_id)
        if asked is None:
            return None
        pause = self._pause(sdk_call_id, asked, tool_call or {})
        self._live_pause_history.setdefault(sdk_call_id, []).append(dict(pause))
        return pause

    def fence(self, reason: str = 'the host stopped this session') -> None:
        """Stop every later effect. Host-only; used by the resume path (F9)."""
        self._fence(reason)

    @property
    def fenced(self) -> bool:
        return self._fence_reason is not None

    @property
    def fence_reason(self):
        return self._fence_reason

    def _next_call_id(self) -> str:
        self._calls += 1
        return 'sdk-%s-%d' % (self.runtime.control_root.name, self._calls)

    def _head(self):
        trace = getattr(self.runtime, 'trace', None)
        return getattr(trace, 'head', None)

    # -- lifecycle ------------------------------------------------------------ #

    def close(self) -> None:
        """Stop the session's own runtime. Owned resources only."""
        if self._closed:
            return
        self._closed = True
        self.runtime.close()

    @property
    def closed(self) -> bool:
        return self._closed
