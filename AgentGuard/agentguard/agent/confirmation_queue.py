"""Serialize exact, host-owned confirmation proposals without issuing authority.

The trusted caller supplies the real task ID and the original host proposal.
The queue only returns a boolean to that caller; existing host approval and
effect checks remain responsible for authorizing execution.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import math
import re
import secrets
import threading
import time


@dataclass(eq=False)
class _Confirmation:
    owner_task_id: str
    proposal: dict
    stop: object = None
    decision: bool | None = None
    cancelled: bool = False


class ConfirmationQueue:
    """One visible proposal, FIFO waiters, and no reusable approvals.

    ``present(owner_task_id, proposal)`` and ``clear(owner_task_id, proposal)``
    receive independent deep copies and run on the confirming worker thread,
    outside the queue lock. They may synchronously call resolve/cancel/close
    (including through another UI thread), but must not block on a new confirm.
    The host must marshal UI updates when its UI framework requires that.

    ``deadline`` is an optional absolute timestamp in the supplied clock's
    domain, shared by active and waiting confirmations. Stops are Event-like
    objects exposing is_set(); use fresh events/queues for a new task lifetime.
    Callback failures propagate. A clear failure closes the queue because the
    old proposal may remain visible. No next proposal appears before clearing
    succeeds. Queue close/cancel are nonblocking; they cannot interrupt a stuck
    callback, so callbacks must return promptly.
    """

    _POLL_SECONDS = 0.05

    def __init__(self, present, clear, *, stop=None, deadline=None, clock=time.time):
        if not callable(present) or not callable(clear) or not callable(clock):
            raise ValueError("Confirmation callbacks and clock must be callable.")
        self._validate_stop(stop)
        if deadline is not None and (type(deadline) not in (int, float)
                                     or not math.isfinite(deadline)):
            raise ValueError("Confirmation deadline must be a finite absolute timestamp.")
        self._present = present
        self._clear = clear
        self._stop = stop
        self._deadline = deadline
        self._clock = clock
        self._condition = threading.Condition(threading.Lock())
        self._waiting = []
        self._active = None
        self._seen = set()
        self._cancelled_owners = set()
        self._closed = False

    @staticmethod
    def _validate_owner(owner_task_id):
        # Shape validation is not an ownership check. Only the trusted host
        # can bind this ID to the actual executing task.
        if type(owner_task_id) is not str or not re.fullmatch(r"task-[0-9a-f]{24}", owner_task_id):
            raise ValueError("A real host task ID is required.")

    @staticmethod
    def _validate_stop(stop):
        if stop is not None and not callable(getattr(stop, "is_set", None)):
            raise ValueError("Confirmation stop must be Event-like.")

    def _expired(self):
        return self._deadline is not None and self._clock() >= self._deadline

    def _aborted(self, entry):
        return (self._closed or entry.cancelled
                or entry.owner_task_id in self._cancelled_owners
                or (self._stop is not None and self._stop.is_set())
                or (entry.stop is not None and entry.stop.is_set())
                or self._expired())

    def confirm(self, owner_task_id, proposal, *, stop=None) -> bool:
        """Wait for this exact request's decision; cancellation/expiry deny.

        ``request_id`` and ``digest`` are preserved verbatim, never minted or
        recalculated. Request IDs cannot be reused during this queue lifetime,
        including after denial/cancellation, so late replies cannot target a
        later presentation. Invalid bindings and reused IDs raise ValueError.
        """
        self._validate_owner(owner_task_id)
        self._validate_stop(stop)
        if type(proposal) is not dict:
            raise ValueError("Confirmation proposal must be a host dictionary.")
        snapshot = copy.deepcopy(proposal)
        identifier, digest = snapshot.get("request_id"), snapshot.get("digest")
        if (type(identifier) is not str or not identifier
                or type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Confirmation requires an existing request ID and exact SHA-256 digest.")
        entry = _Confirmation(owner_task_id, snapshot, stop)
        with self._condition:
            if self._aborted(entry):
                return False
            if identifier in self._seen:
                raise ValueError("Confirmation request ID has already been used.")
            self._seen.add(identifier)
            self._waiting.append(entry)
            while True:
                if self._aborted(entry):
                    self._waiting.remove(entry)
                    self._condition.notify_all()
                    return False
                if self._active is None and self._waiting[0] is entry:
                    self._waiting.pop(0)
                    self._active = entry
                    break
                self._condition.wait(self._POLL_SECONDS)

        try:
            # No UI callback runs under _condition, including failure cleanup.
            self._present(owner_task_id, copy.deepcopy(snapshot))
            with self._condition:
                while entry.decision is None and not self._aborted(entry):
                    self._condition.wait(self._POLL_SECONDS)
        except BaseException:
            with self._condition:
                entry.cancelled = True
            raise
        finally:
            try:
                self._clear(owner_task_id, copy.deepcopy(snapshot))
            except BaseException:
                # Do not expose another request while an old approval control
                # may still be displayed. Wake all blocked callers to deny.
                self.close()
                raise
            finally:
                with self._condition:
                    accepted = entry.decision is True and not self._aborted(entry)
                    self._active = None
                    self._condition.notify_all()
        return accepted

    def resolve(self, proposal_id, digest, decision) -> None:
        """Resolve only the active, unexpired proposal once, with a real bool."""
        with self._condition:
            entry = self._active
            if (type(proposal_id) is not str or type(digest) is not str
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or type(decision) is not bool or entry is None
                    or entry.decision is not None or self._aborted(entry)
                    or entry.proposal["request_id"] != proposal_id
                    or not secrets.compare_digest(entry.proposal["digest"], digest)):
                raise ValueError("Confirmation is stale or does not match the active request.")
            entry.decision = decision
            self._condition.notify_all()

    def cancel(self, owner_task_id=None) -> None:
        """Deny existing requests; a specified owner's cancellation is sticky.

        Passing no owner cancels current active/waiting requests only. Use
        close() to permanently stop the whole queue, including future requests.
        """
        if owner_task_id is not None:
            self._validate_owner(owner_task_id)
        with self._condition:
            if owner_task_id is not None:
                self._cancelled_owners.add(owner_task_id)
            for entry in [self._active, *self._waiting]:
                if entry is not None and (owner_task_id is None or entry.owner_task_id == owner_task_id):
                    entry.cancelled = True
            self._condition.notify_all()

    def close(self) -> None:
        """Permanently deny active, waiting, and future confirmations."""
        with self._condition:
            self._closed = True
            self._condition.notify_all()
