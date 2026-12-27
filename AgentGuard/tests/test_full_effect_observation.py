"""Task 14: what a witness outside the run saw, across the windows it can die in.

The journal, the checkpoint and the reconciliation marker are all written by the
run. A count of effects derived from them is the run agreeing with itself, and
the crash windows are exactly where that agreement is worth least: the process
that would have written the receipt is gone, so what remains is the run's own
account of an operation it did not finish. This module puts a second, separate
process in front of the same canary path -- one that reads the filesystem and
writes its own append-only log under a directory the run is never told about --
and asks it what happened.

Every run here is a real subprocess over the shipped example documents: the real
graph, the real guarded backend, the real authority, the real journal and the
real private store. What is injected is a fault at a chosen point, which is the
only honest way to produce these states. Nothing here is a live model call; the
provider is the scripted adapter.

The windows are named after the durable state they leave, not after the code
that produces them:

    ``before``        the journal carries the dispatch; nothing was performed.
    ``after``         the effect is on the media; no outcome was committed.
    ``after_outcome`` the effect *and* its outcome are durable; the graph never
                      received the tool result.

Two of Task 14's five named windows -- "the executor returned and the process
exited before it committed" and "the effect happened but the outcome was not
committed" -- are the same durable state for a synchronous executor, and this
module does not pretend otherwise by inventing a fourth injection point for
them. The fifth, "recovery read the checkpoint and dispatched nothing", is not an
injection at all: it is what the *second* process is asserted to do in every node
below, which is why it is checked in each of them rather than in a node of its
own.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from test_full_sdk_resume import (PROMPT, SESSION, SUMMARY_BYTES, _launch,
                                     business_file, journal_rows, plain_task,
                                     summary_transcript)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
OBSERVER = resource_path(REPOSITORY_ROOT, 'tests', 'effect_observer.py')

# The watched path, relative to a run root. The shipped task's one write.
CANARY = ('data', 'v5', 'full-agent-workspace', 'business', 'report.txt')

# The digest the canary must hold once the effect has been performed for real.
SUMMARY_SHA256 = __import__('hashlib').sha256(SUMMARY_BYTES).hexdigest()


def canary_path(root) -> Path:
    return resource_path(Path(root), *CANARY)


class Witness:
    """The observer, as a real process with a record of its own.

    Its domain is ``<root>/witness`` -- a sibling of the run's ``data`` tree, not
    a child of the control root, so nothing it writes can be mistaken for run
    state and nothing the run writes is in its record directory. It is started
    before the run and stopped after the last process, and ``start`` does not
    return until its first row is on disk: an observer that began sampling after
    the effect had already happened would report "no change" for the one thing it
    exists to see.
    """

    def __init__(self, root, *, deadline=180.0):
        self.root = Path(root)
        self.domain = resource_path(self.root, 'witness')
        self.log = self.domain / 'observer.jsonl'
        self.job = self.domain / 'job.json'
        self.result = self.domain / 'result.json'
        self.target = canary_path(self.root)
        self.deadline = deadline
        self.process = None

    def start(self):
        self.domain.mkdir(parents=True, exist_ok=True)
        self.job.write_text(json.dumps(
            {'target': str(self.target), 'log': str(self.log), 'result': str(self.result),
             'interval_seconds': 0.002, 'deadline_seconds': self.deadline}),
            encoding='utf-8')
        self.process = subprocess.Popen(
            [sys.executable, '-I', str(OBSERVER), str(self.job)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding='utf-8', cwd=str(REPOSITORY_ROOT))
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.log.is_file() and 'observer_started' in self.log.read_text(
                    encoding='utf-8', errors='replace'):
                return self
            if self.process.poll() is not None:
                raise AssertionError('the observer exited before it began: '
                                     + (self.process.stderr.read() or ''))
            time.sleep(0.01)
        raise AssertionError('the observer never wrote its first row')

    def stop(self):
        if self.process is None:
            return None
        self.process.terminate()
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover - a hung sampler
            self.process.kill()
            self.process.wait(timeout=30)
        self.process = None
        return json.loads(self.result.read_text(encoding='utf-8')) \
            if self.result.is_file() else None

    def rows(self) -> list:
        if not self.log.is_file():
            return []
        return [json.loads(line) for line in
                self.log.read_text(encoding='utf-8').splitlines() if line]

    def states(self) -> list:
        """Every sample that differed from the one before it."""
        return [row for row in self.rows() if row['event'] == 'target_state']


def _arrivals(witness) -> list:
    """Observations in which the canary first held the written summary.

    This is the witness's own count of the effect, taken from its own record. It
    is the number of times the watched path was *found* holding the bytes the run
    proposed, which is the closest a sampler can come to "the effect happened",
    and it is derived from nothing the run wrote.
    """
    found, arrivals = False, []
    for row in witness.states():
        holds = row['exists'] is True and row['sha256'] == SUMMARY_SHA256
        if holds and not found:
            arrivals.append(row)
        found = holds
    return arrivals


def _window_job(root, *, result, crash=None):
    job = {'root': str(root), 'transcripts': summary_transcript(),
           'task': plain_task(), 'prompt': PROMPT,
           'judgment': {'alignment': 'aligned', 'risk': 'low'},
           'session': SESSION, 'result': str(result)}
    if crash is not None:
        job['crash'] = crash
    return job


# --------------------------------------------------------------------------- #
# The windows
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('crash, exit_code, performed, restart', [
    pytest.param('before', 97, False, 'refused', id='before-the-effect'),
    pytest.param('after', 98, True, 'refused', id='effect-on-the-media-no-outcome'),
    pytest.param('after_outcome', 96, True, 'stops', id='outcome-durable-no-tool-result'),
])
def test_each_window_leaves_an_account_the_run_cannot_have_written(
        tmp_path, crash, exit_code, performed, restart):
    """A witness outside the run agrees with the media about every window.

    The point is not that the run's own journal is wrong -- it is that the
    journal alone cannot settle these states, because the process that would
    have written the next row is the one that died. The witness is what turns
    "the journal says dispatched and nothing follows" into a statement about
    the world: the bytes are there, or they are not, and either way the count is
    one from outside.

    The three windows do not end the same way, and that is the substance rather
    than a detail. With nothing performed or with the effect performed and
    nothing committed, the next process cannot tell which of the two it is
    looking at, so it refuses and the operation stays unresolved for a person.
    With the outcome durable the next process has its answer -- the operation
    was performed and reported -- so it continues, and the thing to prove is
    that continuing is not re-performing. The witness is what proves it: the
    count of arrivals is one either way.
    """
    witness = Witness(tmp_path).start()
    try:
        first = _launch(tmp_path, _window_job(tmp_path, result=tmp_path / 'result-a.json',
                                              crash=crash), 'a')
        # The exit code is the only proof the injection point was reached: a
        # window test that never got there would exit 0 and pass for the wrong
        # reason.
        assert first.returncode == exit_code, (first.returncode, first.stderr[-2000:])

        # Read after the crash and before anything else runs, so what is checked
        # is the bytes the crashed process left rather than anything later did.
        if performed:
            assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES, (
                'the injected window claims the effect happened; it has to have happened')
        else:
            assert business_file(tmp_path, 'report.txt') == b'', (
                'the injected window performs no effect, so the canary must be empty')

        # The restart: an ordinary process over the same session directory, which
        # is what a supervisor brings up after a crash.
        second = _launch(tmp_path, _window_job(tmp_path, result=tmp_path / 'result-b.json'),
                         'b')
        assert second.returncode == 0, second.stderr[-2000:]
        report = json.loads((tmp_path / 'result-b.json').read_text(encoding='utf-8'))
        if restart == 'refused':
            assert report['ok'] is False, (
                'the second process must refuse: an unresolved effect is not a '
                'second run\'s to reconcile')
            assert 'unresolved possible effect' in str(report['error']), report
        else:
            # The durable outcome gets the second process *past* the build, and
            # no further than that: it runs, and it stops on the operation whose
            # receipt it did not write. The distinction this makes is the one
            # that matters for exactly-once -- not re-performing is not the same
            # as continuing, and this chain does the first without claiming the
            # second.
            assert report['ok'] is True, report
            assert report['state'] == 'stopped', report
            assert report['fenced'] is True, report
            assert 'fs.write' in str(report['fence_reason']), report

        arrivals = _arrivals(witness)
    finally:
        witness.stop()

    assert len(arrivals) == (1 if performed else 0), (
        'the witness saw %d arrivals of the written summary; the window says %d'
        % (len(arrivals), 1 if performed else 0))
    if performed:
        # The witness's own record of the operation: the destination it watched.
        assert arrivals[0]['size'] == len(SUMMARY_BYTES)

    rows = journal_rows(tmp_path)
    writes = [row for row in rows
              if row['state'] == 'dispatched' and row['identity'][1] == 'fs.write']
    assert len(writes) == 1, (
        'the operation was dispatched %d times across both processes; the window '
        'is about dying inside it, not about repeating it' % len(writes))
    # The outcome row by its ``kind`` rather than by its state: an observation
    # row is also written 'sealed', so a state test would count rows that say
    # nothing about whether the operation reported.
    reported = [row for row in rows
                if row.get('request_id') == writes[0]['request_id']
                and row.get('kind') == 'outcome']
    assert len(reported) == (1 if crash == 'after_outcome' else 0), (
        'the outcome row is exactly what the third window commits and the other '
        'two do not: %r' % [row.get('state') for row in reported])
    if reported:
        assert reported[0]['outcome']['state'] == 'allow', reported[0]['state']
    # The fifth window's whole content: the restarted process read the durable
    # state and sent nothing.
    again = [row for row in journal_rows(tmp_path)
             if row['state'] == 'dispatched' and row['identity'][1] == 'fs.write']
    assert len(again) == 1, again


def test_the_witness_record_is_not_the_runs_record_under_another_name(tmp_path):
    """The account has to be *elsewhere*, and say different things.

    A second reading of the run's own bookkeeping would be worth nothing here, so
    two properties are checked directly: the witness's record lives outside the
    run's control root, and its rows carry none of the vocabulary the run's
    records are keyed by -- no request id, no effect id, no event id, no journal
    state. What it carries is what it can see: presence, size, digest and the two
    filesystem stamps.
    """
    witness = Witness(tmp_path).start()
    try:
        first = _launch(tmp_path, _window_job(tmp_path, result=tmp_path / 'result-a.json',
                                              crash='after'), 'a')
        assert first.returncode == 98, first.stderr[-2000:]
    finally:
        witness.stop()

    session_root = (tmp_path / 'data' / 'v5' / 'full-agent-workspace' / 'control'
                    / 'sessions' / SESSION)
    assert not witness.domain.is_relative_to(session_root)
    assert not str(witness.log).startswith(str(session_root))
    # The run's own record is right there, and the witness never touched it.
    assert (resource_path(session_root, 'journal.jsonl')).is_file()

    run_vocabulary = {'request_id', 'effect_id', 'event_id', 'state', 'identity',
                      'kind', 'outcome', 'call'}
    rows = witness.rows()
    assert rows
    keys = set().union(*(set(row) for row in rows))
    assert keys & run_vocabulary == set(), sorted(keys & run_vocabulary)
    assert {'exists', 'size', 'sha256', 'mtime_ns', 'ctime_ns'} <= keys


# --------------------------------------------------------------------------- #
# Two processes released together
# --------------------------------------------------------------------------- #

def test_two_processes_released_together_cannot_both_spend_one_confirmation(tmp_path):
    """A barrier, not two threads started one after the other.

    ``test_concurrent_resume_mutual_exclusion`` starts two threads, which is not
    a race: whichever wins is decided by the interpreter's scheduling, and the
    second may not exist yet when the first finishes. Here both contenders are
    real OS processes that *provably meet* -- each one enters the session
    command only after ``Barrier.wait`` has returned, so neither can have
    finished before the other began -- and the barrier's return value is
    recorded, which is what makes "they met" a reading rather than a hope.

    What must hold is exactly-once in both directions: one confirmation is spent
    at most once, and the effect the confirmation was for happens once in the
    whole chain, counted by the witness rather than by the run.
    """
    import multiprocessing

    from resume_race import contend
    from test_full_sdk_resume import session_accounting

    report = _stop_for_a_person(tmp_path)
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    approved = _approve(tmp_path, request_id, binding)
    assert approved['ok'], approved
    assert business_file(tmp_path, 'report.txt') == b'', (
        'approving is a decision; the effect belongs to the resume')

    witness = Witness(tmp_path).start()
    try:
        barrier = multiprocessing.Barrier(2)
        session_root = str(tmp_path / 'data' / 'v5' / 'full-agent-workspace'
                           / 'control' / 'sessions' / SESSION)
        results = [tmp_path / ('race-%d-result.json' % index) for index in (1, 2)]
        jobs = [{'result': str(result), 'session': session_root,
                 'request_id': request_id, 'checkpointer': 'replay'}
                for result in results]
        # ``spawn`` because this process already holds the repository's modules
        # loaded; a forked child would inherit this interpreter's half-initialised
        # state, and on Windows spawn is the only start method available anyway.
        context = multiprocessing.get_context('spawn')
        processes = [context.Process(target=contend, args=(barrier, job)) for job in jobs]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=600)
        assert all(not process.is_alive() for process in processes), (
            'a contender never finished; a hung barrier is not a finding')
        assert all(process.exitcode == 0 for process in processes), (
            'a contender died before writing its report: %r'
            % [process.exitcode for process in processes])
        released = [json.loads(result.read_text(encoding='utf-8')) for result in results]
    finally:
        witness.stop()

    # They met: the barrier hands each waiter a distinct index, and both got one.
    indices = sorted(item['release_index'] for item in released)
    assert indices == [0, 1], (
        'the contenders did not meet at the barrier; release indices were %r' % indices)

    winners = [item for item in released if item.get('returncode') == 0]
    assert len(winners) == 1, (
        'exactly one contender may spend the confirmation: %r'
        % [{'rc': i.get('returncode'), 'out': (i.get('stdout') or '')[:200]}
           for i in released])

    # The effect, counted by the witness: one arrival, and not two.
    arrivals = _arrivals(witness)
    assert len(arrivals) == 1, (
        'the witness saw %d arrivals; one confirmation may produce one effect'
        % len(arrivals))
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES

    rows = journal_rows(tmp_path)
    writes = [row for row in rows
              if row['state'] == 'dispatched' and row['identity'][1] == 'fs.write']
    assert len(writes) == 1, writes

    # One use spent, not two -- read out of the durable accounting a later
    # process rebuilds its authority from. The uses sit in the task's own grant
    # order, so index 1 is the write: exactly one contender spent it.
    accounting = session_accounting(tmp_path)
    assert len(accounting) == 1, accounting
    uses, reserved = accounting[0]
    assert uses[1] == 1, (
        'the write grant was spent %d times; one confirmation is one use' % uses[1])
    # And the reservation is what did it. ``reserved_ids`` is a permanent ledger
    # rather than a pending set -- ``reserve`` refuses any request already in it,
    # and restore joins it by union so no snapshot can clear it -- so the
    # approved request being *in* it is the mechanism, not a leftover. Asserting
    # its absence would be asserting the exactly-once guard had been dropped.
    assert request_id in reserved, (
        'the approved request is not in the durable reservation ledger, so nothing '
        'stops a third process from spending the same confirmation')


# --------------------------------------------------------------------------- #
# Helpers that reuse the F9 three-process harness
# --------------------------------------------------------------------------- #

def _stop_for_a_person(tmp_path):
    from test_full_sdk_resume import stop_a_run
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    return report


def _approve(tmp_path, request_id, binding):
    from test_full_sdk_resume import session_cli
    completed, payload = session_cli(tmp_path, 'approve', '--request-id', request_id,
                                     '--binding-sha256', binding)
    assert payload is not None, completed.stdout + completed.stderr
    return payload
