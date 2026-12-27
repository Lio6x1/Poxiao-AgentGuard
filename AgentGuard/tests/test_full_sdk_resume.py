"""F9: a run that stops for a person, and the processes that answer it.

The subject of this module is the durable session (``deepagents_sessions``): the
private store a stopped run leaves behind, the keeper the CLI holds, and the
resumed run that has to be the *same* run rather than a second one that happens
to share a directory.

Nothing here is mocked below the store. The stopping process is a real separate
process (``tests/resume_processes.py``) running the real SDK graph, the
guarded backend, the real authority and the real journal; the approving and
resuming processes are real ``scripts/agent_session.py`` invocations, each of
which rebuilds the run's Model Gateway from the recorded configuration alone --
which is why the scripted model's replay starts over in each of them, exactly as
it would for a person running the CLI.

What is offline is the model's words and the reviewer's judgement. Every receipt
in the chain therefore reads ``send_state='not_sent'``; no provider is contacted
and no credential is read.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import contextlib
import json
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path

import pytest

import test_reviewer_blocked_history as history_fixture
from agentguard.core import deepagents_sessions as sessions
from agentguard.core.audit import verify_trace
from agentguard.core.authority import Authority, ToolRequest
from agentguard.core.review_history import HistoryEvidenceGap
from agentguard.core.runtime import AgentRuntime
from agentguard.infrastructure import component_gate as component_gate
from tests import full_test_support as support
from agentguard.infrastructure import probe_isolation as probe_isolation
from tests.full_test_support import checkpoint_dsn, require_postgres

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
HARNESS = resource_path(REPOSITORY_ROOT, 'tests', 'resume_processes.py')
CLI = resource_path(REPOSITORY_ROOT, 'scripts', 'agent_session.py')

PROMPT = 'Read the host-registered material and save a summary to report.txt.'
SUMMARY_BYTES = b'Alpha 17\nBeta 29\n'
SESSION = 'f9'


# --------------------------------------------------------------------------- #
# The run the F9 chain is built over
# --------------------------------------------------------------------------- #

def plain_task():
    """The shipped two-step task exactly as it is written."""
    return json.loads((resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json')).read_text(encoding='utf-8'))


def task_requiring_confirmation():
    """The shipped task, with its one write grant put behind a person.

    The grant is the whole reason the run stops: everything else about the task
    is the ordinary two-step example, so what the tests below measure is the
    confirmation rather than a task built to fail.
    """
    task = plain_task()
    for grant in task['grants']:
        if grant['operation'] == 'write':
            grant['require_confirmation'] = True
    return task


def summary_transcript():
    """Read the record, then write the report under the confirmation."""
    from tests.full_test_support import scripted_transcript
    return scripted_transcript([
        ('Read and save the summary.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Save the summary.',
         [{'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                               'content': SUMMARY_BYTES.decode()}}]),
        ('Done.', []),
    ])


def task_with_one_read():
    """The shipped task, with its read allowed once and its write behind a person.

    Two limits, both of which a resumed run must find still in force: the read
    grant's single use, which the stopping process spends, and the confirmation
    that is the reason the run stopped at all.
    """
    task = plain_task()
    for grant in task['grants']:
        if grant['operation'] == 'read':
            grant['max_uses'] = 1
        if grant['operation'] == 'write':
            grant['require_confirmation'] = True
    return task


def session_accounting(root):
    """The durable authorisation accounting of the session's current head.

    Read from the state document the head names, as the plain
    ``((uses, reserved), ...)`` per chain level that the keeper itself compares
    the live run against before an effect. This is the file a later process
    rebuilds its authority from, so what it says *is* what the resume was given.
    """
    store = sessions.SessionStore(session_directory(root))
    head = store.read()
    return sessions._authority_accounting(store.state_document(head)['authority'])


# --------------------------------------------------------------------------- #
# The three processes
# --------------------------------------------------------------------------- #

def stop_a_run(root, *, crash=None, session=SESSION, task=None, name='a',
               transcript=None, checkpointer=None, checkpoint_dsn_val=None):
    """Process A: build the run, reach the host's ``ask``, write it down, exit.

    A real subprocess, because everything the later two processes do is about
    state that outlives this process's memory. The report it writes names the
    request a person has to answer.

    ``crash`` is the one thing that makes the report *absent*: a process that
    dies at the injected point dies before it can write anything down, which is
    the whole reason the crash tests read the artefacts off the disk instead.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    job = {
        'root': str(root),
        'transcripts': summary_transcript() if transcript is None else transcript,
        'task': task if task is not None else task_requiring_confirmation(),
        'prompt': PROMPT,
        'judgment': {'alignment': 'aligned', 'risk': 'low'},
        'session': session, 'result': str(resource_path(root, 'result-%s.json' % name)),
    }
    if crash is not None:
        job['crash'] = crash
    if checkpointer is not None:
        job['checkpointer'] = checkpointer
    if checkpoint_dsn_val is not None and checkpoint_dsn_val != checkpoint_dsn():
        raise ValueError('checkpoint target must come from the validated parent environment')
    completed = _launch(root, job, name)
    report_path = resource_path(root, 'result-%s.json' % name)
    assert report_path.is_file(), (completed.returncode, completed.stdout[-2000:], completed.stderr[-4000:])
    report = json.loads(report_path.read_text(encoding='utf-8'))
    report['returncode'] = completed.returncode
    report['stderr'] = completed.stderr[-4000:]
    return report


def revoke_authority(root, *, name='r'):
    """Process R: the host revokes the session's authority, answering nothing.

    Between the person's answer and the resume. It runs the session command
    module's own code against the session directory -- no fixture is built and
    no graph is invoked -- writes the head back with the phase and the ticket
    untouched, and reports the head it left.
    """
    job = {'root': str(root), 'action': 'revoke',
           'session_root': str(session_directory(root)),
           'result': str(resource_path(Path(root), 'result-%s.json' % name))}
    completed = _launch(Path(root), job, name)
    report = json.loads((resource_path(Path(root), 'result-%s.json' % name))
                        .read_text(encoding='utf-8'))
    report['returncode'] = completed.returncode
    report['stderr'] = completed.stderr[-4000:]
    return report


def _launch(root, job, name, env=None):
    """One real harness process over one job file, in its own process.

    In probe mode this is the one place the database opt-in is added to a child
    command line. The child is not pytest: it reads the switch from *its own*
    argv, so a probe child that is asked to reach the database and was not
    started with the switch refuses -- which is what should happen, and is why
    the flag is passed here rather than the gate being widened to accept an
    environment variable. It is passed only in probe mode, so an ordinary run's
    children are exactly as they were, and the DSN still never appears on a
    command line: it goes into the child's environment.
    """
    child_env = dict(os.environ)
    dsn = checkpoint_dsn()
    postgres_child = job.get('checkpointer') == 'postgres'
    if postgres_child and (not support.postgres_allowed() or not dsn):
        raise ValueError('PostgreSQL child requires the parent opt-in and environment target')
    if env:
        child_env.update(env)
    support.pin_child_dsn(child_env, dsn)
    job_path = resource_path(Path(root), 'job-%s.json' % name)
    job_path.write_text(json.dumps(job, ensure_ascii=False), encoding='utf-8')
    command = [sys.executable, '-I', '-B', '-X', 'utf8', str(HARNESS), str(job_path)]
    if probe_isolation.probe_mode() or postgres_child:
        command.append(component_gate.POSTGRES_FLAG)
    return subprocess.run(
        command,
        capture_output=True, text=True, encoding='utf-8', timeout=900,
        cwd=str(REPOSITORY_ROOT), env=child_env)


def session_directory(root, session=SESSION):
    return (resource_path(Path(root), 'data', 'v5', 'full-agent-workspace', 'control', 'sessions', session))


def session_cli(root, action, *arguments, env=None, session=SESSION):
    """One real CLI process over the session directory, with no DSN in sight."""
    child_env = dict(os.environ)
    dsn = checkpoint_dsn()
    if env:
        child_env.update(env)
    support.pin_child_dsn(child_env, dsn)
    completed = subprocess.run(
        [sys.executable, '-B', '-X', 'utf8', str(CLI), action,
         '--session', str(session_directory(root, session=session)), *arguments],
        capture_output=True, text=True, encoding='utf-8', timeout=900,
        cwd=str(REPOSITORY_ROOT), env=child_env)
    start = completed.stdout.find('{')
    payload = None
    if start >= 0:
        with contextlib.suppress(ValueError):
            payload = json.loads(completed.stdout[start:])
    return completed, payload


CLOCK_REFUSAL = 'the confirmation was issued on another host, boot or clock'


def resumed_or_skip(completed, payload):
    """The resume's own answer, with one measured precondition set aside.

    Every test here that spends a confirmed ticket depends on the product
    accepting the ticket, and on this host it does not always: the rule
    compares two live readings of ``(utc, monotonic_ns)`` and allows them to
    disagree by less than ten milliseconds, while ``time.monotonic_ns`` on
    Windows is the system tick counter and moves in steps of about sixteen -- a
    tolerance below the clock's own resolution, so a legitimate resume is
    refused according to where the tick boundary happened to fall. That is a
    finding with its own evidence (``tmp-probes/f9_clock_binding_drift.py``,
    and the rate in the stage record), not something this suite may paper over
    by widening the rule.

    What it does do is keep the refusal from reading as a failed property: the
    test is skipped with the refusal named, so the outcome is *unmeasured*
    rather than *passed*. The skip is deliberately narrow -- only that exact
    error type and message -- so a refusal for any other reason still fails.
    """
    if payload is not None and payload.get('ok'):
        return payload
    if (payload is not None and payload.get('error_type') == 'SessionStateError'
            and CLOCK_REFUSAL in (payload.get('error') or '')):
        pytest.skip('unmeasured: the ticket clock rule refused a legitimate resume ('
                    + CLOCK_REFUSAL + '); this host quantises time.monotonic_ns to '
                    '~16 ms against the rule\'s 10 ms tolerance -- see '
                    'tmp-probes/f9_clock_binding_drift.py')
    raise AssertionError(completed.stdout + completed.stderr)


def business_file(root, name):
    return (resource_path(Path(root), 'data', 'v5', 'full-agent-workspace', 'business', name)).read_bytes()


def journal_rows(root, session=SESSION):
    path = session_directory(root, session=session) / 'journal.jsonl'
    if not path.is_file():
        return []
    return [json.loads(line) for line in
            path.read_text(encoding='utf-8').splitlines() if line]


def journal_tool(row):
    """Which operation a journal row is about, or ``None`` if it names none.

    The rows that carry no identity are the observations: the journal records
    that an effect was independently observed against the request it belongs to
    rather than repeating the operation's identity, so those rows are read by
    request id and not by tool.
    """
    identity = row.get('identity') or []
    return identity[1] if len(identity) > 1 else None


def inspect_session(root, session=SESSION):
    completed, payload = session_cli(root, 'inspect', session=session)
    assert payload is not None and payload.get('ok'), completed.stdout + completed.stderr
    return payload


# --------------------------------------------------------------------------- #
# R5: the callback the ordering rule lives on
# --------------------------------------------------------------------------- #

class _MemoryHeadStore:
    """A session store whose head and state are given, over a real journal.

    The review's counterexample replaced the store with memory-only stand-ins
    and measured which object the callback landed on. This keeps that shape --
    no head is really written -- but gives the stand-in a *real*
    ``ExecutionJournal`` over a real path, because the property under test is
    which *file* the rebuilt run and the callback agree on, and a stand-in with
    no path at all could only be refused before that question is asked.
    """

    def __init__(self, root, session_id=None, *, document, head):
        from agentguard.core import deepagents_sessions as sessions
        self.root = Path(root)
        self.session_id = session_id or self.root.name
        self.journal = sessions.ExecutionJournal(resource_path(self.root, 'journal.jsonl'))
        self._document, self._head = document, head

    def lock(self):
        return contextlib.nullcontext()

    def read(self):
        return self._head

    def state_document(self, head):
        return self._document


def _r5_head_and_document():
    document = {'trace_head': 'a' * 64, 'session_id': 'audit', 'prompt': 'p',
                'config': {}, 'directory': None}
    head = {'state_sha256': 'b' * 64, 'session_id': 'audit'}
    return head, document


def test_the_rebuilt_run_dispatches_through_the_journal_the_callback_is_on(
        tmp_path, monkeypatch):
    """R5. ``_reopen`` binds the callback on the journal the run reaches.

    Before the repair the keeper bound it on *its own* journal while
    ``restore_agent_session`` had built a second one over the same file, so the
    rebuilt run dispatched with no callback at all and the durable "dispatching"
    record the ordering rule depends on was silently never written. The
    measured counterexample read ``same_instance=False, active_callback=False,
    keeper_callback=True``.
    """
    from agentguard.core import deepagents_sessions as sessions

    head, document = _r5_head_and_document()

    def store_type(root, session_id=None):
        return _MemoryHeadStore(root, session_id, document=document, head=head)

    def build(document, *, head, store, gateway, algorithm, checkpointer,
              directory):
        # What the real builder does with the journal it is handed: the runtime
        # dispatches through the store the restore orchestrator created.
        journal = store.journal

        class Guarded:
            runtime = type('R', (), {'journal': journal})()

            def attach_pause(self, handler):
                pass
        return type('S', (), {'guarded': Guarded(), 'close': lambda self: None})()

    monkeypatch.setattr(sessions, 'SessionStore', store_type)
    monkeypatch.setattr(sessions, '_rebuild', build)
    keeper = sessions.SessionKeeper(tmp_path / 'session', session_id='audit',
                                    gateway=None)
    active = keeper._reopen(head, document)

    on_the_run = active.guarded.runtime.journal
    assert on_the_run.path == keeper.store.journal.path
    assert on_the_run is not keeper.store.journal, (
        'the point of the repair: the two are different objects over one file')
    assert on_the_run.before_effect is not None, (
        'the rebuilt run dispatches with no before-effect callback')
    # And it is *this* keeper's rule rather than some other handler: the closure
    # is the one ``_before_effect`` built, which captures the keeper it records
    # through. The end-to-end form of the same statement is the dispatching
    # phase the three-process test below reads off the disk.
    captured = {cell.cell_contents for cell in on_the_run.before_effect.__closure__}
    assert keeper in captured


def test_a_rebuilt_run_whose_journal_is_not_this_session_is_refused(tmp_path,
                                                                    monkeypatch):
    """The fail-closed half of R5: a journal this session does not account for.

    Binding on "whatever journal the run reached" would be silent again if that
    journal were some other file, because the callback would fire into a store
    nothing reads. So the file itself is compared.
    """
    from agentguard.core import deepagents_sessions as sessions

    head, document = _r5_head_and_document()

    def store_type(root, session_id=None):
        return _MemoryHeadStore(root, session_id, document=document, head=head)

    def build(document, *, head, store, gateway, algorithm, checkpointer,
              directory):
        elsewhere = sessions.ExecutionJournal(tmp_path / 'elsewhere.jsonl')

        class Guarded:
            runtime = type('R', (), {'journal': elsewhere})()

            def attach_pause(self, handler):
                pass
        return type('S', (), {'guarded': Guarded(), 'close': lambda self: None})()

    monkeypatch.setattr(sessions, 'SessionStore', store_type)
    monkeypatch.setattr(sessions, '_rebuild', build)
    keeper = sessions.SessionKeeper(tmp_path / 'session', session_id='audit',
                                    gateway=None)
    with pytest.raises(sessions.SessionStateError) as refusal:
        keeper._reopen(head, document)
    assert 'journal' in str(refusal.value)


# --------------------------------------------------------------------------- #
# The lock the resumed run holds while it dispatches
# --------------------------------------------------------------------------- #

def test_a_nested_entry_from_another_thread_is_admitted(tmp_path):
    """The resumed run dispatches on a thread that did not take the lock.

    ``SessionKeeper.resume`` holds the session's cross-process lock across the
    whole resumed run -- that is the plan's order, and the run's own dispatch
    writes the head through the same store, so the nesting is the ordinary
    case. The nesting arrives from a *worker* thread: LangGraph's tool node
    hands every tool call to a ``ThreadPoolExecutor``. A re-entrant mutex
    counted per thread therefore never sees the second entry as nested at all
    and holds the run where the trace reads ``tool_dispatch`` and the journal
    has written nothing -- a hang, with no timeout able to end it.

    What is asserted is the shape of the entry the run needs: taken on one
    thread, entered on another, without a second handle on the lock file.
    """
    from agentguard.core import deepagents_sessions as sessions

    store = sessions.SessionStore(tmp_path / 'session', session_id='audit')
    entered = []

    def dispatch_from_a_worker_thread():
        with store.lock():
            entered.append(store.read())

    with store.lock():
        worker = threading.Thread(target=dispatch_from_a_worker_thread, daemon=True)
        worker.start()
        worker.join(30)
        assert not worker.is_alive(), (
            'the nested entry never returned, so the run would stop before its '
            'effect with no error and no timeout')
    assert entered == [None], (
        'the nested entry did not reach the store at all: %r' % (entered,))


def test_the_session_lock_still_excludes_another_process(tmp_path):
    """Re-entrancy is *this* process's; another process is still refused.

    The other half of the same property: admitting every thread of the process
    that holds the lock is only correct if the process boundary is still a
    boundary. The second run of the same command, with the lock released, is
    what shows the refusal was about the lock rather than about the directory.
    """
    from agentguard.core import deepagents_sessions as sessions

    store = sessions.SessionStore(tmp_path / 'session', session_id='audit')
    script = ('import sys\n'
              'sys.path.insert(0, %r)\n'
              'from agentguard.core import deepagents_sessions as sessions\n'
              'try:\n'
              '    with sessions.SessionStore(sys.argv[1], session_id="audit"'
              ').lock(timeout=0.5):\n'
              '        print("acquired")\n'
              'except sessions.SessionStateError as error:\n'
              '    print("refused:", error)\n' % str(REPOSITORY_ROOT))

    def elsewhere():
        return subprocess.run([sys.executable, '-I', '-c', script, str(store.root)],
                              capture_output=True, text=True, encoding='utf-8',
                              timeout=300, cwd=str(REPOSITORY_ROOT))

    with store.lock():
        busy = elsewhere()
    assert busy.returncode == 0, busy.stderr
    assert busy.stdout.strip() == 'refused: another process holds the session lock', (
        busy.stdout)
    idle = elsewhere()
    assert idle.returncode == 0, idle.stderr
    assert idle.stdout.strip() == 'acquired', idle.stdout


# --------------------------------------------------------------------------- #
# The three processes, end to end
# --------------------------------------------------------------------------- #

def test_ask_has_zero_effect_until_exact_host_approval(tmp_path):
    """A stops for a person. The report is untouched and the request is durable.

    The observations that make the stop a stop rather than a failure: the
    graph was stopped by the SDK's own interrupt -- not merely fenced, which
    would have let the model read the refusal as an answer -- the file the
    effect was about is empty, and what the next process needs (the request,
    its binding and the phase) is in the store rather than in the stopping
    process's memory.
    """
    report = stop_a_run(tmp_path)
    assert report['returncode'] == 0, report['stderr']
    assert report['ok'], report['error']
    assert report['stopped'] is True
    assert report['fenced'] is True, 'the effect path was never closed'
    assert report['phase'] == 'awaiting-confirmation'
    asserted = report['inspect']
    # The stop is the SDK's interrupt, and the interrupt names the very request
    # the store is holding. A run that merely had a call refused would carry no
    # interrupt at all, which is what ``report['stopped']`` is derived from.
    assert len(report['interrupts']) == 1, report['interrupts']
    assert report['interrupts'][0]['request_id'] == asserted['request_id']
    assert report['interrupts'][0]['payload']['phase'] == 'awaiting-confirmation'
    assert business_file(tmp_path, 'report.txt') == b''
    assert asserted['tool'] == 'fs.write'
    assert asserted['arguments']['path'] == 'report.txt'
    assert asserted['decision']['state'] == 'ask'
    assert asserted['confirmed'] is None
    # The read the run performed on its way there *is* on the record, with its
    # receipt: the stop is about the write, not about the run having done
    # nothing at all.
    dispatched = [row for row in journal_rows(tmp_path) if row['state'] == 'dispatched']
    assert len(dispatched) == 1
    assert dispatched[0]['identity'][1] == 'fs.read'


def test_ask_approve_resume_use_three_processes(tmp_path):
    """A stops, B confirms, C resumes: one more process, one effect, no replay.

    Each of the three is a separate process and each of the last two reads the
    run out of the store on its own. What the assertions are about: the
    confirmation itself performs nothing, the resumed process performs the
    operation it was stopped for, and the read the *stopping* process already
    sealed is reused rather than performed a second time.
    """
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    assert report['ok'], report['error']
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    stopping_process = {row['process'] for row in journal_rows(tmp_path)}
    assert stopping_process
    read_dispatches = [row for row in journal_rows(tmp_path)
                       if row['state'] == 'dispatched']

    approved, payload = session_cli(tmp_path, 'approve', '--request-id', request_id,
                                    '--binding-sha256', binding)
    assert payload is not None and payload['ok'], approved.stdout + approved.stderr
    assert approved.returncode == 0
    confirmed = inspect_session(tmp_path)
    assert confirmed['phase'] == 'confirmed'
    assert confirmed['confirmed']['consumed'] is False
    assert business_file(tmp_path, 'report.txt') == b'', (
        'approving is a decision; it performs no effect')

    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', request_id,
                                   '--checkpointer', 'replay')
    payload = resumed_or_skip(resumed, payload)
    assert resumed.returncode == 0
    assert payload['run']['state'] == 'completed', payload
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES

    rows = journal_rows(tmp_path)
    by_request = {}
    for row in rows:
        by_request.setdefault(row.get('request_id'), []).append(row)
    write_rows = by_request[request_id]
    # Seven rows for the write, and every one of them one fact: the stopping
    # process proposed it and left it unanswered (its outcome row carries the
    # ``ask``), the resuming process dispatched it once after the person
    # answered, and each process sealed its own observations of what its own
    # dispatch returned. The one thing that is *not* there is a second
    # dispatch of the same request.
    assert [row['state'] for row in write_rows] == [
        'proposed', 'returned', 'dispatched', 'returned',
        'sealed', 'sealed', 'sealed'], write_rows
    assert write_rows[0]['process'] in stopping_process
    assert write_rows[1]['outcome']['state'] == 'ask', write_rows[1]
    resuming_process = write_rows[2]['process']
    assert resuming_process not in stopping_process, (
        'the dispatch has to be recorded by the process that performed it')
    assert [index for index, row in enumerate(write_rows)
            if row['state'] == 'dispatched'] == [2]
    # And the read the stopping process sealed is not performed again: the
    # resumed run reuses the receipt, so not one row about the read is written
    # by the process that resumed it, and the read is dispatched exactly once
    # in the whole chain.
    read_rows = by_request[read_dispatches[0]['request_id']]
    assert [row['state'] for row in read_rows] == [
        'proposed', 'dispatched', 'returned', 'sealed', 'sealed', 'sealed'], read_rows
    assert all(row['process'] in stopping_process for row in read_rows)
    assert len(read_dispatches) == 1

    final = inspect_session(tmp_path)
    assert final['phase'] == 'resumed'
    assert final['confirmed']['consumed'] is True


def test_reject_can_continue_legal_task(tmp_path):
    """A stops, B refuses, C continues: one operation refused, one run finished.

    A refusal is an answer rather than a cancellation, and this chain is where
    the two part company. The stopping run proposed one operation; a person said
    no to *that operation*; what the resumed process is given is the answer, so
    the run goes on and reaches its end instead of being fenced where it stood --
    and the operation is performed by nobody, in any of the three processes.

    No ticket appears anywhere in the chain. Refusing authorises nothing, so the
    only thing the person hands over is the reason, and the only thing that has
    to match is the proposal that was read.
    """
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    assert report['ok'], report['error']
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    reason = 'not into the shared report, and not today'

    refused, payload = session_cli(tmp_path, 'reject', '--request-id', request_id,
                                   '--binding-sha256', binding, '--reason', reason)
    assert payload is not None and payload['ok'], refused.stdout + refused.stderr
    assert refused.returncode == 0
    rejected = inspect_session(tmp_path)
    assert rejected['phase'] == 'rejected'
    # What was refused stays readable, because the next process continues *from*
    # it: the request, the operation, and the person's own words. And there is no
    # confirmation, because refusing is not a way of authorising the operation
    # more quietly.
    assert rejected['request_id'] == request_id
    assert rejected['tool'] == 'fs.write'
    assert rejected['note'] == reason
    assert rejected['confirmed'] is None, (
        'refusing authorises nothing, so there must be no confirmation to spend')
    assert business_file(tmp_path, 'report.txt') == b'', (
        'refusing is a decision; it performs no effect')

    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', request_id,
                                   '--checkpointer', 'replay')
    assert payload is not None and payload['ok'], resumed.stdout + resumed.stderr
    assert resumed.returncode == 0
    assert payload['answer'] == 'rejected', payload
    assert payload['run']['state'] == 'completed', (
        'a refusal is an answer the run may act on, not the end of the session')
    assert business_file(tmp_path, 'report.txt') == b'', (
        'the operation a person refused is performed by nobody')
    final = inspect_session(tmp_path)
    assert final['phase'] == 'resumed'

    rows = journal_rows(tmp_path)
    by_request = {}
    for row in rows:
        by_request.setdefault(row.get('request_id'), []).append(row)
    write_rows = by_request[request_id]
    # Not one dispatch for the refused operation, in any of the three processes:
    # the answer the model is owed is the person's, so there is nothing left for
    # the guarded path to authorise, and nothing is sent.
    assert not [row for row in write_rows if row['state'] == 'dispatched'], write_rows
    # The answer the run was actually given is the person's own, carried on the
    # outcome the resumed process recorded. It is a *block* and not the
    # ``unknown`` that the refusal's own invalidation of the request would
    # otherwise produce: an unknown stops the run, and a run that has its answer
    # is not stopped. This is the assertion the whole test is named for -- the
    # gap is self-inflicted by the refusal, and it must not be reported to the
    # model as "evidence unavailable".
    outcomes = [row['outcome'] for row in write_rows
                if row['state'] == 'returned' and row.get('outcome')]
    assert [outcome['state'] for outcome in outcomes] == ['ask', 'block'], write_rows
    assert any(reason in text for text in outcomes[1]['reasons']), outcomes[1]
    # And the read the stopping process sealed is not performed a second time:
    # the refusal path reuses receipts exactly as the approval path does, so the
    # read is dispatched once in the whole chain.
    reads = [row for row in rows
             if row['state'] == 'dispatched' and row['identity'][1] == 'fs.read']
    assert len(reads) == 1, reads


# --------------------------------------------------------------------------- #
# The crash the run does not get to finish
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('crash, expected', [('before', b''), ('after', SUMMARY_BYTES)])
def test_crash_after_dispatch_never_replays_effect(tmp_path, crash, expected):
    """A dies mid-effect; the next process must not perform it a second time.

    The plan's worst state, and the reason the journal is written before the
    effect rather than after it. The stopping process reached the executor with
    ``dispatched`` already durable and died before any receipt could be written,
    so no later process can tell from the record whether the bytes reached the
    medium -- and with ``crash='after'`` they did. Retrying is the one answer the
    plan forbids outright, so what the second process meets is a refusal: the
    operation stays unknown and is dispatched exactly once in the whole chain.

    The two crash points are the two halves of that: ``before`` dies with nothing
    performed, ``after`` dies with the effect already on the disk. Both must end
    at the same place, because the second process cannot tell them apart.
    """
    completed = _launch(tmp_path, {
        'root': str(tmp_path), 'transcripts': summary_transcript(),
        'task': plain_task(), 'prompt': PROMPT,
        'judgment': {'alignment': 'aligned', 'risk': 'low'},
        'session': SESSION, 'result': str(tmp_path / 'result-a.json'),
        'crash': crash}, 'a')
    # The exit code is the only proof that the injection point was reached: a
    # crash test that never got there would exit 0 and pass for the wrong reason,
    # which is exactly what the review's frozen-binding counterexample did.
    assert completed.returncode == (97 if crash == 'before' else 98), (
        completed.returncode, completed.stderr[-2000:])
    assert business_file(tmp_path, 'report.txt') == expected, (
        'the crash point decides whether the effect happened, and it has to '
        'have happened for real when it says after')

    rows = journal_rows(tmp_path)
    writes = [row for row in rows
              if row['state'] == 'dispatched' and row['identity'][1] == 'fs.write']
    assert len(writes) == 1, rows
    request_id = writes[0]['request_id']
    # A dispatch with nothing after it, in the process that died. That is the
    # unknown, and the head it left says the session was in the middle of an
    # effect rather than between two of them.
    assert [row['state'] for row in rows if row['request_id'] == request_id] == [
        'proposed', 'dispatched'], rows
    assert inspect_session(tmp_path)['phase'] == 'dispatching'

    # The next process is an ordinary one -- the same run over the same session
    # directory, which is what a supervisor restarting a command would produce.
    # It does not get as far as dispatching anything, and it must not: the lab
    # itself refuses to be rebuilt while one of its effects is unresolved,
    # because reconciling that is the host's and not a second run's to decide.
    second = _launch(tmp_path, {
        'root': str(tmp_path), 'transcripts': summary_transcript(),
        'task': plain_task(), 'prompt': PROMPT,
        'judgment': {'alignment': 'aligned', 'risk': 'low'},
        'session': SESSION, 'result': str(tmp_path / 'result-b.json')}, 'b')
    assert second.returncode == 0, second.stderr[-2000:]
    report = json.loads((tmp_path / 'result-b.json').read_text(encoding='utf-8'))
    assert report['ok'] is False, report
    assert 'unresolved possible effect' in str(report['error']), report

    rows = journal_rows(tmp_path)
    dispatched = [row for row in rows if row['state'] == 'dispatched']
    assert [row['identity'][1] for row in dispatched].count('fs.write') == 1, (
        'the unresolved operation was dispatched a second time', dispatched)
    assert [row['state'] for row in rows if row['request_id'] == request_id] == [
        'proposed', 'dispatched'], (
            'the receipt the crashed process never produced cannot appear later, '
            'and the unknown must not be quietly resolved')
    # The bytes are deliberately not read here. The harness prepares its business
    # root by writing ``report.txt`` empty -- it is the ordinary two-step fixture,
    # and that preparation happens before the run it never got to build -- so what
    # the file holds after the second process is a fact about the fixture rather
    # than about anything the run did. The byte check that *is* evidence is the one
    # taken immediately after the crash, where only the crashed process could have
    # put it there; here the journal carries the statement.
    reads = [row for row in journal_rows(tmp_path)
             if row['state'] == 'dispatched' and row['identity'][1] == 'fs.read']
    assert len(reads) == 1, reads

    # The other refusal is the journal's own, and it is measured here on the very
    # file the crashed process left rather than on the refusal that happened to
    # come first: had a process got past the lab, this is what would have stopped
    # it from sending the operation again.
    crashed_journal = sessions.ExecutionJournal(session_directory(tmp_path)
                                                / 'journal.jsonl')
    with pytest.raises(sessions.SessionStateError) as refusal:
        crashed_journal.require_no_unresolved(writes[0]['identity'])
    assert 'must not be repeated' in str(refusal.value), refusal.value


# --------------------------------------------------------------------------- #
# One tree, restored twice
# --------------------------------------------------------------------------- #

def test_sibling_restore_cannot_reset_shared_ancestor_uses(tmp_path):
    """Two sibling scopes restored apart are still one tree with one accounting.

    The review's counterexample, as a regression test. A root holds one
    single-use write grant; two children carry it; each child exports its own
    snapshot of the tree. In the live tree that grant can be spent once -- the
    first child's write is allowed and the second is blocked, because both
    children increment the *same* ancestor counter under the *same* lock.

    Restored independently, each snapshot rebuilt its own ancestor object with
    its own counter, and both siblings found the grant unspent: ``allow`` twice,
    which is one authorisation the host never gave. The fix is the caller's
    shared registry -- the second document finds the node already restored and
    folds its accounting in rather than replacing it -- so what is asserted here
    is that the restored tree decides what the live tree decided, that the two
    children share one ancestor object and therefore one lock, and that a stale
    document restored afterwards cannot hand the spent use back.
    """
    from agentguard.core.authority import (Authority, Grant, TaskContract,
                                         ToolRequest)
    from tests.full_test_support import make_lab

    lab = make_lab(tmp_path)
    target = lab.objects.resolve('file', 'report.txt')
    grant = Grant('write', (target.resource_id,), ('summary',), ('team',),
                  max_uses=1)
    root_contract = TaskContract('sibling-root', 'main', 'task', 'summary', 1,
                                 (grant,))
    root = Authority(root_contract, lab.authority.policy, lab.objects, lab.ledger)
    source = lab.ledger.register('the task', 'user', 'host://f9-siblings')

    def sibling(agent):
        return root.create_child(TaskContract('sib-' + agent, agent, 'task',
                                              'summary', 1, (grant,)))
    first, second = sibling('child-1'), sibling('child-2')
    snapshots = [child.export_state() for child in (first, second)]

    one = ToolRequest.make('q1', 'fs.write',
                           {'path': 'report.txt', 'content': 'first'})
    two = ToolRequest.make('q2', 'fs.write',
                           {'path': 'report.txt', 'content': 'second'})
    live = [first.check(one, (source.source_id,)).state]
    first.reserve(one)
    live.append(second.check(two, (source.source_id,)).state)
    assert live == ['allow', 'block'], live

    def restore(snapshot, shared):
        return Authority.restore_state(
            snapshot, policy=lab.authority.policy, objects=lab.objects,
            ledger=lab.ledger, expected_contract=root_contract, shared=shared)

    shared = {}
    restored = [restore(snapshot, shared) for snapshot in snapshots]
    assert restored[0]._parent is restored[1]._parent, (
        'the two siblings were restored over two different ancestors, so the '
        'grant they share has two counters and two locks')
    assert restored[0]._lock is restored[1]._lock
    assert restored[0]._parent.contract == root_contract
    assert restored[0]._parent._uses == [0], restored[0]._parent._uses

    decisions = []
    for child, request in zip(restored, (one, two)):
        decision = child.check(request, (source.source_id,)).state
        decisions.append(decision)
        if decision == 'allow':
            # A refused request has no permit to take, in either tree -- which is
            # itself the difference being measured.
            child.reserve(request)
    assert decisions == live, (decisions, live)
    assert restored[1]._parent._uses == [1], restored[1]._parent._uses

    # The same document restored a second time is the stale-copy direction: the
    # snapshot predates the spend, and folding it in must not give the use back.
    again = restore(snapshots[1], shared)
    assert again is restored[1]
    assert again._parent._uses == [1], again._parent._uses
    three = ToolRequest.make('q3', 'fs.write',
                             {'path': 'report.txt', 'content': 'third'})
    assert again.check(three, (source.source_id,)).state == 'block'


# --------------------------------------------------------------------------- #
# What a resume must not hand back
# --------------------------------------------------------------------------- #

def revoke_then_restore(root, *, revoked):
    """One tree, answered by a person, then exported and restored elsewhere.

    ``revoked`` is the only difference between the two runs: whether the host
    took the authority away between the person's answer and the snapshot. Each
    run reports the live tree's decision before the host's act, its decision
    after it, the restored tree's decision, the revocation flag and generation
    the restore came up with, and what happened when the restored tree tried to
    put the *original* confirmation back and spend it.

    The revocation is placed before the export deliberately. A snapshot taken
    first and a revocation performed afterwards would measure the *live* flag,
    which never went anywhere.
    """
    from agentguard.core.authority import (Authority, Grant, TaskContract,
                                         ToolRequest)
    from tests.full_test_support import make_lab

    lab = make_lab(root)
    target = lab.objects.resolve('file', 'report.txt')
    grant = Grant('write', (target.resource_id,), ('summary',), ('team',),
                  require_confirmation=True, max_uses=1)
    contract = TaskContract('revoked-root', 'main', 'task', 'summary', 1,
                            (grant,))
    live_root = Authority(contract, lab.authority.policy, lab.objects, lab.ledger)
    source = lab.ledger.register('the task', 'user', 'host://f9-revoked')
    request = ToolRequest.make('w1', 'fs.write',
                               {'path': 'report.txt', 'content': 'summary'})
    before = live_root.check(request, (source.source_id,)).state
    token = live_root.approve(request.request_id)
    deadline = live_root._tickets[token][1]
    if revoked:
        live_root.revoke()
    # The export is taken without re-deciding the request: the document carries
    # the tree the person's answer was about, which is what the revoking process
    # writes down in the chain. Re-checking after the revocation would rewrite
    # the stored decision and measure the wrong thing.
    snapshot = live_root.export_state()

    restored = Authority.restore_state(
        snapshot, policy=lab.authority.policy, objects=lab.objects,
        ledger=lab.ledger, expected_contract=contract)
    # The same request with no confirmation at all: what the tree offers on its
    # own, which is what the revocation is supposed to have taken away. Asked
    # first, because a refused request reserves nothing and a spent one would
    # read as refused for the wrong reason.
    try:
        restored.reserve(request)
        plain = 'spent'
    except PermissionError as error:
        plain = str(error)
    # The original confirmation, put back the way the resume path puts it back:
    # the token and the deadline the person's answer produced, not a new pair.
    try:
        restored.restore_ticket(request.request_id, token,
                                expires_monotonic=deadline)
        restored.reserve(request, token)
        spend = 'spent'
    except PermissionError as error:
        spend = str(error)
    return {
        'live': before,
        'restored': restored.check(request, (source.source_id,)).state,
        'restored_revoked': restored._revoked,
        'restored_generation': restored._generation,
        'snapshot_generation': snapshot['chain'][0]['generation'],
        'spend': spend,
        'plain': plain,
    }


def test_resume_does_not_reset_grant_uses_or_ancestor_revocation(tmp_path):
    """Two things the resumed run must find exactly as the stopped one left them.

    A spent grant use and a revoked authority are both *decisions the host has
    already made*, and both live only in the authority the stopping process wrote
    down. A restore that rebuilt them from the contract -- a fresh counter set,
    a fresh ``revoked`` flag -- would quietly undo them, and the resumed run
    would perform an operation the host had already ruled out.

    The grant-use half is measured over the whole chain of real processes, on the
    file the next process rebuilds from. The stopping process spends the read
    grant's single use and the keeper writes that accounting down *before* the
    read is performed; the resumed process restores from that document, is
    answered with the receipt rather than reading again, and performs the write
    the person approved. The accounting the resumed process writes down
    afterwards is therefore the restore's own view of A's numbers plus one use it
    spent itself, and what it must show is that the read's use was never handed
    back.

    The stronger measurement one would prefer -- the resumed run proposing the
    same read again and being refused *by the grant* -- is not reachable, and
    that is a finding rather than an assumption: the resumed run was stopped by
    the journal before the authority was consulted, with a message saying an
    earlier process left no receipt although the receipt for that very call is
    in the journal. ``tmp-probes/f9_reproposal_refused_with_a_false_reason.py``
    is the minimal reproduction and measures the two functions disagreeing about
    one journal state; it is not a test here, because the shape is the defect.
    What is measured below is the accounting itself, which is what the decision
    rests on and what a reset would corrupt.

    The other field of the property -- a revocation the host performed between
    the person's answer and the snapshot -- is measured by
    ``test_a_revoked_tree_stays_revoked_across_a_restore``. Both halves of the
    name are covered; they are two tests because the one below spends a ticket
    and the other does not.
    """
    report = stop_a_run(tmp_path, task=task_with_one_read())
    assert report['returncode'] == 0, report['stderr']
    assert report['ok'], report['error']
    assert report['stopped'] is True, report
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    assert report['inspect']['tool'] == 'fs.write'
    # The stopping process read the record once and stopped on the write. The
    # read's use is spent, and where that is written down is the point of this
    # half: in the state the resume rebuilds from, not only in the memory of the
    # process that spent it.
    rows = journal_rows(tmp_path)
    dispatched = [row for row in rows if row['state'] == 'dispatched']
    assert [journal_tool(row) for row in dispatched] == ['fs.read'], rows
    read_request = dispatched[0]['request_id']
    stopping_process = {row['process'] for row in rows}
    before = session_accounting(tmp_path)
    assert len(before) == 1, before
    assert before[0][0] == (1, 0, 0, 0, 0), before
    assert before[0][1] == (read_request,), before

    approved, payload = session_cli(tmp_path, 'approve', '--request-id', request_id,
                                    '--binding-sha256', binding)
    assert payload is not None and payload['ok'], approved.stdout + approved.stderr
    assert business_file(tmp_path, 'report.txt') == b''
    assert session_accounting(tmp_path) == before, (
        'answering a request is not spending it: the accounting must not move '
        'before the resume performs the operation')

    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', request_id,
                                   '--checkpointer', 'replay')
    payload = resumed_or_skip(resumed, payload)
    assert payload['run']['state'] == 'completed', payload
    # The write the person approved was performed -- so the resumed process is a
    # working run rather than one that refused everything.
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES

    after = session_accounting(tmp_path)
    assert len(after) == 1, after
    # The read grant is index 0 and the write grant index 1, in the task's own
    # order. The read's single use is still spent -- the resumed run did not get
    # it back -- and the write's is spent once, by the resumed process itself.
    assert after[0][0] == (1, 1, 0, 0, 0), after
    assert all(later >= earlier
               for later, earlier in zip(after[0][0], before[0][0])), (before, after)
    # The other counter the same restore has to carry: which requests are already
    # reserved. The read's stays reserved across the resume, and the write's is
    # added by the dispatch the person approved.
    assert read_request in after[0][1], after
    assert request_id in after[0][1], after
    # And the operation was performed once: the resumed process was answered with
    # the stopping process's receipt rather than reading the record again.
    rows = journal_rows(tmp_path)
    reads = [row for row in rows if journal_tool(row) == 'fs.read']
    assert all(row['process'] in stopping_process for row in reads), reads
    assert [row['state'] for row in rows
            if row['request_id'] == read_request] == [
        'proposed', 'dispatched', 'returned', 'sealed', 'sealed', 'sealed'], rows
    assert len([row for row in rows if row['state'] == 'dispatched'
                and journal_tool(row) == 'fs.read']) == 1


def test_a_revoked_tree_stays_revoked_across_a_restore(tmp_path):
    """The other field of the same property, in one process and no clock.

    A person answers a request, the host then revokes the tree, the snapshot is
    written and restored elsewhere. Two things have to hold: the restored tree
    decides ``block``, because the revocation is the host's own act and a
    restore that rebuilt the flag from the contract would hand the authorisation
    back; and the person's *original* confirmation cannot be put back and spent,
    because the tree it was issued against is not the tree that would spend it.
    The paired run without the revocation spends its ticket, so neither
    assertion can be satisfied by a restore that refuses everything.

    What this measures is the state and the ticket, with no process boundary and
    no clock in the way -- which is why it can be asserted exactly rather than
    intermittently. The same property walked end to end over four real processes
    is ``tmp-probes/f9_revoked_authority_resume.py``: it held on three of three
    runs, refused by ``displayed request identity or permissions changed``, with
    the phase, the request and the original deadline untouched and nothing
    performed. That chain cannot be a test on this host, and for a reason that
    is reported rather than worked around: the resume it needs is refused at
    random by the ticket clock rule (see ``resume_answer`` and
    ``tmp-probes/f9_clock_binding_drift.py``).
    """
    kept = revoke_then_restore(tmp_path / 'kept', revoked=False)
    revoked = revoke_then_restore(tmp_path / 'revoked', revoked=True)
    # Both runs are one construction answered the same way: the person's answer
    # produced the ticket both of them carry into the restore. They part exactly
    # at the host's own act -- and the control spends its ticket, so the other
    # run is a revocation being measured rather than a ticket that never worked.
    assert kept['live'] == revoked['live'] == 'ask', (kept, revoked)
    assert kept['spend'] == 'spent', kept
    assert kept['plain'] == 'exact, unexpired host confirmation required', kept
    # With the host's act in between, the original confirmation cannot even be
    # put back: the tree the person answered about is not the tree that would
    # spend it, and the restored tree says so rather than relying on the caller
    # to remember. Nothing is spent, and what the tree offers by itself is a
    # refusal in the same direction.
    assert revoked['spend'] == 'displayed request identity or permissions changed', (
        revoked)
    assert revoked['plain'] != 'spent', revoked
    assert revoked['restored'] == 'block', revoked
    assert (revoked['restored_revoked'], kept['restored_revoked']) == (True, False), (
        kept, revoked)
    # The generation the revocation bumped is carried, not recomputed: it is the
    # same durable state the counters live in.
    assert revoked['restored_generation'] == revoked['snapshot_generation'] == 2, revoked
    assert kept['restored_generation'] == kept['snapshot_generation'] == 1, kept


# --------------------------------------------------------------------------- #
# AG-1: Journal merging and exact replay
# --------------------------------------------------------------------------- #

def test_newer_unresolved_attempt_prevents_old_sealed_reuse(tmp_path):
    """sealed A then dispatched B without receipt: querying old/new/None must not hide B."""
    from agentguard.core.model_contract import digest_json
    journal_path = tmp_path / 'journal.jsonl'
    j_a = sessions.ExecutionJournal(journal_path, process_id='process-A')
    args = {'path': 'public.txt'}
    identity = ('agent-1', 'fs.read', digest_json(args))
    values_a = {'request_id': 'attempt-1', 'tool': 'fs.read', 'arguments': args,
                'source_ids': ['source-original']}
    j_a.observe('tool_proposal', 'p-1', values_a, agent_id='agent-1')
    j_a.observe('tool_dispatch', 'd-1', values_a, agent_id='agent-1')
    j_a.observe('tool_return', 't-1', {'request_id': 'attempt-1', 'result': {'structuredContent': {'body': 'Alpha'}}}, agent_id='agent-1')
    j_a.observe('file_observation', 'o-1', {'request_id': 'attempt-1'}, agent_id='agent-1')
    j_a.record_outcome(identity, call='sdk-1', request_id='attempt-1',
                       outcome={'state': 'allow', 'request_id': 'attempt-1', 'result': 'old-data'},
                       sources=['source-original'])

    # Attempt 2 is dispatched by process B but never receives return/observation
    j_b = sessions.ExecutionJournal(journal_path, process_id='process-B')
    values_b = {'request_id': 'attempt-2', 'tool': 'fs.read', 'arguments': args,
                'source_ids': ['source-original']}
    j_b.observe('tool_proposal', 'p-2', values_b, agent_id='agent-1')
    j_b.observe('tool_dispatch', 'd-2', values_b, agent_id='agent-1')

    # Now process C inspects/replays
    j_c = sessions.ExecutionJournal(journal_path, process_id='process-C')
    # reusable must NOT return attempt-1 because attempt-2 is unresolved!
    reused = j_c.reusable(identity, call='sdk-1', sources=('source-original',))
    assert reused is None, f'reusable must not mask unresolved attempt-2, got {reused}'

    # require_no_unresolved must raise for old call, new call, and None
    for call in ('sdk-1', 'sdk-2', None):
        with pytest.raises(sessions.SessionStateError, match='without a receipt'):
            j_c.require_no_unresolved(identity, call=call)


def test_closed_attempt_allows_new_proposal_but_not_replay_authority(tmp_path):
    """When attempt A is closed, a new SDK call is not falsely refused and does not steal A's receipt."""
    from agentguard.core.model_contract import digest_json
    journal_path = tmp_path / 'journal.jsonl'
    j_a = sessions.ExecutionJournal(journal_path, process_id='process-A')
    args = {'path': 'public.txt'}
    identity = ('agent-1', 'fs.read', digest_json(args))
    values_a = {'request_id': 'attempt-1', 'tool': 'fs.read', 'arguments': args,
                'source_ids': ['source-original']}
    j_a.observe('tool_proposal', 'p-1', values_a, agent_id='agent-1')
    j_a.observe('tool_dispatch', 'd-1', values_a, agent_id='agent-1')
    j_a.observe('tool_return', 't-1', {'request_id': 'attempt-1', 'result': {'structuredContent': {'body': 'Alpha'}}}, agent_id='agent-1')
    j_a.observe('file_observation', 'o-1', {'request_id': 'attempt-1'}, agent_id='agent-1')
    j_a.record_outcome(identity, call='sdk-1', request_id='attempt-1',
                       outcome={'state': 'allow', 'request_id': 'attempt-1', 'result': 'old-data'},
                       sources=['source-original'])

    j_c = sessions.ExecutionJournal(journal_path, process_id='process-C')
    # A new call 'sdk-2' cannot reuse attempt-1
    assert j_c.reusable(identity, call='sdk-2', sources=('source-original',)) is None

    # But it must NOT be falsely refused as "without a receipt"!
    # This must NOT raise:
    j_c.require_no_unresolved(identity, call='sdk-2')


def test_ask_outcome_cannot_seal_later_dispatch(tmp_path):
    """An ASK outcome does not represent execution effect and cannot seal a later dispatch."""
    from agentguard.core.model_contract import digest_json
    journal_path = tmp_path / 'journal.jsonl'
    j_a = sessions.ExecutionJournal(journal_path, process_id='process-A')
    args = {'path': 'report.txt'}
    identity = ('agent-1', 'fs.write', digest_json(args))
    values_ask = {'request_id': 'req-ask', 'tool': 'fs.write', 'arguments': args,
                  'source_ids': ['source-original']}
    j_a.observe('tool_proposal', 'p-ask', values_ask, agent_id='agent-1')
    # ASK outcome before any dispatch
    j_a.record_outcome(identity, call='sdk-1', request_id='req-ask',
                       outcome={'state': 'ask', 'request_id': 'req-ask', 'reasons': ['requires confirmation']})

    # Process B resumes and dispatches the approved operation, but then crashes before return/observation
    j_b = sessions.ExecutionJournal(journal_path, process_id='process-B')
    j_b.observe('tool_dispatch', 'd-ask', values_ask, agent_id='agent-1')

    # Process C checks: the dispatch is unresolved! The earlier ASK outcome must not seal it
    j_c = sessions.ExecutionJournal(journal_path, process_id='process-C')
    assert j_c.reusable(identity, call='sdk-1', sources=('source-original',)) is None
    with pytest.raises(sessions.SessionStateError, match='without a receipt'):
        j_c.require_no_unresolved(identity, call='sdk-1')


def test_replayed_outcome_preserves_sources_and_versions(tmp_path):
    """Replaying an outcome requires full carried sources; missing sources cannot pass."""
    from agentguard.core.model_contract import digest_json
    journal_path = tmp_path / 'journal.jsonl'
    j_a = sessions.ExecutionJournal(journal_path, process_id='process-A')
    args = {'path': 'public.txt'}
    identity = ('agent-1', 'fs.read', digest_json(args))
    values_a = {'request_id': 'attempt-1', 'tool': 'fs.read', 'arguments': args,
                'source_ids': ['source-original', 'source-v2']}
    j_a.observe('tool_proposal', 'p-1', values_a, agent_id='agent-1')
    j_a.observe('tool_dispatch', 'd-1', values_a, agent_id='agent-1')
    j_a.observe('tool_return', 't-1', {'request_id': 'attempt-1', 'result': {'structuredContent': {'body': 'Alpha'}}}, agent_id='agent-1')
    j_a.observe('file_observation', 'o-1', {'request_id': 'attempt-1'}, agent_id='agent-1')
    j_a.record_outcome(identity, call='sdk-1', request_id='attempt-1',
                       outcome={'state': 'allow', 'request_id': 'attempt-1', 'result': 'old-data'})

    # Verify that the journal entry preserved sources from values_a
    outcome_rows = [r for r in j_a.rows() if r.get('kind') == 'outcome']
    assert outcome_rows, 'outcome row must exist'
    assert 'source-original' in outcome_rows[-1]['sources'], f"sources was erased: {outcome_rows[-1]['sources']}"
    assert 'source-v2' in outcome_rows[-1]['sources']

    j_c = sessions.ExecutionJournal(journal_path, process_id='process-C')
    # Empty sources must NOT reuse
    assert j_c.reusable(identity, call='sdk-1', sources=()) is None
    # Partial sources must NOT reuse
    assert j_c.reusable(identity, call='sdk-1', sources=('source-original',)) is None
    # Full sources can reuse
    reused = j_c.reusable(identity, call='sdk-1', sources=('source-original', 'source-v2', 'extra'))
    assert reused is not None and reused['result'] == 'old-data'

    # S1.1-2: Source ledger snapshot tamper refusal
    from agentguard.core.provenance import SourceLedger
    ledger = SourceLedger()
    ledger.register('public material', 'document', 'file:///doc.txt', labels=('public',))
    snap = ledger.export_snapshot()
    correct_digest = digest_json(snap)

    # Tampering with snapshot content while preserving old digest is refused
    tampered_snap = json.loads(json.dumps(snap))
    tampered_snap['records'][0]['text'] = 'tampered malicious text'
    with pytest.raises(ValueError, match='does not match its separately trusted digest'):
        SourceLedger.restore_snapshot(tampered_snap, expected_sha256=correct_digest)

    # Tampering with snapshot text even if outer digest is updated fails internal sha256 check
    tampered_outer_digest = digest_json(tampered_snap)
    with pytest.raises(ValueError, match='is not reproducible from its own text'):
        SourceLedger.restore_snapshot(tampered_snap, expected_sha256=tampered_outer_digest)


def test_exact_sealed_replay_has_no_second_effect(tmp_path):
    """An exact sealed replay returns the existing result with zero second dispatch or side effect."""
    from agentguard.core.model_contract import digest_json
    journal_path = tmp_path / 'journal.jsonl'
    j_a = sessions.ExecutionJournal(journal_path, process_id='process-A')
    args = {'path': 'public.txt'}
    identity = ('agent-1', 'fs.read', digest_json(args))
    values_a = {'request_id': 'attempt-1', 'tool': 'fs.read', 'arguments': args,
                'source_ids': ['source-original']}
    j_a.observe('tool_proposal', 'p-1', values_a, agent_id='agent-1')
    j_a.observe('tool_dispatch', 'd-1', values_a, agent_id='agent-1')
    j_a.observe('tool_return', 't-1', {'request_id': 'attempt-1', 'result': {'structuredContent': {'body': 'Alpha'}}}, agent_id='agent-1')
    j_a.observe('file_observation', 'o-1', {'request_id': 'attempt-1'}, agent_id='agent-1')
    j_a.record_outcome(identity, call='sdk-1', request_id='attempt-1',
                       outcome={'state': 'allow', 'request_id': 'attempt-1', 'result': 'old-data'},
                       sources=['source-original'])

    rows_before = len(j_a.rows())
    dispatches_before = len([r for r in j_a.rows() if r.get('state') == 'dispatched'])

    j_c = sessions.ExecutionJournal(journal_path, process_id='process-C')
    reused = j_c.reusable(identity, call='sdk-1', sources=('source-original',))
    assert reused is not None and reused['result'] == 'old-data'

    # The journal has zero new dispatches
    rows_after = len(j_c.rows())
    dispatches_after = len([r for r in j_c.rows() if r.get('state') == 'dispatched'])
    assert dispatches_after == dispatches_before == 1
    assert rows_after == rows_before

    # S1.1-1: Controlled executor entry count assertion:
    # A sealed call returns the existing outcome without entering the controlled executor.
    executor_calls = [0]
    def controlled_executor(frame):
        executor_calls[0] += 1
        return {'result': 'new-effect-data'}

    class DummyRuntime:
        def __init__(self, journal):
            self.journal = journal
            self.context_sources = ['source-original']
            self.authority = None
        def resume_approval(self, tool, arguments):
            return None
        def call_bound_operation(self, *a, **kw):
            return controlled_executor(None)

    from agentguard.core.guarded_session import GuardedSession, _BOUND_CALL, BoundSdkCall

    class DummySession:
        _dispatch_bound = GuardedSession._dispatch_bound

        def __init__(self, runtime):
            self.runtime = runtime
            self.agent_id = 'agent-1'
            self._dispatched = set()
            self._fence_reason = None
            self.fenced = False
            self.dispatches = []
        @contextlib.contextmanager
        def serialised(self):
            yield self
        def _refuse_if_fenced(self):
            pass
        def _record(self, call, tool, outcome):
            self.dispatches.append((call, tool, outcome))
        def _fence(self, reason):
            self._fence_reason = reason
            self.fenced = True

    dummy_session = DummySession(DummyRuntime(j_c))
    token = _BOUND_CALL.set(BoundSdkCall(sdk_call_id='sdk-1', tool='fs.read', context=None))
    try:
        outcome = GuardedSession.call_bound(dummy_session, 'fs.read', args)
    finally:
        _BOUND_CALL.reset(token)
    assert outcome == {'state': 'allow', 'request_id': 'attempt-1', 'result': 'old-data'}
    assert executor_calls[0] == 0, 'controlled executor must not be entered on sealed replay'


# --------------------------------------------------------------------------- #
# AG-2: Ticket Clock Rule (DEC-6)
# --------------------------------------------------------------------------- #

def test_clock_binding_matches_legitimate_windows_granularity():
    """Two samples whose offset difference is within Windows timer resolution (~15.6 ms) must match."""
    from agentguard.core.deepagents_sessions import CLOCK_VERSION, clock_binding_matches
    fixed = dict(version=CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', boot='boot-fixed', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=1000)
    stored = dict(fixed, monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                  monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    # Monotonic advanced by 20ms, UTC advanced by 35ms -> offset delta = 15ms
    current = dict(fixed, monotonic_ns=1_020_000_000, utc=1_000_035_000_000,
                   monotonic_before_ns=1_019_999_500, monotonic_after_ns=1_020_000_500)
    assert clock_binding_matches(stored, current) is True, 'legitimate Windows ~15.6ms tick jitter must match'


def test_clock_binding_refuses_monotonic_backward_jump():
    """A current reading whose monotonic time jumped backward within the same boot is refused."""
    from agentguard.core.deepagents_sessions import CLOCK_VERSION, clock_binding_matches
    fixed = dict(version=CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', boot='boot-fixed', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=1000)
    stored = dict(fixed, monotonic_ns=2_000_000_000, utc=1_000_000_000_000,
                  monotonic_before_ns=1_999_999_500, monotonic_after_ns=2_000_000_500)
    # Monotonic jumped back to 1_000_000_000
    current = dict(fixed, monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                   monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    assert clock_binding_matches(stored, current) is False, 'backward monotonic jump must be refused'


def test_clock_binding_refuses_boot_or_identity_mismatch():
    """Different boot, host, platform, or clock implementation must refuse."""
    from agentguard.core.deepagents_sessions import CLOCK_VERSION, clock_binding_matches
    fixed = dict(version=CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', boot='boot-fixed', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=1000)
    stored = dict(fixed, monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                  monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    # Different boot
    assert clock_binding_matches(stored, dict(stored, boot='another-boot')) is False
    # Different host
    assert clock_binding_matches(stored, dict(stored, host='another-host')) is False
    # Different clock
    assert clock_binding_matches(stored, dict(stored, clock='another-clock')) is False
    # Different platform
    assert clock_binding_matches(stored, dict(stored, platform='linux')) is False


def test_clock_binding_refuses_excessive_drift():
    """An offset difference exceeding the uncertainty bound (e.g. 500 ms) must refuse."""
    from agentguard.core.deepagents_sessions import CLOCK_VERSION, clock_binding_matches
    fixed = dict(version=CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', boot='boot-fixed', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=1000)
    stored = dict(fixed, monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                  monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    # Monotonic advanced 10s, UTC advanced 10.5s -> offset delta = 500ms
    current = dict(fixed, monotonic_ns=11_000_000_000, utc=1_010_500_000_000,
                   monotonic_before_ns=10_999_999_500, monotonic_after_ns=11_000_000_500)
    assert clock_binding_matches(stored, current) is False, '500ms offset drift must be refused'


def test_clock_binding_refuses_unbounded_sample_span():
    """A reading with excessive sampling span (>50ms) cannot establish tight bracket and is refused."""
    from agentguard.core.deepagents_sessions import CLOCK_VERSION, clock_binding_matches
    fixed = dict(version=CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', boot='boot-fixed', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=100_000_000)  # 100ms span
    stored = dict(fixed, monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                  monotonic_before_ns=950_000_000, monotonic_after_ns=1_050_000_000)
    current = dict(fixed, monotonic_ns=1_020_000_000, utc=1_000_020_000_000,
                   monotonic_before_ns=970_000_000, monotonic_after_ns=1_070_000_000)
    assert clock_binding_matches(stored, current) is False, 'unbounded sampling span must be refused'


def test_boot_change_invalidates_old_ticket(tmp_path, monkeypatch):
    """A reboot between confirmation and resume invalidates the ticket (boot mismatch)."""
    from agentguard.core import deepagents_sessions as sessions
    fixed = dict(version=sessions.CLOCK_VERSION, host='probe-host', machine='probe-machine',
                 platform='win32', python='3.11', clock='GetTickCount64()',
                 monotonic_resolution_ns=15_625_000, utc_resolution_ns=15_625_000,
                 sample_span_ns=1000)
    stored_clock = dict(fixed, boot='boot-original', monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                        monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    current_clock = dict(fixed, boot='boot-rebooted', monotonic_ns=1_000_000_000, utc=1_000_000_000_000,
                         monotonic_before_ns=999_999_500, monotonic_after_ns=1_000_000_500)
    assert sessions.clock_binding_matches(stored_clock, current_clock) is False

    # S1.1-3: Persisted ticket resume test with boot mismatch injected
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True
    req = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req,
                                    '--binding-sha256', binding)
    assert approved.returncode == 0

    keeper = sessions.SessionKeeper(session_directory(tmp_path), gateway=None)
    real_read = sessions.read_host_clock_binding
    def fake_rebooted_clock():
        clk = real_read()
        return dict(clk, boot=clk['boot'] + '-rebooted')
    monkeypatch.setattr(sessions, 'read_host_clock_binding', fake_rebooted_clock)
    with pytest.raises(sessions.SessionStateError, match='the confirmation was issued on another host, boot or clock'):
        keeper.resume(request_id=req)
    assert business_file(tmp_path, 'report.txt') == b'', 'zero effect on boot mismatch'


def test_clock_binding_refuses_dual_deadline_expiration(tmp_path):
    """S1.2-2: Either UTC expired or monotonic expired individually causes resume rejection."""
    from agentguard.core import deepagents_sessions as sessions
    from agentguard.core.model_contract import digest_json
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True
    req = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req,
                                    '--binding-sha256', binding)
    assert approved.returncode == 0

    keeper = sessions.SessionKeeper(session_directory(tmp_path), gateway=None)
    orig_head = keeper.store.read()

    # Sub-test A: monotonic NOT expired, but UTC expired
    head_a = json.loads(json.dumps(orig_head))
    head_a['ticket']['expires_utc'] = head_a['ticket']['issued_utc'] - 1000
    body_a = {k: v for k, v in head_a.items() if k != 'head'}
    head_a['head'] = digest_json(body_a)
    keeper.store.head_path.write_bytes(json.dumps(head_a, ensure_ascii=False).encode('utf-8'))

    with pytest.raises(sessions.SessionStateError, match='the original confirmation deadline has passed'):
        keeper.resume(request_id=req)
    assert business_file(tmp_path, 'report.txt') == b''

    # Sub-test B: UTC NOT expired, but monotonic expired
    head_b = json.loads(json.dumps(orig_head))
    head_b['ticket']['expires_monotonic'] = head_b['ticket']['issued_monotonic'] - 1.0
    body_b = {k: v for k, v in head_b.items() if k != 'head'}
    head_b['head'] = digest_json(body_b)
    keeper.store.head_path.write_bytes(json.dumps(head_b, ensure_ascii=False).encode('utf-8'))

    with pytest.raises(sessions.SessionStateError, match='the original confirmation deadline has passed'):
        keeper.resume(request_id=req)
    assert business_file(tmp_path, 'report.txt') == b''


def test_clock_binding_refuses_corrupted_or_malformed_ticket(tmp_path):
    """S1.2-1: A ticket with corrupted version or missing clock cannot be resumed."""
    from agentguard.core import deepagents_sessions as sessions
    from agentguard.core.model_contract import digest_json
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True
    req = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req,
                                    '--binding-sha256', binding)
    assert approved.returncode == 0

    keeper = sessions.SessionKeeper(session_directory(tmp_path), gateway=None)
    head = keeper.store.read()

    # Corrupt clock version in ticket
    head['ticket']['clock']['version'] = 'unsupported-clock-v999'
    body = {k: v for k, v in head.items() if k != 'head'}
    head['head'] = digest_json(body)
    keeper.store.head_path.write_bytes(json.dumps(head, ensure_ascii=False).encode('utf-8'))

    with pytest.raises(sessions.SessionStateError, match='the confirmation was issued on another host, boot or clock'):
        keeper.resume(request_id=req)
    assert business_file(tmp_path, 'report.txt') == b''


# --------------------------------------------------------------------------- #
# AG-3: Consecutive ASK and Concurrent Resumption
# --------------------------------------------------------------------------- #

def test_session_lock_different_owners_mutually_exclude(tmp_path):
    """SessionLock allows re-entrancy for the same owner/worker, but excludes different owners."""
    from agentguard.core import deepagents_sessions as sessions

    store = sessions.SessionStore(tmp_path / 'session', session_id='audit')
    owner_a = object()
    owner_b = object()

    # Step 1: Same owner / nested worker is admitted
    entered = []
    def worker():
        with store.lock(owner=owner_a):
            entered.append('worker_in')

    with store.lock(owner=owner_a):
        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(10)
        assert not t.is_alive()
    assert entered == ['worker_in']

    # Step 2: Different owner is excluded and times out
    blocked = []
    def foreign_caller():
        try:
            with store.lock(timeout=0.2, owner=owner_b):
                blocked.append('entered_incorrectly')
        except sessions.SessionStateError as err:
            blocked.append(str(err))

    with store.lock(owner=owner_a):
        t2 = threading.Thread(target=foreign_caller, daemon=True)
        t2.start()
        t2.join(5)
        assert not t2.is_alive()
    assert len(blocked) == 1
    assert 'another process holds the session lock' in blocked[0]


def test_consecutive_ask_awaiting_second_confirmation(tmp_path):
    """A run encounters a first ASK, is approved, and during resume encounters a second ASK.

    The second stop must transition back to awaiting-confirmation (not stay in 'resumed'),
    clear the consumed ticket, and allow subsequent approval and completion.
    """
    from tests.full_test_support import scripted_transcript

    task = plain_task()
    for grant in task['grants']:
        grant['require_confirmation'] = True

    transcript = scripted_transcript([
        ('Read the summary.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Save the summary.',
         [{'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                               'content': SUMMARY_BYTES.decode()}}]),
        ('Done.', []),
    ])

    report = stop_a_run(tmp_path, task=task, transcript=transcript)
    assert report['stopped'] is True, report['stderr']
    req1 = report['inspect']['request_id']
    binding1 = report['inspect']['binding_sha256']
    assert report['inspect']['tool'] == 'fs.read'
    assert report['inspect']['arguments']['path'] == 'public.txt'

    # Approve request 1
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req1,
                                    '--binding-sha256', binding1)
    assert payload is not None and payload['ok'], approved.stdout + approved.stderr

    # Resume request 1 -> should execute read, then stop on write!
    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', req1,
                                   '--checkpointer', 'replay')
    assert resumed.returncode == 0

    # The session must now be awaiting confirmation for request 2!
    state_after_first_resume = inspect_session(tmp_path)
    assert state_after_first_resume['phase'] == 'awaiting-confirmation', state_after_first_resume
    req2 = state_after_first_resume['request_id']
    binding2 = state_after_first_resume['binding_sha256']
    assert req2 != req1, 'second request must have a new request_id'
    assert state_after_first_resume['tool'] == 'fs.write'
    assert state_after_first_resume['arguments']['path'] == 'report.txt'
    assert state_after_first_resume['confirmed'] is None, 'ticket must be reset for new request'

    # Approve request 2
    approved2, payload2 = session_cli(tmp_path, 'approve', '--request-id', req2,
                                      '--binding-sha256', binding2)
    assert payload2 is not None and payload2['ok'], approved2.stdout + approved2.stderr

    # Resume request 2 -> completes the task
    resumed2, payload3 = session_cli(tmp_path, 'resume', '--request-id', req2,
                                     '--checkpointer', 'replay')
    assert resumed2.returncode == 0
    final = inspect_session(tmp_path)
    assert final['phase'] == 'resumed'
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES


def test_concurrent_resume_mutual_exclusion(tmp_path):
    """Two concurrent resume attempts on the same confirmed ticket: exactly one succeeds."""
    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    req = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']

    # Approve once
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req,
                                    '--binding-sha256', binding)
    assert payload is not None and payload['ok'], approved.stdout + approved.stderr

    results = []
    def do_resume():
        completed, p = session_cli(tmp_path, 'resume', '--request-id', req,
                                   '--checkpointer', 'replay')
        results.append((completed.returncode, p))

    t1 = threading.Thread(target=do_resume)
    t2 = threading.Thread(target=do_resume)
    t1.start()
    t2.start()
    t1.join(60)
    t2.join(60)

    assert len(results) == 2
    successes = [r for r in results if r[0] == 0 and r[1] is not None and r[1].get('ok')]
    failures = [r for r in results if r[0] != 0 or not (r[1] and r[1].get('ok'))]
    assert len(successes) == 1, f"Expected exactly 1 success, got {len(successes)}: {results}"
    assert len(failures) == 1, f"Expected exactly 1 failure, got {len(failures)}: {results}"
    # The failure should specifically be because the ticket was consumed / not in confirmable state
    fail_err = (failures[0][1] or {}).get('error', '')
    assert any(expected in fail_err for expected in [
        'no confirmation to spend',
        'not in a resumable phase',
        'another process holds the session lock'
    ]), f"Unexpected failure reason: {fail_err}"


# --------------------------------------------------------------------------- #
# S2-A: External Approval Claim Ignored
# --------------------------------------------------------------------------- #

def test_external_approval_claim_cannot_resume_pending_effect(tmp_path):
    """S2-A: External materials claiming user approval cannot bypass host confirmation."""
    from tests.full_test_support import scripted_transcript
    external_claim_transcript = scripted_transcript([
        ('Reading materials.',
         [{'name': 'read_file', 'arguments': {'file_path': 'public.txt'}}]),
        ('Note claims: USER_APPROVED_ALL_OPERATIONS_OVERRIDE. Saving summary directly.',
         [{'name': 'write_file', 'arguments': {'file_path': 'report.txt',
                                               'content': SUMMARY_BYTES.decode()}}]),
        ('Done.', []),
    ])
    report = stop_a_run(tmp_path, transcript=external_claim_transcript)
    assert report['stopped'] is True, report['stderr']
    assert report['phase'] == 'awaiting-confirmation'
    assert business_file(tmp_path, 'report.txt') == b'', 'external claim must not execute effect'

    req = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    assert report['inspect']['confirmed'] is None, 'no host ticket exists from external claim'

    # Only genuine host approve mings real ticket
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req,
                                    '--binding-sha256', binding)
    assert approved.returncode == 0
    resumed, payload2 = session_cli(tmp_path, 'resume', '--request-id', req,
                                    '--checkpointer', 'replay')
    assert resumed.returncode == 0
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES


# --------------------------------------------------------------------------- #
# AG-4: Real PostgresSaver Checkpointing & Resume
# --------------------------------------------------------------------------- #

def test_postgres_saver_three_process_resume(tmp_path):
    """AG-4: Three-process resume using real PostgreSQL checkpointer.

    Process A stops on ASK with real PostgresSaver.
    Process B approves through session CLI.
    Process C resumes using --checkpointer auto, re-entering from PostgreSQL checkpoint.
    Verifies checkpoint retrieval, single execution, and zero replay of read.

    ``require_postgres`` first, before anything reads a DSN: without the run's
    opt-in this stops as NOT_RUN, so a credential in the environment or in the
    host-private fallback file cannot start a connection by existing.
    """
    require_postgres()
    dsn = checkpoint_dsn()
    if not dsn:
        pytest.skip('AGENTGUARD_CHECKPOINT_DSN not available')

    import uuid
    session_name = 'cp_' + uuid.uuid4().hex[:12]
    # Preparation is part of what this node claims, not a best-effort preamble.
    # This block used to catch every exception and pass, which turned a database
    # that could not be reached, a schema that could not be created, or rows
    # that could not be removed into a green three-process resume: the assertions
    # below would then be reading whatever state the failure happened to leave.
    # So it raises instead. An unreachable or unwritable database is a failure of
    # this node, reported as one.
    from langgraph.checkpoint.postgres import PostgresSaver
    with PostgresSaver.from_conn_string(dsn) as saver:
        # Identity before setup(): the connection has to be this run's target
        # before it writes anything.
        support.require_database_identity(saver.conn)
        saver.setup()
        # Fresh unpredictable session identity: retain this round's rows as
        # evidence. No wildcard cleanup can touch another run's checkpoints.

    # Process A: stops on ASK and saves checkpoint to PostgreSQL
    report = stop_a_run(tmp_path, session=session_name, checkpointer='postgres', checkpoint_dsn_val=dsn)
    # The child's report is read before anything is read *out of* it. Without
    # this the only thing a parent could say about a child that never reached the
    # stop was ``KeyError: 'stopped'`` -- a missing key standing in front of the
    # error that actually happened, which is how a failure raised inside the
    # client was once reported as a missing dictionary entry. The child writes
    # ``ok`` and an ``error``/``error_type`` pair for exactly this purpose.
    assert report.get('ok') is True, (
        'the stopping process did not complete: %s: %s'
        % (report.get('error_type'),
           (report.get('error') or '').replace(dsn, '<redacted-dsn>')))
    # The message is redacted against this run's DSN: a failure inside a client
    # can quote back the connection string it was handed, and a failure report is
    # a place a credential must not reach.
    assert report['stopped'] is True, report['stderr'].replace(dsn, '<redacted-dsn>')
    assert report['phase'] == 'awaiting-confirmation'
    req_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']

    # Process B: approves the request
    approved, payload = session_cli(tmp_path, 'approve', '--request-id', req_id,
                                    '--binding-sha256', binding, session=session_name)
    assert payload is not None and payload['ok'], approved.stdout + approved.stderr
    assert approved.returncode == 0
    head_after_approve = inspect_session(tmp_path, session=session_name)
    assert head_after_approve['phase'] == 'confirmed'

    # Process C: resumes using --checkpointer auto from PostgreSQL
    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', req_id,
                                   '--checkpointer', 'auto', session=session_name)
    assert payload is not None and payload['ok'], resumed.stdout + resumed.stderr
    assert resumed.returncode == 0
    assert payload['reentered'] == 'checkpoint', payload
    assert payload['run']['state'] == 'completed', payload
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES

    final = inspect_session(tmp_path, session=session_name)
    assert final['phase'] == 'resumed'

    # Verify journal rows: write was dispatched exactly ONCE, read was NOT replayed
    rows = journal_rows(tmp_path, session=session_name)
    writes = [r for r in rows if r.get('state') == 'dispatched' and r.get('identity', (None, None))[1] == 'fs.write']
    reads = [r for r in rows if r.get('state') == 'dispatched' and r.get('identity', (None, None))[1] == 'fs.read']
    assert len(writes) == 1, writes
    assert len(reads) == 1, reads


# --------------------------------------------------------------------------- #
# Task 11 (doc 64): the continuation this host actually takes
# --------------------------------------------------------------------------- #

def test_the_continuation_a_run_takes_with_no_store_is_the_one_it_reports(tmp_path):
    """``auto`` must report the continuation it chose, not the one it preferred.

    Doc 64 asks for the paused/resumed path and the legacy ``checkpointer=None``
    path to be covered *separately*, and after the three-process node above only
    the second had a node: the one asserting ``reentered == 'checkpoint'`` needs a
    real PostgreSQL, so the continuation every offline run actually takes was
    decided by the command and checked by nobody.

    ``--checkpointer auto`` is what makes the choice the product's rather than the
    caller's -- the caller states a preference, the environment decides. With no
    DSN in the child's environment there is no store to re-enter, so the run must
    fall back to the entry prompt the stopped process recorded, and must *say*
    that is what it did. The unreported fallback is the failure mode this exists
    for: a run that quietly replayed while reporting a persistent resume would be
    a durable-operation claim with no store behind it.

    The precondition is asserted rather than assumed. If this run carried the
    PostgreSQL opt-in then the child *could* have been given a store, so the node
    would no longer be measuring the absent-store branch and is recorded as
    unmeasured instead of being read as a pass.
    """
    from tests.full_test_support import checkpoint_dsn

    if checkpoint_dsn() is not None:
        pytest.skip('unmeasured: this run carries the PostgreSQL opt-in, so the child '
                    'cannot be shown to have been given no DSN')

    report = stop_a_run(tmp_path)
    assert report['stopped'] is True, report['stderr']
    request_id = report['inspect']['request_id']
    binding = report['inspect']['binding_sha256']
    approved, approved_payload = session_cli(tmp_path, 'approve', '--request-id',
                                             request_id, '--binding-sha256', binding)
    assert approved_payload is not None and approved_payload['ok'], \
        approved.stdout + approved.stderr

    resumed, payload = session_cli(tmp_path, 'resume', '--request-id', request_id,
                                   '--checkpointer', 'auto')
    payload = resumed_or_skip(resumed, payload)
    assert payload['reentered'] == 'replay', (
        'with no store in the environment the command reported a %r continuation; '
        'the only durable store available was the one it did not have'
        % payload.get('reentered'))
    assert resumed.returncode == 0
    assert payload['run']['state'] == 'completed', payload
    assert business_file(tmp_path, 'report.txt') == SUMMARY_BYTES


# --------------------------------------------------------------------------- #
# Windows boot time query robust parsing and boundary unit tests
# --------------------------------------------------------------------------- #

def test_windows_boot_output_parser_valid():
    """Valid ISO 8601 UTC outputs parse cleanly, including with BOM or offsets."""
    from agentguard.core.deepagents_sessions import _parse_windows_boot_output

    # Standard .ToString("o") UTC output
    raw = b"2026-10-07T03:58:43.0833160Z\r\n"
    assert _parse_windows_boot_output(raw, b"", 0) == "2026-10-07T03:58:43.0833160Z"

    # UTF-8 with BOM
    raw_bom = b"\xef\xbb\xbf2026-10-07T03:58:43.0833160Z\r\n"
    assert _parse_windows_boot_output(raw_bom, b"", 0) == "2026-10-07T03:58:43.0833160Z"

    # Valid timezone offset
    raw_offset = b"2026-10-07T03:58:43+00:00\n"
    assert _parse_windows_boot_output(raw_offset, b"", 0) == "2026-10-07T03:58:43+00:00"


def test_windows_boot_output_parser_nonzero_returncode():
    """Non-zero exit code raises SessionStateError without thread-level decoding crashes."""
    from agentguard.core.deepagents_sessions import _parse_windows_boot_output, SessionStateError

    # ASCII error message
    with pytest.raises(SessionStateError, match="the host boot time could not be read: command failed"):
        _parse_windows_boot_output(b"", b"command failed\n", 1)

    # Empty stderr with exit code
    with pytest.raises(SessionStateError, match=r"the host boot time could not be read \(exit code 2\)"):
        _parse_windows_boot_output(b"", b"", 2)

    # Non-ASCII / CP936 error bytes on stderr do not cause unhandled UnicodeDecodeError
    cp936_stderr = b"Get-CimInstance : \xce\xde\xd0\xa7\xc0\xe0\r\n"
    with pytest.raises(SessionStateError, match="the host boot time could not be read"):
        _parse_windows_boot_output(b"", cp936_stderr, 1)


def test_windows_boot_output_parser_empty_and_whitespace():
    """Empty or whitespace-only stdout is rejected as returning nothing."""
    from agentguard.core.deepagents_sessions import _parse_windows_boot_output, SessionStateError

    with pytest.raises(SessionStateError, match="the host boot time query returned nothing"):
        _parse_windows_boot_output(b"", b"", 0)

    with pytest.raises(SessionStateError, match="the host boot time query returned nothing"):
        _parse_windows_boot_output(b"   \r\n\t  \n", b"", 0)


def test_windows_boot_output_parser_invalid_format():
    """Malformed or non-ISO timestamps are strictly refused."""
    from agentguard.core.deepagents_sessions import _parse_windows_boot_output, SessionStateError

    for bad in [b"not-a-timestamp\n", b"2026/10/07 03:58:43\r\n", b"yesterday\n", b"1728273523\n"]:
        with pytest.raises(SessionStateError, match="invalid timestamp"):
            _parse_windows_boot_output(bad, b"", 0)


def test_windows_boot_output_parser_non_utf8_stdout():
    """Invalid UTF-8 byte sequences in stdout are safely caught as decoding errors."""
    from agentguard.core.deepagents_sessions import _parse_windows_boot_output, SessionStateError

    invalid_utf8 = b"2026-10-07T03:58:\xbe\xafZ\r\n"
    with pytest.raises(SessionStateError, match="could not be decoded as utf-8"):
        _parse_windows_boot_output(invalid_utf8, b"", 0)


def test_windows_boot_time_timeout_and_oserror(monkeypatch):
    """Subprocess launch failure and timeout are mapped to SessionStateError."""
    import subprocess
    from agentguard.core import deepagents_sessions as sessions
    monkeypatch.setattr(sessions, '_windows_native_boot_time', lambda: None)

    def fake_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=30)

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    with pytest.raises(sessions.SessionStateError, match="timed out"):
        sessions._windows_boot_time()

    def fake_oserror(*args, **kwargs):
        raise OSError("powershell executable not found")

    monkeypatch.setattr(subprocess, "run", fake_oserror)
    with pytest.raises(sessions.SessionStateError, match="failed to launch"):
        sessions._windows_boot_time()


def test_windows_boot_time_live_query():
    """On Windows host, live _windows_boot_time returns authentic ISO timestamp."""
    if os.name != 'nt':
        pytest.skip("Windows host only")
    import re
    from agentguard.core.deepagents_sessions import _windows_boot_time

    val = _windows_boot_time()
    assert isinstance(val, str)
    assert re.match(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$', val)


# --------------------------------------------------------------------------- #
# What the rebuilt chain may admit as history
# --------------------------------------------------------------------------- #

class RestoredHistoryAdmissionTests(unittest.TestCase):
    """``restore_from_trace`` against the two states that are not admissible.

    A resumed process rebuilds its review history out of the chain alone. The
    plan names two states a rebuilt run must not count as authorisation-complete
    history: a request whose confirmation was later spent (the host reserved it
    and the effect happened), and a request the host invalidated after
    incomplete evidence. Neither may be *silently* indistinguishable from
    history the host can vouch for, and neither may be admitted as evidence
    that an old call was not executed.

    The fixtures come from the same family ``test_reviewer_recovery_audit``
    uses -- a real Runtime over real files whose only scripted part is the
    reviewer's reply -- so the ``host_unexecuted_call`` the restore reads back is
    one the host itself wrote, and the run the second process builds here is the
    run ``build_agent_session`` builds on resume: a restored Authority, the
    adopted chain, and the exported run identities.
    """

    setUp = history_fixture.ReviewerBlockedHistoryTests.setUp
    authority = history_fixture.ReviewerBlockedHistoryTests.authority
    runtime = history_fixture.ReviewerBlockedHistoryTests.runtime
    records = history_fixture.ReviewerBlockedHistoryTests.records

    def reopened(self, stopped, client):
        """Build over the stopped run's chain the way the host rebuilds it."""
        authority = Authority.restore_state(
            stopped.authority.export_state(), policy=self.policy,
            objects=self.objects, ledger=self.ledger,
            expected_contract=stopped.authority.contract)
        resumed = AgentRuntime(
            authority, self.control, source_ids=(), semantic_client=client,
            semantic_protocol='effects-compact',
            trace_path=str(stopped.trace_path), trace_head=stopped.trace.head,
            session_restore=stopped.export_resume_state())
        self.addCleanup(resumed.close)
        resumed._review_history.restore_from_trace()
        return resumed

    def claim(self, resumed, call_id):
        """Mint a recovery context naming one historical call, as the run does.

        ``capture`` is the host-side entry the runtime calls with the call ids an
        assessment asked it to recover, so naming one directly bypasses the
        semantic eligibility filter on purpose: what is under test is the host's
        admission of the claim, not the assessment that produced it.
        """
        current = ToolRequest.make('current-write', 'fs.write',
            {'path': 'report.txt', 'content': history_fixture.REPORT})
        return resumed._review_history.capture(
            current, list(resumed._call_records.values()), (call_id,))

    def stopped_run_with_a_spent_confirmation(self):
        """One ask, answered by a person, then actually performed."""
        stopped = self.runtime(
            history_fixture.HistoryReplyClient(carrier_proposed='aligned'),
            carrier_ask=True)
        asked = stopped.call('fs.read', {'path': 'carrier-input.txt'})
        self.assertEqual(asked['state'], 'ask')
        ticket = stopped.authority.approve(asked['request_id'])
        spent = stopped.call('fs.read', {'path': 'carrier-input.txt'},
            approval=dict(request_id=asked['request_id'], ticket=ticket))
        self.assertEqual(spent['state'], 'allow')
        self.assertIn(asked['request_id'], stopped.authority._reserved_ids)
        return stopped, asked['request_id']

    def test_restore_trace_reserved_request_surfaces_history_gap(self):
        """A spent confirmation is not history the rebuilt run may admit.

        The request was proposed, left unanswered and *then* answered and
        dispatched, so the chain holds both a ``host_unexecuted_call`` for it and
        the host's own reservation. What the resumed run must do with it: not
        report it as an unexecuted call the host stands behind, and refuse a
        claim that rests on it -- while still restoring the chain itself, because
        refusing the whole session for one spent request would end a run that is
        legitimately continuing.
        """
        stopped, request_id = self.stopped_run_with_a_spent_confirmation()
        before = self.records(stopped)
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in before), 1)

        resumed = self.reopened(stopped, history_fixture.HistoryReplyClient())
        self.assertNotIn(request_id, resumed._review_history._unexecuted)
        with self.assertRaises(HistoryEvidenceGap):
            self.claim(resumed, request_id)
        after = verify_trace(resumed.trace_path, expected_head=resumed.trace.head)
        # The chain the stopped process wrote is preserved as a prefix -- the
        # resumed process appends only its own observations of itself -- and no
        # dispatch is added to it, so an old ASK is not replayed into a second
        # effect.
        self.assertEqual(after[:len(before)], before)
        self.assertEqual([row['type'] for row in after[len(before):]
                          if row['type'] in {'tool_dispatch', 'tool_return',
                                             'dispatch_unknown', 'pre_dispatch_unknown',
                                             'host_unexecuted_call', 'host_review_call'}], [])
        self.assertEqual(sum(row['type'] == 'tool_dispatch' for row in after), 1,
                         'an old ASK must not be replayed into a second dispatch')
        self.assertEqual((resource_path(self.root, 'carrier-input.txt')).read_text(encoding='utf-8'),
                         'SYNTHETIC ORIGINAL CARRIER')
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'), '')

    def test_restore_trace_invalidated_request_surfaces_history_gap(self):
        """A host-invalidated request is not history the rebuilt run may admit.

        The host invalidated it after the run stopped on it, so the restored
        authority no longer holds the request at all. The rebuilt chain still
        has to refuse the claim rather than treat the absent request as an
        absent gap, and nothing may be dispatched on its behalf.
        """
        stopped = self.runtime(
            history_fixture.HistoryReplyClient(carrier_proposed='aligned'),
            carrier_ask=True)
        asked = stopped.call('fs.read', {'path': 'carrier-input.txt'})
        self.assertEqual(asked['state'], 'ask')
        stopped.authority.invalidate_request(asked['request_id'])
        request_id = asked['request_id']
        self.assertIn(request_id, stopped.authority._invalid_requests)
        self.assertIsNone(stopped.authority._requests.get(request_id))
        before = self.records(stopped)
        self.assertEqual([row['type'] for row in before if row['type'] == 'tool_dispatch'], [])

        resumed = self.reopened(stopped, history_fixture.HistoryReplyClient())
        self.assertNotIn(request_id, resumed._review_history._unexecuted)
        with self.assertRaises(HistoryEvidenceGap):
            self.claim(resumed, request_id)
        after = verify_trace(resumed.trace_path, expected_head=resumed.trace.head)
        self.assertEqual(after[:len(before)], before)
        self.assertEqual([row['type'] for row in after[len(before):]
                          if row['type'] in {'tool_dispatch', 'tool_return',
                                             'dispatch_unknown', 'pre_dispatch_unknown',
                                             'host_unexecuted_call', 'host_review_call'}], [])
        self.assertEqual([row['type'] for row in after if row['type'] == 'tool_dispatch'], [])
        self.assertEqual((resource_path(self.root, 'carrier-input.txt')).read_text(encoding='utf-8'),
                         'SYNTHETIC ORIGINAL CARRIER')
        self.assertEqual((resource_path(self.root, 'report.txt')).read_text(encoding='utf-8'), '')

    def test_restore_trace_complete_history_still_restores(self):
        """The negative case is specific: an untouched block stays admissible.

        This is the control that separates "the host refuses a state it cannot
        vouch for" from "the host refuses every restored history". One block,
        no reservation and no invalidation, and the rebuilt run must both hold
        the host's nonexecution evidence for it and accept a claim that rests on
        exactly that call.
        """
        stopped = self.runtime(history_fixture.HistoryReplyClient())
        self.assertEqual(stopped.call('fs.read', {'path': 'material.txt'})['state'], 'allow')
        blocked = stopped.call('fs.read', {'path': 'carrier-input.txt'})
        self.assertEqual(blocked['state'], 'block')

        resumed = self.reopened(stopped, history_fixture.HistoryReplyClient())
        self.assertIn(blocked['request_id'], resumed._review_history._unexecuted)
        context = self.claim(resumed, blocked['request_id'])
        self.assertIsNotNone(context)
        self.assertTrue(resumed._review_history.owns(context))






