"""F9 harness: the process that *stops* a run, launched as a real subprocess.

The three-process flow needs a first process that builds the run, reaches the
host's ``ask``, writes the private session state down and **exits** -- and it
has to be a genuinely separate process, because everything the other two do is
about state that outlives its memory. This module is that process.

It is a harness, not a product entry point: the run it builds is a scripted
SDK run over the shipped example documents (the same construction
``ScriptedRun`` uses in-process), and the one thing it adds is the ability to
die at a chosen point so the crash rules can be exercised. Neither the scripted
model nor the injected crash stands in for a component under test -- the graph,
the guarded backend, the authority, the journal and the private store are the
real ones.

Called as::

    <python> -I tests/resume_processes.py <job.json>

``-I`` because the job file is written by the test and read by this process: an
isolated interpreter refuses to pick up a module from the directory it is
started in, and this process adds the two roots it needs explicitly.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

WORK_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORK_ROOT))
from agentguard.infrastructure.resources import resource_path


def _load(job):
    """Build, run and stop one scripted session, then write the result down.

    The order is the one the F9 design fixes for the *stopping* process: the
    keeper attaches to the live session **before** it is allowed to run, so the
    journal observes this run's dispatches from its first event; then the run
    runs; then the crash point (if any) is honoured; and only then is anything
    released.
    """
    if 'checkpoint_dsn' in job:
        raise ValueError('checkpoint credentials are environment-only')
    sys.path.insert(0, str(WORK_ROOT))
    sys.path.insert(0, str(resource_path(WORK_ROOT, 'tests')))
    if job.get('action') == 'revoke':
        return _revoke(job)

    from langgraph.errors import GraphBubbleUp

    from agentguard.core import host_executors
    from agentguard.core.deepagents_sessions import SessionKeeper
    from full_test_support import (ReviewerJudgment, ScriptedRun, checkpoint_dsn,
                                      require_database_identity)

    saver_cm = None
    if job.get('checkpointer') == 'postgres':
        from agentguard.infrastructure import component_gate as gate
        from agentguard.infrastructure import probe_isolation as probe
        from langgraph.checkpoint.postgres import PostgresSaver
        if probe.probe_mode():
            # A DSN carried in the job is a second source that this process never
            # validated, and the host-private file is a third. In probe mode the
            # environment its parent validated is the only source allowed to
            # feed a connection.
            #
            # The database opt-in is checked here too, and by this process's own
            # command line: a probe child is not pytest and carries a command
            # line of its own, so the parent's launcher passes the flag for this
            # child and nothing else. Without it the child refuses rather than
            # reaching for a source it cannot attribute to this round's
            # container.
            if not gate.postgres_allowed():
                raise probe.ProbeIsolationRefused(
                    '%s: %s' % (probe.REFUSED_EXIT,
                                gate.refusal('the prepared checkpoint database',
                                             gate.POSTGRES_FLAG)))
            dsn = checkpoint_dsn()
            if not dsn:
                # ``None`` is not a DSN. Handing it to the driver turns "this
                # process was never given a target" into an ``AttributeError``
                # raised inside the client -- one run was reported that way, and
                # it read as a product failure. There is no fallback here: the
                # job and the host-private file are both sources this process
                # cannot attribute to the container its parent verified.
                raise probe.ProbeIsolationRefused(
                    '%s: probe mode resolved no DSN from the validated source, so '
                    'this process has no target and does not connect.'
                    % probe.REFUSED_EXIT)
        else:
            dsn = checkpoint_dsn()
        saver_cm = PostgresSaver.from_conn_string(dsn)
        checkpointer = saver_cm.__enter__()
        require_database_identity(checkpointer.conn)
        checkpointer.setup()
    else:
        from langgraph.checkpoint.memory import InMemorySaver
        checkpointer = InMemorySaver()

    root = Path(job['root'])
    run = ScriptedRun(
        root,
        transcripts=job['transcripts'],
        plan=ReviewerJudgment(**job.get('judgment') or {}),
        task=job['task'],
        checkpointer=checkpointer,
        run_name=job.get('session'))
    session_root = Path(run.workspace.host()['control_root']) / 'sessions' / job['session']
    keeper = SessionKeeper(session_root, gateway=run.gateway)
    report = {}
    try:
        keeper.attach(run.session, prompt=job['prompt'])
        crash = job.get('crash')
        if crash:
            _arm_crash(run, crash, host_executors)
        try:
            record = run.session.invoke(job['prompt'])
            report['state'] = record.state
            # The host's ``ask`` reached the SDK's interrupt, which is what
            # stopping a durable run *is*: the graph is saved at the call it
            # stopped on and the process is free to exit. A checkpointer is what
            # decides how the stop shows up here -- see ``_interrupts``.
            report['interrupts'] = _interrupts(run)
            report['stopped'] = bool(report['interrupts'])
        except GraphBubbleUp:
            # With no checkpointer to save into, the interrupt escapes the
            # ``invoke`` call instead of coming back inside the state. The same
            # stop, one frame further out -- and the same rule, so it is
            # reported as stopped with no pending interrupt to point at.
            report['stopped'] = True
            report['interrupts'] = []
            report['state'] = 'interrupted'
        report['fenced'] = bool(run.session.guarded.fenced)
        report['fence_reason'] = run.session.fence_reason
        report['phase'] = keeper.inspect()['phase']
        report['inspect'] = keeper.inspect()
    finally:
        run.session.close()
        if saver_cm is not None:
            saver_cm.__exit__(None, None, None)
    return report


def _revoke(job):
    """A host taking authority away between the person's answer and the resume.

    The case the resumed run has to survive: the ticket was issued, the deadline
    has not passed, and the tree the run stopped under is no longer the tree it
    would be resumed under. It is the host's own act -- ``Authority.revoke`` is
    host-only and no model-facing path reaches it -- performed here the way the
    session commands perform their own acts: the session directory alone, the
    run rebuilt from the durable state by the command module's own code, and the
    head written back with the phase and the ticket exactly as they were, so the
    only thing that changed is the authority.

    Nothing here builds the run's fixture: the business root is not touched, no
    graph is invoked, and the run this revokes is the one the resume will
    rebuild rather than a second one built beside it.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        'v5_agent_session_under_test', resource_path(WORK_ROOT, 'scripts', 'agent_session.py'))
    command = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(command)

    directory = str(Path(job['session_root']).resolve())
    _, head, document = command.load_session(directory)
    keeper = command.keeper_for(directory, document)
    with keeper.store.lock():
        current = keeper.store.state_document(head)
        reopened = keeper._reopen(head, current)
        try:
            reopened.guarded.runtime.authority.revoke()
            record = keeper.record(reopened, phase=head['phase'],
                                   ticket=head.get('ticket'))
        finally:
            reopened.close()
    return {'revoked': True, 'phase': record['phase'], 'head': record['head'],
            'inspect': keeper.inspect()}


def _interrupts(run):
    """The SDK interrupts the graph is holding, as plain rows.

    With a checkpointer the SDK catches its own ``interrupt`` and hands it back
    inside the returned state, so a stopped run comes back from ``invoke``
    normally with the interrupt pending in the state rather than as an
    exception. That pending interrupt is what tells "the graph stopped for a
    person" apart from "the fence turned one call into a refusal and the model
    read it as an answer and carried on" -- and the second is exactly the shape
    ``GuardedSession.fence`` alone would produce.
    """
    rows = []
    for item in (run.session.state or {}).get('__interrupt__') or ():
        value = getattr(item, 'value', None)
        rows.append({'id': getattr(item, 'id', None),
                     'request_id': value.get('request_id')
                     if isinstance(value, dict) else None,
                     'payload': value})
    return rows


def _arm_crash(run, crash, host_executors):
    """Make the next write tool call kill this process at a chosen point.

    The wrapper is put around the *host's own* file adapter rather than in place
    of it, so ``before`` performs no effect at all and ``after`` performs the
    real one through the real adapter before the process dies. Either way the
    process dies with the journal already carrying the dispatch and with no
    receipt for it -- which is the state F9 has to answer for, and the only
    honest way to produce it is to let it happen.

    The table entry is *replaced* with a newly built binding rather than the
    registered binding being edited: ``ExecutorBinding`` is frozen and
    ``ExecutorRegistry.freeze`` is what keeps a run from adding an effect path
    of its own, so editing the entry in place raises rather than arming
    anything, and an arming step that raises is not a crash point. This is the
    host arming a fault before the graph exists, and it is the same replacement
    the operations tests already use to count a dispatch. The observer is the
    real one, so a run that survives the wrapper is still independently checked.

    ``after_outcome`` is the third point, and it is a different window rather
    than a fourth copy of the same one: the process dies *after* the journal has
    committed the operation's outcome, so the durable record says the effect
    happened and reported, while the graph never received the tool result. The
    seam is the journal's own ``record_outcome``, which is where that row
    becomes durable -- wrapping the executor could not reach past it.
    """
    if crash not in {'before', 'after', 'after_outcome'}:
        raise ValueError('unknown crash point: ' + str(crash))
    if crash == 'after_outcome':
        _arm_outcome_crash(run)
        return
    registry = run.guarded.runtime.executors
    binding = registry.resolve(host_executors.executor_id_for('fs.write'))
    real = binding.executor

    def crashing(frame):
        if crash == 'before':
            os._exit(97)
        real(frame)
        # The effect happened and is on the media; what is missing is the
        # receipt. Dying here is what leaves ``dispatched`` with no outcome.
        os._exit(98)

    registry._by_id[binding.executor_id] = type(binding)(
        executor_id=binding.executor_id, tool=binding.tool, kind=binding.kind,
        executor=crashing, observer=binding.observer)
    armed = registry.resolve(binding.executor_id).executor
    if armed is not crashing:
        raise RuntimeError('the crash wrapper did not reach the executor table')


def _arm_outcome_crash(run, code=96, *, tool='fs.write'):
    """Die once the named operation's outcome is durable, before the graph reads it.

    The third window: the effect was performed *and* the run wrote down that it
    was, so a later reader of the journal sees a completed operation -- what is
    missing is only the SDK's own return. `record_outcome` is the call that makes
    that row durable, so the wrapper runs the real one and dies immediately
    after it returns.

    The operation is named rather than "the first one to finish", because a run
    performs reads before it performs its write and the journal records an
    outcome for both. Dying on the read's outcome would leave a window with no
    effect in it at all -- a different state wearing this one's name, which is
    the failure mode an unnamed injection point always has.
    """
    journal = getattr(run.guarded.runtime, 'journal', None)
    if journal is None:
        raise RuntimeError('the run carries no journal to arm the outcome window on')
    real = journal.record_outcome
    fired = []

    def crashing(identity, **keywords):
        real(identity, **keywords)
        # ``identity`` is ``(agent_id, tool, arguments digest)``. Both the read
        # and the write produce one, so the tool is what decides this is the
        # window being armed.
        if len(identity) == 3 and identity[1] == tool:
            fired.append(identity[1])
            os._exit(code)

    journal.record_outcome = crashing
    if journal.record_outcome is not crashing:
        raise RuntimeError('the outcome wrapper did not reach the journal')
    run._armed_outcome_tool = tool


def main(argv) -> int:
    job = json.loads(Path(argv[1]).read_text(encoding='utf-8'))
    result = {'ok': True, 'error': None, 'error_type': None}
    try:
        result.update(_load(job))
    except BaseException as error:  # noqa: BLE001 - the outcome is the report
        result.update({'ok': False, 'error': str(error)[:2000],
                       'error_type': type(error).__name__})
    Path(job['result']).write_text(
        json.dumps(result, ensure_ascii=False, sort_keys=True, default=str),
        encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
