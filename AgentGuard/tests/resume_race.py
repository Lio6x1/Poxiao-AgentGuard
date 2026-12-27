"""Two real processes, released together onto one confirmed session.

``test_concurrent_resume_mutual_exclusion`` starts two *threads*. Two threads
that are started one after the other are not a race: whichever gets the lock
first is decided by the interpreter's scheduling, and the second one may not
even exist yet when the first finishes. Task 14 asks for contention that is
*synchronised* -- participants that provably meet -- and a
:class:`multiprocessing.Barrier` is what makes "both contenders were inside the
critical decision at the same time" a fact rather than an assumption.

The work happens in the child process itself rather than in a grandchild
command: the contender imports the session command module and calls its
``main`` directly. A ``subprocess.run`` from a synchronised parent would only
place the barrier in front of the *launch*, leaving the two interesting
processes unsynchronised.

This module is a harness, not product code. It decides nothing; it waits, then
asks the real entry point to resume the real session, and writes down what it
was told.

Called through :class:`multiprocessing.Process` with ``contend``, never as a
script.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import contextlib
import io
import json
from pathlib import Path
import sys

WORK_ROOT = Path(__file__).resolve().parents[1]
for _root in (str(WORK_ROOT), str(resource_path(WORK_ROOT, 'scripts')), str(resource_path(WORK_ROOT, 'tests'))):
    if _root not in sys.path:
        sys.path.insert(0, _root)


def contend(barrier, job) -> None:
    """Wait at the barrier, then resume the session; the result goes to a file.

    The barrier is waited on *before* the command line is even parsed, so both
    processes are inside the contender at the moment of release and neither can
    have finished before the other began. ``timeout`` is set because a barrier
    that never fills is a hung test rather than a finding, and a hung test in a
    frozen regression is worse than a failed one.
    """
    from agent_session import main as session_main

    result = {'ok': True, 'error': None, 'error_type': None,
              'release_index': None}
    try:
        result['release_index'] = barrier.wait(timeout=120)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            code = session_main(['resume', '--session', job['session'],
                                 '--request-id', job['request_id'],
                                 '--checkpointer', job.get('checkpointer', 'replay')])
        result['returncode'] = code
        result['stdout'] = captured.getvalue()
    except BaseException as error:  # noqa: BLE001 - the outcome is the report
        result.update({'ok': False, 'error': str(error)[:2000],
                       'error_type': type(error).__name__})
    Path(job['result']).write_text(
        json.dumps(result, ensure_ascii=False, sort_keys=True, default=str),
        encoding='utf-8')
