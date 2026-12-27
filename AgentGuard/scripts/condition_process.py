"""The managed-process boundary shared by the two v6.1 real-condition devices.

The audit follow-up (``final-non-ui-20261017/LAST_TASK_REVIEW_20261017.md`` §2.1)
holds that a per-condition request count and a per-request timeout are not a case
hard timeout, a resource ceiling, a window guard, a stop rule or a cleanup read.
The live closure entry already runs every condition as one ``OwnedProcess`` child
with those properties; this module is the same boundary for the joint-reviewer and
description-case devices, not a second scheduler.

The parent side owns admission and the clock; the child owns identity and builds
its gateway. Nothing here reads a credential: :func:`child_environment` is called
only after the device's own authorisation checks, and the key it places in the
child environment is never written to a result, log or this process's output.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RESERVE_GIB = 4


def read(path):
    return json.loads(Path(path).read_text(encoding='utf8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _redact(body, environment):
    """Remove every secret-shaped value this child was handed from its log.

    The API key was the first secret the managed child carried; the memory
    stage adds the host-named DSN. Redacting only the key would leave a
    connection string one child error away from the evidence log.
    """
    for name in sorted(environment):
        value = environment.get(name)
        if value and name.endswith(('_API_KEY', '_DSN')):
            body = body.replace(value, '<redacted>')
    return body


def save(path, value):
    """Write a new file. An existing record is evidence and is never replaced."""
    with Path(path).open('x', encoding='utf8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def selection(labels, requested):
    """The frozen order, filtered by an explicit request; unknown names refused.

    ``None`` means every frozen condition, which is the package's own contract.
    The result never follows the request's order, so a record cannot claim an
    order the manifest does not define.
    """
    frozen = list(labels)
    if requested is None:
        return frozen
    if not isinstance(requested, (list, tuple)) or not requested:
        raise ValueError('a selection needs at least one frozen condition')
    chosen = []
    for item in requested:
        if item not in frozen:
            raise ValueError('a selected condition is not frozen')
        if item in chosen:
            raise ValueError('a selected condition is named twice')
        chosen.append(item)
    return [label for label in frozen if label in chosen]


def reserve_lost():
    """The desktop's 4 GiB memory/disk margin, read through the existing probe."""
    from agentguard.core.safety import capture_capacity, GIB
    capacity = capture_capacity(ROOT)
    return (capacity.free_memory_bytes is None or capacity.free_memory_bytes < RESERVE_GIB * GIB
            or capacity.free_disk_bytes is None or capacity.free_disk_bytes < RESERVE_GIB * GIB)


def child_environment():
    """OS transport plus the one managed key; no arbitrary credential propagates.

    The regression flag is a boundary, not a value to clear: a process that
    carries it is already running regression and must not reach the credential
    or start a real child at all.
    """
    from agentguard.core.api_model import read_api_key
    from agentguard.core.model_process import minimal_child_environment
    if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1':
        raise PermissionError('the managed child environment is refused in '
                              'regression; no credential was read')
    env = minimal_child_environment()
    env['DEEPSEEK_API_KEY'] = read_api_key(
        'DEEPSEEK_API_KEY', environ=os.environ,
        credential_file=ROOT.parent / 'AgentGuard/.env.local')
    return env


def named_environment(environment, names, *, environ=None):
    """Exactly the named variables the parent has, and nothing else.

    A child class whose configuration names one variable -- the managed memory
    DSN is the only one -- receives that variable instead of the whole parent
    environment. A name that is not set is simply absent: the child then refuses
    its own start rather than being handed a substitute. Values are copied, never
    read into a record, printed or written.
    """
    source = os.environ if environ is None else environ
    if type(names) not in (list, tuple) or not names:
        raise ValueError('a non-empty list of named variables is required')
    copied = dict(environment)
    for name in names:
        if (type(name) is not str or not name or not name.isidentifier()
                or name != name.upper()):
            raise ValueError('invalid environment variable name')
        if name in source:
            copied[name] = source[name]
    return copied


def worker_command(module, path, label):
    return [sys.executable, '-B', '-X', 'utf8', '-m', module,
            '--worker', '--manifest', str(path), '--case', label]


def run_child(case, argv, *, timeout, environment, stop_requested,
              memory_mib=1536, prefix=''):
    """One child, one private process record. Cleanup is always read, never assumed.

    ``memory_mib`` is the class this child is admitted under; the serial memory
    stage uses its own 3072 MiB ceiling. ``prefix`` lets the same case directory
    hold the seed child's record beside the case child's without replacing it.
    """
    from agentguard.core.model_process import OwnedProcess, ProcessLimits
    if (type(prefix) is not str or len(prefix) > 32 or '/' in prefix
            or '\\' in prefix):
        raise ValueError('invalid child record prefix')
    case = Path(case)
    child = None
    code = failure = cleanup_failure = None
    limits = None
    started = time.monotonic()
    started_epoch = time.time()
    try:
        save(case / (prefix + 'process-start.json'),
             dict(started_epoch=started_epoch, deadline_epoch=started_epoch + timeout))
        child = OwnedProcess(argv, ProcessLimits(cpu=2, memory_mib=memory_mib,
                                                 pids=8,
                                                 lifetime_seconds=timeout),
                             environment=dict(environment), cwd=ROOT,
                             stop_requested=stop_requested)
        limits = child.resource_limits()
        code = child.process.wait(timeout=timeout + 5)
    except BaseException as error:
        failure = type(error).__name__
    finally:
        if child is not None:
            try:
                child.close()
            except BaseException as error:
                cleanup_failure = type(error).__name__
            failure = failure or child.failure
            if code is None and child.process is not None:
                code = child.process.poll()
            try:
                out, err = child.output()
                body = _redact((out + err).decode('utf8', 'replace'), environment)
                (case / (prefix + 'process.log')).write_text(body, encoding='utf8')
            except BaseException as error:
                failure = failure or type(error).__name__
    record = dict(argv=list(argv), exit_code=code, kernel_limits=limits,
                  cleanup_confirmed=bool(child is not None and child.cleanup_confirmed),
                  process_failure=failure, cleanup_failure=cleanup_failure,
                  elapsed_seconds=time.monotonic() - started,
                  started_epoch=started_epoch, finished_epoch=time.time(),
                  pid=(getattr(child.process, 'pid', None)
                       if child is not None and child.process is not None else None))
    save(case / (prefix + 'process.json'), record)
    return record


def child_status(record):
    """A child with a non-zero exit, a failure or unreadable cleanup is not a result."""
    return not (record.get('exit_code') or record.get('process_failure')
                or record.get('cleanup_failure') or not record.get('cleanup_confirmed'))
