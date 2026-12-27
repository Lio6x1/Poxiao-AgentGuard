"""An effect observer that is somebody else's process, over somebody else's record.

Task 14 asks for the one thing a single process cannot supply: an account of what
happened to a target that was not produced by the machinery under test. The
journal, the checkpoint and the reconciliation marker are all written by the run
itself; a count derived from them is the run agreeing with itself. This module is
a *separate process* reading the *filesystem*, appending to a log of its own
under a directory the run is never given.

What it is, exactly:

* It samples one target path and appends a row whenever the path's observable
  state changes -- presence, size, digest, ``mtime_ns``, ``ctime_ns``. The
  ``mtime_ns``/``ctime_ns`` pair is what makes a *repeat* visible: a second write
  of the same bytes leaves the digest identical and moves both stamps, so a
  duplicate effect is not invisible merely because it was idempotent.
* It never opens the journal, the checkpoint, the session store or anything else
  under the run's control root. It is given the target and its own log path, and
  it reads nothing else. Its count is therefore its own.
* Its log is append-only and line-flushed, so a process that dies mid-run leaves
  an account that a later reader can still read.

What it cannot do, stated here rather than discovered later:

* It is a *sampler*, not a trace. Two changes inside one polling interval
  collapse into one row, so it bounds effects from below. That is enough for the
  crash windows -- the second attempt is a different process arriving seconds
  later -- and it is not enough to certify "exactly one write" for two writes
  back to back in one process. No test here claims that.
* It observes a path, not a syscall. A write that is performed and then undone
  inside the interval is not something this observer can report, and no
  conclusion here is about anything but the bytes at the watched path.

Called as::

    <python> -I tests/effect_observer.py <job.json>

``-I`` for the same reason the run harness uses it: the job file is written by
the test and read by this process, so an isolated interpreter is what keeps a
file from being able to name a module that this process would then import.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import time


def _sample(target: Path) -> dict:
    """The watched path's observable state, as data a log line can hold.

    ``exists`` is sampled by opening rather than by a preceding ``exists()``
    check: the file being removed between the two calls is the ordinary outcome
    of a ``fs.delete`` in the same test, and a reading that raised for it would
    turn the effect under observation into an observer crash.
    """
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        return {'exists': False, 'size': None, 'sha256': None,
                'mtime_ns': None, 'ctime_ns': None}
    except OSError as error:
        # The path is there and cannot be read. That is a state, not a failure of
        # the observation, and collapsing it into ``exists: False`` would report
        # "no effect" for something that is present.
        return {'exists': None, 'size': None, 'sha256': None,
                'mtime_ns': None, 'ctime_ns': None,
                'error': type(error).__name__}
    stat = target.stat()
    return {'exists': True, 'size': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest(),
            'mtime_ns': stat.st_mtime_ns, 'ctime_ns': stat.st_ctime_ns}


def _comparable(state: dict) -> tuple:
    """The part of a sample that decides "this is a change"."""
    return (state['exists'], state['size'], state['sha256'],
            state['mtime_ns'], state['ctime_ns'])


class Observer:
    """One target, one append-only log, one sampling loop."""

    def __init__(self, target: Path, log: Path, *, interval: float, deadline: float):
        self.target = target
        self.log = log
        self.interval = interval
        self.deadline = deadline
        self._handle = None
        self._sequence = 0
        self._samples = 0

    def _append(self, row: dict) -> None:
        row = dict(row, sequence=self._sequence,
                   monotonic_ns=time.monotonic_ns(), utc=time.time())
        self._sequence += 1
        self._handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')
        # Flushed and synced per row, because the whole point of this log is to
        # survive a process that does not get to finish. A buffered line would
        # make the crash windows exactly the cases the account is missing from.
        self._handle.flush()
        os.fsync(self._handle.fileno())

    def run(self) -> dict:
        self.log.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        previous = None
        with open(self.log, 'a', encoding='utf-8') as handle:
            self._handle = handle
            self._append({'event': 'observer_started', 'target': str(self.target),
                          'interval_seconds': self.interval})
            last_ns = 0
            while time.monotonic() - started < self.deadline:
                state = _sample(self.target)
                self._samples += 1
                key = _comparable(state)
                if key != previous:
                    self._append(dict(state, event='target_state'))
                    previous = key
                last_ns = time.monotonic_ns()
                time.sleep(self.interval)
            self._append({'event': 'observer_stopped', 'samples': self._samples,
                          'last_sample_ns': last_ns})
        return {'samples': self._samples, 'rows': self._sequence,
                'log': str(self.log)}


def main(argv) -> int:
    job = json.loads(Path(argv[1]).read_text(encoding='utf-8'))
    result = {'ok': True, 'error': None, 'error_type': None}
    try:
        observer = Observer(Path(job['target']), Path(job['log']),
                            interval=float(job.get('interval_seconds', 0.002)),
                            deadline=float(job.get('deadline_seconds', 120)))
        result.update(observer.run())
    except BaseException as error:  # noqa: BLE001 - the outcome is the report
        result.update({'ok': False, 'error': str(error)[:2000],
                       'error_type': type(error).__name__})
    Path(job['result']).write_text(
        json.dumps(result, ensure_ascii=False, sort_keys=True, default=str),
        encoding='utf-8')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv))
