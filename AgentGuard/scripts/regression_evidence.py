"""Offline pytest wrapper (Global Constraint 13).

Creates one fresh short-path group directory ``.tmp/ag-XXXXXXXX`` inside the
workbench, runs exactly one pytest argv, and writes separated evidence:

    stdout.log, stderr.log, junit.xml, run.json

run.json carries the exact argv, cwd, wall-clock start/end, timeout, the real
exit code, the result status (PASS / FAIL / TIMEOUT / ERROR) and a code
fingerprint of the allowlist source, test and config files.

The wrapper only ever terminates the single pytest process it started. On
timeout it records TIMEOUT as a non-pass and keeps the partial output.

Fingerprints never include the sealed holdout payloads, credentials, .env or
user data: those paths are excluded by name below. `data` is covered because
migrated case data is functionally part of the system under test; the two
sealed reviewer-holdout payloads are dropped by the exclusion list, so their
bytes are never read, hashed or recorded here.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

WORKBENCH = Path(__file__).resolve().parents[1]

FINGERPRINT_ROOTS = ('agentguard', 'tests', 'scripts', 'data', 'pytest.ini', 'conftest.py')
# ``full-agent-workspace`` is a *runtime* tree by the project's own definition --
# ``scripts/package_current_team.py`` lists it in ``RUNTIME_TREES``, the trees a
# release must never carry -- and the tests write into it. The host runner's
# ``--task`` path calls ``run_host_task``, which resolves the shipped example
# host config's ``control_root`` (``data/v5/full-agent-workspace/control``)
# against the repository root and puts the session, its journal, its trace and
# its checkpoints there: measured, the tree's newest file moved to the moment
# the two ``--task`` nodes ran.
#
# Fingerprinting it made the tree digest depend on how many times the suite had
# already run. That is also measured rather than assumed: two consecutive runs of
# the same sources were six files apart (598 -> 604) with no source edit between
# them. A fingerprint the run mutates cannot say what the run ran against, which
# is the only thing it is for, so the runtime tree is filtered out here.
#
# This changes what the digest *means*, so it is recorded: every fingerprint
# taken before this line is unfiltered (598 files at the time of writing) and is
# not comparable with the 545-file digests from here on.
FINGERPRINT_EXCLUDE = ('reviewer-holdout-20261012', '.env', '__pycache__', '.pyc',
                       'full-agent-workspace')

# The *definition* of the fingerprint is versioned, because a digest without its
# definition cannot be compared with another digest. ``allowlist-v1`` is the
# single post-run tree digest over the unfiltered roots: every record written
# before the ``full-agent-workspace`` exclusion above carries it, and the counts
# recorded under it (571, 598, 604) are not comparable with the counts from v2.
# ``allowlist-v2`` adds the per-file map and the before/after pair.
MANIFEST_VERSION = 'allowlist-v2'
MANIFEST_NAME = 'allowlist-manifest.json'


def snapshot() -> dict:
    """``{relative path: sha256}`` for every allowlist file, filtered by name."""
    entries = {}
    for root_name in FINGERPRINT_ROOTS:
        target = WORKBENCH / root_name
        if target.is_file():
            candidates = [target]
        elif target.is_dir():
            candidates = sorted(p for p in target.rglob('*') if p.is_file())
        else:
            continue
        for path in candidates:
            relative = path.relative_to(WORKBENCH).as_posix()
            if any(token in relative for token in FINGERPRINT_EXCLUDE):
                continue
            entries[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return entries


def digest_of(entries) -> dict:
    """The one-line summary of a snapshot: file count and tree digest."""
    digest = hashlib.sha256()
    for relative in sorted(entries):
        digest.update(relative.encode('utf-8'))
        digest.update(entries[relative].encode('ascii'))
    return dict(files=len(entries), tree_sha256=digest.hexdigest())


def fingerprint() -> dict:
    """sha256 of every allowlist source/test/config file, plus a tree digest."""
    return digest_of(snapshot())


def compare_snapshots(before, after) -> dict:
    """What changed between two snapshots, named file by file.

    A digest pair that differs says only *that* something changed; this says
    *what*, which is the difference between "the tree moved" and "this file was
    written during the run". A same-digest pair is reported as ``identical`` and
    is still not proof that nothing changed *during* the run: a file written and
    restored between the two collections leaves no trace here.
    """
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(name for name in set(before) & set(after)
                     if before[name] != after[name])
    return dict(added=added, removed=removed, changed=changed,
                identical=not (added or removed or changed))


def fresh_group_dir() -> Path:
    base = WORKBENCH / '.tmp'
    base.mkdir(exist_ok=True)
    for _ in range(64):
        candidate = base / ('ag-' + secrets.token_hex(4))
        if not candidate.exists():
            candidate.mkdir()
            return candidate
    raise SystemExit('could not allocate a fresh .tmp/ag-XXXXXXXX group directory')


def probe_writable(directory: Path) -> None:
    """Create, write, read back and delete one probe file and its empty dir."""
    probe_dir = directory / 'writable-probe'
    probe_dir.mkdir()
    probe = probe_dir / 'probe.txt'
    payload = b'agentguard-path-probe-' + secrets.token_bytes(8)
    probe.write_bytes(payload)
    if probe.read_bytes() != payload:
        raise SystemExit('probe read-back differs; refusing to run here')
    probe.unlink()
    probe_dir.rmdir()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', required=True, help='evidence label for this batch')
    parser.add_argument('--timeout', type=float, required=True, help='seconds; TIMEOUT is a non-pass')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command
    if command and command[0] == '--':
        command = command[1:]
    if not command:
        parser.error('a pytest argv is required after --')
    # Windows resolves the executable against PATH, not the child cwd, so a
    # workbench-relative interpreter has to become absolute first.
    launcher = Path(command[0])
    if not launcher.is_absolute():
        resolved = WORKBENCH / launcher
        if resolved.is_file():
            command = [str(resolved), *command[1:]]

    group = fresh_group_dir()
    probe_writable(group)
    basetemp = group / 'p'
    if '--basetemp' not in command:
        command = [*command, '--basetemp', str(basetemp), f'--junitxml={group / "junit.xml"}']

    started = datetime.datetime.now(datetime.timezone.utc)
    # The allowlist is collected on both sides of the run. The pair is what the
    # Task 6 protocol asks for and what a single post-run digest cannot give:
    # which files the run itself wrote.
    allowlist_before = snapshot()
    status, code = 'ERROR', None
    stdout = stderr = b''
    try:
        process = subprocess.Popen(command, cwd=str(WORKBENCH),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = process.communicate(timeout=args.timeout)
            code = process.returncode
            status = 'PASS' if code == 0 else 'FAIL'
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            code = process.returncode
            status = 'TIMEOUT'
    except OSError as error:
        stderr = ('wrapper could not start the command: %s\n' % error).encode('utf-8')
        status = 'ERROR'
    ended = datetime.datetime.now(datetime.timezone.utc)

    (group / 'stdout.log').write_bytes(stdout or b'')
    (group / 'stderr.log').write_bytes(stderr or b'')
    allowlist_after = snapshot()
    comparison = compare_snapshots(allowlist_before, allowlist_after)
    manifest = group / MANIFEST_NAME
    manifest.write_text(json.dumps(dict(
        manifest_version=MANIFEST_VERSION,
        collected_utc=ended.isoformat(),
        roots=list(FINGERPRINT_ROOTS), exclude=list(FINGERPRINT_EXCLUDE),
        before=allowlist_before, after=allowlist_after), ensure_ascii=False, indent=1),
        encoding='utf-8')
    record = dict(group=args.group, argv=command, cwd=str(WORKBENCH),
                  started_utc=started.isoformat(), ended_utc=ended.isoformat(),
                  timeout_seconds=args.timeout, exit_code=code, status=status,
                  junit_xml=str(group / 'junit.xml'), basetemp=str(basetemp),
                  manifest_version=MANIFEST_VERSION, manifest=str(manifest),
                  pre=digest_of(allowlist_before), post=digest_of(allowlist_after),
                  snapshot=comparison,
                  # Kept under its v1 name and meaning: the post-run tree digest.
                  fingerprint=digest_of(allowlist_after))
    (group / 'run.json').write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding='utf-8')

    tail = (stdout or b'').decode('utf-8', 'replace').strip().splitlines()[-25:]
    lines = ['group      : %s' % group]
    lines.append('status     : %s   exit_code=%s   elapsed=%.1fs' % (
        status, code, (ended - started).total_seconds()))
    lines.append('fingerprint: tree_sha256=%s files=%d' % (
        record['fingerprint']['tree_sha256'], record['fingerprint']['files']))
    lines.append('allowlist  : %s   pre=%s post=%s   identical=%s' % (
        MANIFEST_VERSION, record['pre']['tree_sha256'][:8],
        record['post']['tree_sha256'][:8], comparison['identical']))
    if not comparison['identical']:
        for label in ('added', 'removed', 'changed'):
            if comparison[label]:
                lines.append('  %-8s %d: %s' % (label, len(comparison[label]),
                                                ', '.join(comparison[label][:8])))
    lines.append('--- stdout tail ---')
    lines.append('\n'.join(tail))
    if status == 'TIMEOUT':
        lines.append('--- partial stderr tail ---')
        lines.append('\n'.join((stderr or b'').decode('utf-8', 'replace').strip().splitlines()[-25:]))
    # The console summary names the exit code and the elapsed time, which are the
    # two things a reader has to recompute a run's result from. Leaving it only on
    # the terminal made the run directory unable to answer for itself: the audit
    # reader had to be handed a path outside it. Writing the same text into the
    # group keeps the evidence self-contained; the terminal still sees it.
    (group / 'console.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('\n'.join(lines))
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
