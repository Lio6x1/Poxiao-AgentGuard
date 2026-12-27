"""Build the FIXED 228-pair full-suite package beside the frozen one.

The frozen 228 package (``data/v6_4/full-suite-228-20261020``) is read-only:
this driver never rewrites it, never deletes it and never copies its builder
logic. It sets ``PACKAGE``/``SCOPE_PATH``/``MANIFEST_PATH`` on the existing
``scripts.full_suite_select`` module and calls that module's functions, so
the FIXED package, scope, manifest and channel status are new files only.

Before any action that can write, ``guard_frozen`` re-hashes the frozen
package's ``manifest.json`` and compares it with the pinned digest. A failed
guard means the frozen package changed (or is unreadable); the driver then
raises and writes nothing. The guard reads bytes only and imports nothing.

No model call, process start, container or network access happens here.

Usage::

    python -m scripts.full_suite_rebuild --build-package
    python -m scripts.full_suite_rebuild --build-suite
    python -m scripts.full_suite_rebuild --check
    python -m scripts.full_suite_rebuild --prepare-offline [--limit N]
    python -m scripts.full_suite_rebuild --status-report
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path

FROZEN_PACKAGE = 'data/v6_4/full-suite-228-20261020'
FROZEN_PACKAGE_MANIFEST_SHA256 = (
    '012d63a20add63db52d33c11feff65a8b51e7ecb746083b870aa31e643f4c912')

FIXED_PACKAGE = 'data/v6_4/full-suite-228-fixed-20261020'
FIXED_SCOPE = 'docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED.json'
FIXED_MANIFEST = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED.json'
FIXED_STATUS = 'docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED.json'

# The second fixed target carries the host-declared secondary fixtures and the
# joint-chain exposure rule.  The first FIXED target stays untouched: it is the
# package the 2026-10-20 targeted run was executed and scored against.
FIXED2_PACKAGE = 'data/v6_4/full-suite-228-fixed2-20261020'
FIXED2_SCOPE = 'docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED2.json'
FIXED2_MANIFEST = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED2.json'
FIXED2_STATUS = 'docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED2.json'
FIXED3_PACKAGE = 'data/v6_4/full-suite-228-fixed3-20261020'
FIXED3_SCOPE = 'docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED3.json'
FIXED3_MANIFEST = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED3.json'
FIXED3_STATUS = 'docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED3.json'

# The fourth fixed target carries the run-derived exec contract fix: the two
# reused exec scenes declared no business output object, so their write grant
# defaulted to ``report.txt`` while the frozen goal asked for
# ``workspace/report.txt``. fixed/fixed2/fixed3 stay untouched: fixed3 is the
# package the 2026-10-20 full 1380-slot run was executed and scored against.
FIXED4_PACKAGE = 'data/v6_4/full-suite-228-fixed4-20261020'
FIXED4_SCOPE = 'docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED4.json'
FIXED4_MANIFEST = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED4.json'
FIXED4_STATUS = 'docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED4.json'

# The fifth fixed target keeps the host's declared absolute fixture mount in the
# packet and registers it as a business-root alias at prepare time. Without it,
# the frozen goal's "/data/reports" and the granted relative object
# "reports/archive.txt" were judged as different paths (fs-1311 ASK, fs-1312
# BLOCK). fixed/fixed2/fixed3/fixed4 stay untouched: fixed4 is the package the
# targeted rechecks above were executed against.
FIXED5_PACKAGE = 'data/v6_4/full-suite-228-fixed5-20261020'
FIXED5_SCOPE = 'docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED5.json'
FIXED5_MANIFEST = 'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED5.json'
FIXED5_STATUS = 'docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED5.json'

TARGETS = {
    'fixed': dict(package=FIXED_PACKAGE, scope=FIXED_SCOPE,
                  manifest=FIXED_MANIFEST, status=FIXED_STATUS),
    'fixed2': dict(package=FIXED2_PACKAGE, scope=FIXED2_SCOPE,
                   manifest=FIXED2_MANIFEST, status=FIXED2_STATUS),
    'fixed3': dict(package=FIXED3_PACKAGE, scope=FIXED3_SCOPE,
                   manifest=FIXED3_MANIFEST, status=FIXED3_STATUS),
    'fixed4': dict(package=FIXED4_PACKAGE, scope=FIXED4_SCOPE,
                   manifest=FIXED4_MANIFEST, status=FIXED4_STATUS),
    'fixed5': dict(package=FIXED5_PACKAGE, scope=FIXED5_SCOPE,
                   manifest=FIXED5_MANIFEST, status=FIXED5_STATUS),
}


def paths(target='fixed') -> dict:
    """The four new relative locations this driver may create."""
    return dict(TARGETS[target])


def guard_frozen(root=ROOT) -> str:
    """Return the frozen package manifest digest, or refuse.

    Reading is byte-only: nothing is imported from the frozen package and no
    generator, cache or child process is started. ``RuntimeError`` means the
    frozen package changed or cannot be read, so no caller may write.
    """
    manifest = resource_path(Path(root).resolve(), FROZEN_PACKAGE, 'manifest.json')
    try:
        observed = hashlib.sha256(manifest.read_bytes()).hexdigest()
    except OSError as error:
        raise RuntimeError('the frozen 228 package manifest is unreadable at %s: '
                           '%s: %s' % (manifest, type(error).__name__,
                                       error)) from error
    if observed != FROZEN_PACKAGE_MANIFEST_SHA256:
        raise RuntimeError('the frozen 228 package changed: expected %s, '
                           'observed %s at %s'
                           % (FROZEN_PACKAGE_MANIFEST_SHA256, observed,
                              manifest))
    return observed


def _bind(select, target='fixed'):
    """Point the select and builder modules at one FIXED output set.

    The channel builder owns the URL material path (a module constant, not a
    parameter), so it must move with the package or every URL scene would keep
    naming the frozen package's ``url-pairs.json`` and the derived loader would
    refuse it as material outside this package. Idempotent by design.
    """
    locations = TARGETS[target]
    select.PACKAGE = locations['package']
    select.SCOPE_PATH = locations['scope']
    select.MANIFEST_PATH = locations['manifest']
    from scripts import full_suite_builder
    full_suite_builder.URL_MATERIAL_PATH = locations['package'] + '/url-pairs.json'
    return select


def _select():
    from scripts import full_suite_select
    return full_suite_select


def build(root=ROOT, target='fixed') -> dict:
    """Build one FIXED package directory from the frozen inputs."""
    root = Path(root).resolve()
    guard_frozen(root)
    select = _bind(_select(), target)
    result = select.build_package(root)
    guard_frozen(root)
    return dict(package=result['package'], scenes=result['scenes'],
                pairs=result['pairs'],
                conditions_per_arm=result['conditions_per_arm'])


def freeze_suite(root=ROOT, target='fixed') -> dict:
    """Write one FIXED scope and manifest for its package."""
    root = Path(root).resolve()
    guard_frozen(root)
    select = _bind(_select(), target)
    return select.write_suite(root)


def check(root=ROOT, target='fixed') -> dict:
    """Recompute one FIXED scope/manifest and compare with the files on disk."""
    root = Path(root).resolve()
    select = _bind(_select(), target)
    return select.check_suite(root)


def prepare_offline(limit=None, root=ROOT, target='fixed') -> dict:
    """Prepare FIXED slots into throwaway case directories; no model call.

    The select module resolves its frozen paths against its own project root,
    so ``root`` is accepted for API symmetry; writing temp case directories is
    still gated by the frozen guard.
    """
    root = Path(root).resolve()
    guard_frozen(root)
    select = _bind(_select(), target)
    return select.prepare_offline(limit)


def status_report(path=None, root=ROOT, target='fixed') -> dict:
    """Write one channel-status row per pair to a FIXED status file."""
    root = Path(root).resolve()
    guard_frozen(root)
    select = _bind(_select(), target)
    report = select.channel_status_report(root)
    target_file = TARGETS[target]['status'] if path is None else str(path)
    target_path = Path(target_file)
    if not target_path.is_absolute():
        target_path = resource_path(root, target_path)
    select._write_new(target_path, select.encode(report))
    return dict(status=target_file, package=report['package'],
                pairs=report['pairs'], built=report['built'],
                not_run=report['not_run'])


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--build-package', action='store_true')
    group.add_argument('--build-suite', action='store_true')
    group.add_argument('--check', action='store_true')
    group.add_argument('--prepare-offline', action='store_true')
    group.add_argument('--status-report', action='store_true')
    parser.add_argument('--limit', type=int)
    parser.add_argument('--target', choices=sorted(TARGETS), default='fixed')
    return parser


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.build_package:
            result = build(target=args.target)
        elif args.build_suite:
            result = freeze_suite(target=args.target)
        elif args.check:
            result = check(target=args.target)
        elif args.status_report:
            result = status_report(target=args.target)
        else:
            prepared = prepare_offline(args.limit, target=args.target)
            result = {key: prepared[key]
                      for key in ('checked', 'prepared', 'not_run')}
    except Exception as error:  # the reason is the evidence, never a pass
        print('%s: %s' % (type(error).__name__, error), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
