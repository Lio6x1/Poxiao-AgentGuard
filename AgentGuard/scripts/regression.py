"""One bounded offline pytest run using the existing evidence-wrapper helpers.

No job scheduler, credential lookup, paid opt-in, or concurrent source editing.
The long regression uses the existing ProcessTree ownership primitive, with a
fixed CPU/commit/PID ceiling and a separately bounded elapsed/output monitor.
"""
import argparse
import ctypes
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
WRAPPER = resource_path(ROOT, 'scripts/regression_evidence.py')
OUTPUT_BYTES = 16 * 1024 * 1024
# This aggregates trusted regression fixtures (four terminal workers / several
# simultaneous MCP labs), not a model/tool worker. Product ProcessLimits stays
# at eight. The launch begins at eight and never has an unbounded PID interval.
AGGREGATE_PIDS = 32
PUBLIC_CONFIGS = ('v6/development-robustness.json', 'v6/record-summary-task.json',
    'v6/host.minimal.json', 'v6/task.minimal.json',
    'v5_agent_capabilities.json', 'v5_agent_delegation.example.json',
    'v5_agent_host.codex.json', 'v5_agent_host.example.json', 'v5_agent_memory_profile.json',
    'v5_agent_models.example.json', 'v5_agent_models.scripted.example.json',
    'v5_agent_policy.example.json', 'v5_agent_scripted_transcript.example.json',
    'v5_agent_security_resources.example.json', 'v5_agent_task.example.json',
    'v5_agent_test_manifest.json', 'v5_agent_tools.example.json')


def checked_source(path):
    relative = path.relative_to(ROOT).as_posix()
    if re.search(r'holdout|seal|private|(?:^|/)\.env|__pycache__|(?:^|/)\.tmp', relative, re.I):
        raise ValueError('protected fingerprint source')
    for ancestor in (path, *path.parents):
        if ancestor.exists() and (ancestor.is_symlink() or getattr(ancestor.lstat(), 'st_file_attributes', 0) & 0x400):
            raise ValueError('fingerprint path is a reparse point')
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError('bounded regular fingerprint source required')
    return relative


def aggregate_pid_limit(tree):
    """Bound the outer pytest collection only; do not alter product ceilings."""
    from agentguard.core.model_process import ExtendedLimits
    desired = ExtendedLimits()
    if not tree._kernel.QueryInformationJobObject(tree._job, 9, ctypes.byref(desired), ctypes.sizeof(desired), None):
        raise RuntimeError('regression aggregate limit unavailable')
    if (desired.basic.flags & 0x2208 != 0x2208 or desired.job_memory != 3072 * 1024 ** 2
            or desired.basic.active_process_limit != 8):
        raise RuntimeError('initial bounded regression ownership mismatch')
    desired.basic.active_process_limit = AGGREGATE_PIDS
    if not tree._kernel.SetInformationJobObject(tree._job, 9, ctypes.byref(desired), ctypes.sizeof(desired)):
        raise RuntimeError('regression aggregate PID limit unavailable')
    actual = ExtendedLimits()
    if (not tree._kernel.QueryInformationJobObject(tree._job, 9, ctypes.byref(actual), ctypes.sizeof(actual), None)
            or actual.basic.flags != desired.basic.flags or actual.job_memory != desired.job_memory
            or actual.basic.active_process_limit != AGGREGATE_PIDS):
        raise RuntimeError('regression aggregate PID readback mismatch')


def snapshot():
    """Fresh positive source inventory; refusal precedes content I/O."""
    found = {}
    candidates = []
    for directory in ('agentguard', 'scripts', 'tests', 'judge_ui'):
        candidates.extend((resource_path(ROOT, directory)).rglob('*.py'))
        if directory == 'scripts':
            candidates.extend((resource_path(ROOT, directory)).rglob('*.ps1'))
    candidates.extend((resource_path(ROOT, 'data/v5/algorithms')).rglob('*.py'))
    candidates.extend((resource_path(ROOT, 'data/v5/algorithms')).rglob('*.json'))
    candidates.append(resource_path(ROOT, 'data/frozen/essence-builder.py.txt'))
    # Candidate identity metadata is part of the reviewed source: the manifest and
    # parameter schema are hashed by the algorithm registration itself.
    algorithms = resource_path(ROOT, 'agentguard/core/algorithms')
    if algorithms.is_dir():
        candidates.extend(algorithms.rglob('manifest.json'))
        candidates.extend(algorithms.rglob('parameters.schema.json'))
    # v6.3 Host profiles are source-identity inputs: the algorithm id and the two
    # source-extension switches are frozen into the plan/run evidence.
    candidates.extend((resource_path(ROOT, 'data/v6_3')).glob('*.json'))
    # v6.4's unified algorithm parameters, Host profile, selected scope/manifest
    # and operator/report code are source-identity inputs too. The pending
    # authorization and the freeze record are deliberately not included: they
    # certify this tree and must not be part of what the tree digest covers.
    candidates.extend((resource_path(ROOT, 'data/v6_4')).glob('*.json'))
    # v7's UI and public role profiles are executable composition inputs too.
    # Historical result projections are bound separately in the integration receipt.
    candidates.extend((resource_path(ROOT, 'data/current')).glob('*.json'))
    for assets in ('judge_ui/assets', 'agentguard/core/workbench_assets', 'judge_ui/workbench_assets'):
        for extension in ('*.html', '*.js', '*.css'):
            candidates.extend((resource_path(ROOT, assets)).glob(extension))
    candidates.extend((resource_path(ROOT, 'docs/history/v6_4')).glob('*.py'))
    candidates.extend((resource_path(ROOT, 'docs/history/v6_4')).glob('SELECTED_*.json'))
    candidates.extend(resource_path(ROOT, 'data', name) for name in PUBLIC_CONFIGS)
    # Accepted builtin workflows are executable-composition source inputs,
    # never old run output or arbitrary user-installed private manifests.
    candidates.extend(ROOT/'data/examples/agent_skills'/name/'manifest.json'
        for name in ('research_report','code_check'))
    candidates.extend(resource_path(ROOT, name) for name in ('.gitignore', 'pytest.ini', 'requirements-agent-full.lock.txt',
        'requirements-agent-full.txt', 'requirements.txt',
        'data/v5_api_model_profile.json', 'deploy/codex-exec/Dockerfile', 'deploy/codex-exec/.dockerignore',
        'deploy/codex-exec/receiver.py', 'deploy/codex-net-init/Dockerfile',
        'deploy/codex-net-init/.dockerignore', 'deploy/codex-net-init/init_helper.py',
        'scripts/regression_evidence.py'))
    for path in sorted(set(candidates)):
        relative = path.relative_to(ROOT).as_posix()
        if re.search(r'holdout|seal|private|(?:^|/)\.env|__pycache__|(?:^|/)\.tmp', relative, re.I):
            continue
        if not path.exists():
            continue
        checked_source(path)
        found[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


# The one reviewed deadline. It is also the default: the suite no longer fits
# User explicitly extended this ceiling to 7200 s on 2026-10-22. It did not fit
# in 2700 s (r4 measured 2667.8 s; the 2026-10-20 closeout run reached 76% at
# 2700 s and produced no usable result), so a caller that does not ask for
# anything gets the complete window instead of a silent TIMEOUT.
REGRESSION_DEADLINE_SECONDS = 7200


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', required=True)
    parser.add_argument('--timeout', type=int,
                        default=REGRESSION_DEADLINE_SECONDS)
    parser.add_argument('--collect-only', action='store_true')
    parser.add_argument('nodes', nargs='*')
    args = parser.parse_args()
    # Only the deadline may move, and never past the reviewed ceiling. The
    # memory, PID, CPU and output bounds stay unchanged. A caller may lower
    # it for a bounded subset; it may not exceed the reviewed ceiling.
    if not 1 <= args.timeout <= REGRESSION_DEADLINE_SECONDS:
        parser.error('regression deadline may only be lowered or raised to the reviewed '
                     '%d s ceiling' % REGRESSION_DEADLINE_SECONDS)
    # The protected-name guard exists for sealed payloads, not for test modules
    # that happen to contain the word "holdout". These two reviewed modules are
    # the only exact exceptions: the first skips its sealed-data integrity tests
    # unless the separately authorized audit switch is present (this wrapper
    # strips it), and the second uses synthetic cases only. No other path gains
    # an exception and the encrypted payloads remain outside every snapshot.
    reviewed_holdout_tests = frozenset({
        'tests/test_reviewer_holdout_data.py',
        'tests/test_holdout_eval.py',
    })
    for node in args.nodes:
        relative = node.split('::', 1)[0]
        protected_name = re.search(r'holdout|seal|private', relative, re.I)
        if (not re.fullmatch(r'tests/(?:agent_acceptance/test_)?[A-Za-z0-9_-]+\.py', relative)
                or protected_name and relative not in reviewed_holdout_tests):
            parser.error('explicit public test paths only; no paid/component switches')
    checked_source(WRAPPER)  # Must precede loading/executing the helper module.
    spec = importlib.util.spec_from_file_location('existing_regression_evidence_helpers', WRAPPER)
    helpers = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helpers)
    group = helpers.fresh_group_dir()
    before, after, snapshot_failure = None, None, None
    started = datetime.datetime.now(datetime.timezone.utc)
    try:
        before = snapshot()
    except Exception as error:
        snapshot_failure = type(error).__name__
    env_names = ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'USERPROFILE', 'LOCALAPPDATA')
    env = {name: os.environ[name] for name in env_names if name in os.environ}
    # unittest/tempfile users and their children must use this run's directory,
    # rather than opening handles through a host profile outside the workspace.
    temporary = group / 'temp'
    temporary.mkdir()
    env['TEMP'] = env['TMP'] = str(temporary)
    env['AGENTGUARD_REGRESSION_NO_PAID_API'] = '1'
    # Windows MAX_PATH (260) is not enabled on every host. pytest's tmp_path
    # fixtures stage session state under deeply nested fixture paths, which this
    # worktree's own path already consumes most of. Keep the run evidence in the
    # group directory, but put pytest's base temp on the repository drive's
    # short root; remove it afterwards. When that root is unavailable, fall back
    # to the in-group directory unchanged.
    basetemp = group / 'p'
    short_base = None
    if ROOT.drive:
        candidate = Path(ROOT.drive + os.sep) / 'agp' / group.name
        try:
            candidate.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        else:
            short_base = basetemp = candidate
    # Fixed interpreter and regression args; credentials/legacy opt-ins absent.
    command = [sys.executable, '-B', '-X', 'utf8', '-m', 'pytest', '-q',
               *(['--collect-only'] if args.collect_only else []), *(args.nodes or ['tests']),
               '--basetemp', str(basetemp), '--junitxml=' + str(group / 'junit.xml')]
    from agentguard.core.process_tree import ProcessTree
    from agentguard.core.model_process import CpuLimits
    from agentguard.core.safety import capture_capacity, GIB
    def reserve_lost():
        capacity = capture_capacity(ROOT)
        return (capacity.free_memory_bytes is None or capacity.free_memory_bytes < 4 * GIB
                or capacity.free_disk_bytes is None or capacity.free_disk_bytes < 4 * GIB)
    status, failure, code, tree, limits = 'ERROR', None, None, None, None
    cleanup_failure, output_failure, output_size = None, None, None
    (group / 'started.json').write_text(json.dumps(dict(argv=command, cwd=str(ROOT),
        started_utc=started.isoformat(), pre=None if before is None else helpers.digest_of(before),
        snapshot_failure_type=snapshot_failure), ensure_ascii=False, indent=2), encoding='utf-8')
    stdout = (group / 'stdout.log').open('xb')
    stderr = (group / 'stderr.log').open('xb')
    try:
        if before is None:
            status, failure = 'BLOCKED', 'pre-run fingerprint unavailable'
            raise RuntimeError('pre-run fingerprint unavailable')
        if reserve_lost():
            status, failure = 'BLOCKED', '4GiB desktop reserve unavailable'
            raise RuntimeError('4GiB desktop reserve unavailable')
        tree = ProcessTree(command, memory_mib=3072, pids=8, shell=False, stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, env=env, cwd=ROOT, close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        aggregate_pid_limit(tree)
        # ProcessTree resumes after ownership assignment. The fixed trusted
        # pytest child receives no model text; no unsafe payload can run here.
        cpu_count = os.cpu_count()
        if not cpu_count:
            raise RuntimeError('CPU capacity unavailable')
        desired = CpuLimits(0x1 | 0x4, max(1, min(10000, int(2 * 10000 / cpu_count))))
        if not tree._kernel.SetInformationJobObject(tree._job, 15, ctypes.byref(desired), ctypes.sizeof(desired)):
            raise RuntimeError('regression CPU cap could not be set')
        actual = CpuLimits()
        if (not tree._kernel.QueryInformationJobObject(tree._job, 15, ctypes.byref(actual), ctypes.sizeof(actual), None)
                or actual.flags != desired.flags or actual.rate != desired.rate):
            raise RuntimeError('regression CPU cap readback mismatch')
        limits = dict(tree.resource_limits(), cpu_hard_cap=True, cpu_rate_basis_points=actual.rate)
        deadline = time.monotonic() + args.timeout
        while tree.process.poll() is None:
            if time.monotonic() >= deadline:
                status, failure = 'TIMEOUT', 'fixed regression deadline reached'
                break
            if reserve_lost():
                status, failure = 'BLOCKED', '4GiB desktop reserve unavailable'
                break
            if sum((group / name).stat().st_size for name in ('stdout.log', 'stderr.log')) > OUTPUT_BYTES:
                status, failure = 'BLOCKED', 'bounded regression output exhausted'
                break
            time.sleep(.2)
        else:
            code = tree.process.returncode
            status = 'PASS' if code == 0 else 'FAIL'
    except Exception as error:
        failure = failure or type(error).__name__
    finally:
        if tree is not None:
            try:
                limits = dict(limits or {}, **tree.resource_limits())
            except Exception:
                pass  # Initial verified limits remain; no final peak claim.
            try:
                tree.close()
            except Exception as error:
                cleanup_failure = type(error).__name__
            finally:
                if code is None and tree.process is not None:
                    code = tree.process.returncode
        for stream in (stdout, stderr):
            try:
                stream.close()
            except Exception as error:
                cleanup_failure = cleanup_failure or type(error).__name__
        if short_base is not None:
            try:
                shutil.rmtree(short_base, ignore_errors=True)
            except Exception as error:
                cleanup_failure = cleanup_failure or type(error).__name__
    if cleanup_failure or tree is not None and not tree.cleanup_confirmed:
        status, failure = 'UNKNOWN', 'owned cleanup unconfirmed'
    try:
        output_size = sum((group / name).stat().st_size for name in ('stdout.log', 'stderr.log'))
        if output_size > OUTPUT_BYTES and status != 'UNKNOWN':
            status, failure = 'BLOCKED', 'bounded regression output exhausted'
    except Exception as error:
        output_failure = type(error).__name__
        if status != 'UNKNOWN':
            status, failure = 'BLOCKED', 'final output measurement unavailable'
    if before is not None:
        try:
            after = snapshot()
        except Exception as error:
            snapshot_failure = type(error).__name__
    comparison = (helpers.compare_snapshots(before, after) if before is not None and after is not None
                  else {'identical': None})
    if comparison['identical'] is not True and status != 'UNKNOWN':
        status, failure = 'BLOCKED', 'source fingerprint unavailable or changed'
    record = {'group': args.group, 'argv': command, 'cwd': str(ROOT), 'status': status,
        'failure': failure, 'exit_code': code, 'started_utc': started.isoformat(),
        'ended_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'timeout_seconds': args.timeout,
        'manifest_version': 'codex-source-allowlist-v2',
        'pre': None if before is None else helpers.digest_of(before),
        'post': None if after is None else helpers.digest_of(after), 'snapshot': comparison, 'kernel_limits': limits,
        'cleanup_failure_type': cleanup_failure, 'snapshot_failure_type': snapshot_failure,
        'output_failure_type': output_failure, 'output_bytes': output_size, 'output_limit_bytes': OUTPUT_BYTES,
        'output_limit_scope': 'periodic observation plus final gate, not a hard disk-write quota',
        'aggregate_scope': 'trusted pytest fixtures only; product ProcessLimits PID ceiling remains eight',
        'cleanup_confirmed': tree is not None and tree.cleanup_confirmed,
        'paid_api_policy': 'product pre-send refusal inherited; no credential environment; Python public socket refusal in pytest',
        'component_opt_in': False, 'live_opt_in': False}
    (group / 'allowlist-manifest.json').write_text(json.dumps({'before': before, 'after': after}, indent=2), encoding='utf-8')
    (group / 'run.json').write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({'directory': str(group), 'status': status, 'exit_code': code, 'cleanup_confirmed': record['cleanup_confirmed']}), flush=True)
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
