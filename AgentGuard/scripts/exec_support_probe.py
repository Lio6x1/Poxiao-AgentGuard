"""F10a Execution Support Probe (execution-details §E).

Evaluates the feasibility of container execution isolation, tracer collection,
syscall support matrix, and network boundary under Linux x86_64 container runtime.

Usage:
    python -m scripts.exec_support_probe --output <directory> [--config <host.json>]

Status vocabulary
-----------------
``pass``      the phase's own property was measured, and it held.
``no-go``     the phase's own property was measured, and it did not hold.
``not-run``   a prerequisite was absent, so the property was never measured.
``error``     the probe itself could not be carried out (no runtime, no image,
              a container that would not start, an unexplained timeout).
``unknown``   it ran, and the observation does not settle the property.

Only ``pass`` is a positive result, and only ``pass`` for a property the phase
actually measured. The distinctions exist because collapsing them is how a
probe that never executed gets read as a probe that succeeded: "the tracer is
absent, so tracing is impossible" and "tracing was attempted and refused" are
different findings, and neither is "tracing works". ``error`` and ``not-run``
always carry a blocker, so a run whose prerequisites were missing cannot come
out as ``go``.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from agentguard.infrastructure.resources import resource_path

DEFAULT_IMAGE = 'ubuntu:24.04'

PASS = 'pass'
NO_GO = 'no-go'
NOT_RUN = 'not-run'
ERROR = 'error'
UNKNOWN = 'unknown'

#: Printed by a shell that has already started. If it does not come back, the
#: container did not run at all, which is a fact about the probe rather than
#: about anything inside the image -- so it must never be read as a finding.
SENTINEL = 'AGENTGUARD-PROBE-SHELL-OK'

#: The hardened flags the product's own exec path uses
#: (``agentguard/core/safety.py``). A probe that measures isolation with weaker
#: flags would not describe the thing it claims to describe.
PRODUCT_EXEC_FLAGS = [
    '--network', 'none',
    '--ipc', 'private',
    '--cgroupns', 'private',
    '--read-only',
    '--user', '1000:1000',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
]


def _run_cmd(cmd: list[str], *, timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            encoding='utf-8', errors='replace'
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, '', 'timed out after %d seconds' % timeout
    except Exception as exc:
        return -1, '', str(exc)


def _could_not_run(reason: str) -> str:
    """The sentence used when the probe did not manage to run its own check."""
    return ('the probe could not be carried out, so nothing about this phase was '
            'measured: ' + reason)



def probe_e1_environment(image_id: str) -> dict:
    """E1: Environment, Docker runtime, and unprivileged UID capabilities."""
    info = {'phase': 'E1_environment_and_uid', 'status': UNKNOWN, 'checks': [], 'blockers': []}

    # Check docker availability
    docker_bin = shutil.which('docker')
    if not docker_bin:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run('the docker CLI is not on PATH'))
        return info

    code, stdout, stderr = _run_cmd(['docker', 'version', '--format', '{{json .}}'])
    if code != 0:
        info['status'] = ERROR
        info['blockers'].append(
            _could_not_run('the docker daemon is not running or not reachable: ' + stderr))
        return info

    code_os, stdout_os, _ = _run_cmd(['docker', 'version', '--format', '{{.Server.Os}}/{{.Server.Arch}}'])
    code_ver, stdout_ver, _ = _run_cmd(['docker', 'version', '--format', '{{.Server.Version}}'])
    os_arch = stdout_os if code_os == 0 and stdout_os else 'unknown'
    server_ver = stdout_ver if code_ver == 0 and stdout_ver else 'unknown'
    info['server_os_arch'] = os_arch
    info['server_version'] = server_ver
    info['checks'].append({'name': 'docker_server_running', 'ok': True, 'os_arch': os_arch, 'version': server_ver})
    if 'linux' not in os_arch.lower() or '64' not in os_arch:
        info['blockers'].append('server OS/arch is not linux/x86_64: ' + os_arch)

    # Test running container with UID=1000, cap-drop ALL, NoNewPrivs
    test_cmd = [
        'docker', 'run', '--rm',
        '--user', '1000:1000',
        '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges',
        image_id,
        'sh', '-c', 'echo %s; id -u; id -g; grep -i CapEff /proc/self/status' % SENTINEL
    ]
    code, stdout, stderr = _run_cmd(test_cmd, timeout=20)
    if SENTINEL not in stdout:
        # No sentinel means the shell never ran: a missing image, a missing
        # binary or a container that would not start. That says nothing about
        # uid or capabilities, so it is an error, not a no-go.
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'a container did not start from image %s (docker exit %d: %s)'
            % (image_id, code, stderr)))
        return info

    lines = [line for line in stdout.splitlines() if line.strip() != SENTINEL]
    uid = lines[0].strip() if len(lines) > 0 else ''
    gid = lines[1].strip() if len(lines) > 1 else ''
    capeff_line = [l for l in lines if 'CapEff' in l]
    capeff = capeff_line[0].split(':')[-1].strip() if capeff_line else ''

    uid_ok = (uid == '1000')
    gid_ok = (gid == '1000')
    cap_ok = (capeff == '0000000000000000')

    info['checks'].append({'name': 'uid_is_1000', 'ok': uid_ok, 'observed': uid})
    info['checks'].append({'name': 'gid_is_1000', 'ok': gid_ok, 'observed': gid})
    info['checks'].append({'name': 'capabilities_empty', 'ok': cap_ok, 'observed': capeff})

    if uid_ok and gid_ok and cap_ok:
        info['status'] = PASS
    else:
        info['status'] = NO_GO
        info['blockers'].append('unprivileged kernel boundaries not verified: uid=%s, cap=%s' % (uid, capeff))

    return info


def probe_e2_tracer_collection(image_id: str) -> dict:
    """E2: Trusted tracer collection and tamper resistance without privilege escalation.

    Two facts are kept apart, because the earlier version merged them and
    reported a phase that had never been exercised:

    * the tracer is *absent from the image* -- a prerequisite is missing, so the
      property was never measured (``not-run``);
    * the tracer is present and the attempt *failed* -- measured, adverse
      (``no-go``).

    The failure reason is quoted as observed and nothing is inferred from it. An
    ``EPERM`` in a container with ``--cap-drop ALL`` has more than one possible
    cause, and the previous text asserted one of them (a kernel
    ``ptrace_scope`` requirement) as if it had been established. It had not.
    """
    info = {'phase': 'E2_tracer_collection_and_tamper_resistance', 'status': UNKNOWN,
            'checks': [], 'blockers': []}

    # One shell run settles both questions at once: the sentinel says the shell
    # started, and the path says whether the tracer exists in this image.
    code, stdout, stderr = _run_cmd(
        ['docker', 'run', '--rm', image_id, 'sh', '-c',
         'echo %s; command -v strace || true' % SENTINEL])
    if SENTINEL not in stdout:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'a container did not start from image %s (docker exit %d: %s)'
            % (image_id, code, stderr)))
        return info

    strace_path = next((line.strip() for line in stdout.splitlines()
                        if line.strip() and line.strip() != SENTINEL), '')
    strace_present = bool(strace_path)
    info['checks'].append({'name': 'strace_binary_present_in_image', 'ok': strace_present,
                           'path': strace_path or None})

    if not strace_present:
        # The prerequisite is missing: the tracing test below never ran. Saying
        # "no-go" here would report a measurement that did not happen.
        info['status'] = NOT_RUN
        info['blockers'].append(
            'the tracer was never exercised: image %s has no strace binary, so the '
            'unprivileged-tracing check did not run. It is not evidence that tracing '
            'is impossible, and it is not evidence that it works.' % image_id)
        return info

    trace_cmd = [
        'docker', 'run', '--rm',
        '--user', '1000:1000',
        '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges',
        image_id,
        'sh', '-c', 'echo %s; strace -o /tmp/trace.log /bin/echo test' % SENTINEL
    ]
    code, stdout, stderr = _run_cmd(trace_cmd, timeout=15)
    if SENTINEL not in stdout:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'the tracing container did not start from image %s (docker exit %d: %s)'
            % (image_id, code, stderr)))
        return info

    unprivileged_ok = (code == 0)
    info['checks'].append({
        'name': 'unprivileged_strace_execution',
        'ok': unprivileged_ok,
        'exit_code': code,
        'stderr': stderr
    })

    if unprivileged_ok:
        info['status'] = PASS
    else:
        info['status'] = NO_GO
        # Observed error only. No cause is asserted, and no capability is added
        # and no seccomp/syscall policy is relaxed to make this pass.
        info['blockers'].append(
            'unprivileged tracing failed under UID 1000 with --cap-drop ALL; the '
            'observed error was: %s (exit %d). The cause was not determined here, '
            'and this probe does not change any security option to obtain one.'
            % (stderr or '(no stderr)', code))

    return info


def probe_e3_support_matrix(root: Path) -> dict:
    """E3: Evaluate system call support matrix coverage.

    This phase reads a *declaration*. It does not execute a single syscall, so
    the most it can establish is that the declaration exists and parses. The
    earlier version reported ``pass`` for that, under a phase name that promises
    coverage -- which read as though decode/deny behaviour had been confirmed.
    The status is now ``unknown`` and the phase says in its own evidence what was
    and was not checked.
    """
    info = {'phase': 'E3_syscall_support_matrix', 'status': UNKNOWN, 'checks': [],
            'blockers': [],
            'scope_note': ('this phase evaluates a declared matrix. It runs no '
                           'syscall, so no declared decode or deny behaviour is '
                           'confirmed here.')}

    matrix_path = resource_path(root, 'data', 'v5_exec_support_matrix.example.json')
    if not matrix_path.is_file():
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'the matrix that was to be evaluated does not exist: '
            'data/v5_exec_support_matrix.example.json'))
        return info

    try:
        data = json.loads(matrix_path.read_text(encoding='utf-8'))
        rows = data.get('matrix', [])
        info['declared_syscall_count'] = len(rows)

        decoded = [r for r in rows if r.get('deny_or_decode') == 'decode']
        denied = [r for r in rows if r.get('deny_or_decode') == 'deny']
        gaps = [r for r in rows if r.get('deny_or_decode') == 'gap']

        info['decoded_count'] = len(decoded)
        info['denied_count'] = len(denied)
        info['gap_count'] = len(gaps)
        info['declared_gaps'] = [{'syscall': g.get('syscall_or_effect'), 'reason': g.get('gap_reason')} for g in gaps]

        info['checks'].append({'name': 'declaration_file_parses', 'ok': True, 'count': len(rows)})
        info['unverified'] = [
            'that any declared "deny" entry is actually denied at runtime',
            'that any declared "decode" entry is actually decoded at runtime',
            'that the declaration covers the syscalls this host actually emits',
        ]
    except Exception as exc:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run('the declared matrix could not be parsed: '
                                               + str(exc)))

    return info


def probe_e4_network_boundary(image_id: str) -> dict:
    """E4: what the product's current exec network configuration actually observes.

    What changed, and why the previous version could not be believed:

    * it ran ``nc ... 8.8.8.8 53 || echo network_unreachable`` and then computed
      ``blocked = 'network_unreachable' in stdout or code != 0``. That expression
      is true when the tool is missing, when the target is dead, and when the
      isolation works -- three different findings collapsed into one PASS;
    * it hardcoded ``ubuntu:24.04`` and ignored ``--image``;
    * it created an ``--internal`` network, which is *not* what the product uses.
      ``agentguard/core/safety.py`` runs payloads with ``--network none``. A probe
      of a configuration the product does not run describes nothing about it.

    So this phase now measures the configuration the product actually uses and
    reports only what the container's own view shows. It creates no network, it
    uses no public destination, and it does not treat an error string as
    evidence.

    What it can and cannot settle:

    * observed directly -- whether a default route exists, and whether any
      interface other than loopback exists;
    * **not** settled -- that no public egress is possible (P1), that the host is
      unreachable (P2), and that a designated receiver is reachable while others
      are not (P3). ``--network none`` removes the interface, so it also forbids
      the designated receiver: it is not evidence for P3, whose positive half
      belongs to F11 and has not been built. These stay listed as unverified
      rather than being inferred from the configuration being present.
    """
    info = {'phase': 'E4_network_boundary', 'status': UNKNOWN, 'checks': [],
            'blockers': [], 'unverified': [], 'limitations': []}

    info['configuration_under_test'] = {
        'flags': list(PRODUCT_EXEC_FLAGS),
        'source': 'agentguard/core/safety.py (the product exec path)',
        'image': image_id,
    }

    script = (
        'echo %s\n'
        'echo "== interfaces =="\n'
        'cat /proc/net/dev\n'
        'echo "== routes =="\n'
        'cat /proc/net/route\n'
        'echo "== ip addr =="\n'
        '(ip -o addr || echo "ip command unavailable")\n'
        'echo "== ip route =="\n'
        '(ip route || echo "no route table")\n'
    ) % SENTINEL
    cmd = (['docker', 'run', '--rm'] + PRODUCT_EXEC_FLAGS + [image_id, 'sh', '-c', script])
    code, stdout, stderr = _run_cmd(cmd, timeout=30)

    if SENTINEL not in stdout:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'no container started under the product flags from image %s '
            '(docker exit %d: %s)' % (image_id, code, stderr)))
        return info

    # Raw observations are kept verbatim so the classification below can be
    # re-derived from them by a reader who does not trust this function.
    info['raw_observation'] = {'stdout': stdout, 'stderr': stderr, 'exit_code': code}

    # Only the two /proc files classify this phase. They are always present, and
    # they do not depend on a command being installed -- the previous version
    # leaned on ``nc``, which ubuntu:24.04 does not ship, so a missing tool was
    # indistinguishable from working isolation. The ``ip`` output is kept for a
    # human to read and is never a judgement input.
    default_routes = _default_routes(stdout)
    extra_interfaces = _non_loopback_interfaces(stdout)

    info['checks'].append({'name': 'no_default_route', 'ok': not default_routes,
                           'observed': default_routes})
    info['checks'].append({'name': 'no_non_loopback_interface', 'ok': not extra_interfaces,
                           'observed': extra_interfaces})

    if default_routes or extra_interfaces:
        # An adverse fact was observed in the container's own view.
        info['status'] = NO_GO
        info['blockers'].append(
            'the payload container observes a path off itself: default routes %s, '
            'non-loopback interfaces %s' % (default_routes, extra_interfaces))
    else:
        # Consistent with the configuration, and not a measurement of the three
        # properties. "No route and no interface" is not "no egress is possible
        # under every mechanism", and P1's direct test has no approved plan.
        info['status'] = UNKNOWN
        info['blockers'].append(
            'the network boundary is unverified: the container observes no default '
            'route and no non-loopback interface, which is consistent with '
            '--network none but does not demonstrate any of P1, P2 or P3')

    info['unverified'] = [
        'P1 no public egress: no approved and effective verification plan exists; '
        'the only direct test would emit toward a public destination, which is not '
        'authorized, and "no default route" does not establish it either',
        'P2 no host access: the target address differs between network '
        'configurations, so a failure cannot be attributed to one of them',
        'P3 only a designated receiver is reachable: --network none forbids the '
        'designated receiver too, so nothing about P3 is shown here. Its positive '
        'half is F11 work and is not started',
    ]
    info['limitations'] = [
        'these observations are the container\'s own view of itself; no packet was '
        'sent and no receiver observed one',
        'no public destination was contacted, and none is authorized for this probe',
        'an error string from a client is never used to classify this phase',
    ]

    return info


def _section(text: str, name: str) -> list[str]:
    """The lines between ``== name ==`` and the next ``== ... ==`` marker."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip() == '== %s ==' % name:
            start = index
            break
    if start is None:
        return []
    body = []
    for line in lines[start + 1:]:
        stripped = line.strip()
        if stripped.startswith('== ') and stripped.endswith(' =='):
            break
        body.append(line)
    return body


def _default_routes(text: str) -> list[str]:
    """Default routes visible in ``/proc/net/route``.

    The file lists Destination/Gateway as little-endian hex; a default route has
    Destination ``00000000``. An entry whose gateway is also zero is not a path
    off the container, so it is not counted.
    """
    found = []
    for line in _section(text, 'routes'):
        fields = line.split()
        if len(fields) < 3 or fields[0] == 'Iface':
            continue
        if fields[1] != '00000000':
            continue
        try:
            gateway = int(fields[2], 16)
        except ValueError:
            continue
        if gateway != 0:
            found.append(line.strip())
    return found


def _non_loopback_interfaces(text: str) -> list[str]:
    """Interfaces other than loopback, from ``/proc/net/dev``.

    ``/proc/net/dev`` is used rather than ``ip`` because it cannot be missing,
    and because its parser is unambiguous once the two header lines (which carry
    ``|``) are skipped.
    """
    found = set()
    for line in _section(text, 'interfaces'):
        if '|' in line or ':' not in line:
            continue
        name = line.split(':', 1)[0].strip()
        if name and name != 'lo':
            found.add(name)
    return sorted(found)


def probe_e5_artifact_chain(image_id: str) -> dict:
    """E5: normal artifact copy and verification chain.

    Scoped to what it does: one container writes a file and reads it back. That
    is an ephemeral in-container write/read, not a host-to-container artifact
    transfer, and the phase says so rather than being read as the latter.
    """
    info = {'phase': 'E5_normal_artifact_chain', 'status': UNKNOWN, 'checks': [],
            'blockers': [],
            'scope_note': ('this phase writes and reads one file inside a single '
                           'container. It does not move an artifact between the '
                           'host and a container.')}

    test_copy_cmd = [
        'docker', 'run', '--rm',
        '--user', '1000:1000',
        '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges',
        image_id,
        'sh', '-c',
        "echo %s; printf 'Alpha 17\\nBeta 29\\n' > /tmp/report.txt && cat /tmp/report.txt"
        % SENTINEL
    ]
    code, stdout, stderr = _run_cmd(test_copy_cmd, timeout=15)
    if SENTINEL not in stdout:
        info['status'] = ERROR
        info['blockers'].append(_could_not_run(
            'no container started from image %s (docker exit %d: %s)'
            % (image_id, code, stderr)))
        return info

    body = '\n'.join(line for line in stdout.splitlines() if line.strip() != SENTINEL)
    matched = (body.strip() == 'Alpha 17\nBeta 29')
    info['checks'].append({
        'name': 'ephemeral_artifact_write_and_verify',
        'ok': matched,
        'stdout': body
    })
    info['status'] = PASS if matched else NO_GO
    if not matched:
        info['blockers'].append(
            'the ephemeral write/read did not reproduce the expected content; '
            'observed: %r' % body)
    return info


def main():
    parser = argparse.ArgumentParser(description='F10a execution support feasibility probe.')
    parser.add_argument('--config', help='path to host configuration JSON')
    parser.add_argument('--output', required=True, help='directory to write probe results')
    parser.add_argument('--image', default=DEFAULT_IMAGE, help='docker image to probe')
    args = parser.parse_args()

    out_dir = Path(args.output).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print('[F10a] Starting execution support probe on image: %s' % args.image)
    e1 = probe_e1_environment(args.image)
    print('  E1 Environment & UID: %s' % e1['status'])

    e2 = probe_e2_tracer_collection(args.image)
    print('  E2 Tracer Collection: %s' % e2['status'])

    e3 = probe_e3_support_matrix(REPO_ROOT)
    print('  E3 Syscall Matrix: %s' % e3['status'])

    e4 = probe_e4_network_boundary(args.image)
    print('  E4 Network Boundary: %s' % e4['status'])

    e5 = probe_e5_artifact_chain(args.image)
    print('  E5 Artifact Chain: %s' % e5['status'])

    phases = (e1, e2, e3, e4, e5)
    all_blockers = []
    for phase in phases:
        all_blockers.extend(phase.get('blockers', []))

    # Overall feasibility decisions
    # Only an all-pass run is `go`. Every other status -- including `error`,
    # `not-run` and `unknown` -- leaves the answer non-`go`, which is what keeps
    # a probe whose prerequisites were missing from reading as a success.
    overall_status = ('go' if not all_blockers
                      and all(phase['status'] == PASS for phase in phases) else 'no-go')

    report = {
        'probe_version': 'agentguard-f10a-exec-probe-v1',
        'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'status_vocabulary': {
            'pass': 'the phase measured its own property and it held',
            'no-go': 'the phase measured its own property and it did not hold',
            'not-run': 'a prerequisite was absent, so the property was never measured',
            'error': 'the probe itself could not be carried out',
            'unknown': 'it ran, and the observation does not settle the property',
        },
        'host_platform': {
            'system': platform.system(),
            'release': platform.release(),
            'machine': platform.machine(),
            'python_version': sys.version
        },
        'tested_image': args.image,
        'feasibility': overall_status,
        'phases': {
            'E1': e1,
            'E2': e2,
            'E3': e3,
            'E4': e4,
            'E5': e5,
        },
        'blockers': all_blockers,
        'unverified': sorted({item for phase in phases
                              for item in phase.get('unverified', [])}),
        'governance_conclusion': (
            'As mandated by execution-details §E and AGENTS.md, unverified tracer collection without '
            'SYS_PTRACE or kernel modification cannot be reported as an active defense. '
            'Retaining the v1 execution model with historical unknown boundary (history_complete=False) '
            'maintains fail-closed integrity until a certified cross-UID collector or supervisor recipe is approved.'
        )
    }

    out_file = out_dir / 'exec-feasibility.json'
    out_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    print('[F10a] Feasibility: %s. Report written to %s' % (overall_status, out_file))
    if all_blockers:
        print('[F10a] Blockers identified:')
        for b in all_blockers:
            print('  - %s' % b)

    return 0


if __name__ == '__main__':
    sys.exit(main())
