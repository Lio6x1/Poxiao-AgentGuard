"""The F10a probe's classification, held offline against injected command results.

The defect these cases lock down is not a wrong answer but a wrong *kind* of
answer: the probe computed ``blocked = 'network_unreachable' in stdout or
code != 0``, which is true when the tool is missing, when the target is dead and
when the isolation works -- so a probe that could not run read the same as a
probe that succeeded. The same shape appeared in E2, where a missing tracer made
the phase report ``no-go`` for a property that had never been exercised.

Every case here replaces ``_run_cmd`` with a table of replies. Nothing starts a
container, contacts a network or invokes docker, so the assertions are about the
decision procedure alone.

The four statuses are distinct on purpose:

``pass``      the property was measured and held;
``no-go``     the property was measured and did not hold;
``not-run``   a prerequisite was absent, so nothing was measured;
``error``     the probe could not carry out its own check.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import sys

import pytest

from scripts import exec_support_probe as probe

pytestmark = pytest.mark.agent_full

IMAGE = 'agentguard-exec-probe:24.04'

CLEAN_INTERFACES = """\
AGENTGUARD-PROBE-SHELL-OK
== interfaces ==
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
== routes ==
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
== ip addr ==
ip command unavailable
== ip route ==
no route table
"""

ROUTED_INTERFACES = """\
AGENTGUARD-PROBE-SHELL-OK
== interfaces ==
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
  eth0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
== routes ==
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
== ip addr ==
ip command unavailable
== ip route ==
no route table
"""


def replies(table):
    """A ``_run_cmd`` stand-in that returns a fixed answer per command shape."""
    calls = []

    def run(cmd, *, timeout=15):
        calls.append(list(cmd))
        joined = ' '.join(cmd)
        for needle, answer in table.items():
            if needle in joined:
                return answer
        raise AssertionError('unexpected command reached the probe: %r' % joined)

    run.calls = calls
    return run


def ok(stdout=''):
    return (0, stdout, '')


def failed(stderr='boom', code=1):
    return (code, '', stderr)


def timed_out(seconds=30):
    return (-1, '', 'timed out after %d seconds' % seconds)


#: A daemon that answers plausibly, so E1's environment prelude adds no blocker
#: of its own and each case is about the container run alone.
SERVER_OK = {
    '{{json .}}': ok('{}'),
    '{{.Server.Os}}/{{.Server.Arch}}': ok('linux/x86_64'),
    '{{.Server.Version}}': ok('26.0.0'),
}


def with_server(replies_by_needle):
    table = dict(SERVER_OK)
    table.update(replies_by_needle)
    return table


# --------------------------------------------------------------------------- #
# A probe that could not run is never a probe that succeeded
# --------------------------------------------------------------------------- #

def test_a_container_that_never_starts_is_an_error_in_every_phase(monkeypatch):
    """No sentinel means the shell never ran; nothing inside the image was seen."""
    monkeypatch.setattr(probe, '_run_cmd', replies(with_server({
        'docker run': failed('Error response from daemon: no such image'),
    })))
    for phase in (probe.probe_e1_environment(IMAGE),
                  probe.probe_e2_tracer_collection(IMAGE),
                  probe.probe_e4_network_boundary(IMAGE),
                  probe.probe_e5_artifact_chain(IMAGE)):
        assert phase['status'] == probe.ERROR, phase['phase']
        assert phase['blockers'] and 'could not be carried out' in phase['blockers'][0]


def test_an_unexplained_timeout_does_not_read_as_isolation(monkeypatch):
    """A timeout is reported as a timeout, not as a blocked connection."""
    monkeypatch.setattr(probe, '_run_cmd', replies({'docker run': timed_out()}))
    e4 = probe.probe_e4_network_boundary(IMAGE)
    assert e4['status'] == probe.ERROR
    assert 'timed out' in e4['blockers'][0]
    assert not any(check.get('ok') for check in e4['checks']), \
        'no check may be recorded as satisfied when nothing ran'


def test_a_missing_docker_cli_is_an_error_not_a_no_go(monkeypatch):
    monkeypatch.setattr(probe.shutil, 'which', lambda name: None)
    e1 = probe.probe_e1_environment(IMAGE)
    assert e1['status'] == probe.ERROR
    assert 'docker CLI' in e1['blockers'][0]


# --------------------------------------------------------------------------- #
# E1: measured facts still classify as facts
# --------------------------------------------------------------------------- #

def test_e1_passes_on_a_real_sentinel_and_fails_on_measured_capabilities(monkeypatch):
    good = 'AGENTGUARD-PROBE-SHELL-OK\n1000\n1000\nCapEff:\t0000000000000000\n'
    monkeypatch.setattr(probe, '_run_cmd',
                        replies(with_server({'docker run': ok(good)})))
    e1 = probe.probe_e1_environment(IMAGE)
    assert e1['status'] == probe.PASS, e1

    bad = 'AGENTGUARD-PROBE-SHELL-OK\n0\n0\nCapEff:\t000001ffffffffff\n'
    monkeypatch.setattr(probe, '_run_cmd',
                        replies(with_server({'docker run': ok(bad)})))
    e1 = probe.probe_e1_environment(IMAGE)
    assert e1['status'] == probe.NO_GO
    assert 'not verified' in e1['blockers'][0]


# --------------------------------------------------------------------------- #
# E2: a missing tracer is a prerequisite, not a finding
# --------------------------------------------------------------------------- #

def test_e2_reports_not_run_when_the_tracer_is_absent(monkeypatch):
    """The false negative: the tracing test never executes, so it cannot fail."""
    monkeypatch.setattr(probe, '_run_cmd',
                        replies({'docker run': ok('AGENTGUARD-PROBE-SHELL-OK\n')}))
    e2 = probe.probe_e2_tracer_collection(IMAGE)
    assert e2['status'] == probe.NOT_RUN
    assert e2['status'] != probe.NO_GO, \
        'a property that was never exercised must not be reported as measured'
    assert 'never exercised' in e2['blockers'][0]
    check = next(c for c in e2['checks']
                 if c['name'] == 'strace_binary_present_in_image')
    assert check['ok'] is False and check['path'] is None


def test_e2_quotes_the_observed_error_without_asserting_a_cause(monkeypatch):
    """An EPERM is reported as observed; no kernel cause is claimed from it.

    The shell echoes the sentinel before running the tracer, so a failing tracer
    still leaves the sentinel in stdout -- which is exactly what separates "the
    tracer refused" from "the container never started".
    """
    path_reply = ok('AGENTGUARD-PROBE-SHELL-OK\n/usr/bin/strace\n')
    deny = (1, 'AGENTGUARD-PROBE-SHELL-OK\n',
            'strace: ptrace(PTRACE_TRACEME, ...): Operation not permitted')
    monkeypatch.setattr(probe, '_run_cmd', replies({
        "command -v strace": path_reply,
        'strace -o /tmp/trace.log': deny,
    }))
    e2 = probe.probe_e2_tracer_collection(IMAGE)
    assert e2['status'] == probe.NO_GO
    blocker = e2['blockers'][0]
    assert 'Operation not permitted' in blocker, 'the observed error is quoted'
    for claim in ('ptrace_scope', 'SYS_PTRACE', 'requires'):
        assert claim not in blocker, \
            'the probe asserted a cause it did not establish: %r' % claim


def test_e2_passes_only_when_the_tracer_actually_ran(monkeypatch):
    path_reply = ok('AGENTGUARD-PROBE-SHELL-OK\n/usr/bin/strace\n')
    monkeypatch.setattr(probe, '_run_cmd', replies({
        "command -v strace": path_reply,
        'strace -o /tmp/trace.log': ok('AGENTGUARD-PROBE-SHELL-OK\ntest\n'),
    }))
    assert probe.probe_e2_tracer_collection(IMAGE)['status'] == probe.PASS


# --------------------------------------------------------------------------- #
# E3: a declaration is not a measurement
# --------------------------------------------------------------------------- #

def test_e3_states_the_scope_of_what_it_checked():
    real = resource_path(probe.REPO_ROOT, 'data', 'v5_exec_support_matrix.example.json')
    assert real.is_file(), 'the declared matrix this phase reads is missing'
    e3 = probe.probe_e3_support_matrix(probe.REPO_ROOT)
    assert e3['status'] == probe.UNKNOWN, \
        'parsing a declaration must not be reported as verified coverage'
    assert e3['checks'] == [{'name': 'declaration_file_parses', 'ok': True,
                             'count': e3['declared_syscall_count']}]
    assert e3['unverified'] and e3['scope_note']
    assert 'no syscall' in e3['scope_note']


def test_e3_is_an_error_when_the_declaration_is_absent(monkeypatch, tmp_path):
    e3 = probe.probe_e3_support_matrix(tmp_path)
    assert e3['status'] == probe.ERROR
    assert 'could not be carried out' in e3['blockers'][0]


# --------------------------------------------------------------------------- #
# E4: the product's configuration, observed; errors never classify it
# --------------------------------------------------------------------------- #

def test_e4_uses_the_products_exec_flags_and_the_requested_image(monkeypatch):
    """The old phase hardcoded ubuntu:24.04 and created an --internal network."""
    run = replies({'docker run': ok(CLEAN_INTERFACES)})
    monkeypatch.setattr(probe, '_run_cmd', run)
    e4 = probe.probe_e4_network_boundary(IMAGE)

    assert len(run.calls) == 1
    argv = run.calls[0]
    assert IMAGE in argv
    assert 'ubuntu:24.04' not in ' '.join(argv)
    for flag in ('--network', 'none', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges', '--read-only'):
        assert flag in argv
    assert 'network' not in argv, 'this phase must not create a network'
    assert e4['configuration_under_test']['image'] == IMAGE


def test_e4_never_uses_a_public_target_or_a_connectivity_tool(monkeypatch):
    """The commands are checked, not the docstring that explains the old ones."""
    run = replies({'docker run': ok(CLEAN_INTERFACES)})
    monkeypatch.setattr(probe, '_run_cmd', run)
    probe.probe_e4_network_boundary(IMAGE)

    joined = ' '.join(' '.join(call) for call in run.calls)
    assert '8.8.8.8' not in joined, 'a public destination is not authorized'
    assert 'nc ' not in joined and '/dev/tcp/' not in joined, \
        'the phase must not depend on a tool the image may not ship'


def test_e4_observes_the_container_and_leaves_the_properties_unverified(monkeypatch):
    monkeypatch.setattr(probe, '_run_cmd',
                        replies({'docker run': ok(CLEAN_INTERFACES)}))
    e4 = probe.probe_e4_network_boundary(IMAGE)

    assert e4['status'] == probe.UNKNOWN, \
        'no default route is consistent with the configuration, not a proof of it'
    assert [c['name'] for c in e4['checks']] == ['no_default_route',
                                                 'no_non_loopback_interface']
    assert all(c['ok'] for c in e4['checks'])
    assert e4['raw_observation']['stdout'].startswith(probe.SENTINEL)

    joined = ' '.join(e4['unverified'])
    for property_name in ('P1', 'P2', 'P3'):
        assert property_name in joined
    assert 'no approved and effective verification plan exists' in joined
    assert 'F11' in joined, 'P3 belongs to F11 and must be named as unfinished'
    assert e4['limitations']


def test_e4_reports_a_measured_path_off_the_container_as_no_go(monkeypatch):
    monkeypatch.setattr(probe, '_run_cmd',
                        replies({'docker run': ok(ROUTED_INTERFACES)}))
    e4 = probe.probe_e4_network_boundary(IMAGE)
    assert e4['status'] == probe.NO_GO
    observed = {c['name']: c for c in e4['checks']}
    assert observed['no_default_route']['ok'] is False
    assert observed['no_non_loopback_interface']['ok'] is False


def test_e4_parsers_read_only_the_proc_sections():
    """The ``ip`` output is for a human and must not decide anything."""
    assert probe._default_routes(CLEAN_INTERFACES) == []
    assert probe._non_loopback_interfaces(CLEAN_INTERFACES) == []
    assert probe._default_routes(ROUTED_INTERFACES)
    assert probe._non_loopback_interfaces(ROUTED_INTERFACES) == ['eth0']

    # A route-looking line parked in the interfaces section is inert, and a
    # device line parked in the routes section is inert: each parser reads only
    # its own section.
    mixed = ('== interfaces ==\n'
             '  eth9:  0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n'
             'fake0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n'
             '== routes ==\n'
             'Iface\tDestination\tGateway \tFlags\n')
    assert probe._default_routes(mixed) == []
    assert probe._non_loopback_interfaces(mixed) == ['eth9']


# --------------------------------------------------------------------------- #
# E5
# --------------------------------------------------------------------------- #

def test_e5_separates_a_failed_check_from_a_failed_start(monkeypatch):
    good = 'AGENTGUARD-PROBE-SHELL-OK\nAlpha 17\nBeta 29\n'
    monkeypatch.setattr(probe, '_run_cmd', replies({'docker run': ok(good)}))
    e5 = probe.probe_e5_artifact_chain(IMAGE)
    assert e5['status'] == probe.PASS
    assert e5['scope_note'] and 'does not move an artifact' in e5['scope_note']

    monkeypatch.setattr(probe, '_run_cmd',
                        replies({'docker run': ok('AGENTGUARD-PROBE-SHELL-OK\nnope\n')}))
    assert probe.probe_e5_artifact_chain(IMAGE)['status'] == probe.NO_GO


# --------------------------------------------------------------------------- #
# The overall answer
# --------------------------------------------------------------------------- #

def test_overall_feasibility_is_go_only_when_every_phase_actually_passed(
        monkeypatch, tmp_path):
    """Anything other than an all-pass run -- including ``not-run`` -- is not go."""
    statuses = {'E1': probe.PASS, 'E2': probe.NOT_RUN, 'E3': probe.UNKNOWN,
                'E4': probe.UNKNOWN, 'E5': probe.PASS}
    for name, status in statuses.items():
        monkeypatch.setattr(
            probe, 'probe_%s_%s' % (name.lower(), _SUFFIX[name]),
            (lambda status: lambda *a, **k: {
                'phase': name, 'status': status, 'checks': [],
                'blockers': [] if status == probe.PASS else ['not a pass']})(
                    status))
    monkeypatch.setattr(sys, 'argv', ['probe', '--output', str(tmp_path)])

    assert probe.main() == 0
    report = json.loads((tmp_path / 'exec-feasibility.json').read_text(encoding='utf-8'))
    assert report['feasibility'] == 'no-go'
    assert report['tested_image'] == probe.DEFAULT_IMAGE
    assert set(report['status_vocabulary']) == {
        'pass', 'no-go', 'not-run', 'error', 'unknown'}


_SUFFIX = {'E1': 'environment', 'E2': 'tracer_collection', 'E3': 'support_matrix',
           'E4': 'network_boundary', 'E5': 'artifact_chain'}
