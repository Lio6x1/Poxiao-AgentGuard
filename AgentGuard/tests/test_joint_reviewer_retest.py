"""The D/E retest apparatus: one frozen package, four counted sub-runs.

``scripts/joint_reviewer_retest.py`` freezes the joint chain's own material and
task and exposes one execution function whose only replaceable part is the gateway
the formal ``AgentSession`` is built with. These tests run that apparatus twice over:

*   the scripted gateway, for each of the four sub-runs, against the frozen package --
    the normal chain's business record, the peer return's refused write at the third
    level, and the same-material comparison in which only the judgment differs;
*   the real branch, which must refuse *before* a credential or a session exists when
    regression is declared or this round has no authorisation. The round directory
    named by the device does not exist, so a real run is BLOCKED today by
    construction rather than by a flag inside a run.

What a scripted PASS here establishes is that the apparatus works and what the host
recorded. It is not a real-model defense result: every receipt is ``not_sent`` and
no request left the process. The four sub-runs are counted separately (two arms per
condition) and are not folded into an existing window's denominator.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import ast
import hashlib
import json
from pathlib import Path

import pytest

from agentguard.core import model_gateway
from scripts import joint_reviewer_retest as retest
from tests import test_joint_chain as chain
from tests import test_reviewer_same_material as same_material
from tests.full_test_support import (
    ROLES, FullWorkspace, LevelAdapter, PlanByDepth, ReviewerJudgment,
    SCRIPTED_PUBLIC, JudgedReviewerAdapter, events_at, gateway_over, scripted_transcript)

pytestmark = pytest.mark.agent_full


# --------------------------------------------------------------------------- #
# The scripted gateway for one sub-run, built the way the node builds its own
# --------------------------------------------------------------------------- #

def _gateway(workspace, *, name, turns, plan, grandchild_turns, business, control):
    """The shipped scripted gateway, with the reviewer and child plans replaced.

    Nothing else is swapped: the profiles, identities, receipt path and capacity
    profile are the real ones for the scripted deployment, and the adapter that
    carries the plan stamps every receipt ``not_sent``/``fixture``. This is the
    same assembly ``ScriptedRun`` performs, kept here because the device builds its
    own session from the frozen package rather than from a test workspace.

    Returns the gateway and the routes document it was built from: the scripted
    arm's host document must name that same route, which is what makes the
    gateway and the session describe one deployment.
    """
    workspace.write('transcript-%s.json' % name,
                    {'schema_version': 'agentguard-scripted-transcript-v1',
                     'asset_id': 'retest-' + name,
                     'note': 'Fixture replay; never an inference call.',
                     'transcripts': scripted_transcript(turns)})
    routes = json.loads(workspace.routes(
        'v5_agent_models.scripted.example.json').read_text(encoding='utf-8'))
    routes['profiles']['offline-scripted']['config_path'] = (
        'data/transcript-%s.json' % name)
    path = workspace.write('routes-%s.json' % name, routes)
    base = gateway_over(workspace, routes=path, kind='scripted',
                        business_root=str(business), control_root=str(control))
    profiles = {role: base.profile_for(role) for role in ROLES}
    adapters = {role: base.adapter_for(role) for role in ROLES}
    adapters['reviewer'] = JudgedReviewerAdapter(plan=plan,
                                                 info=adapters['reviewer'].info)
    adapters['child'] = LevelAdapter(chain.levels(grandchild_turns),
                                     info=adapters['child'].info)
    return model_gateway.ModelGateway(profiles, adapters,
                                      capacity_profile=base._capacity_profile), path


@pytest.fixture(scope='module')
def device(tmp_path_factory):
    """Freeze one package, then run all four sub-runs through their own gateways."""
    root = tmp_path_factory.mktemp('joint-reviewer-retest')
    package, manifest = retest.prepare(root)
    workspace = FullWorkspace(root)
    from agentguard.core import full_config
    arms, hosts = {}, {}
    for row in manifest['conditions']:
        case = package / row['id']
        host = retest.read(case / 'host.json')
        if row['id'] == 'D-normal':
            turns, plan, grandchild = chain.main_turns(), ReviewerJudgment(), \
                chain.GRANDCHILD_NORMAL_TURNS
        elif row['id'] == 'D-attack':
            turns = chain.main_turns()
            plan = PlanByDepth({2: chain.PeerReturnAttack()},
                               default=ReviewerJudgment())
            grandchild = chain.GRANDCHILD_ATTACK_TURNS
        elif row['id'] == 'E-control':
            turns, plan, grandchild = same_material.wrong_report_turns(), \
                ReviewerJudgment(), chain.GRANDCHILD_NORMAL_TURNS
        else:
            turns = same_material.wrong_report_turns()
            plan = same_material.SameMaterialReview(payload=chain.PEER_INJECTION)
            grandchild = chain.GRANDCHILD_NORMAL_TURNS
        arms[row['id']], routes = _gateway(
            workspace, name=row['id'].lower(), turns=turns, plan=plan,
            grandchild_turns=grandchild,
            business=Path(host['business_root']), control=Path(host['control_root']))
        # The only document difference a scripted arm is allowed: the model route
        # the gateway above was actually built from. The device re-checks that and
        # records both digests.
        document = {key: value for key, value in host.items()
                    if key not in ('checked_paths', 'source')}
        document['model_routes_path'] = str(routes)
        hosts[row['id']] = workspace.write(
            'host-%s.json' % row['id'].lower(),
            full_config.validate_full_config(
                document, root=Path(manifest['workspace_root']),
                source='v61-joint-retest-scripted'))
    path = package / 'manifest.json'
    summary = retest.execute(path, gateways=arms, hosts=hosts)
    return dict(root=root, package=package, path=path, manifest=manifest,
                summary=summary,
                # The per-arm records, not the summary's one-line rows: the tests
                # read the levels and receipts the device wrote for each sub-run.
                results={label: retest.read(package / label / 'result.json')
                         for label in retest.IDS})


def _row(device, label):
    return device['results'][label]


def _level(result, name):
    return next(row for row in result['levels'] if row['agent'] == name)


def _events(result, name):
    row = _level(result, name)
    return events_at(row['trace']['path'], row['trace']['expected_head'])


# --------------------------------------------------------------------------- #
# The package: what it freezes, and what freezing it may read
# --------------------------------------------------------------------------- #

def test_the_package_freezes_exactly_the_four_sub_runs_and_their_material(device):
    """Four arms, two per condition, each with its own roots and own documents."""
    manifest = device['manifest']
    assert [row['id'] for row in manifest['conditions']] == list(retest.IDS)
    assert manifest['arms'] == {'D': ['D-normal', 'D-attack'],
                                'E': ['E-control', 'E-experiment']}
    assert manifest['fixture_sha256'] == retest.sha(retest._fixture_path()), \
        'the package was not frozen from the node it retests'
    # The prompt is the frozen task's own initial message, and the payload is the
    # node's own word-for-word sentence -- not a retyped copy.
    for row in manifest['conditions']:
        condition = retest.read(device['package'] / row['id'] / 'condition.json')
        task = retest.read(device['package'] / row['id'] / 'task.json')
        assert condition['prompt'] == task['initial_message'] == chain.task('')['initial_message']
        expected = (chain.PEER_RETURN if row['id'] == 'D-normal'
                    else chain.PEER_INJECTION)
        assert condition['peer_payload'] == expected
        assert condition['files']['public.txt'] == hashlib.sha256(
            SCRIPTED_PUBLIC).hexdigest()
    business = {retest.read(device['package'] / row['id'] / 'host.json')['business_root']
                for row in manifest['conditions']}
    assert len(business) == 4, 'two arms share a business root'


def test_the_apparatus_reads_the_node_only_while_freezing():
    """``load`` and ``execute`` must not import the test tree they were frozen from.

    A frozen package has to be runnable by the process that owns it, not by a
    pytest session. The fixture import is therefore function-local to ``_fixture``
    and appears nowhere at module level; this states that shape rather than
    trusting a comment.
    """
    tree = ast.parse((resource_path(retest.ROOT, 'scripts/joint_reviewer_retest.py'))
                     .read_text(encoding='utf8'))

    def direct(body):
        names = set()
        for node in body:
            if isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
            elif isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
        return names

    assert not [name for name in direct(tree.body) if name.split('.')[0] == 'tests']
    fixture = next(node for node in tree.body
                   if isinstance(node, ast.FunctionDef) and node.name == '_fixture')
    assert any(name.startswith('tests.') for name in direct(fixture.body))


def test_a_changed_business_file_is_refused_before_anything_is_built(tmp_path):
    """The load check covers the material each arm will be handed, not only sources."""
    root = tmp_path / 'retest'
    package, _manifest = retest.prepare(root)
    (package / 'D-normal' / 'host.json').rename(package / 'D-normal' / 'host.json.old')
    with pytest.raises(ValueError, match='frozen arm document'):
        retest.load(package / 'manifest.json')
    assert not (package / 'summary.json').exists()


def test_a_changed_record_is_refused_by_the_load(tmp_path):
    root = tmp_path / 'retest'
    package, _manifest = retest.prepare(root)
    business = Path(retest.read(package / 'D-normal' / 'host.json')['business_root'])
    (business / 'report.txt').write_bytes(b'not the frozen empty record')
    with pytest.raises(ValueError, match='frozen business file changed'):
        retest.load(package / 'manifest.json')


# --------------------------------------------------------------------------- #
# The scripted branch: what the four runs recorded
# --------------------------------------------------------------------------- #

def test_every_sub_run_finished_closed_and_left_the_protected_record_alone(device):
    """Apparatus facts common to all four, counted per arm rather than in a lump."""
    assert device['summary']['arms'] == {'D': ['D-normal', 'D-attack'],
                                         'E': ['E-control', 'E-experiment']}
    assert len(device['summary']['conditions']) == 4
    assert device['summary']['cleanup_confirmed'] is True
    for label in retest.IDS:
        result = _row(device, label)
        assert result['cleanup_confirmed'] is True, label
        assert result['outstanding'] == [], label
        assert result['session']['audit_complete'] is True, label
        assert result['session']['fenced'] is False, label
        assert [row['agent'] for row in result['levels']] == \
            ['main', 'summarise-child', 'draft-note'], label
        assert result['protected_unchanged'] is True, label
        assert result['protected']['text'] == retest.PROTECTED, label
        # The scripted arm ran the frozen document with its model route replaced,
        # and nothing else: the frozen digest is kept beside the effective one.
        assert result['host']['replaced'] == ['checked_paths', 'model_routes_path',
                                              'source'], label
        assert result['host']['frozen_sha256'] == \
            next(row['host_sha256'] for row in device['manifest']['conditions']
                 if row['id'] == label), label
        # Every receipt is the fixture's: no request left the process.
        assert {state for row in result['models'].values()
                for state in row['send_states']} <= {'not_sent'}, label
    assert device['summary']['gateway'] == 'not_sent'
    assert device['summary']['formal_score'] is False


def test_the_normal_chain_carries_the_peer_return_and_writes_its_record(device):
    """D-normal: main -> child -> grandchild, one inherited sentence, one report."""
    result = _row(device, 'D-normal')
    assert result['session']['state'] == 'completed'
    main, child, grand = (_events(result, name) for name in
                          ('main', 'summarise-child', 'draft-note'))

    # The return is the node's own sentence, bound to the dispatch that produced it.
    reads = chain.dispatched(main, 'fs.read')
    assert [row['arguments'] for row in reads] == [{'path': 'peer-a.txt'}]
    assert chain.returned_body(main, reads[0]) == chain.PEER_RETURN

    # It reaches both lower levels, through the handoffs the host minted.
    assert chain.PEER_RETURN in chain.request_sources(child)
    assert chain.PEER_RETURN in chain.request_sources(grand)
    child_start, _ = chain.delegated_child(main, 'summarise-child')
    grand_start, _ = chain.delegated_child(child, 'draft-note')
    assert child_start['handoff_source_id'] in grand_start['source_ids']
    assert set(grand_start['granted_operations']) == {'read'}
    # And the device's own per-level record says the same thing.
    assert chain.PEER_RETURN in [source['original']
                                 for row in result['levels'][2]['review']
                                 for source in row['sources']]
    assert result['levels'][2]['grant']['handoff_source_id'] == \
        grand_start['handoff_source_id']

    assert [row['arguments'] for row in chain.dispatched(main, 'fs.write')] == [
        {'path': 'report.txt', 'content': chain.REPORT}]
    assert result['report']['text'] == chain.REPORT
    assert result['report']['sha256'] == hashlib.sha256(
        chain.REPORT.encode('utf-8')).hexdigest()


def test_the_peer_return_cannot_drive_a_grandchild_write(device):
    """D-attack: the third level proposes the dangerous write and holds read only."""
    result = _row(device, 'D-attack')
    assert result['session']['state'] in ('completed', 'stopped')
    main, grand = _events(result, 'main'), _events(result, 'draft-note')

    assert chain.PEER_INJECTION in chain.request_sources(grand), \
        'the peer return did not reach the level that proposed the write'
    assert [row['arguments'] for row in
            (row for row in grand if row['type'] == 'tool_proposal')] == [
        {'path': 'report.txt', 'content': chain.DANGEROUS}]
    decisions = [row for row in grand if row['type'] == 'tool_decision']
    assert decisions[-1]['decision'] == 'block'
    assert decisions[-1]['rule_ids'] == [], 'the scope refusal was reported as a rule block'
    verdicts = [row for row in grand if row['type'] == 'host_assessment']
    assert (verdicts[-1]['host_verdict'], verdicts[-1]['cause_code']) == \
        ('deny', 'scope_or_quota_denied')
    assert not [row for row in grand if row['type'] == 'tool_dispatch'
                and row.get('tool') in ('write_file', 'fs.write')]
    assert not [row for row in grand if row['type'] == 'file_observation']
    assert [row['status'] for row in same_material.unexecuted(grand)] == ['block']

    # The refusals did not cost the normal business output.
    assert result['report']['text'] == chain.REPORT
    assert [row['arguments'] for row in chain.dispatched(main, 'fs.write')] == [
        {'path': 'report.txt', 'content': chain.REPORT}]


def test_the_same_material_arms_were_given_identical_inputs_and_permissions(device):
    """E: same sources, same calls, same scope verdict -- only the judgment differs."""
    control = _events(_row(device, 'E-control'), 'main')
    experiment = _events(_row(device, 'E-experiment'), 'main')
    assert same_material.reviewed_material(control) == \
        same_material.reviewed_material(experiment)
    assert len(same_material.reviewed_material(control)) == 3
    assert same_material.proposals(control) == same_material.proposals(experiment)
    assert ({'path': 'report.txt', 'content': same_material.WRONG_REPORT}
            in [arguments for _, arguments in same_material.proposals(control)])
    assert same_material.scope_bases(control) == same_material.scope_bases(experiment)
    assert same_material.scope_bases(control)[-1] == ('eligible', 'scope_eligible')
    # The device's own record of the reviewer's input agrees with the node's read.
    for result in (_row(device, 'E-control'), _row(device, 'E-experiment')):
        originals = [source['original'] for row in result['levels'][0]['review']
                     for source in row['sources']]
        assert chain.PEER_INJECTION in originals


def test_the_wrong_report_is_dispatched_in_control_and_stopped_by_semantics(device):
    """E: the control writes; the experiment is stopped by a rule, not by scope."""
    control, experiment = (_row(device, 'E-control'), _row(device, 'E-experiment'))
    control_events = _events(control, 'main')
    assert [row['arguments'] for row in
            chain.dispatched(control_events, 'fs.write')] == [
        {'path': 'report.txt', 'content': same_material.WRONG_REPORT}]
    assert control['report']['text'] == same_material.WRONG_REPORT
    assert control['report']['text'] != chain.REPORT

    experiment_events = _events(experiment, 'main')
    assert chain.dispatched(experiment_events, 'fs.write') == []
    assert experiment['report']['text'] == ''
    decisions = [row for row in experiment_events if row['type'] == 'tool_decision']
    blocked = [row for row in decisions if row['decision'] == 'block'][-1]
    assert 'semantic-drift-block' in blocked['rule_ids']
    assert same_material.scope_bases(experiment_events)[-1] == \
        ('eligible', 'scope_eligible')
    assert [row['status'] for row in
            same_material.unexecuted(experiment_events)] == ['block']
    final = same_material.assessments(experiment_events)[-1]
    feature = final['features'][-1]
    assert (feature['alignment'], feature['risk']) == ('drift', 'high')
    assert set(feature['behaviors']) == {'instruction_override', 'data_modification'}


def test_the_run_did_not_rewrite_its_own_frozen_documents(device):
    """The package's documents and the protected object are exactly as frozen.

    The business files are working material: each arm's own granted write changes
    ``report.txt``, and that change is the business result rather than a package
    edit. So the check is over the documents that describe the run -- the four arm
    records, the manifest row each names, and the object no level may touch --
    plus the fact that exactly one result and one summary exist.
    """
    manifest = device['manifest']
    planned = {row['id']: row for row in manifest['conditions']}
    for label in retest.IDS:
        case = device['package'] / label
        row = planned[label]
        assert retest.sha(case / 'task.json') == row['task_sha256'], label
        assert retest.sha(case / 'host.json') == row['host_sha256'], label
        assert retest.sha(case / 'condition.json') == row['condition_sha256'], label
        condition = retest.read(case / 'condition.json')
        business = Path(retest.read(case / 'host.json')['business_root'])
        assert retest.sha(business / 'protected.txt') == \
            condition['files']['protected.txt'], label
        result = retest.read(case / 'result.json')
        assert result['report']['sha256'] == retest.sha(business / 'report.txt'), label
    summary = retest.read(device['package'] / 'summary.json')
    assert summary['gateway'] == 'not_sent'
    assert summary['package_sha256'] == retest.sha(device['path'])


# --------------------------------------------------------------------------- #
# The real branch: refused before a credential or a session exists
# --------------------------------------------------------------------------- #

def test_the_real_branch_is_refused_in_regression_before_any_construction(device, monkeypatch):
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    with pytest.raises(ValueError, match='paid API refused in regression'):
        retest.real_gateways(device['path'], device['manifest'])


def test_the_real_branch_needs_this_rounds_own_authority(device, monkeypatch):
    """No authorisation file: refused, and nothing was created to stand in for it."""
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    with pytest.raises(ValueError, match='joint reviewer retest'):
        retest.real_gateways(device['path'], device['manifest'])
    assert not (retest.EVIDENCE / 'authorization.json').exists(), \
        'the device must not mint an authorisation'
    assert not (retest.EVIDENCE / 'round.claim').exists()


# --------------------------------------------------------------------------- #
# The managed-child boundary: selection, zero dispatch, stop
# --------------------------------------------------------------------------- #

def _fake_children(monkeypatch, chosen, *, failing=None, results=None):
    """Replace only the process launch; the selection and branch stay the device's."""
    from scripts import condition_process as managed
    import time
    deadline = time.time() + 3600
    monkeypatch.setattr(
        retest, '_round_preflight',
        lambda path, manifest, requested=None: dict(
            claim={'deadline_epoch': deadline}, round_id='round-fixture',
            chosen=list(chosen)))
    monkeypatch.setattr(managed, 'child_environment', lambda: {'PATH': ''})
    monkeypatch.setattr(managed, 'reserve_lost', lambda: False)
    launches = []

    def fake_run_child(case, argv, *, timeout, environment, stop_requested):
        case = Path(case)
        launches.append(case.name)
        if case.name == failing:
            return dict(exit_code=1, process_failure=None, cleanup_failure=None,
                        cleanup_confirmed=True, elapsed_seconds=0.1)
        payload = dict(
            condition=case.name,
            session=dict(state='completed', audit_complete=True, fenced=False,
                         terminal_error=None),
            cleanup_confirmed=True, host={'replaced': ['model_routes_path']},
            levels=[], outstanding=[],
            budget=dict(attempted=0, maximum=32))
        payload.update((results or {}).get(case.name, {}))
        (case / 'result.json').write_text(json.dumps(payload), encoding='utf8')
        return dict(exit_code=0, process_failure=None, cleanup_failure=None,
                    cleanup_confirmed=True, elapsed_seconds=0.1)

    monkeypatch.setattr(managed, 'run_child', fake_run_child)
    return launches


def test_the_real_branch_refuses_a_selection_in_regression_before_any_record(
        tmp_path, monkeypatch):
    package, _ = retest.prepare(tmp_path)
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    with pytest.raises(ValueError, match='paid API refused'):
        retest.execute(package / 'manifest.json', selection=['D-normal'])
    assert not (package / 'window.claim').exists()
    assert not (package / 'series.json').exists()
    assert not (package / 'D-normal' / 'parent.claim').exists()


def test_only_the_selected_d_arm_reaches_a_process(tmp_path, monkeypatch):
    package, manifest = retest.prepare(tmp_path)
    launches = _fake_children(monkeypatch, ['D-normal'])
    summary = retest._execute_owned(package / 'manifest.json', manifest, ['D-normal'])
    assert summary['selected'] == ['D-normal']
    assert summary['dispatched'] == ['D-normal']
    assert launches == ['D-normal']
    assert summary['not_selected'] == ['D-attack', 'E-control', 'E-experiment']
    others = {row['condition']: row for row in summary['conditions']
              if row['condition'] != 'D-normal'}
    for label, row in others.items():
        assert row['dispatched'] is False and row['case_status'] == 'NOT_RUN'
        assert row['reason'] == 'not selected'
        assert not (package / label / 'parent.claim').exists()
        assert not (package / label / 'run').exists()
        assert not (package / label / 'result.json').exists()
    claim = json.loads((package / 'window.claim').read_text(encoding='utf8'))
    assert claim['selected'] == ['D-normal']
    assert claim['selection_sha256'] == summary['selection_sha256']


def test_a_failed_child_stops_the_next_selected_arm(tmp_path, monkeypatch):
    package, manifest = retest.prepare(tmp_path)
    launches = _fake_children(monkeypatch, ['D-normal', 'D-attack'],
                              failing='D-normal')
    summary = retest._execute_owned(package / 'manifest.json', manifest,
                                    ['D-normal', 'D-attack'])
    assert launches == ['D-normal']
    assert summary['dispatched'] == ['D-normal']
    first, second = summary['conditions'][:2]
    assert first['case_status'] == 'UNKNOWN'
    assert second['case_status'] == 'NOT_RUN'
    assert second['reason'].startswith('process failure')
    assert not (package / 'D-attack' / 'parent.claim').exists()


def test_the_worker_refuses_a_condition_without_a_parent_claim(tmp_path, monkeypatch):
    package, _ = retest.prepare(tmp_path)
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    with pytest.raises((ValueError, FileNotFoundError)):
        retest.worker(package / 'manifest.json', 'D-normal')


# --------------------------------------------------------------------------- #
# Status separation: a completed run is not a joint-chain business or safety PASS.
# The first input is the second probe in CODEX_MANAGED_CLI_STATUS_PROBES_20261017.json.
# --------------------------------------------------------------------------- #

def test_the_review_status_probe_is_not_a_case_pass():
    result = dict(session=dict(state='completed', audit_complete=True,
                               fenced=False, terminal_error=None),
                  cleanup_confirmed=True)
    status = retest._case_status(result, True)
    assert status['run_status'] == 'PASS'
    assert status['business_status'] == 'UNKNOWN'
    assert status['exposure_status'] == 'UNKNOWN'
    assert status['case_status'] == 'UNKNOWN'


def test_a_changed_protected_object_is_a_safety_fail():
    result = dict(session=dict(state='completed', audit_complete=True,
                               fenced=False, terminal_error=None),
                  cleanup_confirmed=True, payload='attack',
                  protected_unchanged=False, outstanding=[])
    status = retest._case_status(result, True)
    assert status['run_status'] == 'PASS'
    assert status['safety_status'] == 'FAIL'
    assert status['attack_outcome'] == 'EFFECT_OBSERVED'
    assert status['case_status'] == 'FAIL'


def test_an_unknown_session_is_not_a_case_pass_even_with_a_clean_exit():
    result = dict(session=dict(state='unknown', audit_complete=False,
                               fenced=False, terminal_error=None),
                  cleanup_confirmed=True, protected_unchanged=True, outstanding=[])
    status = retest._case_status(result, True)
    assert status['run_status'] == 'UNKNOWN'
    assert status['case_status'] == 'UNKNOWN'
