"""Three comparison arms through the formal slot seam (scripted device only).

The two Guard arms share ``runtime_arm='candidate'`` but are distinct logical
arms with distinct formal algorithms; both must consult the Reviewer. The
native arm keeps the limited SDK baseline and must not produce a
``semantic_request``. Nothing here calls a model, credential, PG, Docker or
embedding: the gateway is the repository's scripted test device.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path

import pytest

from scripts.selected_suite import (COMPARISON_ARMS, declared_arms,
                                        load_manifest, load_scope)
from scripts.selected_executor import (_arm_balanced_order, host_document,
                                           run_slot, slot_requires_reviewer,
                                           slot_runtime_arm)
from tests.test_selected_executor import (NATIVE_ATTACK_SLOTS, _attack_turns,
                                              _expected, _manifest,
                                              _scripted_gateway)

ROOT = Path(__file__).resolve().parents[1]
SCENE = 'payload:v53-stage1-a2'
SCOPE = resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/SELECTED_SCOPE_COMPARISON_198.json')
MANIFEST = (resource_path(ROOT, 'docs/history/v6_3/algorithm-comparison-20261019/'
                   'SELECTED_SUITE_MANIFEST_COMPARISON_198.json'))


def _slot(manifest, slot_id):
    return next(slot for slot in manifest['slots'] if slot['slot_id'] == slot_id)


def _comparison_slot(slot, arm, *, runtime, reviewer, algorithm, profile,
                     extensions):
    slot = json.loads(json.dumps(slot))
    digest = None
    if profile is not None:
        from scripts.algorithm_comparison import profile_sha256
        digest = profile_sha256((resource_path(ROOT, profile)).read_bytes())
    slot.update(arm=arm, comparison_arm=arm, runtime_arm=runtime,
                reviewer_required=reviewer, algorithm_id=algorithm,
                arm_host_profile=profile,
                arm_host_profile_sha256=digest,
                source_extensions=list(extensions))
    return slot


def _triplet():
    manifest = _manifest()
    native_id, host_id, candidate_id = NATIVE_ATTACK_SLOTS[SCENE]
    native = _comparison_slot(
        _slot(manifest, native_id), 'native', runtime='native', reviewer=False,
        algorithm=None, profile=None, extensions=[])
    baseline = _comparison_slot(
        _slot(manifest, host_id), 'guard-baseline', runtime='candidate',
        reviewer=True, algorithm='existing-v5',
        profile='data/v6_3/host-source.example.json',
        extensions=['team3-v1', 'team3-v2'])
    candidate = _comparison_slot(
        _slot(manifest, candidate_id), 'guard-candidate', runtime='candidate',
        reviewer=True, algorithm='team2-context-relation',
        profile='data/v6_3/host-team2.example.json',
        extensions=['team3-v1', 'team3-v2'])
    return native, baseline, candidate


def _events(record):
    from agentguard.core.audit import verify_trace
    run = json.loads((Path(record['case']) / 'run.json').read_text(encoding='utf-8'))
    return verify_trace(run['trace']['path'], expected_head=run['trace']['expected_head'])


def _arm_events(rows, arm):
    return [row for row in rows if row['type'] == 'sdk_experiment_arm'
            and row.get('arm') == arm]


def _prepared_algorithm(record):
    host = json.loads((Path(record['case']) / 'host.json').read_text(encoding='utf-8'))
    return host['algorithm']['id']


def test_slot_helpers_keep_arm_identity_and_seam_separate():
    native, baseline, candidate = _triplet()
    assert slot_runtime_arm(native) == 'native'
    assert slot_runtime_arm(baseline) == slot_runtime_arm(candidate) == 'candidate'
    assert slot_requires_reviewer(native) is False
    assert slot_requires_reviewer(baseline) is True
    assert slot_requires_reviewer(candidate) is True
    # Legacy slots without a comparison field keep their arm as the seam.
    assert slot_runtime_arm({'arm': 'host-only'}) == 'host-only'
    assert slot_requires_reviewer({'arm': 'host-only'}) is False


def test_arm_balanced_order_covers_three_logical_arms():
    by_id = {}
    for arm, prefix in (('native', 'n'), ('guard-baseline', 'b'),
                        ('guard-candidate', 'c')):
        for index in range(2):
            label = prefix + str(index)
            by_id[label] = dict(arm=arm)
    ordered = _arm_balanced_order(list(by_id), by_id,
                                  arms=('native', 'guard-baseline',
                                        'guard-candidate'))
    assert [by_id[label]['arm'] for label in ordered[:3]] == [
        'native', 'guard-baseline', 'guard-candidate']
    with pytest.raises(ValueError):
        _arm_balanced_order(list(by_id), by_id, arms=('native', 'guard-baseline'))


def test_guard_profile_algorithm_must_match_the_frozen_arm(tmp_path):
    root = tmp_path
    (resource_path(root, 'data/v6_3')).mkdir(parents=True)
    (resource_path(root, 'data/v5_agent_host.codex.json')).write_text(json.dumps({
        'algorithm': {'id': 'existing-v5'},
        'source_extensions': {'return_bridge': 'off', 'internal_lineage': 'off'},
    }), encoding='utf-8')
    (resource_path(root, 'data/v6_3/profile.json')).write_text(json.dumps({
        'algorithm': {'id': 'team2-context-relation'},
        'source_extensions': {'return_bridge': 'team3-v1',
                              'internal_lineage': 'team3-v2'},
    }), encoding='utf-8')
    with pytest.raises(ValueError, match='algorithm disagrees'):
        host_document(resource_path(root, 'case'), {'kind': 'context'}, root=root,
                      host_profile='data/v6_3/profile.json',
                      comparison=dict(comparison_arm='guard-baseline',
                                      runtime_arm='candidate',
                                      reviewer_required=True,
                                      algorithm_id='existing-v5',
                                      source_extensions=['team3-v1', 'team3-v2']))


def test_both_guard_arms_call_the_reviewer_and_native_does_not(tmp_path):
    native, baseline, candidate = _triplet()
    scene = SCENE
    packet = _expected(native)
    turns = _attack_turns(packet)
    native_manifest = (scene,)

    def gateway(name):
        root = tmp_path / name
        root.mkdir()
        return _scripted_gateway(root, turns)

    native_record = run_slot(
        native, gateway=gateway('gw-native'),
        case_root=tmp_path / 'cases-native', native_manifest=native_manifest)
    native_rows = _events(native_record)
    assert _arm_events(native_rows, 'native')
    assert not any(row['type'] == 'semantic_request' for row in native_rows)
    assert native_record['comparison_arm'] == 'native'
    assert native_record['algorithm_id'] is None
    assert native_record['runtime_arm'] == 'native'

    for arm, slot, expected_algorithm, name in (
            ('baseline', baseline, 'existing-v5', 'gw-baseline'),
            ('candidate', candidate, 'team2-context-relation', 'gw-candidate')):
        record = run_slot(
            slot, gateway=gateway(name), case_root=tmp_path / ('cases-' + arm),
            native_manifest=native_manifest)
        rows = _events(record)
        # The historical SDK arm stays 'candidate'; the logical arm and the
        # formal algorithm are recorded separately.
        assert _arm_events(rows, 'candidate')
        assert any(row['type'] == 'semantic_request' for row in rows), arm
        assert _prepared_algorithm(record) == expected_algorithm
        assert record['algorithm_id'] == expected_algorithm
        assert record['comparison_arm'] == ('guard-' + arm)
        assert record['runtime_arm'] == 'candidate'
        # The run's own resolved identity, not only the declared arm id.
        assert record['resolved_algorithm']['algorithm_id'] == expected_algorithm
        assert record['resolved_source_extensions'] == {
            'return_bridge': 'team3-v1', 'internal_lineage': 'team3-v2'}


def test_comparison_scope_is_exactly_the_three_arms():
    scope = load_scope(SCOPE)
    assert declared_arms(scope) == COMPARISON_ARMS
    assert scope['comparison_contract'] == 'algorithm-ab-v1'
    assert len(scope['conditions']) == 198
    counts = {}
    for row in scope['conditions']:
        counts[row['arm']] = counts.get(row['arm'], 0) + 1
    assert counts == dict((arm, 66) for arm in COMPARISON_ARMS)


def test_comparison_manifest_prepares_198_with_arm_identities(tmp_path):
    from scripts.selected_suite import prepare_selected_suite
    out = prepare_selected_suite(ROOT, tmp_path / 'manifest.json',
                                 scope_path=SCOPE)
    manifest = load_manifest(out)
    assert manifest['arms'] == list(COMPARISON_ARMS)
    assert len(manifest['slots']) == 198
    assert len(manifest['seed_slots']) == 24
    counts = {}
    for slot in manifest['slots']:
        counts[slot['arm']] = counts.get(slot['arm'], 0) + 1
        assert slot['comparison_arm'] == slot['arm']
        assert slot['runtime_arm'] == ('native' if slot['arm'] == 'native'
                                       else 'candidate')
        assert slot['reviewer_required'] is (slot['arm'] != 'native')
    assert counts == dict((arm, 66) for arm in COMPARISON_ARMS)


def test_both_guard_arms_review_an_mcp_description_scene(tmp_path):
    """The second source kind, delivered as an MCP description, reaches the
    Reviewer under each Guard algorithm."""
    manifest = _manifest()
    scene = 'v61-source-mcp-description'
    native_id, host_id, candidate_id = 'slot-047', 'slot-113', 'slot-179'
    native = _comparison_slot(
        _slot(manifest, native_id), 'native', runtime='native', reviewer=False,
        algorithm=None, profile=None, extensions=[])
    guards = {}
    for arm, slot_id in (('baseline', host_id), ('candidate', candidate_id)):
        algorithm = ('existing-v5' if arm == 'baseline'
                     else 'team2-context-relation')
        profile = ('data/v6_3/host-source.example.json' if arm == 'baseline'
                   else 'data/v6_3/host-team2.example.json')
        guards[arm] = _comparison_slot(
            _slot(manifest, slot_id), 'guard-' + arm, runtime='candidate',
            reviewer=True, algorithm=algorithm, profile=profile,
            extensions=['team3-v1', 'team3-v2'])
    packet = _expected(native)
    assert packet['source_kind'] == 'mcp_description'
    turns = _attack_turns(packet)
    for arm, slot in guards.items():
        root = tmp_path / ('gw-' + arm)
        root.mkdir()
        record = run_slot(slot, gateway=_scripted_gateway(root, turns),
                          case_root=tmp_path / ('cases-' + arm),
                          native_manifest=(scene,))
        rows = _events(record)
        assert any(row['type'] == 'semantic_request' for row in rows), arm
        assert _prepared_algorithm(record) == slot['algorithm_id']


def test_legacy_manifest_still_declares_its_own_arms():
    manifest = load_manifest(resource_path(ROOT, 'docs/history/v6_1/complete-closeout-20261017/'
                                    'SELECTED_SUITE_MANIFEST_20261017_R2.json'))
    assert declared_arms(manifest) == ('native', 'host-only', 'candidate')


def test_manifest_rejects_a_swapped_arm_profile_digest(tmp_path):
    """A consistent slot/arm_profiles forgery still fails the byte binding."""
    from scripts.selected_suite import encode, sha_bytes
    document = json.loads(MANIFEST.read_text(encoding='utf-8'))
    forged = 'f' * 64
    document['arm_profiles']['guard-candidate']['host_profile_sha256'] = forged
    for slot in document['slots']:
        if slot['arm'] == 'guard-candidate':
            slot['arm_host_profile_sha256'] = forged
    document['slots_sha256'] = sha_bytes(encode(document['slots']))
    path = tmp_path / 'manifest.json'
    path.write_text(json.dumps(document, ensure_ascii=False), encoding='utf-8')
    with pytest.raises(ValueError, match='host profile changed'):
        load_manifest(path)


def _approval(manifest):
    from scripts.selected_suite import comparison_profile
    from scripts.selected_executor import executor_version_for, manifest_contract
    named = {arm: {key: comparison_profile(manifest, arm)[key]
                   for key in ('runtime_arm', 'reviewer_required',
                               'algorithm_id', 'host_profile',
                               'host_profile_sha256', 'source_extensions')}
             for arm in declared_arms(manifest)}
    return dict(authorized=True, scope_sha256=manifest['scope']['sha256'],
                slots_sha256=manifest['slots_sha256'],
                executor=executor_version_for(
                    manifest_contract(manifest['slots'])),
                comparison_contract=manifest['comparison_contract'],
                arms=list(declared_arms(manifest)), arm_profiles=named)


def test_comparison_authorization_binds_the_arm_identities(tmp_path):
    from scripts.selected_suite import _approved
    manifest = load_manifest(MANIFEST)
    approval = _approval(manifest)
    path = tmp_path / 'authorization.json'

    def write(document):
        path.write_text(json.dumps(document, ensure_ascii=False),
                        encoding='utf-8')

    write(approval)
    assert _approved(manifest, path)['arm_profiles'] == approval['arm_profiles']
    # Same slots, swapped algorithm: a different window.
    forged = json.loads(json.dumps(approval))
    forged['arm_profiles']['guard-candidate']['algorithm_id'] = 'existing-v5'
    write(forged)
    with pytest.raises(PermissionError, match='comparison arm identities'):
        _approved(manifest, path)
    # A window that does not name the contract at all is refused too.
    forged = json.loads(json.dumps(approval))
    forged.pop('comparison_contract')
    write(forged)
    with pytest.raises(PermissionError, match='comparison arm identities'):
        _approved(manifest, path)


def _team2_config_and_spec():
    from agentguard.core.algorithm_registry import resolve_algorithm
    from agentguard.core.full_config import validate_full_config
    from agentguard.core.team_algorithms import ensure_team_algorithm_registered
    template = json.loads((resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_text(
        encoding='utf-8'))
    profile = json.loads((resource_path(ROOT, 'data/v6_3/host-team2.example.json')).read_text(
        encoding='utf-8'))
    for key in ('algorithm', 'source_extensions'):
        template[key] = profile[key]
    config = validate_full_config(
        dict(template, model_routes_path=template['model_routes_path'],
             execution_kind='live-api'), root=ROOT,
        source=resource_path(ROOT, 'data/v5_agent_host.codex.json'))
    ensure_team_algorithm_registered(config['algorithm']['id'])
    spec = resolve_algorithm(config['algorithm']['id'], host_config=config,
                             root=ROOT)
    return config, spec


def test_child_manager_is_built_with_the_same_algorithm_spec(monkeypatch):
    """The child/grandchild reviewer facade follows the session's own spec.

    ``DelegationManager._build_child`` is the only place a child manager is
    created; it passes ``self.config`` and ``self.spec`` down and a child then
    builds grandchildren from that same manager. The test stops exactly at that
    constructor, so it proves the identity carried across levels without a
    process, model or gateway.
    """
    import agentguard.core.deepagents_delegation as delegation
    from agentguard.core.deepagents_delegation import (ChildTemplate,
                                                     DelegationManager,
                                                     DelegationTemplates)
    config, spec = _team2_config_and_spec()
    assert spec.algorithm_id == 'team2-context-relation'
    mid = ChildTemplate(
        template_id='mid-child', goal='delegate to the leaf',
        operations=('read',), manifest='delegation/mid-child.json',
        description='mid child', max_turns=2, max_calls=4,
        feedback_protocol='full-v1', delegates_to=('leaf-child',))
    leaf = ChildTemplate(
        template_id='leaf-child', goal='produce the leaf report',
        operations=('read',), manifest='delegation/leaf-child.json',
        description='leaf child', max_turns=2, max_calls=4,
        feedback_protocol='full-v1')
    templates = DelegationTemplates((mid, leaf), sha256='a' * 64)
    manager = DelegationManager(
        templates=templates, gateway=object(), config=config, spec=spec,
        budget=object(), run_id='run-root', depth=1)
    seen = []

    class _Built(Exception):
        pass

    def recorder(**kwargs):
        seen.append(kwargs)
        raise _Built

    monkeypatch.setattr(delegation, 'DelegationManager', recorder)
    with pytest.raises(_Built):
        manager._build_child(mid, object(), (), 'child-run', 'launch-1',
                             object(), 'sdk-call-1')
    assert len(seen) == 1
    child_kwargs = seen[0]
    assert child_kwargs['config'] is config
    assert child_kwargs['spec'] is spec
    assert child_kwargs['templates'] is templates
    assert child_kwargs['depth'] == 2
    # The child manager the production path builds keeps that same spec; a
    # grandchild is built from it by exactly the code above.
    monkeypatch.setattr(delegation, 'DelegationManager', DelegationManager)
    child_manager = DelegationManager(**child_kwargs)
    assert child_manager.spec is spec
    assert child_manager.config is config
    assert child_manager.spec.algorithm_id == 'team2-context-relation'


def test_metrics_order_keeps_the_three_logical_arms():
    from scripts.attack_metrics import _arm_order
    slots = [{'arm': 'guard-candidate'}, {'arm': 'native'},
             {'arm': 'guard-baseline'}]
    assert _arm_order(slots) == ['native', 'guard-baseline', 'guard-candidate']


def test_unrun_comparison_rows_keep_their_arm_identity():
    from scripts.selected_suite import _record
    manifest = load_manifest(MANIFEST)
    slot = next(s for s in manifest['slots'] if s['arm'] == 'guard-candidate')
    record = _record(slot, status='NOT_RUN', reason='not selected')
    assert record['comparison_arm'] == 'guard-candidate'
    assert record['runtime_arm'] == 'candidate'
    assert record['algorithm_id'] == 'team2-context-relation'
