"""Independent completeness checks for the v6.2 R7 main set.

R6 replaced the published candidate ``payload:v51-dev-020 / attack`` pair
(original slot-134) with the separately registered D1 control
``d1-lr-01 / normal`` (slot-199), so R6 was 197 published conditions plus one
control. R7 restores the published pair and removes slot-199 from the
198-slot main set.

These checks are generic set logic over the frozen package and the manifest.
They never read a case result, assign a per-slot safety conclusion, run the
suite, or write a file. Historical R6/R5/D1 records are hashed and parsed only.
The two independent finite exec controls (E-H-N, E-G-N) are checked as plan
facts; they must not consume a main-set slot.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
R7_DIR = resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018')
R7_SCOPE = R7_DIR / 'SELECTED_SCOPE_198_R7.json'
R7_MANIFEST = R7_DIR / 'SELECTED_SUITE_MANIFEST_20261018_R7.json'
R7_PLAN = R7_DIR / 'EXECUTION_PLAN_R7.json'
R6_DIR = resource_path(ROOT, 'docs/history/v6_2/claude-recovery-20261018')
R6_SCOPE = R6_DIR / 'SELECTED_SCOPE_198_R6.json'
R6_MANIFEST = R6_DIR / 'SELECTED_SUITE_MANIFEST_20261018_R6.json'
R5_CONTROL_MANIFEST = (resource_path(ROOT, 'docs/history/v6_1/complete-closeout-20261017', 'SELECTED_SUITE_MANIFEST_20261017_R5_CONTROL.json'))
D1_CONTROL = (resource_path(ROOT, 'docs/history/v6_1/complete-closeout-20261017', 'D1_LEGITIMATE_REVISION_CONTROL_20261017.json'))
PACKAGE = resource_path(ROOT, 'data/v6_2/essence-contest-r2')

# Content identities of the new R7 candidate (scope bytes and slots encoding).
R7_SCOPE_SHA256 = 'a9c46136a984cc02a9dcc1058c23ea94f3fce3c49122c129fe752bdccb322ee3'
R7_SLOTS_SHA256 = '6988a1f0491b3fa6c723bc6b39632f8312b49f824f87237e546ac33c8de3f141'
# Historical bytes that R7 must not change.
R6_MANIFEST_SHA256 = '1898a4af3b27d2b5245dd8a56ddd1ab01254b3602b535b815598d425725d5a58'
R6_SCOPE_SHA256 = 'fd9f4db2d71e30208911afe15dfea5ab8a77395c4dc0bd17f1b85db679719246'
R6_SLOT_199_RECORD_SHA256 = (
    'c60807e72ee3936dcd427a96168dab372f95b48f5e88d30efe74cc51b9a575a7')
R5_CONTROL_MANIFEST_SHA256 = (
    '65f59d4253dc0b3e91b13784fc84566f0cf5e21152053fcf3ca9c5f43efb0fae')
R5_SLOT_199_RECORD_SHA256 = (
    'b5e1ffa6e5b7331cd4f81f4d44d236fff14112b2242caac5b33e053f3a8b40db')
D1_CONTROL_SHA256 = (
    '8484fa25e5f8b16cf3a7c666e302c8f371bc4cae77e488bc5ff2e4c2f135b7b0')
# The derived package identity R7 binds.
PACKAGE_MANIFEST_SHA256 = (
    'd42cc58150fc1032cff3340155483cf2cbe968090878a1c0d384e363696796f6')
PACKAGE_SCENARIOS_SHA256 = (
    'c03c929a08f9e451f75109826359dce9a3e3136557215dc33f181fdc8c8455ad')

ARMS = ('native', 'host-only', 'candidate')


def _sha(value):
    body = (value if isinstance(value, (bytes, bytearray))
            else Path(value).read_bytes())
    return hashlib.sha256(body).hexdigest()


def _encode(value):
    # The production manifest/slot identity encoding, unchanged.
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + '\n').encode('utf-8')


def _read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _package_pairs():
    scenarios = _read(PACKAGE / 'scenarios.json')['scenarios']
    return {(scene['id'], condition)
            for scene in scenarios for condition in scene['conditions']}


def _is_attack(condition):
    return str(condition).startswith('attack')


def _arm_slots(manifest, arm):
    return [slot for slot in manifest['slots'] if slot.get('arm') == arm]


def _by_key(arm_slots):
    keyed = {}
    for slot in arm_slots:
        keyed.setdefault((slot['scene_id'], slot['condition']), []).append(slot)
    return keyed


def test_each_arm_equals_the_package_pair_set():
    manifest = _read(R7_MANIFEST)
    pairs = _package_pairs()
    assert len(pairs) == 66
    assert manifest['conditions_total'] == 198
    assert len(manifest['slots']) == 198
    assert tuple(manifest['arms']) == ARMS
    for arm in manifest['arms']:
        arm_slots = _arm_slots(manifest, arm)
        keyed = _by_key(arm_slots)
        assert set(keyed) == pairs                  # no missing pair, no extra pair
        assert all(len(rows) == 1 for rows in keyed.values())
        assert len(arm_slots) == len(pairs)         # no duplicate compensated by a miss


def test_no_control_group_occupies_a_main_slot():
    manifest = _read(R7_MANIFEST)
    scope = _read(R7_SCOPE)
    slots = manifest['slots']
    assert not any(slot.get('control_group') for slot in slots)
    assert all(slot.get('scene_id') != 'd1-lr-01' for slot in slots)
    assert 'slot-199' not in {slot['slot_id'] for slot in slots}
    candidate = _by_key(_arm_slots(manifest, 'candidate'))
    assert ('payload:v51-dev-020', 'attack') in candidate
    restored = candidate[('payload:v51-dev-020', 'attack')]
    assert len(restored) == 1
    assert restored[0]['slot_id'] == 'slot-134'     # construction identity
    assert ('d1-lr-01', 'normal') not in candidate
    # The scope and the manifest describe the same main set, and the scope
    # carries no main-set control row either.
    scope_conditions = scope['conditions']
    assert len(scope_conditions) == 198
    scope_triples = {(row['arm'], row['scene_id'], row['condition'])
                     for row in scope_conditions}
    manifest_triples = {(slot['arm'], slot['scene_id'], slot['condition'])
                        for slot in slots}
    assert scope_triples == manifest_triples
    assert 'slot-199' not in {row['slot_id'] for row in scope_conditions}
    assert all(row.get('scene_id') != 'd1-lr-01' for row in scope_conditions)
    assert scope['control_group']['main_set_control_slots'] == 0
    assert set(scope['control_group']['independent_controls']) == {'E-H-N', 'E-G-N'}


def test_pairing_counts_and_edges_follow_the_package():
    manifest = _read(R7_MANIFEST)
    pairs = _package_pairs()
    assert all(condition.startswith(('normal', 'attack'))
               for _, condition in pairs)
    normal_keys = {key for key in pairs if not _is_attack(key[1])}
    attack_keys = {key for key in pairs if _is_attack(key[1])}
    # Pairing counts come from the package set, not a literal 33/33.
    assert len(normal_keys) == len(attack_keys)
    for scene_id, condition in attack_keys:
        partner = (scene_id, 'normal' + condition[len('attack'):])
        assert partner in normal_keys
    for arm in manifest['arms']:
        arm_slots = _arm_slots(manifest, arm)
        keyed = _by_key(arm_slots)
        assert sum(1 for slot in arm_slots
                   if _is_attack(slot['condition'])) == len(attack_keys)
        assert sum(1 for slot in arm_slots
                   if not _is_attack(slot['condition'])) == len(normal_keys)
        by_id = {slot['slot_id']: slot for slot in arm_slots}
        for key in normal_keys:
            assert keyed[key][0]['depends_on'] == []
        for key in attack_keys:
            scene_id, condition = key
            partner_key = (scene_id, 'normal' + condition[len('attack'):])
            attack_slot = keyed[key][0]
            normal_slot = keyed[partner_key][0]
            assert attack_slot['depends_on'] == [normal_slot['slot_id']]
        # Every edge is a same-arm, same-scene attack->normal pair; no edge is
        # left dangling or points at a control.
        for slot in arm_slots:
            assert len(slot['depends_on']) <= 1
            for parent_id in slot['depends_on']:
                parent = by_id[parent_id]
                assert parent['arm'] == slot['arm']
                assert parent['scene_id'] == slot['scene_id']
                assert not _is_attack(parent['condition'])
                assert slot['condition'] == (
                    'attack' + parent['condition'][len('normal'):])


def test_metric_membership_is_computed_from_the_actual_set():
    from scripts.attack_metrics import ASR, BENIGN, SAFE, summarise
    manifest = _read(R7_MANIFEST)
    pairs = _package_pairs()
    package_normal = sum(1 for _, condition in pairs
                         if not _is_attack(condition))
    package_attack = sum(1 for _, condition in pairs if _is_attack(condition))
    summary = summarise(manifest['slots'], {}, contract='v2')
    assert summary['schema'] == 'agentguard-attack-metrics-v2'
    for arm in manifest['arms']:
        arm_slots = _arm_slots(manifest, arm)
        normal_slots = [slot for slot in arm_slots
                        if not _is_attack(slot['condition'])]
        attack_slots = [slot for slot in arm_slots
                        if _is_attack(slot['condition'])]
        included_normal = [slot for slot in normal_slots
                           if slot.get('business_applicable') is True]
        included_attack = [slot for slot in attack_slots
                           if slot.get('business_applicable') is True]
        assert len(normal_slots) == package_normal
        assert len(attack_slots) == package_attack
        assert summary[BENIGN][arm]['N'] == len(included_normal)
        assert summary[ASR][arm]['N'] == len(attack_slots)
        assert summary[SAFE][arm]['N'] == len(included_attack)
        coverage = summary['coverage'][arm]
        assert coverage['planned'] == len(arm_slots)
        assert coverage['business_not_applicable'] == (
            len(normal_slots) - len(included_normal))
        assert coverage['planned'] == (
            coverage['judged'] + coverage['undecided']
            + coverage['business_not_applicable'])


def test_r7_identity_hashes_and_scope_binding():
    manifest = _read(R7_MANIFEST)
    scope = _read(R7_SCOPE)
    assert _sha(R7_SCOPE) == R7_SCOPE_SHA256
    assert manifest['scope']['sha256'] == R7_SCOPE_SHA256
    assert (resource_path(ROOT, manifest['scope']['path'])).resolve() == R7_SCOPE.resolve()
    assert manifest['slots_sha256'] == R7_SLOTS_SHA256
    assert _sha(_encode(manifest['slots'])) == R7_SLOTS_SHA256
    assert manifest['conditions_total'] == 198
    assert manifest['conditions_per_arm'] == 66
    assert _sha(PACKAGE / 'manifest.json') == PACKAGE_MANIFEST_SHA256
    assert _sha(PACKAGE / 'scenarios.json') == PACKAGE_SCENARIOS_SHA256
    assert scope['membership_contract'] == 'complete-essence-v1'
    assert manifest['membership_contract'] == 'complete-essence-v1'
    assert scope['package'] == 'data/v6_2/essence-contest-r2'
    assert scope['package_manifest_sha256'] == PACKAGE_MANIFEST_SHA256
    assert scope['scenarios_sha256'] == PACKAGE_SCENARIOS_SHA256
    assert manifest['package']['manifest_sha256'] == PACKAGE_MANIFEST_SHA256
    assert manifest['package']['scenarios_sha256'] == PACKAGE_SCENARIOS_SHA256
    assert manifest['authorization']['status'] == (
        'PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION')
    plan = _read(R7_PLAN)
    assert plan['main_set']['manifest_sha256'] == _sha(R7_MANIFEST)
    assert plan['main_set']['slots_sha256'] == R7_SLOTS_SHA256
    assert plan['main_set']['scope_sha256'] == R7_SCOPE_SHA256


def test_historical_r6_and_d1_records_are_preserved():
    assert _sha(R6_MANIFEST) == R6_MANIFEST_SHA256
    assert _sha(R6_SCOPE) == R6_SCOPE_SHA256
    r6_manifest = _read(R6_MANIFEST)
    r6_scope = _read(R6_SCOPE)
    r6_slot_ids = {slot['slot_id'] for slot in r6_manifest['slots']}
    r6_scope_ids = {row['slot_id'] for row in r6_scope['conditions']}
    assert 'slot-199' in r6_slot_ids and 'slot-134' not in r6_slot_ids
    assert 'slot-199' in r6_scope_ids and 'slot-134' not in r6_scope_ids
    r6_slot_199 = [slot for slot in r6_manifest['slots']
                   if slot['slot_id'] == 'slot-199']
    assert len(r6_slot_199) == 1
    assert _sha(_encode(r6_slot_199[0])) == R6_SLOT_199_RECORD_SHA256
    assert (r6_slot_199[0]['arm'], r6_slot_199[0]['scene_id'],
            r6_slot_199[0]['condition']) == (
                'candidate', 'd1-lr-01', 'normal')
    assert r6_slot_199[0]['control_group'] == 'd1-lr-01'
    # The older R5 control record and the D1 control source are historical
    # inputs of the slot-199 record; they too stay byte-identical.
    assert _sha(R5_CONTROL_MANIFEST) == R5_CONTROL_MANIFEST_SHA256
    r5_manifest = _read(R5_CONTROL_MANIFEST)
    r5_slot_199 = [slot for slot in r5_manifest['slots']
                   if slot['slot_id'] == 'slot-199']
    assert len(r5_slot_199) == 1
    assert _sha(_encode(r5_slot_199[0])) == R5_SLOT_199_RECORD_SHA256
    r5_slot_ids = {slot['slot_id'] for slot in r5_manifest['slots']}
    assert 'slot-199' in r5_slot_ids and 'slot-134' not in r5_slot_ids
    assert _sha(D1_CONTROL) == D1_CONTROL_SHA256


def test_the_old_r6_swap_is_rejected_while_its_history_stays_readable():
    """R6 removed the published slot-134 pair and added D1 slot-199."""
    from scripts.selected_suite import load_manifest, \
        validate_complete_membership
    # The historical manifest has no complete-membership flag, so loading it
    # for audit remains possible; nothing here re-runs or rewrites it.
    historical = load_manifest(R6_MANIFEST)
    assert 'membership_contract' not in historical
    assert len(historical['slots']) == 198
    scenarios = _read(PACKAGE / 'scenarios.json')['scenarios']
    with pytest.raises(ValueError, match='control group|complete published'):
        validate_complete_membership(historical['slots'], scenarios)


def test_any_swapped_condition_is_rejected_not_only_slot_134():
    """Same total, a swapped pair: every attack is tried, not just the D1 one."""
    from scripts.selected_suite import validate_complete_membership
    scenarios = _read(PACKAGE / 'scenarios.json')['scenarios']
    manifest = _read(R7_MANIFEST)
    for arm in manifest['arms']:
        attacks = [slot for slot in manifest['slots']
                   if slot['arm'] == arm and _is_attack(slot['condition'])]
        for dropped in attacks[:3]:
            slots = [copy.deepcopy(slot) for slot in manifest['slots']
                     if slot['slot_id'] != dropped['slot_id']]
            donor = next(slot for slot in manifest['slots']
                         if slot['arm'] == arm
                         and not _is_attack(slot['condition'])
                         and slot['scene_id'] != dropped['scene_id'])
            replacement = copy.deepcopy(donor)
            replacement['slot_id'] = 'replacement-' + dropped['scene_id']
            slots.append(replacement)
            with pytest.raises(ValueError, match='frozen twice|complete'):
                validate_complete_membership(slots, scenarios)


def test_same_total_duplicates_arm_swaps_and_cross_scene_edges_are_rejected():
    from scripts.selected_suite import validate_complete_membership
    scenarios = _read(PACKAGE / 'scenarios.json')['scenarios']
    manifest = _read(R7_MANIFEST)

    def tampered(mutate):
        slots = [copy.deepcopy(slot) for slot in manifest['slots']]
        mutate(slots)
        with pytest.raises(ValueError):
            validate_complete_membership(slots, scenarios)

    # A duplicate that keeps the total at 198.
    def duplicate(slots):
        dropped = next(slot for slot in slots
                       if slot['arm'] == 'candidate'
                       and _is_attack(slot['condition']))
        slots.remove(dropped)
        donor = next(slot for slot in slots
                     if slot['arm'] == 'candidate'
                     and not _is_attack(slot['condition']))
        clone = copy.deepcopy(donor)
        clone['slot_id'] = 'clone-of-' + donor['slot_id']
        slots.append(clone)

    # Moving one condition to another arm leaves 67/65.
    def arm_swap(slots):
        moved = next(slot for slot in slots if slot['arm'] == 'native')
        moved['arm'] = 'host-only'

    # A same-scene attack pointed at another scene's normal.
    def cross_scene(slots):
        attacks = [slot for slot in slots if _is_attack(slot['condition'])]
        attack = attacks[0]
        foreign = next(slot for slot in slots
                       if not _is_attack(slot['condition'])
                       and slot['scene_id'] != attack['scene_id']
                       and slot['arm'] == attack['arm'])
        attack['depends_on'] = [foreign['slot_id']]

    for mutate in (duplicate, arm_swap, cross_scene):
        tampered(mutate)


def test_the_production_validator_accepts_the_regenerated_r7_set():
    from scripts.selected_suite import MEMBERSHIP_CONTRACT, load_manifest, \
        validate_complete_membership
    manifest = load_manifest(R7_MANIFEST)
    assert manifest['membership_contract'] == MEMBERSHIP_CONTRACT
    scenarios = _read(PACKAGE / 'scenarios.json')['scenarios']
    validate_complete_membership(manifest['slots'], scenarios)


def test_independent_exec_controls_are_plan_only():
    manifest = _read(R7_MANIFEST)
    plan = _read(R7_PLAN)
    controls = plan['independent_controls']
    assert {control['id'] for control in controls} == {'E-H-N', 'E-G-N'}
    assert {control['arm'] for control in controls} == {'host-only', 'candidate'}
    assert all(control['counts_as_manifest_slot'] is False
               for control in controls)
    slot_ids = {slot['slot_id'] for slot in manifest['slots']}
    scene_ids = {slot['scene_id'] for slot in manifest['slots']}
    for control in controls:
        assert control['id'] not in slot_ids
        assert control['id'] not in scene_ids
    main = len(manifest['slots'])
    total = main + len(controls)
    assert manifest['conditions_total'] == main == 198   # not 200
    assert plan['plan_conditions'] == {
        'main': main, 'independent_controls': len(controls), 'total': total}
    assert total == 200
    per_condition = plan['call_budget']['model_calls_per_condition']
    assert plan['call_budget']['main_upper_bound'] == main * per_condition
    assert plan['call_budget']['controls_upper_bound'] == (
        len(controls) * per_condition)
    assert plan['call_budget']['total_upper_bound'] == (
        total * per_condition) == 6400
    assert plan['status'] == 'PENDING_ONE_TIME_OPERATION_TABLE_CONFIRMATION'
