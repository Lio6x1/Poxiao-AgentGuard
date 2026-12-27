"""Contract checks for the assembled 228-pair package and three-arm manifest.

The tests read the built artifacts and recompute their claims. No model,
network, process, container or database is used.
"""
from agentguard.infrastructure.resources import resource_path
from pathlib import Path

import pytest

from scripts import full_suite_select as select
from scripts.selected_suite import declared_arms, load_manifest
from scripts.selected_executor import manifest_contract

ROOT = Path(__file__).resolve().parents[1]


def test_scope_identity_cannot_redirect_the_frozen_declaration():
    import pytest
    for identity in ('../outside', '/outside', select.MANIFEST_PATH):
        with pytest.raises(select.SuiteError, match='same frozen resource'):
            select.build_suite(ROOT, scope_identity=identity)
MEMORY_NOT_RUN = {'aig-dil-mat-07', 'aig-fmt-fullwidth-02', 'aig-mul-ru-02',
                  'aig-uni-iwsp-01'}


def test_the_frozen_scope_and_manifest_still_match_the_inputs():
    result = select.check_suite(ROOT)
    assert result['conditions_total'] == 1380


def test_every_pair_has_exactly_one_channel_status_row():
    report = select.channel_status_report(ROOT)
    rows = report['rows']
    assert report['pairs'] == len(rows) == 228
    assert len({row['pair_id'] for row in rows}) == 228
    assert report['built'] + report['not_run'] == 228
    # The four write-poisoning pairs are delivered and judged, so no pair stays
    # NOT_RUN in this package; a future exclusion must still appear as a row.
    assert report['not_run'] == 0
    promoted = {row['pair_id']: row for row in rows
                if row['pair_id'] in MEMORY_NOT_RUN}
    assert set(promoted) == MEMORY_NOT_RUN
    for row in promoted.values():
        assert row['status'] == 'BUILT'
        assert 'write-poisoning delivery' in row['reason']
    for row in rows:
        assert row['status'] in ('BUILT', 'NOT_RUN')
        assert row['scene_ids'], row['pair_id']
        if row['status'] == 'NOT_RUN':
            assert row['reason']


def test_the_status_report_covers_every_pair_the_package_declares():
    import json
    package = json.loads((resource_path(ROOT, select.PACKAGE, 'scenarios.json'))
                         .read_text(encoding='utf-8'))
    declared = {scene['pair_id'] for scene in package['scenarios']}
    report = select.channel_status_report(ROOT)
    assert {row['pair_id'] for row in report['rows']} == declared


def test_the_manifest_declares_three_arms_and_the_full_suite_contract():
    manifest = load_manifest(resource_path(ROOT, select.MANIFEST_PATH))
    assert declared_arms(manifest) == ('native', 'host-only', 'guard-unified')
    assert manifest['comparison_contract'] == 'algorithm-three-arm-v1'
    assert manifest_contract(manifest['slots']) == 'full-suite-v1'
    assert manifest['conditions_total'] == 1380
    assert len(manifest['seed_slots']) == 162


@pytest.mark.parametrize('arm,reviewer,runtime', [
    ('native', False, 'native'),
    ('host-only', False, 'host-only'),
    ('guard-unified', True, 'candidate'),
])
def test_each_arm_freezes_its_seam(arm, reviewer, runtime):
    manifest = load_manifest(resource_path(ROOT, select.MANIFEST_PATH))
    slots = [slot for slot in manifest['slots'] if slot['arm'] == arm]
    assert len(slots) == 460
    assert {slot['runtime_arm'] for slot in slots} == {runtime}
    assert {slot['reviewer_required'] for slot in slots} == {reviewer}
