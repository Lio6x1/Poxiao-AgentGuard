"""Small mechanism fixture must keep real plan loading and byte-drift refusal."""
from agentguard.infrastructure.resources import resource_path
import importlib

import pytest


@pytest.mark.parametrize('category',['code_sha256','inputs_sha256','resources_sha256'])
def test_small_parallel_fixture_retains_fresh_frozen_inventory_checks(category):
    module=importlib.import_module('tests.test_parallel_general')
    fixture=module.ParallelGeneralTests('test_missing_consumed_worker_slot_is_unknown_then_later_slots_not_run')
    with fixture.synthetic_prepared() as (root,runner,master,identity,bundle):
        assert len(master['conditions'])==24
        assert [len(row['loaded_plan']['conditions']) for row in bundle['children']]==[6]*4
        assert all({row['variant'] for row in child['loaded_plan']['conditions']}=={'normal','attack'}
                   for child in bundle['children'])
        path=resource_path(root, next(iter(master[category])))
        path.write_bytes(path.read_bytes()+b'\nchanged')
        with pytest.raises(ValueError,match='drift'):
            runner.load_bundle(root,resource_path(root, master['run_directory'], 'plan.json'))
