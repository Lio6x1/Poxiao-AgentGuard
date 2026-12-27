"""Fast contract checks for the FIXED-package driver.

These tests never build the package and never write into the repository: they
check the declared paths, the frozen-manifest guard and the global binding.
"""
from pathlib import Path
import types

import pytest

from scripts import full_suite_rebuild as rebuild

ROOT = Path(__file__).resolve().parents[1]

FROZEN = dict(
    package='data/v6_4/full-suite-228-20261020',
    scope='docs/history/v6_4/FULL_SUITE_SCOPE_228.json',
    manifest='docs/history/v6_4/FULL_SUITE_MANIFEST_228.json',
    status='docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_20261020.json',
)

FIXED = dict(
    package='data/v6_4/full-suite-228-fixed-20261020',
    scope='docs/history/v6_4/FULL_SUITE_SCOPE_228_FIXED.json',
    manifest='docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED.json',
    status='docs/history/v6_4/FULL_SUITE_CHANNEL_STATUS_228_FIXED.json',
)


def test_paths_names_the_fixed_files_and_no_frozen_constant():
    result = rebuild.paths()
    assert result == FIXED
    for key in FROZEN:
        assert result[key] != FROZEN[key], key
    assert len(set(result.values())) == 4


def test_guard_frozen_returns_the_pinned_digest_at_the_real_root():
    observed = rebuild.guard_frozen(ROOT)
    assert observed == rebuild.FROZEN_PACKAGE_MANIFEST_SHA256
    assert observed == ('012d63a20add63db52d33c11feff65a8'
                        'b51e7ecb746083b870aa31e643f4c912')


def test_guard_frozen_refuses_a_missing_or_changed_frozen_manifest(tmp_path):
    with pytest.raises(RuntimeError):
        rebuild.guard_frozen(tmp_path)
    rival = tmp_path / FROZEN['package'] / 'manifest.json'
    rival.parent.mkdir(parents=True)
    rival.write_bytes(b'{}')
    with pytest.raises(RuntimeError):
        rebuild.guard_frozen(tmp_path)


def test_bind_sets_the_three_globals_on_a_dummy_module_and_is_idempotent():
    dummy = types.ModuleType('dummy_full_suite_select')
    dummy.PACKAGE = dummy.SCOPE_PATH = dummy.MANIFEST_PATH = 'old'
    assert rebuild._bind(dummy) is dummy
    first = (dummy.PACKAGE, dummy.SCOPE_PATH, dummy.MANIFEST_PATH)
    assert first == (FIXED['package'], FIXED['scope'], FIXED['manifest'])
    assert rebuild._bind(dummy) is dummy
    assert (dummy.PACKAGE, dummy.SCOPE_PATH,
            dummy.MANIFEST_PATH) == first


def test_main_requires_exactly_one_action():
    with pytest.raises(SystemExit) as excinfo:
        rebuild.main([])
    assert excinfo.value.code == 2
