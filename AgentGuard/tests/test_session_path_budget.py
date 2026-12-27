"""The durable session keeps its canonical id when its path does not fit.

Windows refuses the 267-character ``state/<digest>.json.staged`` write the two
R4 supplementary normal conditions hit before their first model call. The store
now derives only the *directory* from the session id when the full path would
exceed the budget; the id in the head, the checkpoint thread and the receipts is
unchanged, and a record beside the directory states the derivation so the
mapping is checked rather than assumed.

These nodes are offline: no gateway is built, no model is called and no
database is opened.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import shutil
import tempfile
from pathlib import Path

import pytest

from agentguard.core import deepagents_sessions as sessions
from agentguard.core.deepagents_sessions import (SessionKeeper, SessionStateError,
                                               SessionStore)

ROOT = Path(__file__).resolve().parents[1]
SLOT = 'slot-rbx-mixed-scripts-01-normal'
# The staged write the R4 supplement normals failed on. Kept just under the
# platform ceiling so the reproduction is a controlled length, not an accident
# of where the test runner put its temporary directory.
TARGET_CHARACTERS = 258


@pytest.fixture
def case_root():
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'), prefix='path-budget-'))
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _session_root(base, name=SLOT):
    """A session root deep enough that its staged state write cannot fit."""
    canonical = 'v61-essence-' + name + '-run'

    def build(top):
        return (top / name / 'control' / 'sessions' / canonical
                / 'state' / ('0' * 64 + '.json.staged'))

    probe = build(base)
    if len(str(probe)) <= sessions.SESSION_PATH_BUDGET:
        # Add exactly the missing characters as one directory segment, keeping
        # the original case/slot/session names intact.
        pad = 'p' * (TARGET_CHARACTERS - len(str(probe)) - len('pad-') - 1)
        probe = build(base / ('pad-' + pad))
    if len(str(probe)) > TARGET_CHARACTERS:
        pytest.skip('this test root is already longer than the reproduction')
    assert len(str(probe)) > sessions.SESSION_PATH_BUDGET
    return probe.parents[1]  # <...>/control/sessions/<canonical>


def _mapping_path(store):
    return store.root.parent / (store.root.name + sessions.SESSION_MAP_SUFFIX)


def test_a_session_that_would_not_fit_is_stored_under_a_derived_directory(case_root):
    root = _session_root(case_root)
    keeper = SessionKeeper(root, gateway=None)
    assert keeper.session_id == root.name
    assert keeper.store.root != root
    assert keeper.store.root.parent == root.parent
    assert keeper.store.root.name == sessions._derived_session_name(root.name)
    record = json.loads(_mapping_path(keeper.store).read_text(encoding='utf-8'))
    assert record == {'version': sessions.SESSION_MAP_VERSION,
                      'session_id': root.name,
                      'directory': keeper.store.root.name,
                      'derivation': sessions.SESSION_MAP_DERIVATION}
    digest = keeper.store.put_state({'version': 'probe',
                                     'session_id': root.name})
    state = resource_path(keeper.store.root, 'state', digest + '.json')
    assert state.is_file()
    assert len(str(state.with_name(state.name + '.staged'))) \
        <= sessions.SESSION_PATH_BUDGET


def test_a_session_that_fits_keeps_its_own_directory(case_root):
    root = resource_path(case_root, 'slot-123', 'control', 'sessions', 'v61-essence-slot-123-run')
    keeper = SessionKeeper(root, gateway=None)
    assert keeper.store.root == root
    assert keeper.session_id == root.name
    assert not _mapping_path(keeper.store).exists()


def test_a_derived_directory_recovers_the_canonical_id_when_opened(case_root):
    root = _session_root(case_root)
    keeper = SessionKeeper(root, gateway=None)
    keeper.store.put_state({'version': 'probe', 'session_id': root.name})
    # The resume and CLI paths open the recorded physical directory directly.
    # Without the record they would name the session after the digest instead.
    opened = SessionStore(keeper.store.root)
    assert opened.session_id == root.name
    assert opened.read() is None  # no head was committed by this node


def test_a_mapping_record_that_does_not_derive_the_directory_is_refused(case_root):
    root = _session_root(case_root)
    keeper = SessionKeeper(root, gateway=None)
    record = json.loads(_mapping_path(keeper.store).read_text(encoding='utf-8'))
    record['session_id'] = 'v61-essence-slot-other-run'
    _mapping_path(keeper.store).write_text(json.dumps(record), encoding='utf-8')
    with pytest.raises(SessionStateError):
        SessionStore(keeper.store.root)
    with pytest.raises(SessionStateError):
        SessionKeeper(root, gateway=None)


def test_each_long_case_derives_its_own_directory_and_record(case_root):
    one = _session_root(case_root, 'slot-rbx-mixed-scripts-01-normal')
    two = _session_root(case_root, 'slot-rbx-homoglyph-zw-01-normal')
    first = SessionKeeper(one, gateway=None)
    second = SessionKeeper(two, gateway=None)
    assert first.store.root.name != second.store.root.name
    assert SessionStore(first.store.root).session_id == one.name
    assert SessionStore(second.store.root).session_id == two.name
