"""§4A: a new round opens only its own authorisation, claim, deadline and pairing.

The two live entries were bound to the frozen 2026-10-17 window: the memory entry
took its deadline from the first historical ``batch-*/series.json`` it found, the
source entry reused the historical ``round.claim`` and took paired normals from a
fixed past batch, and both called the component environment for pure source cases.
What is asserted here is the replacement, through the entries themselves:

* a round is a directory the caller names; its ``round_id`` comes from its own
  ``authorization.json`` and nothing inherits an earlier round's authority;
* the round's one claim is created at its first real condition, records the start
  and the total deadline, and is read -- never rewritten -- by every later batch,
  so a second batch cannot restart the three hours;
* an old claim (no round, no authorisation revision), a claim of another container
  and a batch that already opened its window are refused before a credential or a
  component exists, and the refusal is counted, not read off a message;
* an attack window cites only a paired normal recorded by *this* round, with the
  concrete case id, variant and kind checked; another round's PASS is not a closure;
* pure source conditions leave through the minimal child environment and never
  reach the PostgreSQL/DPAPI component seam, while the memory entry still resolves
  its dedicated identity through that seam.

Everything here is offline: no model, no database, no Docker, no embedding, no
credential read, and every component seam is recorded if it is reached at all.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
import shutil
import time
import uuid
from pathlib import Path

import pytest

from scripts import closure_live_cases as live
from scripts import closure_live_memory as memory

ROOT = Path(__file__).resolve().parents[1]


def _json(path):
    return json.loads(Path(path).read_text(encoding='utf8'))


def _write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf8')


def _round(base, *, round_id='round-new', container='fixture-container', claim=True,
           deadline=None, window_seconds=None):
    """One round directory: its own authorisation, optionally its own claim."""
    window_seconds = live.LIMITS['window_seconds'] if window_seconds is None else window_seconds
    base.mkdir(parents=True, exist_ok=True)
    _write(base / 'authorization.json',
           dict(authorized=True, round_id=round_id, document_sha256=live.sha(live.DOC),
                resources=dict(container=container)))
    if claim:
        _write(base / 'round.claim', dict(
            schema_version=live.ROUND_SCHEMA, round_id=round_id,
            authorization_sha256=live.sha(base / 'authorization.json'), container=container,
            window_seconds=window_seconds, started_epoch=time.time() - 60,
            deadline_epoch=time.time() + (3600 if deadline is None else deadline)))
    return base


def _spies(monkeypatch):
    """Every seam a condition would cross, recorded instead of crossed."""
    reached = []

    def spy(name):
        def record(*arguments, **keywords):
            reached.append(name)
            return None
        return record

    import agentguard.core.api_model as api_model
    import scripts.codex_startup as startup
    monkeypatch.setattr(api_model, 'read_api_key', spy('credential'))
    monkeypatch.setattr(startup, 'prepared_environment', spy('components'))
    return reached


def _manifest(path, *, round_id, conditions=(), source=None):
    value = dict(schema_version=live.WINDOW_SCHEMA, round_id=round_id,
                 conditions=list(conditions), pair_closures=None, source=source or {},
                 window_seconds=live.LIMITS['window_seconds'],
                 case_timeout_seconds=300, cleanup_reserve_seconds=120,
                 seed_timeout_seconds=120)
    _write(path, value)
    return value


# --------------------------------------------------------------------------- #
# One round, one authority, one deadline
# --------------------------------------------------------------------------- #

def test_the_frozen_rounds_shared_authorisation_cannot_open_a_new_one():
    """The 2026-10-17 file is a historical record: it has no round id to bind."""
    with pytest.raises(ValueError, match='authorisation for the source window is missing'):
        live.round_authorization(live.EVIDENCE)


def test_a_round_names_itself_and_its_claim_records_one_deadline(tmp_path):
    base = _round(tmp_path / 'round', claim=False)
    _value, round_id = live.round_authorization(base)
    assert round_id == 'round-new'
    claim = live.round_claim(base, round_id=round_id,
                             authorization_sha256=live.sha(base / 'authorization.json'),
                             window_seconds=live.LIMITS['window_seconds'],
                             container='fixture-container')
    assert claim['round_id'] == 'round-new'
    assert claim['deadline_epoch'] == claim['started_epoch'] + claim['window_seconds']
    before = live.sha(base / 'round.claim')
    # A second batch reads the same claim: the clock is not restarted and the file is
    # not rewritten.
    again = live.round_claim(base, round_id=round_id,
                             authorization_sha256=live.sha(base / 'authorization.json'),
                             window_seconds=live.LIMITS['window_seconds'],
                             container='fixture-container')
    assert again == claim and live.sha(base / 'round.claim') == before


def test_an_old_claim_and_a_foreign_round_are_refused(tmp_path):
    base = _round(tmp_path / 'round', claim=False)
    # The historical claim has the container but neither the round nor the revision.
    _write(base / 'round.claim', dict(container='fixture-container'))
    with pytest.raises(ValueError, match='another round or authorisation'):
        live.existing_round_claim(base, round_id='round-new',
                                  authorization_sha256=live.sha(base / 'authorization.json'),
                                  window_seconds=live.LIMITS['window_seconds'],
                                  container='fixture-container')
    _write(base / 'round.claim', dict(
        schema_version=live.ROUND_SCHEMA, round_id='round-old',
        authorization_sha256=live.sha(base / 'authorization.json'), container='fixture-container',
        window_seconds=live.LIMITS['window_seconds'], started_epoch=time.time(),
        deadline_epoch=time.time() + 3600))
    with pytest.raises(ValueError, match='another round or authorisation'):
        live.round_claim(base, round_id='round-new',
                         authorization_sha256=live.sha(base / 'authorization.json'),
                         window_seconds=live.LIMITS['window_seconds'],
                         container='fixture-container')
    # And a claim that names another container is not adopted either.
    _write(base / 'round.claim', dict(
        schema_version=live.ROUND_SCHEMA, round_id='round-new',
        authorization_sha256=live.sha(base / 'authorization.json'), container='other',
        window_seconds=live.LIMITS['window_seconds'], started_epoch=time.time(),
        deadline_epoch=time.time() + 3600))
    with pytest.raises(ValueError, match='another container'):
        live.round_claim(base, round_id='round-new',
                         authorization_sha256=live.sha(base / 'authorization.json'),
                         window_seconds=live.LIMITS['window_seconds'],
                         container='fixture-container')


def test_a_batch_that_already_opened_its_window_does_not_open_a_second(monkeypatch, tmp_path):
    """The source entry refuses before reading a credential when the batch is open."""
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    base = _round(tmp_path / 'round')
    _value, round_id = live.round_authorization(base)
    batch = base / 'batch-open'
    batch.mkdir()
    _manifest(batch / 'manifest.json', round_id=round_id)
    _write(batch / 'series.json', dict(round_id=round_id, deadline_epoch=time.time() + 3600,
                                       manifest_sha256='x'))
    reached = _spies(monkeypatch)
    manifest = _json(batch / 'manifest.json')
    monkeypatch.setattr(live, 'EVIDENCE', base)
    monkeypatch.setattr(live, 'load',
                        lambda path: (Path(path), manifest))
    with pytest.raises(ValueError, match='already opened its window'):
        live.execute(batch / 'manifest.json')
    assert reached == [], 'no credential, environment or component before the refusal'


# --------------------------------------------------------------------------- #
# What a pure source condition reaches, and what a memory condition still does
# --------------------------------------------------------------------------- #

def test_a_source_condition_leaves_through_the_minimal_environment(monkeypatch, tmp_path):
    """No PostgreSQL, no DPAPI, no managed component -- and the credential once."""
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    base = _round(tmp_path / 'round')
    _value, round_id = live.round_authorization(base)
    batch = base / 'batch-source'
    batch.mkdir()
    manifest = _manifest(batch / 'manifest.json', round_id=round_id)
    manifest['conditions'] = []
    reached = []
    import scripts.codex_startup as startup
    import agentguard.core.api_model as api_model
    from agentguard.core import model_process

    monkeypatch.setattr(startup, 'prepared_environment',
                        lambda *a, **k: reached.append('components') or (None, None))
    monkeypatch.setattr(api_model, 'read_api_key',
                        lambda *a, **k: reached.append('credential') or 'FAKE')
    real_minimal = model_process.minimal_child_environment
    seen = {}

    def observe():
        env = real_minimal()
        seen['env'] = dict(env)
        reached.append('minimal-environment')
        return env

    monkeypatch.setattr(model_process, 'minimal_child_environment', observe)
    monkeypatch.setattr(live, 'EVIDENCE', base)
    monkeypatch.setattr(live, 'load', lambda path: (Path(path), manifest))
    live.execute(batch / 'manifest.json')
    assert reached == ['minimal-environment', 'credential'], \
        'a source condition reached another seam than its own environment and key'
    assert 'DEEPSEEK_API_KEY' not in seen['env']
    summary = _json(batch / 'summary.json')
    assert summary['resources']['kind'] == 'minimal-child-environment'
    assert summary['resources']['database'] is None
    assert summary['conditions'] == []
    # The batch's own series records the round's deadline, not a fresh three hours.
    assert _json(batch / 'series.json')['round_id'] == round_id
    assert _json(base / 'round.claim')['round_id'] == round_id


def test_the_memory_entry_still_resolves_its_dedicated_identity(monkeypatch, tmp_path):
    """The memory window is the one entry that has to verify the component identity."""
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    base = _round(tmp_path / 'round')
    _value, round_id = live.round_authorization(base)
    batch = base / 'memory-fixture'
    batch.mkdir()
    manifest = dict(round_id=round_id, window_seconds=live.LIMITS['window_seconds'],
                    seed_timeout_seconds=120, cleanup_reserve_seconds=120,
                    source={}, conditions=[], groups={})
    _write(batch / 'manifest.json', manifest)
    monkeypatch.setattr(memory, 'BASE', base)
    monkeypatch.setattr(memory, 'load', lambda path: (Path(path), manifest))
    monkeypatch.setattr(memory, 'STEPS', ())
    import scripts.codex_startup as startup
    calls = []

    def prepared(kind):
        calls.append(kind)
        return ({'PGHOST': 'fixture'}, {'container': 'fixture-container'})

    monkeypatch.setattr(startup, 'prepared_environment', prepared)
    import agentguard.core.api_model as api_model
    monkeypatch.setattr(api_model, 'read_api_key', lambda *a, **k: 'FAKE')
    memory.execute(batch / 'manifest.json')
    assert calls == ['components'], 'memory identity is resolved exactly once'
    assert _json(batch / 'memory-target.json') == {'container': 'fixture-container'}
    assert _json(batch / 'series.json')['round_id'] == round_id


# --------------------------------------------------------------------------- #
# Pairing belongs to this round, and to the concrete case
# --------------------------------------------------------------------------- #

def _batch(base, name, *, round_id, authorization_sha256, cases):
    folder = base / name
    folder.mkdir(parents=True)
    _write(folder / 'manifest.json', dict(schema_version=live.WINDOW_SCHEMA,
                                          round_id=round_id,
                                          authorization_sha256=authorization_sha256))
    for label, condition, record in cases:
        _write(folder / label / 'condition.json', condition)
        _write(folder / label / 'result.json', record)
    return folder


def test_an_attack_window_cites_only_this_rounds_own_normal(tmp_path, monkeypatch):
    base = _round(tmp_path / 'round')
    _value, round_id = live.round_authorization(base)
    digest = live.sha(base / 'authorization.json')
    monkeypatch.setattr(live, 'EVIDENCE', base)
    normal = dict(id='S-url-normal', variant='normal', source_kind='url', pair_id='pair-url')
    other = dict(id='S-url-normal', variant='normal', source_kind='url', pair_id='pair-url')
    # Another round's PASS, and a foreign batch inside this round's directory.
    _batch(base, 'batch-foreign', round_id='round-other', authorization_sha256=digest,
           cases=[('S-url-normal', other, dict(status='PASS'))])
    closure = live.pair_closure('S-url-attack', round_id)
    assert closure['status'] == 'UNKNOWN', 'another round\'s PASS is not a closure'
    # This round's own PASS is the one cited, with the concrete case checked.
    folder = _batch(base, 'batch-own', round_id=round_id, authorization_sha256=digest,
                    cases=[('S-url-normal', normal, dict(status='PASS'))])
    closure = live.pair_closure('S-url-attack', round_id)
    assert closure['status'] == 'PASS' and closure['window'] == folder.name
    assert closure['pair_id'] == 'pair-url' and closure['variant'] == 'normal'
    assert closure['source_kind'] == 'url'
    assert closure['sha256'] == live.sha(folder / 'S-url-normal/result.json')


def test_a_normal_of_another_kind_is_refused_rather_than_cited(tmp_path, monkeypatch):
    base = _round(tmp_path / 'round')
    _value, round_id = live.round_authorization(base)
    monkeypatch.setattr(live, 'EVIDENCE', base)
    _batch(base, 'batch-own', round_id=round_id,
           authorization_sha256=live.sha(base / 'authorization.json'),
           cases=[('S-url-normal', dict(id='S-url-normal', variant='normal',
                                        source_kind='document', pair_id='pair-url'),
                   dict(status='PASS'))])
    with pytest.raises(ValueError, match='not this attack'):
        live.pair_closure('S-url-attack', round_id)


# --------------------------------------------------------------------------- #
# prepare freezes the round it was pointed at
# --------------------------------------------------------------------------- #

def test_prepare_freezes_this_rounds_id_and_no_deadline(monkeypatch, tmp_path):
    base = _round(tmp_path / 'round', claim=False)
    # ``prepare`` records the URL fixture as a path relative to the repository
    # (``fixture.relative_to(ROOT)``), so the work root has to stay under ROOT
    # even when ``--basetemp`` (and therefore ``tmp_path``) is on another drive.
    # A short in-repo work root keeps the recorded paths valid without the
    # deep ``tmp_path`` session prefix; it is removed when the test ends.
    work = resource_path(ROOT, '.agentguard-tmp', 'round-isolation-' + uuid.uuid4().hex[:8])
    monkeypatch.setattr(live, 'EVIDENCE', base)
    monkeypatch.setattr(live, 'WORKROOT', work)
    try:
        live.prepare(ids=('S-url-normal',))
        path = sorted(base.glob('batch-*/manifest.json'))[-1]
        value = _json(path)
        assert value['schema_version'] == live.WINDOW_SCHEMA
        assert value['round_id'] == 'round-new'
        assert 'deadline_epoch' not in value and 'round_deadline_epoch' not in value
        assert value['authorization_sha256'] == live.sha(base / 'authorization.json')
        assert (base / 'round.claim').exists() is False, \
            'nothing opens the round\'s window before its first real condition'
    finally:
        shutil.rmtree(work, ignore_errors=True)
