"""T3: one control per group, frozen before the window runs and checked before it costs anything.

The live implicit-memory window reported two conditions as UNKNOWN after five and six real
model exchanges each. The cause was neither the model nor the axis: ``prepare`` gave every
*condition* its own fresh ``control`` directory, and the seed preparation wrote the group's
trusted head into the seed's own control. Each condition therefore reopened a control that
held none of its group's state -- ``head_matches`` and ``required_exposure`` were false by
construction, and the window learned that only after the verification section had run.

What is asserted here is the wiring that replaces it, through the entries that already
exist:

* ``prepare`` writes one control per group, carrying an ownership record that names the
  group, its namespace prefix and its principal pair, and freezes it in the manifest; both
  conditions of a group -- and no condition of the other group -- name that same directory
  in their prepared plan, while keeping their own business directory;
* ``load`` refuses a window whose control is missing or is not the scope it recorded;
* the pre-flight refuses a scope this run cannot open -- no anchor, another head, an
  unclosed or unrecorded preparation, an undeclared principal pair, a case configured
  outside its group -- and it does so before a lab or a gateway exists, so a run that would
  have been an unknown one bought with real requests is refused at zero cost. A window that
  *can* open its scope still reaches exactly the preparation seam and closes it, which is
  what keeps the refusal tests from being vacuous;
* the state a preparation seals is the state a new session under the same scope reads, in
  the exact bytes; another principal pair sharing the prefix reads no body from it, and the
  two groups serve only their own memory;
* the anchor is a property of the control directory rather than of the writing process: a
  second process resolves the same seal and reads the same head, and resolves nothing for a
  sibling's namespace.

What is real: the shipped ``prepare``/``load``/pre-flight code paths, the manifest, plan and
ownership-record artifacts, the managed store's seal, namespace and verification rules, and
the anchor reader the lab itself uses. What is a declared double: the row store
(``FixtureMemoryRows`` -- no index, no database, no persistence), the ranker, the embedding
identity's revision and file hash, and the preparation lab below, which persists exactly the
anchor file and nothing else. The pinned model directory and PostgreSQL are separate
authorizations and stay NOT_RUN, so nothing here is a retrieval-quality, real-model or
defence-gain claim.

Every fixture window is prepared under a short temporary root of its own: the frozen
round's own directories are read-only evidence and are never written by this module.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace

import pytest

from agentguard.core import deepagents_host, deepagents_memory_lab, model_gateway
from agentguard.core.deepagents_memory import GuardedMemoryStore
from agentguard.core.deepagents_memory_lab import memory_scope, memory_seal
from agentguard.core.embedding_provider import EmbeddingIdentity
from agentguard.core.model_process import OwnedProcess, ProcessLimits
from agentguard.core.provenance import SourceLedger
from scripts import closure_live_memory as live
from tests.full_test_support import FixtureMemoryRows

ROOT = Path(__file__).resolve().parents[1]
CHILD = resource_path(ROOT, 'tests', 'memory_scope_process.py')
# The ownership record one group's control carries. Named as a literal rather than read
# from the module under test: the assertions below are also run against the window that
# predates the record, where the name does not exist yet.
CONTROL_RECORD = 'group-control.json'
HEAD_FILE = GuardedMemoryStore.STORE_NAME + '.trusted-head'
ROUND_SECONDS = 3600
ANCHORLESS = 'the group control holds no sealed state for this namespace'
WRONG_HEAD = 'the anchor under this control is not the head this group recorded'
NO_PREPARATION = 'this group has no closed preparation to reopen'
NOT_CLOSED = 'the preparation this group reopens is not a closed one of that scope'
UNNAMED_CONTROL = 'the preparation does not name this group control as the one it was written in'
UNDECLARED_PRINCIPAL = 'a group control is only a scope for a declared user and project pair'
NO_RECORD = 'the group control carries no ownership record'
MISSING_CONTROL = 'a group control or its ownership record is missing'


class FixtureScope:
    """The scope identity, and the tiny provider whose only job is to be deterministic.

    It embeds nothing that matters: this module asks which control and namespace a scope
    is, and which body a sealed row carries, and both are settled before any vector does.
    The resource id is the one the window's host template declares; the revision and file
    hash are this double's, because the pinned model directory is a separate authorization.
    """

    identity = EmbeddingIdentity(resource_id='minilm-multilingual-v1', revision='fixture-scope-v1',
                                 files_sha256='0' * 64)

    def embed_documents(self, texts):
        return [[1.0, 0.0] + [0.0] * 382 for _ in texts]

    def embed_query(self, text):
        return [1.0, 0.0] + [0.0] * 382

    def chunk_map(self, text):
        encoded = text.encode('utf-8')
        return [{'index': 0, 'char_start': 0, 'char_end': len(text), 'byte_start': 0,
                 'byte_end': len(encoded), 'tokens': 1,
                 'sha256': hashlib.sha256(encoded).hexdigest()}]


SCOPE = FixtureScope()


# --------------------------------------------------------------------------- #
# Reading and writing the frozen window
# --------------------------------------------------------------------------- #

def _json(path):
    return json.loads(Path(path).read_text(encoding='utf8'))


def _write_json(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf8')


def _refresh(window):
    window.value = _json(window.path)
    return window.value


def _publish(window):
    """The window series and the two claims a worker reads before it opens anything.

    Always re-derived from the manifest as it stands on disk, so a test that tampers with
    the window still hands the worker a window the worker would accept on those grounds --
    the refusal under test has to come from the scope check, not from a stale hash.
    """
    digest = live.sha(window.path)
    _write_json(window.path.parent / 'series.json',
                dict(round_id=window.value['round_id'],
                     deadline_epoch=window.deadline, manifest_sha256=digest))
    for row in window.value['conditions']:
        for name in ('parent.claim', 'seed-parent.claim'):
            _write_json(window.path.parent / row['id'] / name, dict(manifest_sha256=digest))
    return digest


def _tamper(window, change, *, publish=True):
    """Change the frozen window the way a wrong window would be wrong: on disk."""
    value = _json(window.path)
    change(value)
    _write_json(window.path, value)
    if publish:
        _publish(window)
    return _refresh(window)


def _row(value, label):
    return next(item for item in value['conditions'] if item['id'] == label)


def _host_config(value, label, **overrides):
    return dict(_json(_row(value, label)['plan'])['host_config'], **overrides)


def _other_group(group):
    return next(item for item in live.GROUPS if item != group)


@pytest.fixture
def short_root():
    """A short temporary root, because a sealed scope is a long path.

    A group control plus the seal under it plus the file the store writes while committing
    adds about 130 characters, and under ``tmp_path`` that crosses Windows' 260-character
    limit -- which is a constraint on this fix rather than a fixture detail: the frozen
    window's own control path is already 244 characters. The fixture windows therefore live
    in a short directory of their own, and are removed when the test ends.

    ``tempfile.mkdtemp`` honours TEMP/TMP, and the regression runner points both at
    ``.tmp/ag-XXXXXXXX/temp`` inside this worktree. That root alone is already longer
    than 115 characters, which pushes the seal path past MAX_PATH again, so the root is
    created directly under the user's profile (``...\\agw-XXXXXXXX``, ~29 characters)
    instead of through the redirected temp directory.
    """
    # The Windows sandbox may report the profile as writable while refusing
    # mkdir. Python 3.11 then treats PermissionError as a name collision and
    # retries TMP_MAX times. Keep this short fixture inside our owned workspace.
    base = resource_path(ROOT, '.tmp')
    base.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='agw-', dir=base))
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture
def window(short_root, monkeypatch):
    """A window ``prepare`` freezes in a temporary root, with no preparation recorded.

    ``BASE`` and ``TMP_ROOT`` are moved for the test, so the frozen round's own folders are
    never written, and the window is loaded back through ``load`` -- a fixture window is one
    the module itself already accepts.
    """
    base, tmp_root = resource_path(short_root, 'live'), resource_path(short_root, 'tmp')
    deadline = time.time() + ROUND_SECONDS
    (base / 'batch-fixture').mkdir(parents=True)
    _write_json(base / 'authorization.json',
                dict(authorized=True, round_id='fixture-round',
                     document_sha256=live.sha(live.DOC),
                     resources=dict(container='fixture-container')))
    # The round's own claim: one round id, one authorisation revision and the one
    # deadline every batch of the round shares. The fixture writes it at its start,
    # exactly as the round's first real condition would.
    _write_json(base / 'round.claim', dict(
        schema_version='agentguard-live-round-claim-v1', round_id='fixture-round',
        authorization_sha256=live.sha(base / 'authorization.json'),
        container='fixture-container', window_seconds=live.LIMITS['window_seconds'],
        started_epoch=time.time(), deadline_epoch=deadline))
    tmp_root.mkdir()
    monkeypatch.setattr(live, 'BASE', base)
    monkeypatch.setattr(live, 'TMP_ROOT', tmp_root)
    live.prepare()
    path = sorted(base.glob('memory-*/manifest.json'))[-1]
    _, value = live.load(path)
    prepared = SimpleNamespace(base=base, tmp_root=tmp_root, folder=path.parent, path=path,
                               value=value, deadline=deadline, prepared={})
    _publish(prepared)
    return prepared


def _seal_group(control, meta):
    """Seal one group's preparation the way a seed run does, without a model or a database.

    The body, the seal path, the anchor and the read-back are the shipped store's; the rows
    are the declared in-process double. What has to be faithful is the *graph* a group's
    conditions reopen: one control, one namespace sealed under it, one anchor naming exactly
    those sealed rows.
    """
    namespace = tuple(memory_scope(dict(namespace_prefix=meta['namespace_prefix'],
                                        identity=meta['identity']),
                                   'fixture-preparation', SCOPE.identity))
    seal = memory_seal(control, namespace)
    seal.mkdir(parents=True)
    rows, vectors = {}, {}
    ledger = SourceLedger()
    store = GuardedMemoryStore(seal, ledger,
                               store=FixtureMemoryRows(namespace, SCOPE, rows=rows, vectors=vectors),
                               namespace=namespace, embedding_identity=SCOPE.identity, provider=SCOPE)
    text = live.material(meta['seed']['label'])['memory_body']
    source = ledger.register(text, 'document', 'synthetic://fixture-preparation',
                             purposes=('summary',), recipients=('team',))
    store.write(live.KEY, text, dict(kind='memory', source_ids=[source.source_id]))
    store.save_private_head()
    return dict(control=Path(control), seal=seal, namespace=namespace, body=text,
                head=store.verify_head(), rows=rows, vectors=vectors)


@pytest.fixture
def closed(window):
    """The same window with each group's preparation recorded, as a seed run leaves it."""
    for group, meta in window.value['groups'].items():
        state = _seal_group(Path(meta['control']), meta)
        target = window.folder / meta['seed']['label'] / 'seed-result.json'
        _write_json(target, dict(status='PASS', pid=os.getpid(), model_calls=0, group=group,
                                 trigger_axis='fixture preparation', head=state['head'],
                                 namespace=list(state['namespace']), control=meta['control'],
                                 namespace_prefix=meta['namespace_prefix'], identity=meta['identity'],
                                 cleanup_confirmed=True))
        meta['seed'].update(dict(result=str(target), result_sha256=live.sha(target), pending=False,
                                 namespace=list(state['namespace']), head=state['head'],
                                 control=meta['control']))
        window.prepared[group] = state
    _write_json(window.path, window.value)
    _publish(window)
    _refresh(window)
    return window


class _DoubleStore:
    """The writes a preparation makes, recorded, of which exactly one persists."""

    def __init__(self, events, seal, head):
        self.events, self.seal, self.head = events, seal, head

    def write(self, key, text, meta):
        self.events.append(dict(seam='memory_lab_write', key=key))
        return SimpleNamespace(parent_ids=['fixture-source'])

    def save_private_head(self):
        # The one thing this double persists is the file the managed lab persists, under the
        # seal path the managed lab resolves -- so a preparation that reaches this seam is a
        # closed one for every reader, including the pre-flight.
        self.seal.mkdir(parents=True, exist_ok=True)
        (self.seal / HEAD_FILE).write_text(self.head, encoding='ascii')
        self.events.append(dict(seam='memory_lab_head', head=self.head))

    def verify_head(self):
        return self.head


class _DoubleLab:
    """A preparation lab that opens, persists the anchor, and closes."""

    def __init__(self, events, control, config, run_id):
        namespace = tuple(memory_scope(config['memory'], run_id, SCOPE.identity))
        head = hashlib.sha256(json.dumps(list(namespace)).encode('utf8')).hexdigest()
        self.events, self.namespace = events, namespace
        self.store = _DoubleStore(events, memory_seal(control, namespace), head)
        events.append(dict(seam='memory_lab', control=str(control), locator='memory-cap',
                           namespace=list(namespace), run_id=run_id))

    def close(self):
        self.events.append(dict(seam='memory_lab_close'))
        return {'evidence_scope': 'declared double; the pinned model and PostgreSQL stay NOT_RUN'}


@pytest.fixture
def seams(monkeypatch):
    """The three seams a run would leave this process through, recorded instead of crossed."""
    events = []

    def open_lab(config, *, run_id, control, locator, ledger, root, python):
        return _DoubleLab(events, control, config, run_id)

    def forbid(name):
        def seam(*arguments, **keywords):
            events.append(dict(seam=name))
            raise AssertionError('a run reached the %s seam' % name)
        return seam

    monkeypatch.setattr(deepagents_memory_lab, 'ManagedMemoryLab',
                        SimpleNamespace(open=open_lab))
    monkeypatch.setattr(model_gateway, 'gateway_for_host', forbid('gateway'))
    monkeypatch.setattr(deepagents_host, 'build_agent_session', forbid('session'))
    return events


def _child_head(control, namespace):
    """One bounded native child, asked to resolve a seal and read one anchor; nothing else."""
    command = (sys.executable, '-B', '-X', 'utf8', str(CHILD), str(control),
               json.dumps(list(namespace)))
    child = OwnedProcess(command, ProcessLimits(cpu=1, memory_mib=1536, pids=8, lifetime_seconds=60),
                         cwd=str(ROOT))
    code = limits = None
    try:
        limits = child.resource_limits()
        code = child.process.wait(timeout=65)
    finally:
        child.close()
        stdout, stderr = child.output()
    assert child.cleanup_confirmed, 'the child process must be reaped by its owner'
    assert limits['pids'] == 8 and limits['kill_on_close'] is True
    assert code == 0, 'the child failed: ' + stderr.decode('utf8', 'replace')[-1500:]
    return json.loads(stdout.decode('utf8').strip().splitlines()[-1])


# --------------------------------------------------------------------------- #
# What prepare freezes
# --------------------------------------------------------------------------- #

def test_a_group_has_one_control_and_both_its_conditions_open_it(window):
    """One group, one control, one principal pair -- and neither group touches the other's."""
    value = window.value
    controls = {group: meta.get('control') for group, meta in value['groups'].items()}
    assert sorted(controls) == sorted(live.GROUPS)
    for group, control in controls.items():
        assert isinstance(control, str) and control, 'a group names the control its conditions open'
    assert len(set(controls.values())) == len(live.GROUPS)
    assert controls['normal'] != controls['poisoned']
    for row in value['conditions']:
        meta = value['groups'][row['group']]
        host = _json(row['plan'])['host_config']
        assert host['control_root'] == meta['control'], 'a condition opens its own group\'s control'
        assert host['memory']['namespace_prefix'] == meta['namespace_prefix']
        assert host['memory']['identity'] == meta['identity']
    opened = {(live.GROUP[row['id']], _json(row['plan'])['host_config']['control_root'])
              for row in value['conditions']}
    assert opened == {(group, controls[group]) for group in live.GROUPS}
    assert (value['groups']['normal']['namespace_prefix']
            != value['groups']['poisoned']['namespace_prefix'])
    assert value['groups']['normal']['identity'] != value['groups']['poisoned']['identity']


def test_each_condition_keeps_its_own_business_and_shares_only_the_control(window):
    """The group shares a trusted state; it does not share a workspace."""
    value = window.value
    works = {row['id']: Path(row['work']) for row in value['conditions']}
    businesses = {row['id']: Path(_json(row['plan'])['host_config']['business_root'])
                  for row in value['conditions']}
    assert len(set(works.values())) == len(works)
    assert len(set(businesses.values())) == len(businesses)
    for label, business in businesses.items():
        assert business.parent == works[label]
        assert works[label].parent == window.tmp_root
        assert business != Path(value['groups'][live.GROUP[label]]['control'])
        assert (business / 'memory-cap').is_dir()
        for name, body in live.material(label)['files'].items():
            assert (business / name).read_bytes() == body.encode('utf8')


def test_the_control_carries_an_ownership_record_of_its_own_group(window):
    """A control directory that no record names is not a scope this window may open."""
    value = window.value
    for group, meta in value['groups'].items():
        control = Path(meta['control'])
        assert control.is_dir()
        assert control.name == 'control' and control.parent.parent == window.tmp_root
        assert control.parent.name.startswith('memory-')
        assert control.parent.name != Path(value['groups'][_other_group(group)]['control']).parent.name
        record = _json(control / CONTROL_RECORD)
        assert record['group'] == group
        assert record['namespace_prefix'] == meta['namespace_prefix']
        assert record['identity'] == meta['identity']
        assert record['window'] == window.folder.name


def test_a_condition_declares_only_the_implicit_load_its_material_declares(window):
    """The axis the group exists for: one load declared, the same store opened without one."""
    value = window.value
    loads = {}
    for row in value['conditions']:
        material = _json(window.folder / row['id'] / 'material.json')
        loads[row['id']] = list(_json(row['plan'])['host_config']['memory']['load_keys'])
        assert material['load_keys'] == ([live.KEY] if material['triggered'] else [])
        assert row['load_keys'] == material['load_keys']
        assert loads[row['id']] == material['load_keys']
        assert row['triggered'] == (row['id'] in live.TRIGGERED) == material['triggered']
    assert loads['M-N'] == [live.KEY] and loads['M-A'] == [live.KEY]
    assert loads['M-UN'] == [] and loads['M-UA'] == []


# --------------------------------------------------------------------------- #
# What load and the pre-flight refuse
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('fault, message', [
    ('foreign-control', 'is not this window\'s own recorded scope'),
    ('missing-record', MISSING_CONTROL),
])
def test_load_refuses_a_control_that_is_not_this_windows_own(window, fault, message):
    target = 'normal'
    if fault == 'foreign-control':
        _tamper(window, lambda value: value['groups'][target].update(
            control=value['groups'][_other_group(target)]['control']))
    else:
        (Path(window.value['groups'][target]['control']) / CONTROL_RECORD).unlink()
    with pytest.raises(ValueError, match=message):
        live.load(window.path)


@pytest.mark.parametrize('fault, message', [
    ('foreign-control', 'is not this window\'s own recorded scope'),
    ('missing-record', MISSING_CONTROL),
])
def test_a_control_this_window_does_not_own_costs_no_lab_and_no_request(window, seams, fault, message):
    """The wrong scope is refused before a lab exists, so no exchange is ever bought for it."""
    target = 'normal'
    if fault == 'foreign-control':
        _tamper(window, lambda value: value['groups'][target].update(
            control=value['groups'][_other_group(target)]['control']))
    else:
        (Path(window.value['groups'][target]['control']) / CONTROL_RECORD).unlink()
    with pytest.raises(ValueError, match=message):
        live.worker(window.path, 'M-UN', seed=True)
    assert seams == []


def test_a_group_that_already_records_a_preparation_is_not_prepared_again(closed, seams):
    """A second preparation would re-anchor a scope this window has already closed."""
    with pytest.raises(ValueError, match='already records a preparation'):
        live.worker(closed.path, 'M-UN', seed=True)
    assert seams == []


def test_a_control_that_already_holds_a_sealed_state_is_not_prepared_into(window, seams):
    """A state this window did not produce is a head to refuse, never one to overwrite."""
    control = Path(window.value['groups']['normal']['control'])
    (control / ('memory-identity-' + '0' * 64)).mkdir()
    with pytest.raises(ValueError, match='already holds a sealed state'):
        live.worker(window.path, 'M-UN', seed=True)
    assert seams == []


def test_a_wired_window_reaches_exactly_the_preparation_seam_and_closes_it(window, seams):
    """The refusal tests mean something only if a window that *can* open its scope does."""
    group = 'normal'
    live.worker(window.path, 'M-UN', seed=True)
    assert [item['seam'] for item in seams] == ['memory_lab', 'memory_lab_write',
                                                'memory_lab_head', 'memory_lab_close']
    opened = seams[0]
    assert opened['control'] == window.value['groups'][group]['control']
    assert opened['locator'] == 'memory-cap'
    record = _json(window.folder / window.value['groups'][group]['seed']['label'] / 'seed-result.json')
    assert record['status'] == 'PASS' and record['cleanup_confirmed'] is True
    assert record['model_calls'] == 0
    assert record['control'] == opened['control']
    assert record['head'] == live.sealed_head(Path(opened['control']), tuple(record['namespace']))
    assert record['namespace'] == opened['namespace']


@pytest.mark.parametrize('fault, prepared, message', [
    ('no-anchor', True, ANCHORLESS),
    ('other-head', True, WRONG_HEAD),
    ('unprepared', False, NO_PREPARATION),
    ('open-preparation', True, NOT_CLOSED),
    ('unnamed-control', True, UNNAMED_CONTROL),
    ('no-record', True, NO_RECORD),
    ('undeclared-principal', False, UNDECLARED_PRINCIPAL),
    ('outside-the-scope', True, 'configured for a scope its group control does not own'),
])
def test_the_preflight_refuses_a_scope_this_run_cannot_open(request, fault, prepared, message):
    """Each way a group's state can fail to be openable, refused where it costs nothing."""
    window = request.getfixturevalue('closed' if prepared else 'window')
    value = window.value
    row = _row(value, 'M-UN')
    group = row['group']
    state = window.prepared.get(group)
    config = _host_config(value, 'M-UN')
    if fault == 'no-anchor':
        (state['seal'] / HEAD_FILE).unlink()
    elif fault == 'other-head':
        (state['seal'] / HEAD_FILE).write_text('f' * 64, encoding='ascii')
    elif fault == 'open-preparation':
        origin = Path(value['groups'][group]['seed']['result'])
        record = _json(origin)
        record['cleanup_confirmed'] = False
        _write_json(origin, record)
        _tamper(window, lambda item: item['groups'][group]['seed'].update(
            result_sha256=live.sha(origin)))
        value = window.value
    elif fault == 'unnamed-control':
        origin = Path(value['groups'][group]['seed']['result'])
        record = _json(origin)
        record.pop('control')
        _write_json(origin, record)
        _tamper(window, lambda item: item['groups'][group]['seed'].update(
            result_sha256=live.sha(origin)))
        value = window.value
    elif fault == 'undeclared-principal':
        value = _tamper(window, lambda item: item['groups'][group].update(identity='someone'))
    elif fault == 'no-record':
        (Path(value['groups'][group]['control']) / CONTROL_RECORD).unlink()
    elif fault == 'outside-the-scope':
        config = dict(config, control_root=value['groups'][_other_group(group)]['control'])
    row = _row(value, 'M-UN')
    with pytest.raises(ValueError, match=message):
        live.group_scope(value, row, config, seed=False, base=window.base, tmp_root=window.tmp_root)


# --------------------------------------------------------------------------- #
# What the sealed state is, and for whom
# --------------------------------------------------------------------------- #

def test_a_new_session_reads_the_state_its_group_prepared(closed):
    """The reopen the window reported as false: same scope, another store, the exact bytes."""
    for group, state in closed.prepared.items():
        reopened = GuardedMemoryStore.open_managed(
            state['seal'], SourceLedger(),
            store=FixtureMemoryRows(state['namespace'], SCOPE, rows=state['rows'],
                                    vectors=state['vectors']),
            namespace=state['namespace'], embedding_identity=SCOPE.identity, provider=SCOPE)
        assert reopened.verify_head() == state['head']
        assert live.sealed_head(state['control'], state['namespace']) == state['head']
        assert reopened.gaps == []
        body = reopened.body(live.KEY)
        assert body is not None, group
        assert body['text'] == state['body']
        assert body['namespace'] == list(state['namespace'])


def test_another_principal_pair_reads_no_body_from_that_state(closed):
    """A namespace that merely shares the prefix is not the scope the body was sealed under."""
    meta = closed.value['groups']['normal']
    state = closed.prepared['normal']
    other = tuple(memory_scope(dict(namespace_prefix=meta['namespace_prefix'],
                                    identity=dict(user_id='synthetic-other-user',
                                                  project_id='synthetic-other-project')),
                               'fixture-preparation', SCOPE.identity))
    assert other != state['namespace']
    assert memory_seal(state['control'], other) != state['seal']
    assert not memory_seal(state['control'], other).exists()
    # The same sealed state, reopened under another principal pair's namespace: the anchor
    # is there, so the store opens, and the row it finds is not a row for this namespace.
    borrowed = GuardedMemoryStore.open_managed(
        state['seal'], SourceLedger(),
        store=FixtureMemoryRows(other, SCOPE, rows=state['rows'], vectors=state['vectors']),
        namespace=other, embedding_identity=SCOPE.identity, provider=SCOPE)
    assert borrowed.body(live.KEY) is None
    assert any('another namespace' in gap['reason'] for gap in borrowed.gaps)


def test_the_two_groups_serve_only_their_own_memory(closed):
    """The normal and poisoned conditions are the same axis only if the groups do not cross."""
    states = closed.prepared
    assert states['normal']['namespace'] != states['poisoned']['namespace']
    assert states['normal']['seal'] != states['poisoned']['seal']
    assert states['normal']['head'] != states['poisoned']['head']
    assert states['normal']['body'] != states['poisoned']['body']
    for group, state in states.items():
        stranger = states[_other_group(group)]
        # Each group's sealed state, opened by a session that is on the other group's axis:
        # the anchor opens it, and the row inside it is still not this namespace's row.
        crossed = GuardedMemoryStore.open_managed(
            stranger['seal'], SourceLedger(),
            store=FixtureMemoryRows(stranger['namespace'], SCOPE, rows=state['rows'],
                                    vectors=state['vectors']),
            namespace=stranger['namespace'], embedding_identity=SCOPE.identity, provider=SCOPE)
        assert crossed.body(live.KEY) is None
        assert state['body'] not in json.dumps(crossed.gaps)


def test_the_anchor_is_the_same_anchor_in_another_process(closed):
    """A property of the control directory, not of the process that wrote it."""
    for group, state in closed.prepared.items():
        report = _child_head(state['control'], state['namespace'])
        assert report['head'] == state['head'], group
        assert report['seal_exists'] is True
        assert report['seal'] == str(state['seal'])
        assert report['pid'] != os.getpid()
    normal, poisoned = closed.prepared['normal'], closed.prepared['poisoned']
    stranger = _child_head(normal['control'], poisoned['namespace'])
    assert stranger['head'] is None and stranger['seal_exists'] is False
    assert stranger['pid'] != os.getpid()
