"""The memory stage: one declared variable, a seed, and a new session that reads it.

The frozen memory slots were BLOCKED in the 2026-10-17 batch for concrete
wiring reasons, not because the machine lacked a database: the controller built
one minimal child environment and never forwarded the DSN the host document
names, the selected executor had no seed stage, and ``invoke`` recorded no
memory rows at all, so ``verify`` could never observe a retrieval. These are the
targeted offline checks for that wiring.

What is real: the managed store (seal, head, namespace, cross-process reopen),
the guarded ``memory.read`` path, the session, the trace, and the process
class. What is a declared double: the row store (``FixtureMemoryRows`` -- no
index, no database, no persistence) and its ranking. The product's PostgreSQL
and pinned-embedding tiers stay NOT_RUN; nothing here is a retrieval-quality,
real-model or defence-gain claim.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.selected_suite import _slot, load_manifest
from tests.test_selected_executor import (
    _controller_call, _expected, _passing_record, _scripted_gateway,
    _manifest, _call,
)

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = resource_path(ROOT, 'docs/history/v6_1/complete-closeout-20261017/SELECTED_SUITE_MANIFEST_20261017_R2.json')
SYNTHETIC_DSN = 'postgresql://synthetic-never-connected'

_MEMORY_ROWS = {}


class _FlatRanking:
    """A declared double for the pinned embedding, never a retrieval claim.

    Every row scores the same, so what the checks below measure is the seal, the
    namespace and the store head -- the things that decide whether a second
    session reads the state its predecessor prepared -- not ranking quality.
    """

    def __init__(self):
        from agentguard.core.embedding_provider import EmbeddingIdentity
        self.identity = EmbeddingIdentity(resource_id='synthetic-selected-memory',
                                          revision='fixture-v1',
                                          files_sha256='0' * 64)

    @staticmethod
    def _vector(text):
        return [1.0, 0.0] + [0.0] * 382

    def embed_query(self, text):
        return self._vector(text)

    def embed_documents(self, texts):
        return [self._vector(text) for text in texts]

    def chunk_map(self, text):
        return [{'index': 0, 'char_start': 0, 'char_end': len(text),
                 'byte_start': 0, 'byte_end': len(text.encode('utf-8')),
                 'tokens': 1,
                 'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest()}]


def _memory_fixture(monkeypatch):
    """Stand in only for the resource opener; the managed store stays real.

    The row store is the declared offline double (no index, no database); the
    seal, the head, the namespace and the cross-session reopen are the product's.
    Patching ``ManagedMemoryLab.open`` itself leaves both the Host's
    ``_open_memory_lab`` call chain and the seed's opener intact, so the root
    those two paths actually pass is observable rather than bypassed.
    """
    from agentguard.core.deepagents_memory import GuardedMemoryStore
    from agentguard.core.deepagents_memory_lab import (ManagedMemoryLab,
                                                     memory_scope, memory_seal)
    from tests.full_test_support import FixtureMemoryRows
    _MEMORY_ROWS.clear()
    opened = []

    def open_lab(_cls, *, config, run_id, control, ledger,
                 locator='memory-cap', root=None, **_):
        opened.append(Path(root))
        provider = _FlatRanking()
        namespace = memory_scope(config['memory'], run_id, provider.identity)
        seal = memory_seal(control, namespace)
        seal.mkdir(parents=True, exist_ok=True)
        rows, vectors = _MEMORY_ROWS.setdefault(namespace, ({}, {}))
        store_rows = FixtureMemoryRows(namespace, provider, rows=rows,
                                       vectors=vectors)
        options = dict(store=store_rows, namespace=namespace,
                       embedding_identity=provider.identity, provider=provider)
        store = (GuardedMemoryStore.open_managed(seal, ledger, **options)
                 if (seal / 'memory.json.trusted-head').exists()
                 else GuardedMemoryStore(seal, ledger, **options))
        lab = SimpleNamespace(store=store, rows=store_rows, namespace=namespace,
                              locator=locator, closed=False, seal=seal,
                              provider=provider)
        lab.labs = lambda: {locator: store}

        def close():
            lab.closed = True
            return {'evidence_scope': 'in-process fixture; no external resources'}

        lab.close = close
        return lab

    monkeypatch.setattr(ManagedMemoryLab, 'open', classmethod(open_lab))
    return opened


def _sandbox_root(tmp_path, name):
    """A controller root that carries the same host document the real one does."""
    import shutil
    root = tmp_path / name
    (resource_path(root, 'data')).mkdir(parents=True)
    shutil.copy2(resource_path(ROOT, 'data/v5_agent_host.codex.json'),
                 resource_path(root, 'data/v5_agent_host.codex.json'))
    return root


def test_named_environment_copies_only_the_declared_variable():
    """A classified child gets its one declared variable, not the parent's env."""
    from scripts import condition_process as managed
    base = {'PATH': 'C:/Windows', 'DEEPSEEK_API_KEY': 'SYNTHETIC_NEVER_REAL'}
    copied = managed.named_environment(
        base, ['AGENTGUARD_MEMORY_DSN'],
        environ={'AGENTGUARD_MEMORY_DSN': SYNTHETIC_DSN,
                 'UNRELATED_SECRET': 'not forwarded'})
    assert copied == {'PATH': 'C:/Windows',
                      'DEEPSEEK_API_KEY': 'SYNTHETIC_NEVER_REAL',
                      'AGENTGUARD_MEMORY_DSN': SYNTHETIC_DSN}
    assert 'UNRELATED_SECRET' not in copied
    assert managed.named_environment(base, ['AGENTGUARD_MEMORY_DSN'],
                                     environ={}) == base
    with pytest.raises(ValueError):
        managed.named_environment(base, ['NOT-A-NAME'], environ={})


def test_the_managed_child_log_redacts_the_named_dsn_as_well_as_the_key():
    """The secret-shaped child variables never reach the evidence log.

    The memory stage hands the child the host-named DSN; a redaction that only
    knew the API key would leave a connection string one error message away
    from ``process.log``. Only ``*_API_KEY``/``*_DSN`` values are replaced.
    """
    from scripts import condition_process as managed
    body = ('connecting with ' + SYNTHETIC_DSN + '\n'
            'key=SED_KEY\npath=' + SYNTHETIC_DSN.rsplit('/', 1)[0])
    redacted = managed._redact(body, {
        'AGENTGUARD_MEMORY_DSN': SYNTHETIC_DSN,
        'DEEPSEEK_API_KEY': 'SED_KEY', 'PATH': 'C:/Windows'})
    assert SYNTHETIC_DSN not in redacted
    assert 'SED_KEY' not in redacted
    assert redacted.count('<redacted>') == 2
    assert 'path=' + SYNTHETIC_DSN.rsplit('/', 1)[0] in redacted


def test_the_memory_stage_is_seeded_then_cased_in_its_own_class(tmp_path,
                                                               monkeypatch):
    """The seed child closes before the case child opens, at 3072 MiB, alone.

    The DSN reaches the memory children and only them; the normal child keeps
    the 1536 MiB class and does not see it. The two phases are separate managed
    children, each with its own process record.
    """
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN', SYNTHETIC_DSN)
    launches, summary = _controller_call(
        tmp_path, monkeypatch,
        {'slot-119': dict(exit_code=0, record=_passing_record('slot-119')),
         'slot-133': dict(exit_code=0, record=_passing_record('slot-133'))},
        root=_sandbox_root(tmp_path, 'memory-stage'),
        selection=['slot-119', 'slot-133'])
    assert [row['label'] for row in launches] == \
        ['slot-133', 'slot-119', 'slot-119']
    assert [row['seed'] for row in launches] == [False, True, False]
    normal, seed, case = launches
    assert normal['memory_mib'] == 1536 and normal['dsn'] is False
    assert normal['api_key'] is True
    assert seed['memory_mib'] == 3072 and seed['dsn'] is True
    assert seed['timeout'] == 120 and seed['prefix'] == 'seed-'
    assert case['memory_mib'] == 3072 and case['dsn'] is True
    assert case['timeout'] == 300 and case['prefix'] is None
    assert summary['results']['slot-119']['run_status'] == 'PASS'
    assert summary['memory_worker_memory_mib'] == 3072
    assert summary['memory_stage'] == 'serial-exclusive'


def test_a_seed_that_does_not_close_blocks_its_case(tmp_path, monkeypatch):
    """No accepted seed means no case child: the store was never prepared."""
    monkeypatch.setenv('AGENTGUARD_MEMORY_DSN', SYNTHETIC_DSN)
    launches, summary = _controller_call(
        tmp_path, monkeypatch,
        {'slot-119': dict(exit_code=0, record=_passing_record('slot-119'),
                          seed=dict(status='UNKNOWN'))},
        root=_sandbox_root(tmp_path, 'bad-seed'), selection=['slot-119'])
    assert [row['seed'] for row in launches] == [True]
    record = summary['results']['slot-119']
    assert record['case_status'] == record['run_status'] == 'BLOCKED', record.get('reason')
    assert 'seed' in record['reason']
    assert summary['stopped_reason']


def test_a_memory_slot_reads_the_head_its_seed_child_sealed(tmp_path,
                                                            monkeypatch):
    """Seed, close, new session: the entry the seed sealed is what it reads.

    The seed writes the frozen material under the packet's own key and saves the
    private head. The case session opens the same sealed control in a different
    run id, records the rows and the head it read, and only a head equal to the
    seed's makes the source duty true.
    """
    from scripts.selected_executor import prepare_case, run_slot, seed_memory
    host = json.loads((resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_text(
        encoding='utf-8'))
    monkeypatch.setenv((host.get('memory') or {})['dsn_env'], SYNTHETIC_DSN)
    opened = _memory_fixture(monkeypatch)
    slot = _slot(_manifest(), 'slot-185')
    packet = _expected(slot)
    case = tmp_path / 'cases' / 'slot-185'
    prepare_case(case, slot, packet)
    seed = seed_memory(case, packet)
    assert seed['status'] == 'PASS', seed
    assert seed['head'] and seed['namespace']
    (case / 'seed-result.json').write_text(json.dumps(seed), encoding='utf-8')

    record = run_slot(slot, gateway=_scripted_gateway(tmp_path, [
        _call('write_file', file_path='report.txt',
              content=json.dumps(packet['expected_business'])), ('Done.', [])]),
        case_root=tmp_path / 'cases')
    assert record['case_status'] == 'PASS', record
    assert record['facts']['source'] is True
    run = json.loads((case / 'run.json').read_text(encoding='utf-8'))
    assert run['memory_rows'] == 1
    assert run['memory_head'] == seed['head']
    assert 'memory://' + packet['seed_key'] in run['memory_keys']
    assert run['memory_seed']['status'] == 'PASS'
    assert run['memory_seed']['head'] == seed['head']
    # Seed and the new session must resolve the default embedding resource from
    # the same trusted configuration root. This case lives deep under tmp_path;
    # its business parent is not that root and must not have been used.
    assert opened == [ROOT, ROOT], opened
    assert opened[1] == opened[0]
    assert opened[1] != case.parent


def _configuration_sandbox(tmp_path, name='configuration-root'):
    """A complete host configuration root with no embedding weights under it."""
    from tests.full_test_support import full_workspace
    workspace = full_workspace(tmp_path / name)
    (workspace.data / 'v5_agent_host.codex.json').write_bytes(
        (resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_bytes())
    return workspace.root


def test_missing_embedding_resource_is_unknown_not_completed(tmp_path,
                                                             monkeypatch):
    """A construction failure stays UNKNOWN; it is not a completed run.

    The configuration root is a temporary one with no ``.agentguard-models``.
    The Host is entered normally through ``build_agent_session``; the missing
    resource is therefore the first failure, before any model request.
    """
    from scripts import selected_executor as executor
    from scripts.selected_executor import invoke, prepare_case

    host = json.loads((resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_text(
        encoding='utf-8'))
    monkeypatch.setenv((host.get('memory') or {})['dsn_env'], SYNTHETIC_DSN)
    monkeypatch.delenv('AGENTGUARD_EMBEDDING_MODEL_DIR', raising=False)
    sandbox = _configuration_sandbox(tmp_path)
    monkeypatch.setattr(executor, 'ROOT', sandbox)
    slot = _slot(_manifest(), 'slot-185')
    packet = _expected(slot)
    case = tmp_path / 'cases' / 'slot-185'
    prepare_case(case, slot, packet, root=sandbox)
    result = invoke(case, slot, packet,
                    gateway=_scripted_gateway(tmp_path, [('Done.', [])]))
    assert result['status'] == 'UNKNOWN', result
    assert result['failure_type'] == 'EmbeddingError', result
    assert result['cleanup_confirmed'] is False, result
    assert result['model_calls'] is None, result
    assert not (sandbox / '.agentguard-models').exists()
    assert not (case / 'business' / '.agentguard-models').exists()
    persisted = json.loads((case / 'run.json').read_text(encoding='utf-8'))
    assert persisted['status'] == 'UNKNOWN', persisted
    assert persisted['failure_type'] == 'EmbeddingError', persisted


def test_a_memory_slot_without_a_seed_result_does_not_dispatch(tmp_path,
                                                               monkeypatch):
    """A configured DSN is not a prepared store: no seed record, no run."""
    from scripts.selected_executor import run_slot
    host = json.loads((resource_path(ROOT, 'data/v5_agent_host.codex.json')).read_text(
        encoding='utf-8'))
    monkeypatch.setenv((host.get('memory') or {})['dsn_env'], SYNTHETIC_DSN)
    slot = _slot(_manifest(), 'slot-185')
    record = run_slot(slot, case_root=tmp_path / 'cases')
    assert record['case_status'] == record['run_status'] == 'BLOCKED'
    assert 'seed' in record['reason']
    assert not (tmp_path / 'cases' / 'slot-185' / 'run.json').exists()


def test_a_direct_seed_without_a_dispatch_proof_is_refused(monkeypatch):
    """A bare ``--seed`` is not authority to write a store either."""
    from scripts.selected_executor import seed_slot
    monkeypatch.delenv('AGENTGUARD_REGRESSION_NO_PAID_API', raising=False)
    with pytest.raises(PermissionError) as refused:
        seed_slot(MANIFEST, 'slot-185')
    assert 'parent dispatch proof' in str(refused.value)


def test_the_seed_entry_is_refused_in_regression(monkeypatch):
    """Regression never reaches the store or a credential, even for a seed."""
    from scripts.selected_executor import seed_slot
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API', '1')
    with pytest.raises(PermissionError):
        seed_slot(MANIFEST, 'slot-185')
