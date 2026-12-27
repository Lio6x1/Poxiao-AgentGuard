"""F0 acceptance: the dependency lock is real and the probe sends nothing.

These assertions are written to fail if the lock is a placeholder, if a probe
grows the ability to send a model request, or if an unknown backend silently
falls back to a default.

The sealed-payload guard at the bottom is Task 5 of doc 64. Two nodes there do
not inspect an outcome, they watch the content layer itself: every open, read,
hash and copy entry point is replaced by a recorder for the duration, so
"a sealed payload was not read" is an observation of calls that never happened
rather than an inference from a result. The synthetic payload they use is
written by the test into a temporary directory -- the real
``data/v5/reviewer-holdout-20261012*`` files are never opened, hashed, compared
or copied, and one node asserts exactly that during a real fingerprint sweep.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import builtins
import hashlib
import importlib.util
import json
from importlib import metadata
from pathlib import Path
import re
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import full_config  # noqa: E402
import full_test_support as support  # noqa: E402

pytestmark = pytest.mark.agent_full

REQUIREMENTS = resource_path(ROOT, 'requirements-agent-full.txt')
LOCK = resource_path(ROOT, 'requirements-agent-full.lock.txt')
DIRECT_REQUIREMENTS = ('deepagents', 'langchain', 'langchain-core', 'langgraph',
                       'langgraph-checkpoint-postgres', 'psycopg', 'sentence-transformers',
                       'tokenizers', 'pypdf', 'pytest')
PIN = re.compile(r'^(?P<name>[A-Za-z0-9_.\-]+)'
                 r'(?:\[[A-Za-z0-9_,.\-]+\])?==(?P<version>[^\s;]+)\s*\\?\s*$')


def parse_lock(path):
    """Parse a pip-compile hash-pinned lock into {canonical_name: version}.

    pip-compile writes an extras-qualified pin as ``psycopg[binary,pool]==3.3.6``.
    The extras select which wheels are wanted; the distribution whose version is
    pinned is still ``psycopg``. Ignoring the brackets here made a correctly
    pinned direct requirement read as absent from the lock.
    """
    pinned = {}
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith('--'):
            continue
        match = PIN.match(line)
        if match:
            pinned[match.group('name').lower().replace('_', '-')] = match.group('version')
    return pinned


def test_dependency_lock_is_complete():
    """Every direct requirement is pinned, and installed metadata agrees."""
    assert LOCK.is_file(), 'requirements-agent-full.lock.txt has not been produced'
    text = LOCK.read_text(encoding='utf-8')
    pinned = parse_lock(LOCK)
    assert pinned, 'the lock file contains no pinned requirement'

    # Hash pinning is the point of the lock: every pinned row carries hashes.
    hash_rows = len(re.findall(r'--hash=sha256:[0-9a-f]{64}', text))
    assert hash_rows >= len(pinned), (
        'hash-pinned lock expected at least one sha256 per requirement, found %d' % hash_rows)

    canonical_direct = {name.lower().replace('_', '-') for name in DIRECT_REQUIREMENTS}
    undeclared = canonical_direct - set(pinned)
    assert not undeclared, 'direct requirements missing from the lock: %s' % sorted(undeclared)
    assert pinned.get('deepagents') == '0.7.24', 'the SDK host version is not pinned to 0.7.24'

    mismatched = []
    for name, version in pinned.items():
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError:
            mismatched.append('%s==%s not installed' % (name, version))
            continue
        if installed != version:
            mismatched.append('%s: lock %s, installed %s' % (name, version, installed))
    assert not mismatched, 'installed environment disagrees with the lock: %s' % mismatched


def test_lock_matches_the_interpreter_the_plan_requires():
    """The complete plan fixes Python 3.11; the lock tags record which it ran on."""
    assert sys.version_info[:2] == (3, 11), (
        'the complete plan requires Python 3.11, running %s' % sys.version.split()[0])
    text = LOCK.read_text(encoding='utf-8')
    foreign = re.findall(r'--python-version\s+([0-9]+\.[0-9]+)', text)
    assert not foreign or all(item == '3.11' for item in foreign), (
        'lock was resolved for a different interpreter: %s' % foreign)


def test_probe_does_not_send_model_requests(monkeypatch):
    """The probe may import and inspect; every send entry point must refuse."""
    import scripts.full_probe as probe  # noqa: PLC0415 - import-time side effects checked below

    from agentguard.core.api_model import ApiModelClient

    sent = []

    def forbidden(self, *args, **kwargs):
        sent.append((args, kwargs))
        raise AssertionError('the F0 probe must not send a model request')

    monkeypatch.setattr(ApiModelClient, 'chat', forbidden, raising=True)
    monkeypatch.setattr(ApiModelClient, '_transport', forbidden, raising=True)

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        exit_code = probe.main(['--output', tmp, '--skip-docker'])
        assert exit_code == 0
        written = json.loads((Path(tmp) / 'dependency-probe.json').read_text(encoding='utf-8'))
    assert sent == [], 'the probe reached a model send path'
    assert written['sent_model_requests'] == 0
    assert written['started_services'] == []
    assert written['dependencies'], 'the probe recorded no dependency inventory'


def test_probe_reports_missing_dependencies_instead_of_assuming_them():
    """A dependency that is absent is reported by name, never as installed."""
    import scripts.full_probe as probe  # noqa: PLC0415

    inventory = probe.dependency_inventory()
    assert set(inventory) == set(probe.DIRECT_REQUIREMENTS)
    for name, item in inventory.items():
        assert set(item) == {'installed_version', 'importable', 'import_error_type'}
        # A distribution that cannot be imported is never reported as usable.
        if not item['importable']:
            assert item['import_error_type'] is not None, name
    # Deep Agents is genuinely present now that the lock is installed.
    assert inventory['deepagents']['installed_version'] is not None, (
        'deepagents is not importable; the lock has not been installed')


def test_unknown_backend_is_rejected_without_fallback(tmp_path):
    """An unregistered adapter name is an error, not a default."""
    with pytest.raises(full_config.FullConfigError):
        full_config.load_model_routes(_write(tmp_path, {
            'schema_version': full_config.MODEL_ROUTES_VERSION,
            'profiles': {'x': {'adapter': 'does-not-exist-v1',
                               'config_path': 'anything.json',
                               'deployment': 'remote-api',
                               'alignment_variant': 'unknown'}},
            'routes': {'planner': 'x', 'reviewer': 'x', 'summarizer': 'x', 'child': 'x'},
        }))


def test_every_required_result_types_is_recorded():
    """The pinned SDK's result classes are captured, not assumed."""
    import scripts.full_probe as probe  # noqa: PLC0415

    signatures = probe.sdk_signatures()
    recorded = set(signatures['symbols']) | set(signatures['result_types'])
    assert signatures['missing'] or recorded, 'the signature probe captured nothing at all'
    absent = {entry['symbol'] for entry in signatures['missing']}
    assert 'deepagents.create_deep_agent' not in absent, (
        'create_deep_agent could not be inspected: %s' % signatures['missing'])


def _write(tmp_path, payload):
    path = Path(tmp_path) / ('doc-%s.json' % hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode('utf-8')).hexdigest()[:12])
    path.write_text(json.dumps(payload), encoding='utf-8')
    return path


def test_sealed_holdouts_are_never_touched_by_scanning_helpers(tmp_path):
    """The guard that makes the DEV-1 mistake non-repeatable."""
    asserted = support.strip_sealed([
        'data/v5/reviewer-holdout-20261012.json',
        'data/v5/reviewer-holdout-20261012-seal.json',
        'data/v5/public.txt',
    ])
    assert asserted == ['data/v5/public.txt']
    for sealed in support.SEALED_PATHS:
        assert support.is_sealed(sealed)
        assert support.is_sealed('/any/depth/' + Path(sealed).name)

    # A real tree walk skips a sealed file even when it sits right beside content.
    (tmp_path / 'public.txt').write_text('readable', encoding='utf-8')
    for sealed in support.SEALED_PATHS:
        (tmp_path / Path(sealed).name).write_text('SEALED-PAYLOAD-MUST-NOT-BE-READ',
                                                  encoding='utf-8')
    digests = support.digest_tree(tmp_path)
    assert set(digests) == {'public.txt'}, 'a sealed holdout was hashed by the walker'
    walked = {path.name for path in support.walk_unsealed(tmp_path)}
    assert walked == {'public.txt'}


def test_lock_digest_is_recorded_for_the_audit_package():
    """The audit needs the exact lock identity, not just its presence."""
    lock_bytes = LOCK.read_bytes()
    digest = hashlib.sha256(lock_bytes).hexdigest()
    assert len(digest) == 64
    assert b'deepagents==0.7.24' in lock_bytes


# --------------------------------------------------------------------------- #
# Task 5 (doc 64): the sealed-name refusal is applied to the path, before any
# content operation. DEV-1 was a scan that opened a sealed payload because its
# exclusion ran too late; these two nodes watch the content layer to show the
# refusal now happens first, and that it is load-bearing rather than silent.
# --------------------------------------------------------------------------- #

SEALED_NAMES = tuple(Path(relative).name for relative in support.SEALED_PATHS)

# The wrapper is the entry point every frozen evidence run goes through, so its
# allowlist is a security path in the same sense the scanning helpers are.
WRAPPER = (resource_path(ROOT, 'scripts/regression_evidence.py'))


def content_spies(monkeypatch):
    """Record every content operation; path-only calls are deliberately not ones.

    ``stat``, ``is_file`` and directory listing are how a path decision is made
    and are meant to happen before a refusal. What must not happen first is
    reading, hashing or copying, so those are the calls replaced here: the
    two-argument ``open``, ``Path.open``/``read_text``/``read_bytes`` and the
    four ``shutil`` copy entry points. Each recorder forwards to the real
    function, so a verified-safe caller keeps working unchanged.
    """
    record = []
    reals = {name: getattr(module, name) for module, name in (
        (builtins, 'open'), (shutil, 'copy2'), (shutil, 'copy'), (shutil, 'copyfile'),
        (shutil, 'copytree'))}
    real_path_open = Path.open
    real_read_text = Path.read_text
    real_read_bytes = Path.read_bytes

    def note(kind, target):
        record.append((kind, str(target)))

    def watched_open(file, *args, **kwargs):
        note('open', file)
        return reals['open'](file, *args, **kwargs)

    def watched_path_open(self, *args, **kwargs):
        note('Path.open', self)
        return real_path_open(self, *args, **kwargs)

    def watched_read_text(self, *args, **kwargs):
        note('read_text', self)
        return real_read_text(self, *args, **kwargs)

    def watched_read_bytes(self, *args, **kwargs):
        note('read_bytes', self)
        return real_read_bytes(self, *args, **kwargs)

    def copier(kind):
        def watched(source, *args, **kwargs):
            note(kind, source)
            return reals[kind](source, *args, **kwargs)
        return watched

    monkeypatch.setattr(builtins, 'open', watched_open, raising=True)
    monkeypatch.setattr(Path, 'open', watched_path_open, raising=True)
    monkeypatch.setattr(Path, 'read_text', watched_read_text, raising=True)
    monkeypatch.setattr(Path, 'read_bytes', watched_read_bytes, raising=True)
    for kind in ('copy2', 'copy', 'copyfile', 'copytree'):
        monkeypatch.setattr(shutil, kind, copier(kind), raising=True)
    return record


def sealed_operations(record):
    """Every recorded content operation aimed at a sealed payload."""
    return [row for row in record if Path(row[1]).name in SEALED_NAMES]


def test_a_sealed_payload_is_never_read_hashed_compared_or_copied(monkeypatch, tmp_path):
    """The filter refuses on the path alone, and the refusal is load-bearing.

    The synthetic tree holds one ordinary fixture and four sealed payloads --
    both names, at the root and nested -- so a filter that only excluded one
    location, or that ran after the read, would show up here as a recorded
    operation. The consumer below is the shape of the DEV-1 mistake: take every
    candidate, then read and stage it. It is handed paths through
    ``strip_sealed`` first, and the assertions say the four refused candidates
    reached neither ``read_bytes`` nor ``copy2`` while the one kept candidate
    reached both.
    """
    base = tmp_path / 'tree'
    public = base / 'public.txt'
    payload = 'ordinary development fixture, not a sealed record'
    public.parent.mkdir(parents=True, exist_ok=True)
    public.write_text(payload, encoding='utf-8')
    for relative in support.SEALED_PATHS:
        for holding in (base, base / 'nested/deeper'):
            (holding / relative).parent.mkdir(parents=True, exist_ok=True)
            (holding / relative).write_text('SYNTHETIC-SEALED-BODY', encoding='utf-8')

    record = content_spies(monkeypatch)

    # The two scanning helpers the rest of the suite walks trees through.
    walked = sorted(support.walk_unsealed(base))
    digests = support.digest_tree(base)

    # The DEV-1 shape: candidates -> path-only filter -> content operations.
    mark = len(record)
    candidates = sorted(path for path in base.rglob('*') if path.is_file())
    kept = support.strip_sealed(candidates)
    staged = tmp_path / 'staged'
    staged.mkdir()
    bodies = {path.name: path.read_bytes() for path in kept}
    for path in kept:
        shutil.copy2(path, staged / path.name)
    consumer = record[mark:]

    assert len(candidates) == 5, [path.name for path in candidates]
    assert kept == [public], kept
    assert sealed_operations(record) == [], sealed_operations(record)
    assert not [key for key in digests if Path(key).name in SEALED_NAMES], digests
    assert walked == [public], walked
    assert list(digests) == ['public.txt'], digests

    # The consumer phase ran, and it ran only over the kept path and its copy.
    assert consumer, 'the consumer read nothing at all, so nothing was proved'
    assert {Path(row[1]) for row in consumer} <= {public, staged / public.name}, consumer
    assert {row[0] for row in consumer} >= {'read_bytes', 'copy2'}, consumer
    assert bodies == {'public.txt': payload.encode('utf-8')}, bodies
    assert (staged / public.name).read_bytes() == payload.encode('utf-8')


def test_the_fingerprint_allowlist_refuses_the_sealed_payload_before_hashing(monkeypatch):
    """The wrapper's own sweep, with the real tree, watched at the content layer.

    This is the entry point every frozen evidence run goes through, so the claim
    "the sealed payload is excluded by name, and not even a hash is produced"
    is asserted where it is actually made. The sweep is not narrowed for the
    test: it walks the same allowlist roots it always does and hashes what it
    keeps, so the positive control is that ordinary ``data/`` files were hashed
    in the same pass in which the sealed ones were not.
    """
    assert WRAPPER.is_file(), 'the wrapper recorded in the 9c argv has moved: %s' % WRAPPER
    spec = importlib.util.spec_from_file_location('ag_pytest_wrapper', WRAPPER)
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)
    assert wrapper.WORKBENCH == ROOT, wrapper.WORKBENCH
    assert 'reviewer-holdout-20261012' in wrapper.FINGERPRINT_EXCLUDE, (
        'the sealed-name token left the wrapper allowlist')
    # Metadata only: the exclusion is what is being tested, and it is decided
    # from the path, so touching a payload's contents here would be the very
    # mistake this node exists to catch.
    missing = [relative for relative in support.SEALED_PATHS
               if not (resource_path(ROOT, relative)).is_file()]
    if missing:
        # The payloads are gitignored by design (.gitignore: *holdout*, *seal*),
        # so no worktree can hold them. Without one the sweep excludes nothing
        # real and the node would certify vacuously; record NOT_RUN instead.
        pytest.skip('sealed payload absent from this checkout, so the real-tree '
                    'sweep cannot be non-vacuous: ' + ', '.join(missing))

    record = content_spies(monkeypatch)
    result = wrapper.fingerprint()

    def normalised(text):
        return text.replace('\\', '/')

    assert sealed_operations(record) == [], sealed_operations(record)
    assert result['files'] > 500, result
    assert any('/data/v5/' in normalised(row[1]) for row in record), (
        'no data file was hashed, so the sweep did not reach the excluded directory')


def test_the_allowlist_pair_names_the_files_a_run_wrote(monkeypatch, tmp_path):
    """Task 6's before/after allowlist, on a tree built here.

    A single post-run digest cannot answer the question the protocol asks of it.
    It says what the tree looked like at the end, so a file this run wrote and a
    file that was already different are the same reading -- and it cannot name a
    single file. What Task 6 needs is the *pair*, and the difference between the
    two has to come out as names, because "the tree moved" and "this file was
    written while the run was going" lead to different verdicts about the run.

    The tree is built here rather than taken from the repository so that the
    assertions are about the mechanism and not about whatever the real tree
    happens to contain today.
    """
    assert WRAPPER.is_file(), 'the wrapper recorded in the 9c argv has moved: %s' % WRAPPER
    spec = importlib.util.spec_from_file_location('ag_pytest_wrapper', WRAPPER)
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)

    monkeypatch.setattr(wrapper, 'WORKBENCH', tmp_path)
    (tmp_path / 'agentguard').mkdir()
    (tmp_path / 'tests').mkdir()
    (tmp_path / 'data').mkdir()
    (tmp_path / 'agentguard' / 'a.py').write_text('a = 1\n', encoding='utf-8')
    (tmp_path / 'tests' / 'b.py').write_text('b = 2\n', encoding='utf-8')
    (tmp_path / 'data' / 'c.json').write_text('{}\n', encoding='utf-8')
    # A file the exclusion must drop, in the shape the real runtime tree has.
    runtime = tmp_path / 'data' / 'v5' / 'full-agent-workspace' / 'control'
    runtime.mkdir(parents=True)
    (runtime / 'journal.jsonl').write_text('{"at": "run time"}\n', encoding='utf-8')

    before = wrapper.snapshot()
    assert sorted(before) == ['agentguard/a.py', 'data/c.json', 'tests/b.py'], sorted(before)
    assert wrapper.digest_of(before) == wrapper.digest_of(wrapper.snapshot()), (
        'two snapshots of one unchanged tree disagree, so the digest is not a '
        'function of the tree')
    assert wrapper.compare_snapshots(before, wrapper.snapshot())['identical'] is True

    # A run writes: one new file, one changed file (same length, so the reading
    # is content and not size), and one removed.
    (tmp_path / 'tests' / 'new.py').write_text('n = 3\n', encoding='utf-8')
    (tmp_path / 'agentguard' / 'a.py').write_text('a = 9\n', encoding='utf-8')
    (tmp_path / 'data' / 'c.json').unlink()
    after = wrapper.snapshot()

    comparison = wrapper.compare_snapshots(before, after)
    assert comparison == {'added': ['tests/new.py'], 'removed': ['data/c.json'],
                          'changed': ['agentguard/a.py'], 'identical': False}, comparison
    assert wrapper.digest_of(before) != wrapper.digest_of(after)
    # And the pair is what caught it: the post-run digest alone is identical to
    # a digest of the same tree taken with no run at all.
    assert wrapper.digest_of(after) == wrapper.digest_of(wrapper.snapshot())


def test_the_group_carries_its_own_console_summary(monkeypatch, tmp_path):
    """A run directory must be able to answer for itself.

    The wrapper prints its summary to whatever terminal started it and sends the
    pytest output to ``stdout.log``, so the two readings a reader recomputes a
    result from -- the exit code and the elapsed time -- used to live only
    outside the group. The Task 6 freeze run is the instance: it was started
    before this write existed, so ``.tmp/ag-bcc184eb/`` holds ``run.json``,
    ``stdout.log``, ``stderr.log`` and ``junit.xml`` and *no* ``console.txt``,
    and the audit reader had to be handed ``.tmp/task6-console.txt`` from
    outside the directory it was auditing. Writing the same text into the group
    is what makes the evidence self-contained.

    This drives the wrapper's own ``main`` against a trivial command, so the
    assertion is about the writer and not about a copy of its format.
    """
    assert WRAPPER.is_file(), 'the wrapper recorded in the 9c argv has moved: %s' % WRAPPER
    spec = importlib.util.spec_from_file_location('ag_pytest_wrapper', WRAPPER)
    wrapper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrapper)

    monkeypatch.setattr(wrapper, 'WORKBENCH', tmp_path)
    # One fingerprint root has to exist for the snapshot to have anything to
    # count; the rest are absent on purpose, which is also the case the wrapper
    # has to tolerate.
    (tmp_path / 'tests').mkdir()
    (tmp_path / 'tests' / 'fixture.py').write_text('x = 1\n', encoding='utf-8')
    sample = tmp_path / 'test_probe_sample.py'
    sample.write_text('def test_the_run_produced_a_line():\n'
                      '    print("a line the run produced")\n',
                      encoding='utf-8')

    # A real pytest, not a stub: the wrapper appends ``--junitxml``, and the
    # reader below parses that file, so the group is only auditable if the
    # command actually produced it.
    code = wrapper.main(['--group', 'probe-self-contained', '--timeout', '120', '--',
                         sys.executable, '-m', 'pytest', '-p', 'no:cacheprovider',
                         '-q', '-s', str(sample)])
    assert code == 0, 'a command that exited 0 was not reported as a pass'

    groups = sorted((tmp_path / '.tmp').glob('ag-*'))
    assert len(groups) == 1, groups
    group = groups[0]

    console = group / 'console.txt'
    assert console.is_file(), sorted(path.name for path in group.iterdir())

    # Read through the audit reader rather than the raw text: the point is that
    # the group can be audited without the caller's terminal, and that is the
    # reader that has to find it.
    audit = importlib.util.spec_from_file_location(
        'ag_run_audit', WRAPPER.parent / 'validation' / 'run_audit_reader.py')
    reader = importlib.util.module_from_spec(audit)
    audit.loader.exec_module(reader)

    result = reader.audit(group, None)
    assert result['recomputed']['console_source'] == str(console), result['recomputed']
    assert result['checks']['exit_code_agrees'] is True, result['checks']

    record = json.loads((group / 'run.json').read_text(encoding='utf-8'))
    assert record['status'] == 'PASS' and record['exit_code'] == 0
    assert record['snapshot']['identical'] is True, record['snapshot']

    text = console.read_text(encoding='utf-8')
    # The two accounts have to agree, or writing the second one is worse than
    # having only the first.
    assert record['fingerprint']['tree_sha256'] in text, text
    assert record['fingerprint']['files'] and 'files=%d' % record['fingerprint']['files'] in text
    assert 'a line the run produced' in text, text
