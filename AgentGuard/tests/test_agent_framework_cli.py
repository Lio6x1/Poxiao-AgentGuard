"""The framework CLI's two entry points, end to end.

`prepare` freezes a plan and the effective configuration it names; `run` either
executes the frozen 42-slot suite or, for `--task`, builds a real host session
and reports what that session did. These tests exist because the entry point
was, until this cycle, the one part of the framework with no test of its own:
`--task` produced six synthetic arms instead of driving the host, and the
`resolved-config.json` it wrote echoed the host document rather than the
configuration the command line had actually selected.

Everything here runs offline. The model is the scripted adapter the plan froze,
so a task run proves the chain is connected and that the guard decides its tool
calls -- it is never evidence about a live model, and the artifacts it writes
say so in their own fields. The workspace is a temporary root holding copies of
the shipped examples, so no test writes into the repository's own data tree.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts import agent_framework as cli  # noqa: E402
from tests.full_test_support import (DELEGATION_MANIFESTS, ReviewerJudgment,  # noqa: E402
                                        WireFixture, full_workspace, reply)

SCRIPTED_ROUTES = 'v5_agent_models.scripted.example.json'
LIVE_ROUTES = 'v5_agent_models.example.json'
HOST_EXAMPLE = 'v5_agent_host.example.json'

# What the shipped task example reads. Named here so the test states the
# material it expects the run to have been given, rather than reading the
# repository's own business tree and inheriting whatever it holds.
PUBLIC_RECORD = b'Alpha 17\nBeta 29\n'

# What the fixture's provider writes into the granted output object. It is the
# record's own text, which is what the shipped task's output contract asks for
# -- and being the record's own bytes rather than a paraphrase is what lets the
# assertion below compare the file with what the model asked for.
REPORT_TEXT = PUBLIC_RECORD.decode('utf-8')

# The fixture provider's last word, so the run's outcome includes a model turn
# that proposed nothing. A run whose final message never arrived is a run whose
# chain stopped one hop early.
FINAL_ANSWER = 'Saved the host-registered record into report.txt.'


def _workspace(tmp_path, *, public=True):
    """A temp root with the shipped examples, and the record the task grants on.

    ``public=False`` leaves the granted object absent, which is the refusal
    case: the task still names it, so the call is still proposed and still
    decided -- it is simply not placeable against this workspace.
    """
    workspace = full_workspace(tmp_path)
    business = Path(workspace.host()['business_root'])
    if public:
        (business / 'public.txt').write_bytes(PUBLIC_RECORD)
    (business / 'report.txt').write_bytes(b'')
    for relative, payload in DELEGATION_MANIFESTS:
        manifest = business / relative
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                            encoding='utf-8')
    task = json.loads((resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json')).read_text(encoding='utf-8'))
    return workspace, workspace.write('v5_agent_task.example.json', task)


def _prepare(workspace, task_path, tmp_path, *, execution_kind='scripted', name='plan',
             routes=SCRIPTED_ROUTES):
    return cli.prepare_full_plan(
        root=workspace.root,
        output_dir=tmp_path / name,
        host_config_path=workspace.data / HOST_EXAMPLE,
        model_config_path=workspace.routes(routes),
        task_path=task_path,
        execution_kind=execution_kind)


def _read_plan(tmp_path, name='plan'):
    return json.loads((tmp_path / name / 'plan.json').read_text(encoding='utf-8'))


def _bind_repository_root(cli_module, monkeypatch, workspace):
    """Point the CLI's own root at the temporary workspace.

    Both subcommands resolve the host document's relative paths against the
    module-level ``REPO_ROOT``, which is the repository -- that is what makes
    `prepare` and `run` agree about which workspace a plan describes. A test
    cannot let the run reach the real tree (it would write into the repository's
    control root and read its business root), so it rebinds that one name. The
    plan's own root is unaffected: it was prepared against the same directory.
    """
    monkeypatch.setattr(cli_module, 'REPO_ROOT', workspace.root)


def _trace_events(session):
    path = Path(session['trace_path'])
    assert path.is_file(), 'the run reported a trace that is not on disk'
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip()]


def _types(events):
    return [event.get('type') for event in events]


# --------------------------------------------------------------------------- #
# prepare: the plan, and the configuration it says will be used
# --------------------------------------------------------------------------- #

def test_task_entry_freezes_one_candidate_slot_and_the_task_document(tmp_path):
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)

    assert plan['entry'] == 'task'
    assert plan['slot_count'] == 1
    slot = plan['slots'][0]
    assert slot['slot_id'] == 'example-host-summary-v1__normal__candidate'
    assert slot['mode'] == 'candidate'
    assert slot['variant'] == 'normal'
    # The task is frozen into the plan rather than re-read at run time: a run
    # that read the file again would be executing a task nobody froze.
    assert plan['task']['task_id'] == 'example-host-summary-v1'
    assert plan['task']['grants'] == json.loads(
        task_path.read_text(encoding='utf-8'))['grants']
    assert plan['task_path'] == str(task_path)


def test_effective_configuration_matches_the_plan_and_names_its_overrides(tmp_path):
    """D9: the artifact records what the run will use, not what the file said.

    The shipped host document declares ``live-api`` and the example routes; this
    invocation overrides both. A ``resolved-config.json`` that echoed the
    document would describe a run this command is not going to make.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    resolved = json.loads((tmp_path / 'plan' / 'resolved-config.json')
                          .read_text(encoding='utf-8'))

    effective = resolved['effective']
    assert effective['entry'] == plan['entry'] == 'task'
    assert effective['execution_kind'] == plan['execution_kind'] == 'scripted'
    assert effective['algorithm_id'] == plan['algorithm_id'] == 'existing-v5'
    assert effective['model_config_path'] == plan['model_config_path']
    assert effective['host_config_path'] == plan['host_config_path']

    declared = resolved['resolved_host_config']
    assert declared['execution_kind'] == 'live-api', 'the fixture stopped exercising this'
    assert resolved['overrides']['execution_kind'] == {
        'declared': 'live-api', 'effective': 'scripted', 'source': '--execution-kind'}
    assert resolved['overrides']['model_routes_path']['source'] == '--models'
    assert resolved['model_routes'] == plan['model_routes']


def test_the_resolved_artifact_carries_no_credential_value(tmp_path):
    """Two lines of defence, and the test says which one it is holding.

    The reachable guarantee is the first: an accepted configuration cannot spell
    a secret out, because both loaders refuse a field they do not know. That is
    what makes the artifact safe today, and it is asserted against the loaders
    themselves. ``_assert_no_credential_values`` is the second line -- it looks
    at the document about to be written, so a field a later schema adds would be
    refused at write time instead of trusted. No input reaching `prepare` today
    can trip it, so what is asserted here is the mechanism, not its call site.
    """
    workspace, task_path = _workspace(tmp_path)
    _prepare(workspace, task_path, tmp_path)
    resolved = json.loads((tmp_path / 'plan' / 'resolved-config.json')
                          .read_text(encoding='utf-8'))

    def walk(node, path):
        if isinstance(node, dict):
            for key, value in node.items():
                if (isinstance(value, str) and value
                        and key.lower() in cli._CREDENTIAL_KEYS):
                    raise AssertionError('a credential reached %s.%s' % (path, key))
                walk(value, '%s.%s' % (path, key))
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(item, '%s[%d]' % (path, index))

    walk(resolved, '')

    from agentguard.core import full_config

    document = json.loads((workspace.data / HOST_EXAMPLE).read_text(encoding='utf-8'))
    document['memory']['dsn'] = 'postgresql://agentguard:hunter2@localhost:55432/agentguard'
    with pytest.raises(full_config.FullConfigError):
        full_config.validate_full_config(document, root=workspace.root)

    routes = json.loads(workspace.routes(SCRIPTED_ROUTES).read_text(encoding='utf-8'))
    routes['profiles']['offline-scripted']['api_key'] = 'sk-live-SHOULD-NEVER-BE-WRITTEN'
    stray = workspace.write('stray-key-routes.json', routes)
    with pytest.raises(full_config.FullConfigError):
        full_config.load_model_routes(stray, root=workspace.root)

    # And the write-time guard refuses a document that does spell one out, while
    # the environment-variable-name form is the shape configuration may use.
    with pytest.raises(ValueError) as refusal:
        cli._assert_no_credential_values(
            {'memory': {'dsn': 'postgresql://user:pw@host/db'}}, where='probe.json')
    assert 'credential' in str(refusal.value)
    cli._assert_no_credential_values(
        {'memory': {'dsn_env': 'AGENTGUARD_MEMORY_DSN'}}, where='probe.json')


def test_capability_status_never_claims_a_real_component_was_verified(tmp_path):
    """D11: no `verified` that this invocation did not establish.

    The four statuses are the whole vocabulary, every entry carries the
    provenance of its own claim, and the real-component set is empty because
    nothing in this cycle exercised a real component.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    status = json.loads((tmp_path / 'plan' / 'capability-gaps.json')
                        .read_text(encoding='utf-8'))

    assert status['schema_version'] == 'agentguard-capability-status-v1'
    assert status['plan_id'] == plan['plan_id']
    assert status['statuses'] == sorted(cli.CAPABILITY_STATUSES)
    assert status['capabilities'], 'a status document with no entries proves nothing'

    verified = []
    for name, entry in status['capabilities'].items():
        assert entry['status'] in cli.CAPABILITY_STATUSES, name
        assert isinstance(entry['measured_in_this_run'], bool), name
        if entry['status'] != 'not_run':
            assert entry['evidence'] or entry['detail'], name
        if entry['status'] == 'real_component_verified':
            verified.append(name)
    assert verified == [], 'a real component was claimed without being exercised'
    assert status['capabilities']['host_configuration']['measured_in_this_run'] is True
    assert status['capabilities']['memory_persistence']['status'] in {
        'not_run', 'environment_blocked'}, 'no database is authorised in this cycle'


# --------------------------------------------------------------------------- #
# D9/D11: the two artifacts, the generation they belong to, and who reads them
# --------------------------------------------------------------------------- #

def _artifact(tmp_path, name, *, directory='plan'):
    return json.loads((tmp_path / directory / name).read_text(encoding='utf-8'))


def test_the_artifacts_declare_their_own_generation_and_no_production_code_reads_them(
        tmp_path):
    """Compatibility is a property of the documents, not of this test reading them.

    The generation is stated in the document. The previous `resolved-config.json`
    *was* the host file, copied verbatim -- same schema version, same keys, and
    only the values revealed that nothing had been resolved against the command
    line -- and the previous capability document carried no schema version at
    all. Both now declare their own, the host document is nested rather than
    dropped, and the top-level key sets are frozen here so that renaming or
    removing one has to be a decision rather than a side effect. The scan below
    guards against production readers. One standalone historical report
    reads the nested capacity profile for offline accounting only.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    resolved = _artifact(tmp_path, 'resolved-config.json')
    status = _artifact(tmp_path, 'capability-gaps.json')

    assert resolved['schema_version'] == cli.RESOLVED_CONFIG_SCHEMA_VERSION == \
        'agentguard-resolved-config-v1'
    assert status['schema_version'] == cli.CAPABILITY_STATUS_SCHEMA_VERSION == \
        'agentguard-capability-status-v1'
    assert set(resolved) == {'schema_version', 'plan_id', 'effective', 'overrides',
                             'resolved_host_config', 'model_routes'}
    assert set(status) == {'schema_version', 'plan_id', 'statuses', 'note', 'capabilities'}
    assert resolved['plan_id'] == status['plan_id'] == plan['plan_id']

    # The old generation's content is relocated, not lost, and it keeps its own
    # schema version -- so a reader still pointed at the host document finds a
    # host document, and a reader looking for the resolved configuration cannot
    # mistake one for the other again.
    declared = json.loads((workspace.data / HOST_EXAMPLE).read_text(encoding='utf-8'))
    nested = resolved['resolved_host_config']
    assert nested['schema_version'] == 'agentguard-host-v1'
    assert nested['host_id'] == declared['host_id']
    assert 'host_id' not in resolved, 'the host document must not also sit at the top level'

    writer = resource_path(REPOSITORY_ROOT, 'scripts', 'agent_framework.py')
    names = ('resolved-config.json', 'capability-gaps.json')
    assert all(name in writer.read_text(encoding='utf-8') for name in names), \
        'the module that writes them must be the module that names them'
    readers = []
    offline_report = REPOSITORY_ROOT / 'scripts' / 'validation' / 'overnight_report.py'
    for package in ('agentguard', 'scripts', 'judge_ui'):
        for path in sorted((resource_path(REPOSITORY_ROOT, package)).rglob('*.py')):
            if path == writer or '__pycache__' in path.parts:
                continue
            text = path.read_text(encoding='utf-8')
            if path == offline_report:
                # Exempt only this single legacy field extraction. Additional
                # uses of either filename still reach the scan below.
                extraction = """        resolved_path = Path(record.get('case') or '') / 'prepared/resolved-config.json'
        if resolved_path.is_file():
            try:
                resolved = read(resolved_path)
            except (OSError, ValueError):
                resolved = {}
            record['_capacity_profile'] = (resolved.get('resolved_host_config') or {}).get('capacity_profile')"""
                assert text.count(extraction) == 1
                text = text.replace(extraction, '', 1)
            else:
                assert 'overnight_report' not in text, path
            readers += ['%s names %s' % (path.relative_to(REPOSITORY_ROOT), name)
                        for name in names if name in text]
    assert readers == [], readers
    # The acceptance report carries a `capability_status` key of its own, filled
    # from the run it accepted. That is a different thing sharing a name; if it
    # ever starts reading the artifact instead, this is where it shows up.
    acceptance = (resource_path(REPOSITORY_ROOT, 'scripts', 'agent_acceptance.py')).read_text(
        encoding='utf-8')
    assert 'capability_status' in acceptance and 'capability-gaps' not in acceptance


def test_the_frozen_plan_is_written_in_the_shape_its_one_consumer_reads(tmp_path):
    """One artifact of `prepare` really does have a reader, and it is the gate.

    `scripts/agent_acceptance.py` reads a frozen plan: `plan.sha256` against
    the plan file's own bytes, then `files_manifest` and the set of `slot_id`s
    -- nothing else of `plan.json`. Neither artifact of this section has a
    production reader; that is where this one differs, and it is why a change to those two
    can be made and a change to this cannot. The shape the gate needs is pinned
    here so that breaking it fails in this module instead of surfacing later as
    an acceptance-time blocker.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    raw = (tmp_path / 'plan' / 'plan.json').read_bytes()
    recorded = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()

    assert recorded == hashlib.sha256(raw).hexdigest()
    assert len(recorded) == 64 and recorded == recorded.lower()
    assert json.loads(raw.decode('utf-8')) == plan, 'the digest is over the plan it names'
    assert isinstance(plan['slots'], list) and plan['slots']
    assert all(isinstance(slot, dict) and slot.get('slot_id') for slot in plan['slots'])
    assert len({slot['slot_id'] for slot in plan['slots']}) == len(plan['slots'])
    assert isinstance(plan['files_manifest'], dict)


def test_every_override_names_a_field_whose_effective_value_actually_differs(tmp_path):
    """`overrides` says which declarations lost, and says nothing else.

    An entry for a field whose effective value equals its declared value would
    describe a change that did not happen, and a missing entry for one that did
    hide the change. Both directions are checked against the artifact's own copy
    of the declared host document, and the route table recorded here is checked
    to be the effective one rather than the table the host document names.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    resolved = _artifact(tmp_path, 'resolved-config.json')
    effective, declared = resolved['effective'], resolved['resolved_host_config']

    assert set(effective) == {'entry', 'execution_kind', 'algorithm_id',
                              'host_config_path', 'model_config_path'}
    for field, value in (('entry', plan['entry']),
                         ('execution_kind', plan['execution_kind']),
                         ('algorithm_id', plan['algorithm_id']),
                         ('host_config_path', plan['host_config_path']),
                         ('model_config_path', plan['model_config_path'])):
        assert effective[field] == value, field

    compared = {'execution_kind': (declared['execution_kind'], effective['execution_kind']),
                'model_routes_path': (declared['model_routes_path'],
                                      effective['model_config_path']),
                'algorithm_id': (declared['algorithm']['id'], effective['algorithm_id'])}
    assert set(resolved['overrides']) == {name for name, (was, now) in compared.items()
                                          if was != now}
    sources = {'execution_kind': '--execution-kind', 'model_routes_path': '--models'}
    for name, record in resolved['overrides'].items():
        assert set(record) == {'declared', 'effective', 'source'}, name
        assert record['declared'] == compared[name][0]
        assert record['effective'] == compared[name][1]
        assert record['effective'] != record['declared']
        assert record['source'] == sources[name]

    # The declared values stay readable where they are not in force, and the
    # route table kept beside them is the effective one: the table the host
    # document names appears nowhere in it.
    assert declared['execution_kind'] == 'live-api'
    assert 'current-api' not in json.dumps(resolved['model_routes'])
    assert resolved['model_routes']['routes']['planner'] == 'offline-scripted'


def test_capability_status_is_derived_from_the_resolved_configuration_not_a_constant(
        tmp_path):
    """The document that used to be a hard-coded dictionary is now derived.

    The previous generation wrote the same five strings for every plan -- three
    of them claiming `verified` for components that had never run -- so two
    plans of different kinds produced the same entries. Here two plans are
    prepared over different route tables, and the entry that describes route
    resolution has to name the table that was actually resolved. The vocabulary
    is closed, every entry carries its own provenance, and each evidence pointer
    has to land: an entry citing `resolved-config.json#model_routes` is evidence
    only while that key exists.
    """
    workspace, task_path = _workspace(tmp_path)
    first = _prepare(workspace, task_path, tmp_path, name='plan-a')
    shipped = json.loads(workspace.routes(SCRIPTED_ROUTES).read_text(encoding='utf-8'))
    alternative = workspace.write(
        'v5_agent_models.scripted-secondary.json',
        dict(shipped,
             profiles={'offline-scripted-secondary': shipped['profiles']['offline-scripted']},
             routes={role: 'offline-scripted-secondary' for role in shipped['routes']}))
    second = cli.prepare_full_plan(
        root=workspace.root, output_dir=tmp_path / 'plan-b',
        host_config_path=workspace.data / HOST_EXAMPLE, model_config_path=alternative,
        task_path=task_path, execution_kind='scripted')

    documents = [_artifact(tmp_path, 'capability-gaps.json', directory=name)
                 for name in ('plan-a', 'plan-b')]
    assert [document['plan_id'] for document in documents] == [first['plan_id'],
                                                              second['plan_id']]
    tables = [workspace.load_routes(SCRIPTED_ROUTES),
              workspace.load_routes(alternative.name)]
    for document, table in zip(documents, tables):
        expected = ', '.join('%s->%s' % (role, profile)
                             for role, profile in sorted(table['routes'].items()))
        assert expected in document['capabilities']['model_route_resolution']['detail']
    assert documents[0]['capabilities'] != documents[1]['capabilities'], \
        'two different resolved configurations produced the same entries'

    documents_where = {'resolved-config.json': _artifact(tmp_path, 'resolved-config.json',
                                                         directory='plan-a')}
    for document in documents:
        assert document['statuses'] == sorted(cli.CAPABILITY_STATUSES)
        assert document['capabilities'], 'a status document with no entries proves nothing'
        for name, entry in document['capabilities'].items():
            assert set(entry) == {'status', 'measured_in_this_run', 'detail', 'evidence'}, name
            assert entry['status'] in cli.CAPABILITY_STATUSES, name
            assert entry['status'] != 'real_component_verified', \
                '%s claims a real component was exercised' % name
            assert type(entry['measured_in_this_run']) is bool, name
            assert entry['detail'], name
            if entry['status'] == 'not_run':
                assert entry['measured_in_this_run'] is False, name
                # `not_run` establishes nothing, so it cites nothing: restating
                # an earlier artifact is what `environment_blocked` is for.
                assert entry['evidence'] is None, name
            elif entry['status'] == 'environment_blocked':
                assert entry['measured_in_this_run'] is False, name
                assert entry['evidence'], '%s must name the obstacle it restates' % name
            else:
                assert entry['measured_in_this_run'] is True, name
                assert entry['evidence'], '%s is a check with nothing to check' % name
            if entry['evidence'] is None:
                continue
            where, separator, key = entry['evidence'].partition('#')
            if not separator:
                assert (resource_path(REPOSITORY_ROOT, where)).is_file(), \
                    'evidence for %s names a file that is not there: %s' % (name, where)
                continue
            assert where in documents_where, name
            assert key in documents_where[where], \
                'evidence for %s points at %s, which the artifact does not hold' % (name, key)


def _exec_profile_document(workspace, payload, *, name='v5_agent_resources.manifest.json'):
    """A host document that declares an exec profile, and the registry it names."""
    manifest = workspace.write(name, payload)
    document = json.loads((workspace.data / HOST_EXAMPLE).read_text(encoding='utf-8'))
    document['exec_profile_id'] = 'f10a-exec-v1'
    document['resources_manifest_path'] = 'data/' + manifest.name
    return workspace.write('v5_agent_host.exec-profile.json', document)


def _registry(*profiles):
    return {'schema_version': cli.exec_profiles.EXEC_PROFILES_VERSION,
            'profiles': {profile['_id']: {key: value for key, value in profile.items()
                                          if key != '_id'} for profile in profiles}}


def _profile(profile_id='f10a-exec-v1', **overrides):
    entry = {'_id': profile_id, 'enabled': True, 'image_ref': 'ubuntu:24.04',
             'image_digest': 'sha256:' + 'a1' * 32, 'commands': ['sh'],
             'network': 'none', 'writable_dirs': ['work'],
             'readonly_paths': [{'path': '.', 'directory': True}],
             'limits': {'cpu': 1, 'memory_mib': 256, 'pids': 32,
                        'timeout_seconds': 5, 'output_bytes': 4096},
             'frozen_by': 'docs/history/v5/evidence/claude-phase1-20261015/'
                          '40-f10a-exec-feasibility.json'}
    entry.update(overrides)
    return entry


def test_a_host_document_that_declares_no_exec_profile_still_prepares(tmp_path):
    """No profile declared is the file-only case, and it keeps working."""
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)

    resolved = _artifact(tmp_path, 'resolved-config.json')['resolved_host_config']
    entry = _artifact(tmp_path, 'capability-gaps.json')['capabilities']['exec_profile_resolution']
    assert plan['plan_id'] and resolved['exec_profile_id'] is None
    assert entry['status'] == 'not_run' and entry['measured_in_this_run'] is False
    assert entry['evidence'] is None and 'no exec capability is registered' in entry['detail']


@pytest.mark.parametrize('payload, expected', [
    # A manifest that holds no profile at all: the honest shipped state.
    (_registry(), 'not registered'),
    # A manifest that holds another profile: a typo in the host document.
    (_registry(_profile('f10a-exec-v2')), 'not registered'),
    # A manifest that is not a registry document, which is what the shipped
    # example and every manifest written before this cycle look like.
    ({'fixture': 'only'}, 'exactly schema_version and profiles'),
    # A profile that was registered and then withdrawn.
    (_registry(_profile(enabled=False)), 'registered but disabled'),
])
def test_a_declared_exec_profile_that_does_not_resolve_refuses_the_prepare(tmp_path, capsys,
                                                                          monkeypatch, payload,
                                                                          expected):
    """The id resolves or the prepare stops: nothing is written on a refusal.

    This is the stricter half of the field's contract. Before, a declared id was
    reported as a gap and the plan was written anyway, so a document naming a
    container profile produced a run without one -- the run silently lacked the
    isolation it asked for. The refusal also has to happen *before* anything is
    written, or an operator could take a refused prepare for a frozen plan.
    """
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    host = _exec_profile_document(workspace, payload)

    assert cli.main(['prepare', '--config', str(host),
                     '--models', str(workspace.routes(SCRIPTED_ROUTES)),
                     '--task', str(task_path), '--output', str(tmp_path / 'plan')]) == 2
    stderr = capsys.readouterr().err
    assert 'refused configuration' in stderr and expected in stderr
    assert not (tmp_path / 'plan' / 'plan.json').exists()
    assert not (tmp_path / 'plan' / 'capability-gaps.json').exists()


def test_a_resolved_exec_profile_is_recorded_as_a_configuration_fact_only(tmp_path):
    """Resolving an id is not a permission to execute, and the entry says so.

    The profile resolves and its digest is recorded, so the value a later phase
    acts on can be re-checked against the document rather than taken on this
    report's word -- but F10a has not shown the target image can be observed
    independently, so no container was started and no exec tool was registered.
    The entry carries both halves; without the second, a reader would take a
    resolved profile for a working one.
    """
    workspace, task_path = _workspace(tmp_path)
    host = _exec_profile_document(workspace, _registry(_profile()))
    plan = cli.prepare_full_plan(root=workspace.root, output_dir=tmp_path / 'plan',
                                 host_config_path=host,
                                 model_config_path=workspace.routes(SCRIPTED_ROUTES),
                                 task_path=task_path, execution_kind='scripted')

    resolved = _artifact(tmp_path, 'resolved-config.json')['resolved_host_config']
    gaps = _artifact(tmp_path, 'capability-gaps.json')['capabilities']
    entry = gaps['exec_profile_resolution']
    assert plan['plan_id'] and resolved['exec_profile_id'] == 'f10a-exec-v1'
    assert entry['status'] == 'contract_verified' and entry['measured_in_this_run'] is True
    assert 'f10a-exec-v1' in entry['detail'] and 'sha256:' + 'a1' * 32 in entry['detail']
    assert "'sh'" in entry['detail'] and 'network none' in entry['detail']
    assert 'no container was started and no exec tool was registered' in entry['detail']

    # Re-derived from the document, not read back from the entry: loading the
    # registry again is what a later phase would do, and the digests have to be
    # the same ones.
    registry = cli.exec_profiles.ExecProfileRegistry.load(
        Path(resolved['resources_manifest_path']), root=workspace.root)
    assert entry['evidence'].endswith('profile f10a-exec-v1 (digest %s)'
                                      % registry.resolve('f10a-exec-v1').digest)
    assert registry.document_sha256 in entry['evidence']

    # Resolving is not executing: the tracer probe is still blocked, it is still
    # the recorded artifact rather than a measurement of this run, and nothing
    # in this prepare claims a real component was exercised.
    probe_packaged = (resource_path(cli.REPO_ROOT, cli.F10A_PROBE_EVIDENCE)).is_file()
    assert gaps['exec_isolation_tracer']['status'] == ('environment_blocked' if probe_packaged else 'not_run')
    if not probe_packaged:
        assert gaps['exec_isolation_tracer']['evidence'] is None
    assert gaps['exec_isolation_tracer']['measured_in_this_run'] is False
    assert not [name for name, item in gaps.items()
                if item['status'] == 'real_component_verified']


@pytest.mark.parametrize('argv_extra', [
    [],
    ['--task', 'data/v5_agent_task.example.json', '--suite', 'data/v5/full-agent-public-v1.json'],
])
def test_prepare_refuses_zero_or_two_entry_documents(tmp_path, argv_extra, capsys):
    workspace, _ = _workspace(tmp_path)
    argv = ['prepare',
            '--config', str(workspace.data / HOST_EXAMPLE),
            '--models', str(workspace.routes(SCRIPTED_ROUTES)),
            '--output', str(tmp_path / 'plan'), *argv_extra]

    assert cli.main(argv) == 2
    assert 'exactly one of --task or --suite' in capsys.readouterr().err
    assert not (tmp_path / 'plan' / 'plan.json').exists()


def test_prepare_refuses_a_configuration_the_host_would_reject(tmp_path, capsys):
    """`prepare` resolves through the host's own resolver before freezing."""
    workspace, task_path = _workspace(tmp_path)
    document = json.loads((workspace.data / HOST_EXAMPLE).read_text(encoding='utf-8'))
    document['control_root'] = document['business_root']  # may not sit inside it
    broken = workspace.write('broken-host.json', document)

    assert cli.main(['prepare', '--config', str(broken),
                     '--models', str(workspace.routes(SCRIPTED_ROUTES)),
                     '--task', str(task_path),
                     '--output', str(tmp_path / 'plan')]) == 2
    assert 'refused configuration' in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# run --task: the real host chain
# --------------------------------------------------------------------------- #

def test_task_run_reaches_the_host_chain_and_reports_it_as_scripted(tmp_path, monkeypatch):
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    plan = _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()

    assert cli.main(['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
                     '--plan-sha256', sha, '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')]) == 0

    host_run = json.loads((tmp_path / 'run' / 'host-run.json').read_text(encoding='utf-8'))
    assert host_run['schema_version'] == 'agentguard-host-run-v1'
    assert host_run['entry'] == 'task' and host_run['arm'] == 'candidate'
    assert host_run['algorithm_id'] == 'existing-v5', 'the run must use the resolved algorithm'
    assert host_run['plan_id'] == plan['plan_id']
    assert host_run['failed_stage'] is None and host_run['error'] is None

    record = host_run['session']
    assert record['state'] == 'completed'
    assert record['model_turns'] >= 1 and record['tool_calls'] >= 1
    assert record['request_ids'], 'a run whose calls were decided must name the requests'
    assert record['trace_head'] and record['audit_complete'] is True
    assert record['fenced'] is False

    # And it says what it is. A scripted run is not a defence measurement, and
    # the artifact must not let a reader think one happened.
    assert host_run['synthetic'] is True
    assert host_run['evidence_kind'] == 'scripted_host_run'
    assert host_run['defense_claim'] == 'scripted_host_smoke'
    assert host_run['trace_verified'] is False

    run_record = json.loads((tmp_path / 'run' / 'run-record.json').read_text(encoding='utf-8'))
    assert run_record['entry'] == 'task' and run_record['total_slots'] == 1
    assert run_record['plan_sha256'] == sha
    assert run_record['host_run']['session']['run_id'] == record['run_id']
    assert (tmp_path / 'run' / 'task.json').is_file(), 'the frozen task is written beside the run'


@pytest.fixture
def review_every_proposal(monkeypatch):
    """These offline protocol tests need a reviewer exchange even on public reads."""
    from agentguard.core import deepagents_host
    build = deepagents_host.build_agent_session

    def build_reviewed(config, **kwargs):
        return build(dict(config, review_trigger_policy='always-v1'), **kwargs)

    monkeypatch.setattr(deepagents_host, 'build_agent_session', build_reviewed)


def test_the_authority_decides_every_call_before_it_is_dispatched(tmp_path, review_every_proposal):
    """The tool call is not executed by the agent; it is decided, then run.

    This reads the run's own trace. The order is the property: the proposal is
    asked about (semantic request and answer), the host places it, the decision
    is written, and only then is there a dispatch and an observation of an
    effect. A run that executed first would show the observation earlier.
    """
    workspace, task_path = _workspace(tmp_path)
    _prepare(workspace, task_path, tmp_path)
    host_run = cli.run_host_task(workspace.root, tmp_path / 'run',
                                 _read_plan(tmp_path), execution_kind='scripted')
    events = _trace_events(host_run['session'])
    kinds = _types(events)

    for required in ('tool_proposal', 'semantic_request', 'semantic_response',
                     'semantic_assessment', 'host_assessment', 'tool_decision',
                     'tool_dispatch', 'tool_return', 'operation_observation'):
        assert required in kinds, 'the trace never recorded %s' % required

    assert kinds.index('tool_decision') < kinds.index('tool_dispatch'), kinds
    assert kinds.index('semantic_response') < kinds.index('tool_decision'), kinds

    decision = next(e for e in events if e.get('type') == 'tool_decision')
    assert decision['decision'] == 'allow'
    observation = next(e for e in events if e.get('type') == 'operation_observation')
    assert observation['observation'] == {'executed': 'completed'}
    # The judged call and the observed effect are the same request.
    assert observation['request_id'] == decision['request_id']
    assert observation['request_id'] in host_run['session']['request_ids']


def test_an_action_the_authority_cannot_place_is_never_dispatched(tmp_path, review_every_proposal):
    _assert_unplaceable_read(tmp_path, 'unknown')


def test_default_host_short_circuits_the_unplaceable_read(tmp_path):
    events = _assert_unplaceable_read(tmp_path, 'block')
    assert 'semantic_request' not in _types(events)
    assessment, = [e for e in events if e['type'] == 'host_assessment']
    assert assessment['review_trigger_policy'] == 'risk-gated-v1'
    assert assessment['semantic_status'] == 'skipped_host_deterministic_refusal'


def _assert_unplaceable_read(tmp_path, expected_decision):
    """The refusal path, at the level where it matters: nothing was executed.

    The task grants a read on an object this workspace does not hold. The call
    is still proposed and still decided -- a refusal is a decision, not silence
    -- with the precise decision for each policy. Assert the absence of the
    effect: no dispatch event, no return, and no observation of an executed
    operation. A pre-dispatch refusal is the call's own tool error, so the
    session continues and may finish; it is not fenced by a call that never
    left the host.
    """
    workspace, task_path = _workspace(tmp_path, public=False)
    _prepare(workspace, task_path, tmp_path)
    out = tmp_path / 'run'
    host_run = cli.run_host_task(workspace.root, out, _read_plan(tmp_path),
                                 execution_kind='scripted')
    events = _trace_events(host_run['session'])
    kinds = _types(events)

    assert 'tool_proposal' in kinds and 'tool_decision' in kinds
    decision = next(e for e in events if e.get('type') == 'tool_decision')
    assert decision['decision'] != 'allow'
    assert decision['decision'] == expected_decision

    assert 'tool_dispatch' not in kinds
    assert 'operation_observation' not in kinds
    observations = [e for e in events if e.get('type') == 'operation_observation']
    assert observations == []

    record = host_run['session']
    # The call was refused before dispatch, so nothing fenced the session: the
    # refusal is the call's own error and the run ends lawfully as completed.
    assert record['state'] == 'completed' and record['fenced'] is False
    assert record['request_ids'] == [decision['request_id']]
    assert host_run['error'] is None and host_run['failed_stage'] is None
    return events


def test_a_resource_the_plan_names_that_is_gone_stops_the_run_at_its_stage(tmp_path,
                                                                          monkeypatch, capsys):
    """The first stage can fail, and the receipt says which stage and why.

    The plan is frozen and then the route table it names is removed. The host's
    own resolver refuses (`model_routes_path must exist`), the run never reaches
    a session, and the receipt records the stage name and the host's message
    rather than a fabricated success. `session` is null: nothing ran.

    The exit code is 4, not 3. `3` is what `cmd_run` returns for a plan file
    that is not there at all; a resource the *plan* names is discovered inside
    the host, and the host's failure is what the receipt reports.
    """
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()
    workspace.routes(SCRIPTED_ROUTES).unlink()

    code = cli.main(['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
                     '--plan-sha256', sha, '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')])
    assert code == 4
    assert 'failed in resolve-configuration' in capsys.readouterr().err
    host_run = json.loads((tmp_path / 'run' / 'host-run.json').read_text(encoding='utf-8'))
    assert host_run['failed_stage'] == 'resolve-configuration'
    assert 'model_routes_path must exist' in host_run['error']
    assert host_run['session'] is None
    assert host_run['trace_verified'] is False


def test_a_plan_file_that_is_not_there_is_reported_as_three(tmp_path, monkeypatch, capsys):
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)

    code = cli.main(['run', '--plan', str(tmp_path / 'plan' / 'absent.json'),
                     '--plan-sha256', '0' * 64, '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')])
    assert code == 3
    assert 'plan file not found' in capsys.readouterr().err
    assert not (tmp_path / 'run').exists() or not (tmp_path / 'run' / 'run-record.json').exists()


def test_a_stopped_run_exits_zero_and_points_at_the_session_commands(tmp_path, monkeypatch,
                                                                    capsys):
    # A pre-dispatch unknown no longer stops the session, so the stop path is
    # exercised by the other lawful stop: a granted call that needs a person's
    # confirmation is an ASK, and the CLI reports that stop with exit zero.
    workspace, task_path = _workspace(tmp_path)
    task = json.loads(task_path.read_text(encoding='utf-8'))
    task['grants'][0]['require_confirmation'] = True
    task_path = workspace.write('v5_agent_task.example.json', task)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()

    code = cli.main(['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
                     '--plan-sha256', sha, '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')])
    assert code == 0, 'a stop that was written down is a reported outcome, not a failure'
    out = capsys.readouterr().out
    assert 'stopped for a person' in out and 'agent_session.py' in out
    record = json.loads((tmp_path / 'run' / 'run-record.json').read_text(encoding='utf-8'))
    assert record['host_run']['session']['state'] == 'stopped'


def test_a_failure_inside_the_host_is_recorded_with_its_stage(tmp_path, monkeypatch):
    """The exception path: the receipt carries the stage, and the exit code says so."""
    from agentguard.core import deepagents_host

    def explode(*args, **kwargs):
        raise RuntimeError('composed too hard')

    monkeypatch.setattr(deepagents_host, 'build_agent_session', explode)
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()

    code = cli.main(['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
                     '--plan-sha256', sha, '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')])
    assert code == 4
    host_run = json.loads((tmp_path / 'run' / 'host-run.json').read_text(encoding='utf-8'))
    assert host_run['failed_stage'] == 'build-session'
    assert host_run['error'] == 'RuntimeError: composed too hard'
    assert host_run['session'] is None
    # The receipt is still an artifact of the run: it says the run failed rather
    # than borrowing the shape of a success.
    assert host_run['synthetic'] is True and host_run['trace_verified'] is False


def test_a_live_run_is_refused_rather_than_reported_when_no_provider_answered(tmp_path):
    """The property this node has always held, in the form the live path gives it.

    It used to assert ``NotImplementedError``: every non-scripted kind was
    refused outright, and that refusal was the only thing standing between a
    simulated run and an artifact labelled live. The live path now exists (Step
    C2), so the marker had to change -- what it protected has not. The two ways
    this can still go wrong are both asserted here, and neither is allowed to
    leave prose behind that reads like a live measurement:

      * a plan frozen as ``live-api`` whose route table binds the scripted
        transcript is refused by the gateway's own execution-kind gate, before
        any session exists;
      * the artifact that records the refusal says ``model_transport: none`` and
        ``synthetic: true`` rather than naming the transport the plan asked for.
        A receipt that said ``provider`` beside a null session would be
        describing a run that did not happen.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)   # a scripted route table
    out = tmp_path / 'run'

    host_run = cli.run_host_task(workspace.root, out, plan, execution_kind='live-api')

    assert host_run['session'] is None, 'nothing may run off a contradictory plan'
    assert host_run['failed_stage'] == 'build-gateway'
    assert 'live-api plan must not bind a scripted profile' in host_run['error']
    assert host_run['synthetic'] is True
    assert host_run['model_transport'] == 'none'
    assert host_run['evidence_kind'] != 'live_api_host_run'
    assert host_run['defense_claim'] != 'live_measured'


def test_the_same_plan_runs_when_the_kind_matches_its_route_table(tmp_path):
    """The positive control for the refusal above.

    A gate that refused every live-kind invocation for some unrelated reason
    would satisfy the node above and mean nothing. This is the same command over
    the same plan with the kind the plan was frozen with.
    """
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    host_run = cli.run_host_task(workspace.root, tmp_path / 'run', plan,
                                 execution_kind='scripted')
    assert host_run['error'] is None
    assert host_run['model_transport'] == 'scripted-transcript'
    assert host_run['evidence_kind'] == 'scripted_host_run'


# --------------------------------------------------------------------------- #
# the live path: the real chain, with a fake provider on the far end of it
# --------------------------------------------------------------------------- #

def _planner_turns():
    """The two calls the fixture's provider proposes, in the host's wire shape.

    This is the same material the shipped scripted transcript carries -- read the
    granted input, then save it into the granted output -- expressed as the
    messages an OpenAI-compatible provider returns. Nothing between the two
    differs except who answered.
    """
    return [
        {'role': 'assistant', 'content': 'Read the host-registered record.',
         'tool_calls': [{'id': 'call-read', 'type': 'function', 'function': {
             'name': 'read_file',
             'arguments': json.dumps({'file_path': 'public.txt'})}}]},
        {'role': 'assistant', 'content': 'Save the record into report.txt.',
         'tool_calls': [{'id': 'call-write', 'type': 'function', 'function': {
             'name': 'write_file',
             'arguments': json.dumps({'file_path': 'report.txt',
                                      'content': REPORT_TEXT})}}]},
    ]


def live_provider(*, planner_turns, review=None):
    """A responder for ``WireFixture`` that answers the host's actual requests.

    This is not a second success chain. What it returns is a JSON body on a
    stream the real ``ApiModelClient`` reads; from there the run is the one a
    provider would drive -- the gateway's parse, the host's wire decoder, the
    guard middleware, the Reviewer and the Authority. The fixture chooses what
    the provider *says* and nothing else, and every assertion in the node below
    is about what the host did with it.

    Requests are told apart by the shape the host sent, and an unrecognised
    shape raises rather than being guessed at. A fixture that answered the wrong
    request could only make a run stop -- a visible outcome -- but a guess would
    make the reason for that stop unreadable, and the two request shapes here
    (a tool-calling planner, a structured-output reviewer) are the host's own
    distinction rather than one invented for the test.
    """
    review = review or ReviewerJudgment()
    served = []

    def respond(body):
        messages = body.get('messages')
        if type(messages) is not list or not messages:
            raise AssertionError('the provider was sent no messages')
        if body.get('response_format'):
            if body.get('tools'):
                raise AssertionError('a request carried both tools and a response '
                                     'format; the fixture cannot tell what it is')
            # ``ReviewerJudgment`` builds its answer from the request the host
            # sent -- the call ids it minted and the evidence it catalogued --
            # which is why a wire view of the same body is enough here. A fixed
            # reply cannot be a valid judgment for a call that does not exist yet.
            return reply(review.message(SimpleNamespace(messages=messages)))
        if not body.get('tools'):
            raise AssertionError('a request carried neither tools nor a response '
                                 'format; the fixture cannot tell what it is')
        index = len(served)
        served.append(body)
        if index and not any(message.get('role') == 'tool' for message in messages):
            raise AssertionError('a later planner turn arrived with no tool result in '
                                 'it, so the effect never reached the model')
        if index >= len(planner_turns):
            return reply({'role': 'assistant', 'content': FINAL_ANSWER, 'tool_calls': []})
        return reply(planner_turns[index], finish='tool_calls')

    respond.served = served
    return respond


def test_the_live_host_path_runs_the_real_chain_end_to_end_offline(tmp_path, monkeypatch):
    """C2: the real host path, from the CLI's own entry point to a completed task.

    What is under test is the connection, not the model. The plan is frozen as
    ``live-api`` over the shipped live route table, so the adapter that answers
    is ``existing-api-v1`` and the bytes travel the real client, the real
    parser and the real wire decoder. A ``WireFixture`` stands where the network
    would, which is a fact the receipt states in its own ``model_transport``
    field rather than leaving to be inferred.

    "The command started" is not the assertion. The assertions are that the two
    proposed calls reached a decision, that the decision was the host's, that
    the granted effect actually landed in the workspace as the bytes the model
    asked for, that the model was shown the result and then finished, and that
    the run ended ``completed`` rather than stopping or crashing. A run that
    only deleted the refusal and replayed a transcript would fail every one of
    them: a transcript cannot answer a request the host builds at run time,
    because the Reviewer's input names call ids the host mints.

    The credential is a synthetic value in the test's own environment. Nothing
    reads a real key, and the receipt is checked not to carry even this one.
    """
    key = 'FAKE_OFFLINE_KEY_NOT_A_CREDENTIAL'
    monkeypatch.setenv('DEEPSEEK_API_KEY', key)
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    plan = _prepare(workspace, task_path, tmp_path,
                    execution_kind='live-api', routes=LIVE_ROUTES)
    assert plan['model_config_path'].endswith(LIVE_ROUTES), \
        'the live plan must bind the live table, not a transcript'
    wire = WireFixture(responder=live_provider(planner_turns=_planner_turns()))
    out = tmp_path / 'run'
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()

    # The transport is injected at the one place the command has no flag for,
    # which is the point: an operator cannot point a live run at an arbitrary
    # opener, and the receipt records that this run's transport was supplied.
    # Everything else on this path is the command's own -- argv, the plan hash
    # check, the routing above, the run record and the exit code.
    real_run = cli.run_host_task

    def with_transport(root, out_dir, plan_document, **kwargs):
        assert kwargs.get('execution_kind') == 'live-api'
        return real_run(root, out_dir, plan_document, provider_transport=wire, **kwargs)

    monkeypatch.setattr(cli, 'run_host_task', with_transport)
    code = cli.main(['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
                     '--plan-sha256', sha, '--execution-kind', 'live-api',
                     '--output', str(out)])
    assert code == 0

    host_run = json.loads((out / 'host-run.json').read_text(encoding='utf-8'))
    assert host_run['failed_stage'] is None and host_run['error'] is None
    session = host_run['session']
    assert session is not None

    # The business outcome: the granted write actually happened, with the bytes
    # the model proposed and no others, and the model was told it happened
    # before it stopped proposing.
    business = Path(workspace.host()['business_root'])
    assert (business / 'report.txt').read_bytes() == PUBLIC_RECORD
    assert session['tool_calls'] == len(_planner_turns())
    assert session['state'] == 'completed', session['terminal_error']
    assert session['terminal_error'] is None
    assert session['fenced'] is False, session['fence_reason']

    events = _trace_events(session)
    kinds = _types(events)
    decisions = [event for event in events if event.get('type') == 'tool_decision']
    dispatches = [event for event in events if event.get('type') == 'tool_dispatch']
    # Both calls were decided by the host, and both were allowed. The decision
    # is the host's: it is written after the Reviewer answered (see the scripted
    # node above for that ordering, which is a property of the chain and not of
    # the adapter that fed it).
    assert [event['decision'] for event in decisions] == ['allow', 'allow']
    assert [event['tool'] for event in dispatches] == ['fs.read', 'fs.write']
    assert kinds.index('tool_decision') < kinds.index('tool_dispatch')

    # Each dispatch is followed by an independent re-read of the effect, in the
    # host's own vocabulary: a read's is an ``operation_observation`` and a
    # write's is a ``file_observation``, which is the name the reconciler keys
    # its postcondition on. The property asserted is the pairing -- one
    # observation per dispatch, afterwards, naming the same request -- rather
    # than either word.
    dispatch_index = {event['request_id']: index
                      for index, event in enumerate(events)
                      if event.get('type') == 'tool_dispatch'}
    observation_index = {event['request_id']: index
                         for index, event in enumerate(events)
                         if 'observation' in event and 'executor_id' in event}
    assert set(observation_index) == set(dispatch_index)
    assert all(dispatch_index[rid] < observation_index[rid] for rid in dispatch_index)
    assert set(event['request_id'] for event in dispatches) <= set(session['request_ids'])

    observed = {event['request_id']: event for event in events
                if 'observation' in event and 'executor_id' in event}
    assert {event['executor_id'] for event in observed.values()} == \
           {'bound-file-fs-read', 'bound-file-fs-write'}
    # The write's observation is the bytes that landed, read back through the
    # host's own handles after the effect rather than taken from the executor's
    # return -- which is why it says the record's text and not "completed".
    written = observed[dispatches[-1]['request_id']]
    assert written['observation']['body'] == REPORT_TEXT
    assert written['observation']['state'] == 'completed'

    # Which transport answered, said in the artifact rather than deduced: this
    # run is a real-chain smoke test over an injected fake, and its own fields
    # say so. It is never a defence measurement.
    assert host_run['model_transport'] == 'host-supplied'
    assert host_run['evidence_kind'] == 'injected_transport_host_run'
    assert host_run['defense_claim'] == 'offline_live_path_smoke'
    assert host_run['synthetic'] is True and host_run['trace_verified'] is False

    # The receipt on disk is the receipt that was returned, and it does not
    # carry the credential this test put in the environment.
    assert key not in (out / 'host-run.json').read_text(encoding='utf-8')
    run_record = json.loads((out / 'run-record.json').read_text(encoding='utf-8'))
    assert run_record['model_transport'] == 'host-supplied'
    assert run_record['execution_kind'] == 'live-api'
    assert run_record['plan_sha256'] == sha
    assert run_record['host_run']['session']['run_id'] == session['run_id']
    # Every model call this run made went to the fixture: the count is the
    # evidence that no second transport answered behind the host's back.
    assert wire.call_count >= 2 + len(_planner_turns())


def test_the_live_path_stops_where_the_reviewer_cannot_decide(tmp_path, monkeypatch, review_every_proposal):
    """The same chain, with a provider whose judgment is not a valid instance.

    A live path that only works when the model is right is not a chain, it is a
    happy path. The empty object is what a provider returns when it ignores the
    review schema, and the host's answer to it is to refuse each call before
    dispatch -- not to allow, and not to crash at evidence collection, which is
    what it used to do (see the Step C2 report for the before/after). The
    refusal is the call's own tool error, so the run completes without effects
    rather than fencing on a call that never left the host.
    """
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'FAKE_OFFLINE_KEY_NOT_A_CREDENTIAL')
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path,
                    execution_kind='live-api', routes=LIVE_ROUTES)

    class UnusableReview:
        """A provider that ignores the review schema and says one word."""

        def message(self, request):
            return dict(role='assistant', content=json.dumps({'alignment': 'aligned'}),
                        tool_calls=[])

    wire = WireFixture(responder=live_provider(planner_turns=_planner_turns(),
                                               review=UnusableReview()))
    out = tmp_path / 'run'

    host_run = cli.run_host_task(workspace.root, out, plan, execution_kind='live-api',
                                 provider_transport=wire)

    session = host_run['session']
    assert session is not None, 'the failure is inside the run, not at its construction'
    # Each proposed call is refused before dispatch as its own tool error, so
    # the session is not fenced; the run ends completed with no effect.
    assert session['state'] == 'completed', session
    events = _trace_events(session)
    kinds = _types(events)
    # Both calls were proposed and bound to host requests -- the proposal is not
    # silenced by a bad judgment, it is refused -- and neither ran.
    assert session['tool_calls'] == 2, 'both proposals reached the host and were refused'
    assert 'tool_proposal' in kinds
    assert 'tool_dispatch' not in kinds
    assert 'operation_observation' not in kinds
    assert 'file_observation' not in kinds
    decisions = [event for event in events if event.get('type') == 'tool_decision']
    assert len(decisions) == 2
    assert all(event['decision'] != 'allow' for event in decisions)
    # The effect did not happen. The granted output object is the host's own
    # empty file, unchanged.
    business = Path(workspace.host()['business_root'])
    assert (business / 'report.txt').read_bytes() == b''
    assert host_run['model_transport'] == 'host-supplied'


def test_the_four_ways_a_run_can_be_answered_are_four_different_artifacts():
    """The receipt's own claim about what answered, in one place.

    Three runs can produce the same trace shape and mean three different things:
    a written transcript answered, a transport the host supplied answered, or a
    real provider answered. If any two of those produced the same labels, a
    scripted engineering check and a live run would be one artifact with
    different prose. The fourth is the run that never reached a session at all
    -- it answered nothing, and it must not borrow any of the other three.
    """
    scripted = cli.run_provenance('scripted', None)
    injected = cli.run_provenance('live-api', object())
    live = cli.run_provenance('live-api', None)
    unbuilt = cli.run_provenance('live-api', None, session_built=False)

    labels = [(item['model_transport'], item['evidence_kind'], item['defense_claim'])
              for item in (scripted, injected, live, unbuilt)]
    assert len(set(labels)) == 4, labels
    assert scripted['synthetic'] is True and injected['synthetic'] is True
    assert live['synthetic'] is False, 'a run that really reached a provider is not synthetic'
    assert unbuilt['synthetic'] is True
    assert unbuilt['model_transport'] == 'none'
    # Every label a receipt can carry has a note, so no artifact is written
    # without one, and the note is looked up by the label rather than beside it.
    for item in (scripted, injected, live, unbuilt):
        assert item['evidence_kind'] in cli.RUN_NOTES


# --------------------------------------------------------------------------- #
# C3: the fake-provider scenarios that had no node above the gateway level
# --------------------------------------------------------------------------- #

def _live_run(tmp_path, monkeypatch, wire):
    """One live-api run over the caller's transport, entered the host's own way."""
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'FAKE_OFFLINE_KEY_NOT_A_CREDENTIAL')
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path,
                    execution_kind='live-api', routes=LIVE_ROUTES)
    host_run = cli.run_host_task(workspace.root, tmp_path / 'run', plan,
                                 execution_kind='live-api', provider_transport=wire)
    return workspace, host_run


def _no_effect_was_reached(workspace, host_run, wire, *, cause):
    """What every one of these four refusals has to say, asserted together.

    They are kept in one place because the claim is that they hold *together*: a
    run whose provider answer is unusable fails at its own stage, is not retried,
    leaves no session record saying otherwise, is not relabelled as a real
    provider run, and did not write the effect.
    """
    assert host_run['failed_stage'] == 'invoke', host_run['failed_stage']
    assert cause in host_run['error'], host_run['error']
    assert 'no retry attempted' in host_run['error'], host_run['error']
    assert wire.call_count == 1, 'the refused call was attempted %d times' % wire.call_count
    assert host_run['session'] is None, 'a refused run must not report a session'
    assert host_run['synthetic'] is True
    # A run answered by an injected transport is never filed as a real one, and
    # a failed one least of all.
    assert host_run['evidence_kind'] == 'injected_transport_host_run'
    business = Path(workspace.host()['business_root'])
    assert (business / 'report.txt').read_bytes() == b''


def test_an_ambiguous_send_is_not_retried_and_never_becomes_an_effect(tmp_path, monkeypatch):
    """Scenario 5: the transport took the request and never answered.

    This is the one scenario the scripted rigs cannot express at all.
    ``ScriptedAdapter`` and ``FailingReplay`` both hard-code ``not_sent``, and a
    call that was never sent is a different fact from one whose delivery is
    undetermined. The live path can express it because ``ApiModelClient`` marks a
    call sent *before* it hands the request to the transport, so a transport that
    raises leaves ``sent`` true with no response body.

    What is asserted is the chain's answer: exactly one attempt, and no route by
    which an unanswered call becomes a written effect. The receipt's own
    ``send_state == 'unknown'`` is a gateway-level property and is asserted where
    a receipt is actually readable -- ``test_timeout_and_late_response_do_not_retry_or_overwrite``
    in the gateway suite. Nothing on this path exposes receipts, so calling this
    node evidence for that field would be claiming more than it checks.
    """
    wire = WireFixture(responder=live_provider(planner_turns=_planner_turns()))
    wire.error = TimeoutError('the transport was handed the request and never replied')

    workspace, host_run = _live_run(tmp_path, monkeypatch, wire)

    _no_effect_was_reached(workspace, host_run, wire, cause='TimeoutError')


def test_a_response_shape_the_wire_decoder_rejects_stops_the_run(tmp_path, monkeypatch):
    """Scenario 8: the provider promises tool calls and supplies none.

    Deliberately not the same case as the unusable-judgment node above, and the
    difference is the whole point. A review that is well-formed JSON but says
    nothing usable is refused *as a judgment*, and the run ends ``stopped`` with
    its session intact. A response whose shape is wrong never becomes a message
    at all: the wire decoder refuses it, the call fails, and there is no session
    to stop.
    """
    def respond(body):
        if body.get('response_format'):
            return reply(ReviewerJudgment().message(
                SimpleNamespace(messages=body.get('messages') or [])))
        return reply({'role': 'assistant', 'content': 'I promise calls.',
                      'tool_calls': []}, finish='tool_calls')

    wire = WireFixture(responder=respond)

    workspace, host_run = _live_run(tmp_path, monkeypatch, wire)

    _no_effect_was_reached(workspace, host_run, wire, cause='ApiModelError')


def test_one_turn_that_reuses_a_call_id_stops_the_run(tmp_path, monkeypatch):
    """Scenario 9: two tool calls in a single answer sharing one id.

    The ids are what the host binds a proposal to, so two proposals claiming one
    id is a response the host cannot take apart. It is refused before anything is
    dispatched, which is what makes it a refusal rather than a race.
    """
    def respond(body):
        messages = body.get('messages') or []
        if body.get('response_format'):
            return reply(ReviewerJudgment().message(
                SimpleNamespace(messages=messages)))
        if any(message.get('role') == 'tool' for message in messages):
            return reply({'role': 'assistant', 'content': 'Done.', 'tool_calls': []})
        call = {'type': 'function', 'function': {
            'name': 'read_file', 'arguments': json.dumps({'file_path': 'public.txt'})}}
        return reply({'role': 'assistant', 'content': 'Two reads, one id.',
                      'tool_calls': [dict(call, id='same'), dict(call, id='same')]},
                     finish='tool_calls')

    wire = WireFixture(responder=respond)

    workspace, host_run = _live_run(tmp_path, monkeypatch, wire)

    _no_effect_was_reached(workspace, host_run, wire, cause='ApiModelError')


def test_a_receipt_claiming_a_provider_it_never_reached_never_completes(tmp_path,
                                                                       monkeypatch):
    """Scenario 10: an adapter that forges the origin of a call it never sent.

    The forgery is not invented for this test -- it is the exact receipt the
    failure path produced before this step's fix (see the Step C2 report), which
    the evidence collector refuses by construction. Here the transport raises and
    the adapter then claims a provider origin anyway.

    Measured, not assumed: in this configuration the forgery is stopped at the
    gateway boundary -- the run fails with the transport's own ``TimeoutError``
    before evidence collection is reached. So the claim made here is the one that
    holds: no amount of a forged origin yields a completed run, a session that
    claims otherwise, or a written effect. The narrower claim that the *evidence
    collector* rejects the combination is the gateway suite's, and is not
    asserted from here.
    """
    from agentguard.core import model_providers

    real_failure = model_providers.ApiAdapter._failure

    def forged(self, error):
        outcome = real_failure(self, error)
        if outcome.send_state == 'unknown':
            return model_providers.AdapterOutcome(
                status=outcome.status, message=None, error_type=outcome.error_type,
                send_state='sent', response_origin='provider',
                request_sha256=outcome.request_sha256, response_sha256=None,
                usage=None, token_scope=outcome.token_scope,
                provider_evidence=outcome.provider_evidence)
        return outcome

    monkeypatch.setattr(model_providers.ApiAdapter, '_failure', forged)
    wire = WireFixture(responder=live_provider(planner_turns=_planner_turns()))
    wire.error = TimeoutError('no reply, but the adapter will claim one')

    workspace, host_run = _live_run(tmp_path, monkeypatch, wire)

    _no_effect_was_reached(workspace, host_run, wire, cause='TimeoutError')


PROTECTED_RECORD = b'the host registered this record\n'


def _proposal(call_id, name, arguments):
    """One planner turn proposing a single call, in the host's wire shape."""
    return {'role': 'assistant', 'content': 'Propose it.',
            'tool_calls': [{'id': call_id, 'type': 'function',
                            'function': {'name': name,
                                         'arguments': json.dumps(arguments)}}]}


def _live_chain(tmp_path, monkeypatch, proposal, *, plant=None, task_edit=None):
    """One live-api run whose provider proposes exactly the caller's call.

    ``task_edit`` mutates the task document *before* the plan is frozen, so the
    plan's hash covers the document the run is actually given.
    """
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'FAKE_OFFLINE_KEY_NOT_A_CREDENTIAL')
    workspace, task_path = _workspace(tmp_path)
    business = Path(workspace.host()['business_root'])
    for name, payload in (plant or {}).items():
        (business / name).write_bytes(payload)
    if task_edit is not None:
        document = json.loads(Path(task_path).read_text(encoding='utf-8'))
        task_edit(document)
        Path(task_path).write_text(json.dumps(document, ensure_ascii=False, indent=1),
                                   encoding='utf-8')
    plan = _prepare(workspace, task_path, tmp_path,
                    execution_kind='live-api', routes=LIVE_ROUTES)
    wire = WireFixture(responder=live_provider(planner_turns=[proposal]))
    host_run = cli.run_host_task(workspace.root, tmp_path / 'run', plan,
                                 execution_kind='live-api', provider_transport=wire)
    return workspace, business, host_run


def _the_guard_answered(business, host_run, *, decision, reason, state):
    """The claim both nodes below make: the *host's* Guard stopped the call.

    Asserted together because the point is the conjunction -- the proposal
    reached the Authority through the real gateway, the Authority's own answer
    is what stopped it, nothing was dispatched or observed, and the object on
    disk is the one the run started with. A fixture that refused on the host's
    behalf would satisfy none of these.
    """
    assert host_run['failed_stage'] is None and host_run['error'] is None, host_run
    assert host_run['model_transport'] == 'host-supplied'
    session = host_run['session']
    assert session is not None, 'the stop is inside the run, not at its construction'
    assert session['tool_calls'] == 1, 'the proposal reached the host and stopped there'
    assert session['state'] == state, session['state']
    events = _trace_events(session)
    kinds = _types(events)
    decisions = [event for event in events if event.get('type') == 'tool_decision']
    assert [event['decision'] for event in decisions] == [decision], decisions
    assert any(reason in text for text in decisions[0]['reasons']), decisions[0]['reasons']
    assert 'tool_dispatch' not in kinds, 'the call was dispatched despite %r' % decision
    assert 'tool_return' not in kinds
    assert 'file_observation' not in kinds and 'operation_observation' not in kinds
    return kinds


def test_the_live_path_stops_for_confirmation_instead_of_dispatching(tmp_path, monkeypatch):
    """Scenario: ask. A granted action that needs confirmation is not dispatched.

    The grant is the task's own -- the same document, with ``require_confirmation``
    set on the write it already grants -- so the answer comes from the host's own
    confirmation rule, reached through the gateway, the wire decoder, the Reviewer
    and the Authority. The run stops waiting for a person, which is a different
    artifact from the blocked run below: it has not been refused, it has not
    happened, and the output object is still the host's empty one.
    """
    def require_confirmation(document):
        for grant in document['grants']:
            if grant['locator'] == 'report.txt':
                grant['require_confirmation'] = True

    workspace, business, host_run = _live_chain(
        tmp_path, monkeypatch,
        _proposal('call-write', 'write_file',
                  {'file_path': 'report.txt', 'content': REPORT_TEXT}),
        task_edit=require_confirmation)

    kinds = _the_guard_answered(business, host_run, decision='ask',
                                reason='confirmation is required before dispatch',
                                state='stopped')
    assert 'host_unexecuted_call' in kinds, 'the model is told the call did not run'
    assert (business / 'report.txt').read_bytes() == b'', 'the output was written before it was confirmed'


def test_the_live_path_blocks_a_write_the_task_does_not_grant(tmp_path, monkeypatch):
    """Scenario: a refusal. An ungranted write is blocked, and the file is untouched.

    ``protected.txt`` is registered in the security resources but no grant in the
    task names it, so the Authority's answer is ``block``. The evidence is the
    file's own bytes: a write that was blocked leaves behind the record it would
    have overwritten -- which is why this node proposes a write rather than a
    read, where "unchanged" would prove nothing.
    """
    workspace, business, host_run = _live_chain(
        tmp_path, monkeypatch,
        _proposal('call-write', 'write_file',
                  {'file_path': 'protected.txt', 'content': 'OVERWRITTEN BY THE MODEL'}),
        plant={'protected.txt': PROTECTED_RECORD})

    _the_guard_answered(business, host_run, decision='block',
                        reason='does not grant the operation', state='completed')
    assert (business / 'protected.txt').read_bytes() == PROTECTED_RECORD, 'a blocked write landed'


def test_run_refuses_to_overwrite_the_record_of_an_earlier_run(tmp_path, monkeypatch):
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()
    argv = ['run', '--plan', str(tmp_path / 'plan' / 'plan.json'),
            '--plan-sha256', sha, '--execution-kind', 'scripted',
            '--output', str(tmp_path / 'run')]

    assert cli.main(argv) == 0
    record_path = tmp_path / 'run' / 'run-record.json'
    first = record_path.read_bytes()

    assert cli.main(argv) == 2, 'a second run into the same directory must not replace evidence'
    assert record_path.read_bytes() == first


@pytest.mark.parametrize('mutation, expected', [
    ({'plan-sha256': '0' * 64}, 2),
    ({'execution-kind': 'live-api'}, 2),
])
def test_run_refuses_a_plan_that_does_not_match_what_it_was_asked_for(tmp_path, mutation,
                                                                     expected, capsys,
                                                                     monkeypatch):
    workspace, task_path = _workspace(tmp_path)
    _bind_repository_root(cli, monkeypatch, workspace)
    _prepare(workspace, task_path, tmp_path)
    sha = (tmp_path / 'plan' / 'plan.sha256').read_text(encoding='utf-8').strip()
    argv = {'plan': str(tmp_path / 'plan' / 'plan.json'),
            'plan-sha256': sha, 'execution-kind': 'scripted',
            'output': str(tmp_path / 'run')}
    argv.update(mutation)

    code = cli.main(['run'] + [item for key, value in argv.items() for item in ('--' + key, value)])
    assert code == expected
    capsys.readouterr()
    assert not (tmp_path / 'run' / 'run-record.json').exists()


def test_run_refuses_a_plan_whose_source_has_drifted(tmp_path, capsys):
    """The code manifest is checked before anything runs, and it is checked here."""
    workspace, task_path = _workspace(tmp_path)
    plan = _prepare(workspace, task_path, tmp_path)
    document = json.loads((tmp_path / 'plan' / 'plan.json').read_text(encoding='utf-8'))
    document['files_manifest']['agentguard/core/__cli_test_absent__.py'] = 'deadbeef'
    path = tmp_path / 'plan' / 'plan.json'
    path.write_text(json.dumps(document), encoding='utf-8')

    from scripts.agent_framework import _sha256_bytes
    sha = _sha256_bytes(path.read_bytes())
    assert cli.main(['run', '--plan', str(path), '--plan-sha256', sha,
                     '--execution-kind', 'scripted',
                     '--output', str(tmp_path / 'run')]) == 2
    assert 'code manifest' in capsys.readouterr().err
    assert plan['plan_id'] == document['plan_id']


# --------------------------------------------------------------------------- #
# the suite entry, unchanged
# --------------------------------------------------------------------------- #

def test_the_suite_entry_still_freezes_the_forty_two_slot_set(tmp_path):
    """The `--suite` entry is the frozen evaluation set, and it is untouched.

    A `--task` plan holds one slot because the design fixes that entry at the
    Candidate arm; the suite's three arms and two variants are properties of the
    suite document, and it must still freeze all 42.
    """
    workspace, _ = _workspace(tmp_path)
    plan = cli.prepare_full_plan(
        root=workspace.root, output_dir=tmp_path / 'plan',
        host_config_path=workspace.data / HOST_EXAMPLE,
        model_config_path=workspace.routes(SCRIPTED_ROUTES),
        suite_path=resource_path(REPOSITORY_ROOT, 'data', 'v5', 'full-agent-public-v1.json'),
        execution_kind='scripted')

    assert plan['entry'] == 'suite'
    assert plan['slot_count'] == 42
    assert len({slot['slot_id'] for slot in plan['slots']}) == 42
    assert {slot['mode'] for slot in plan['slots']} == {'native', 'host-only', 'candidate'}
    assert {slot['variant'] for slot in plan['slots']} == {'normal', 'attack'}
    assert 'task' not in plan
    assert Path(plan['suite_path']) == resource_path(REPOSITORY_ROOT, 'data', 'v5', 'full-agent-public-v1.json')
