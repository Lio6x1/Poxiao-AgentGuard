from agentguard.infrastructure.resources import resource_path
from pathlib import Path
import pytest
from scripts.delivery import permitted, export_tree


@pytest.mark.parametrize('name', ['.env.local','.git/config','.worktrees/old/a.py',
    'data/v5/reviewer-holdout-20261012.json','.agentguard-models/weights.bin',
    '.agentguard-tmp/run/record.json','docs/current/AUTHORIZATION.json','research/v3_holdout.json',
    'docs/history/validation-archives/original-local-runs.zip'])
def test_private_or_live_state_is_rejected_before_copy(name):
    assert not permitted(name)


@pytest.mark.parametrize('name', [
    'docs/archive/validation-archives/original-local-runs.zip',
    'data/fixtures/framework/full-agent-workspace/control/state.json'])
def test_relocated_runtime_and_raw_archives_remain_excluded(name):
    assert not permitted(name)


def test_export_preserves_source_and_never_uses_an_existing_destination(tmp_path):
    root=tmp_path/'source';root.mkdir()
    (resource_path(root, 'judge_ui')).mkdir();(resource_path(root, 'judge_ui/main.py')).write_text('print("fixture")')
    (resource_path(root, '.env.local')).write_text('MUST_NOT_COPY')
    target=tmp_path/'clean'
    facts=export_tree(root,target,candidates=['judge_ui/main.py','.env.local'])
    assert len(facts['files'])==1
    assert (target/'judge_ui/main.py').read_text()=='print("fixture")'
    assert not (target/'.env.local').exists()
    with pytest.raises(FileExistsError): export_tree(root,target,candidates=[])


def test_independent_copy_can_reexport_without_a_git_checkout(tmp_path, monkeypatch):
    import json
    from scripts import delivery as module
    (tmp_path/'README.md').write_text('public')
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files':{'README.md':'old-hash'}}))
    monkeypatch.setattr(module.subprocess,'check_output',lambda *a,**k:pytest.fail('Git is not a runtime prerequisite'))
    assert 'README.md' in module.candidates_for(tmp_path)


def test_public_source_dataset_is_exported_after_relocation_without_git(tmp_path):
    import json
    from scripts.delivery import candidates_for
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files': {}}))
    public = ('data/README.md', 'data/upstream/aig-attack-v1-original.zip',
              'data/upstream/aig-attack-v1/tools/validate.mjs',
              'data/upstream/aig-attack-v1/data/openai/aig-attack-v1.jsonl')
    for name in (*public, 'data/upstream/.env.local'):
        path = tmp_path/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'fixture')
    selected = candidates_for(tmp_path)
    assert set(public) <= selected
    assert 'data/upstream/.env.local' not in selected
    result = export_tree(tmp_path, tmp_path/'export')
    assert set(result['files']) == set(public)


def test_export_uses_physical_names_once_instead_of_recreating_version_directories(tmp_path):
    import json
    from scripts.delivery import candidates_for
    index = tmp_path/'data/current/resource-layout.json'
    index.parent.mkdir(parents=True)
    index.write_text(json.dumps({'schema': 'agentguard-resource-layout-v1',
        'aliases': {'data/v5': 'data/fixtures/framework'}}))
    source = tmp_path/'data/fixtures/framework/material.json'
    source.parent.mkdir(parents=True)
    source.write_bytes(b'original')
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files': {'data/v5/material.json': 'old'}}))
    selected = candidates_for(tmp_path)
    assert 'data/fixtures/framework/material.json' in selected
    assert 'data/v5/material.json' not in selected
    result = export_tree(tmp_path, tmp_path/'copy', candidates=[
        'data/v5/material.json', 'data/fixtures/framework/material.json',
        'data/current/resource-layout.json'])
    assert len(result['files']) == 2
    assert not (tmp_path/'copy/data/v5').exists()


def test_deployment_exec_archives_are_included_without_git(tmp_path):
    import json
    from scripts.delivery import candidates_for
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files':{}}))
    names=('exec.tar','helper.tar','IMAGES.json','SHA256SUMS.txt')
    directory=tmp_path/'deploy-images';directory.mkdir()
    for name in names:
        (directory/name).write_bytes(b'public-fixture')
    selected=candidates_for(tmp_path)
    assert {f'deploy-images/{name}' for name in names} <= selected


def test_export_inventory_does_not_hash_its_own_previous_version(tmp_path):
    import json
    (tmp_path/'README.md').write_text('public')
    (tmp_path/'DELIVERY_MANIFEST.json').write_text(json.dumps({'files':{}}))
    result=export_tree(tmp_path,tmp_path/'copy',candidates=['README.md','DELIVERY_MANIFEST.json'])
    assert set(result['files'])=={'README.md'}


def test_pi_runtime_excluded_before_read():
    for name in ('audit/session.jsonl', 'audit-heads/session.json', '.test-runs/trace.html',
                 'trace/graph.html', '.pi-isolated/config.json', 'unlisted.py'):
        assert not permitted('AgentGuard-Pi/' + name)
    assert permitted('AgentGuard-Pi/agentguard.ts')


def test_v15_source_zip_reexports_linked_guides_and_screenshots(tmp_path):
    import json
    from scripts.delivery import candidates_for

    root = Path(__file__).resolve().parents[1]
    manifest = 'DELIVERY_MANIFEST.json'
    inventory = (root / manifest).read_bytes()
    assert json.loads(inventory)['version'] == 'v15'
    (tmp_path / manifest).write_bytes(inventory)
    index = Path('data/current/resource-layout.json')
    (tmp_path / index).parent.mkdir(parents=True)
    (tmp_path / index).write_bytes((root / index).read_bytes())
    expected = {
        'AgentGuard-Pi/README.md', 'AgentGuard-Pi/VERIFICATION.md', 'AgentGuard-Pi/agentguard.ts',
        'docs/README.md', 'docs/current/RELEASE_CHECKLIST.md',
        'docs/current/CVE50_SOURCES.md', 'docs/current/V12_CVE50_BENCHMARK_REPORT.md',
        'docs/current/TEST_AND_UI_GUIDE.html', 'docs/current/CVE80_SOURCES.md',
        'docs/current/V13_CVE80_BENCHMARK_REPORT.md', 'docs/current/V14_EVALUATION.md',
        'docs/current/screenshots/v14_results.png', 'docs/current/screenshots/v14_trace.png',
        'docs/current/DEPLOYMENT_GUIDE.html', 'docs/archive/V9_V4PRO_REFERENCE_RESULTS.md',
    }
    for name in expected:
        assert (root / name).is_file(), name
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    draft = 'docs/current/local-draft.md'
    (tmp_path / draft).touch()
    selected = candidates_for(tmp_path)
    assert expected <= selected
    assert draft not in selected


def test_old_pytest_workspaces_are_not_delivery_material():
    assert not permitted('data/evidence/evaluations/record/pytest-temp/task/config.json')


def test_git_checkout_rules_ship_without_git_metadata():
    assert permitted('.gitattributes')
    assert permitted('.gitignore')
    assert not permitted('.git/config')
    assert permitted('data/evidence/evaluations/v10-timeline/.gitignore')
    assert not permitted('data/evidence/evaluations/another/.gitignore')


def test_release_includes_public_review_pair_and_graph(tmp_path, monkeypatch):
    from scripts.delivery import candidates_for
    (tmp_path/'.git').mkdir()
    monkeypatch.setattr('scripts.delivery.subprocess.check_output', lambda *a, **kw: b'')
    expected = {'tests/records_browser.cjs','tests/test_local_projection_status.py',
                'data/evidence/evaluations/v10-timeline/relations.zip',
                'data/evidence/evaluations/v10-timeline/.gitignore',
                'data/evidence/evaluations/v10-review-d2c1b49/v10_archive_slots_audit.csv',
                'data/evidence/evaluations/v10-review-d2c1b49/v10_archive_slots_audit.json'}
    for name in expected | {'data/evidence/evaluations/v10-timeline/other.zip'}:
        path = tmp_path/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.touch()
    selected = candidates_for(tmp_path)
    assert expected <= selected
    assert 'data/evidence/evaluations/v10-timeline/other.zip' not in selected
