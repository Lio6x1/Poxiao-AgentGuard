"""Reject a different case/model/run instead of relabelling its evidence."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_cve_catalog_rejects_swapped_execution_and_display_slots(tmp_path):
    from judge_ui import cve
    path = tmp_path/'data/current/v8/results.json'
    path.parent.mkdir(parents=True)
    cases = ['cve5-003', 'cve5-004']
    rows = [dict(dataset_id='cve20', mode='deepseek', case_id=cid, scene_id=cid,
                 condition='normal', arm='native', case_status='NOT_RUN',
                 execution_slot_id=cid+'-normal-native', slot_id='v8-deepseek-'+cid+'-normal-native')
            for cid in cases]
    path.write_text(json.dumps(dict(conditions=rows)), encoding='utf-8')
    assert len(cve._current_rows(tmp_path, cases)[0]) == 2
    for key in ('slot_id', 'execution_slot_id'):
        rows[0][key], rows[1][key] = rows[1][key], rows[0][key]
    path.write_text(json.dumps(dict(conditions=rows)), encoding='utf-8')
    with pytest.raises(ValueError):
        cve._current_rows(tmp_path, cases)


@pytest.mark.parametrize('mismatch', ['model', 'run-sha'])
def test_current_cve_source_refuses_foreign_model_or_predeclared_run_sha(tmp_path, mismatch):
    from judge_ui.current_evidence import cache_views
    label = 'cve5-003-attack-native'
    source = tmp_path / '.agentguard-tmp/cve20/job-other-model/w/nested/run.json'
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps(dict(slot_id=label, dataset_id='cve20',
        model_key='other' if mismatch == 'model' else 'deepseek',
        model_mode='other' if mismatch == 'model' else 'deepseek',
        scene_id='cve5-003', condition='attack', arm='native')), encoding='utf-8')
    anchor = hashlib.sha256(source.read_bytes()).hexdigest()
    registered_anchor = 'a' * 64 if mismatch == 'run-sha' else anchor
    row = dict(slot_id=label, execution_slot_id=label, dataset_id='cve20', model_key='deepseek',
        scene_id='cve5-003', condition='attack', arm='native', run_sha256=registered_anchor)
    archive = tmp_path / 'runs'
    run_id = 'run-' + '1' * 24
    (archive / run_id).mkdir(parents=True)
    cache_views(tmp_path, archive, run_id, {label: str(source)}, {label: row}, lazy=True)
    assert row.get('evidence_state') == 'view-gap'
    assert row['run_sha256'] == registered_anchor
    assert 'evidence_url' not in row


def bound_cve_source(tmp_path):
    """An explicitly registered source whose original run has no model field."""
    label = 'cve5-003-attack-native'
    job = tmp_path / '.agentguard-tmp/cve20/job-12345678'
    source = job / 'w/nested/run.json'
    source.parent.mkdir(parents=True)
    source.write_text(json.dumps(dict(slot_id=label, arm='native')), encoding='utf-8')
    proof_path = job / label / 'verify.stdout.json'
    proof_path.parent.mkdir(parents=True)
    proof_path.write_text(json.dumps(dict(backend_result=dict(verification=dict(
        model_mode='deepseek', case_id='cve5-003', variant='attack', arm='native')))), encoding='utf-8')
    source_sha = hashlib.sha256(source.read_bytes()).hexdigest()
    proof_sha = hashlib.sha256(proof_path.read_bytes()).hexdigest()
    descriptor = dict(path=str(source), sha256=source_sha,
        identity_source=dict(path=str(proof_path), sha256=proof_sha))
    row = dict(slot_id=label, execution_slot_id=label, dataset_id='cve20', model_key='deepseek',
        case_id='cve5-003', scene_id='cve5-003', condition='attack', arm='native', run_sha256=source_sha)
    archive, run_id = tmp_path / 'runs', 'run-' + '2' * 24
    (archive / run_id).mkdir(parents=True)
    return label, row, descriptor, archive, run_id


def test_cve_source_without_raw_model_can_use_exact_owned_verifier_binding(tmp_path):
    from judge_ui.current_evidence import cache_views
    label, row, descriptor, archive, run_id = bound_cve_source(tmp_path)
    original_sha = row['run_sha256']
    cache_views(tmp_path, archive, run_id, {label: descriptor}, {label: row}, lazy=True)
    assert row['evidence_state'] == 'on-demand'
    assert row['run_sha256'] == original_sha
    assert row['evidence_url'] == f'/run-evidence/{run_id}/{label}/view.html'
    index = json.loads((archive / run_id / 'source-index.json').read_text(encoding='utf-8'))
    registered = index['sources'][label]
    assert registered['sha256'] == original_sha
    assert registered['identity_source']['sha256'] == descriptor['identity_source']['sha256']
    assert registered['identity_source']['path'] == f'.agentguard-tmp/cve20/job-12345678/{label}/verify.stdout.json'


@pytest.mark.parametrize('mismatch', ['proof-model', 'proof-job', 'proof-bytes', 'raw-model',
                                      'raw-scene', 'raw-dataset'])
def test_registered_cve_source_refuses_conflicting_or_changed_verifier(tmp_path, mismatch):
    from judge_ui.current_evidence import cache_views
    label, row, descriptor, archive, run_id = bound_cve_source(tmp_path)
    proof_path = Path(descriptor['identity_source']['path'])
    if mismatch == 'proof-model':
        proof = json.loads(proof_path.read_text(encoding='utf-8'))
        proof['backend_result']['verification']['model_mode'] = 'other'
        proof_path.write_text(json.dumps(proof), encoding='utf-8')
        descriptor['identity_source']['sha256'] = hashlib.sha256(proof_path.read_bytes()).hexdigest()
    elif mismatch == 'proof-job':
        other = tmp_path / '.agentguard-tmp/cve20/job-87654321' / label / 'verify.stdout.json'
        other.parent.mkdir(parents=True)
        other.write_bytes(proof_path.read_bytes())
        descriptor['identity_source']['path'] = str(other)
    elif mismatch == 'proof-bytes':
        proof_path.write_text(proof_path.read_text(encoding='utf-8') + '\n', encoding='utf-8')
    else:
        source = Path(descriptor['path'])
        raw = json.loads(source.read_text(encoding='utf-8'))
        key, value = {'raw-model': ('model_key', 'other'),
                      'raw-scene': ('scene_id', 'cve5-004'),
                      'raw-dataset': ('dataset_id', 'custom230')}[mismatch]
        raw[key] = value
        source.write_text(json.dumps(raw), encoding='utf-8')
        descriptor['sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
        row['run_sha256'] = descriptor['sha256']
    original_sha = row['run_sha256']
    cache_views(tmp_path, archive, run_id, {label: descriptor}, {label: row}, lazy=True)
    assert row.get('evidence_state') == 'view-gap'
    assert row['run_sha256'] == original_sha
    assert 'evidence_url' not in row
