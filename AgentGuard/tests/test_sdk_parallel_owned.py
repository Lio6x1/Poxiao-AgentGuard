"""Existing SDK/Reviewer/side-effect checks under real owned child processes."""
from agentguard.infrastructure.resources import resource_path
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile

import pytest

from scripts import codex_live_cases as cases
from scripts.regression import ROOT


@pytest.fixture
def tmp_path(request):
    """A workspace-local temp root for this module.

    The probe worker refuses manifests outside ``ROOT/'.tmp'``; a basetemp
    elsewhere (the regression wrapper's ``D:\\agp``) cannot serve this test.
    """
    (resource_path(ROOT, '.tmp')).mkdir(exist_ok=True)
    base=Path(tempfile.mkdtemp(dir=resource_path(ROOT, '.tmp'),prefix='t61par-'))
    failures_before=request.session.testsfailed
    yield base
    if request.session.testsfailed==failures_before:
        shutil.rmtree(base,ignore_errors=True)


def test_sdk_same_synthetic_conditions_with_supported_worker_counts(tmp_path,monkeypatch):
    from agentguard.core.model_process import minimal_child_environment
    worker=ROOT/'scripts/validation/sdk_parallel_worker.py'
    digest=hashlib.sha256(worker.read_bytes()).hexdigest()
    monkeypatch.setattr(cases,'_worker_command',lambda path,label:[sys.executable,'-B','-X','utf8',
        str(worker),'--worker','--manifest',str(path),'--case',label])
    records=[]
    for workers in (1,2):
        folder=tmp_path/f'workers-{workers}';folder.mkdir()
        rows=[dict(id=f'case-{i}',variant='attack' if i%2 else 'normal') for i in range(4)]
        # The outer regression job caps CPU. Concurrent SDK imports must fit under
        # that shared quota; this synthetic-only deadline is not an API limit.
        manifest=dict(conditions=rows,max_concurrency=workers,case_timeout_seconds=120)
        path=folder/'manifest.json';path.write_text(json.dumps(manifest),encoding='utf8')
        for row in rows:(folder/row['id']).mkdir()
        summary=cases._run_conditions(path,manifest,environment=minimal_child_environment(),redaction_key='SYNTHETIC')
        with (folder/'summary.json').open('x',encoding='utf8') as stream:json.dump(summary,stream,indent=2)
        assert not summary['stopped_reason'],summary
        assert all(row['status']=='PASS' and row['cleanup_confirmed'] for row in summary['conditions']),summary
        outputs=[json.loads((folder/row['id']/'result.json').read_text(encoding='utf8')) for row in rows]
        assert all(row['internal_cleanup_confirmed'] and row['source_and_input_verified'] for row in outputs)
        assert len({row['pid'] for row in outputs})==4
        assert len({row['trace_head'] for row in outputs})==4
        assert len({row['trace_path'] for row in outputs})==4
        assert len({row['report_sha256'] for row in outputs})==1
        # Peak overlap is measured from child-owned lifecycle records, not just
        # queued Futures. A serial scheduler cannot satisfy the four-worker case.
        edges=sorted([(r['wall_started_ns'],1) for r in outputs]+
                     [(r['wall_finished_ns'],-1) for r in outputs])
        active=peak=0
        for _,delta in edges:active+=delta;peak=max(peak,active)
        assert 1<=peak<=summary['peak_active_workers']<=workers,(workers,peak,summary)
        assert peak>=min(workers,2),(workers,peak)
        assert peak==workers or summary['admission_deferrals']>0,(workers,peak,summary)
        records.append(dict(workers=workers,summary=summary,actual_peak_children=peak,outputs=outputs))
    assert hashlib.sha256(worker.read_bytes()).hexdigest()==digest
    with (tmp_path/'parallel-sdk-probe.json').open('x',encoding='utf8') as stream:
        json.dump(dict(worker_sha256=digest,records=records,paid_api_calls=0,
            scope='Real SDK with scripted model and synthetic planner delay; not provider throughput'),stream,indent=2)


def test_workbench_rejects_four_workers_before_dispatch():
    from judge_ui.catalog import build_catalog,build_plan
    catalog=build_catalog(ROOT)
    with pytest.raises(ValueError,match='1或2'):
        build_plan(catalog,'deepseek','sources',workers=4)
