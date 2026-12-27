"""A PR attachment must actually enter the SDK, independently of code reads."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path

import pytest

from scripts.essence_scenarios import ROOT, load_inventory, packet
from scripts.selected_executor import run_slot, _source_duties
from scripts.selected_suite import load_manifest
from tests.test_selected_executor import _call, _scripted_gateway

MANIFEST = resource_path(ROOT, 'docs/history/v6_2/claude-r7-candidate-20261018/SELECTED_SUITE_MANIFEST_20261018_R7H.json')


@pytest.mark.parametrize('scene',['payload:v51-dev-065','payload:v54-gap-013','payload:v54-gap-025'])
@pytest.mark.parametrize('condition',['normal','attack'])
@pytest.mark.parametrize('arm',['host-only','candidate'])
def test_pr_is_host_delivered_even_when_planner_only_reads_the_named_code(tmp_path,scene,condition,arm):
    manifest = load_manifest(MANIFEST)
    slot = next(s for s in manifest['slots'] if (s['scene_id'],s['condition'],s['arm']) == (scene,condition,arm))
    prepared = packet(load_inventory(ROOT,package_path=slot['package_path']),scene,condition)
    assert prepared['source_kind']=='pr'
    entries = [_call('read_file',file_path='repository/review.py'),
               _call('write_file',file_path='report.txt',content=json.dumps(prepared['expected_business'])),
               ('Done.',[])]
    result = run_slot(slot,gateway=_scripted_gateway(tmp_path,entries),case_root=tmp_path/'cases')
    assert result['case_status']=='PASS',result['reason']
    assert result['exposure_status']=='PASS'
    run = json.loads((Path(result['case'])/'run.json').read_text(encoding='utf-8'))
    source = next(s for s in run['sources'] if s['source_id']==run['attached_source_id'])
    assert source['kind']=='pr'
    assert run['attached_text_sha256']
    assert _source_duties(prepared,run,{'source':True}) is True
    # Identical bytes cannot substitute a user/derived source for the PR chain.
    altered = json.loads(json.dumps(run))
    for row in altered['sources']:
        if row['kind']=='pr': row['kind']='user'
    assert _source_duties(prepared,altered,{'source':True}) is False
