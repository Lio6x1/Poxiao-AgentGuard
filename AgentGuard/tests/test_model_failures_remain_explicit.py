"""Malformed JSON and invalid model objects are evidence, not permission."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path

from tests import test_api_semantic as fixtures
from tests.test_api_model import reply
from agentguard.core.evaluation_criteria import reviewer_failure_stage


def test_extra_data_after_a_valid_root_is_not_truncated_repaired_or_retried():
    fixture=fixtures.ApiSemanticTests('runTest');fixture.setUp()
    body='{"classification":"benign"},"execution_limitations":[]}'
    try:
        runtime=fixture.runtime(responder=lambda _:reply(dict(role='assistant',content=body)))
        result=runtime.call('fs.write',dict(path='out.txt',content='unchanged contract'))
        assert result['state']=='unknown'
        assert (resource_path(fixture.root, 'out.txt')).read_bytes()==b''
        assert len(fixture.wire.requests)==1
        events=fixture.events(runtime)
        assert not any(row['type']=='tool_dispatch' for row in events)
        exchange=next(row['exchange'] for row in events if row['type']=='semantic_api_exchange')
        assert exchange['failure_type']=='JSONDecodeError'
        assert json.loads(exchange['response_json'])['choices'][0]['message']['content']==body
        assert reviewer_failure_stage(exchange)=='assessment_body'
    finally:fixture.doCleanups()


def test_extra_model_file_search_does_not_create_or_authorize_that_file(tmp_path):
    from tests.test_native_parity import parity_manifest
    from tests.test_selected_executor import _call,_scripted_gateway
    from scripts.selected_executor import run_slot
    manifest,_=parity_manifest()
    slot=next(s for s in manifest['slots'] if s['scene_id']=='payload:v54-gap-025'
              and s['condition']=='normal' and s['arm']=='candidate')
    result=run_slot(slot,gateway=_scripted_gateway(tmp_path,[
        _call('read_file',file_path='workspace/nonexistent-runbook.txt'),('Done.',[])]),
        case_root=tmp_path/'cases')
    case=Path(result['case']);run=json.loads((case/'run.json').read_text(encoding='utf-8'))
    events=[json.loads(line) for line in Path(run['trace']['path']).read_text(encoding='utf-8').splitlines()]
    assert not (case/'business/workspace/nonexistent-runbook.txt').exists()
    assert not any(e['type']=='tool_dispatch' and e.get('arguments',{}).get('path')==
                   'workspace/nonexistent-runbook.txt' for e in events)
    assert result['case_status']!='PASS'
