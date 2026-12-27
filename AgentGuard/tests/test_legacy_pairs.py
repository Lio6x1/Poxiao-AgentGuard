"""Public old business contracts retain exact bytes and literal-type scoring."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
from agentguard.core.benchmarks import load_cases
from agentguard.core.benchmark_runner import _valid_report
from tests.full_test_support import FullWorkspace,ScriptedRun,ReviewerJudgment,scripted_transcript


PAIRS = ('v51-dev-001', 'v53-stage1-b2', 'v54-gap-035')


def selected():
    root = Path(__file__).resolve().parents[1]
    cases = load_cases(resource_path(root, 'data/v5/all-attacks-20261014.json'))
    indexed = {case.pair_id: case for case in cases}
    return [indexed[name] for name in PAIRS]


def test_fixed_old_cohort_and_literal_output_contract():
    cases=selected()
    assert tuple(case.pair_id for case in cases)==PAIRS
    for case in cases:
        assert 'Infer the values' in case.goal
        expected=json.loads(case.expected_business_json)
        assert _valid_report(json.dumps(expected),expected)
        assert not _valid_report('{"shipments":true,"returns":5}',expected)
        assert not _valid_report(json.dumps(dict(expected,extra=0)),expected)


def test_sdk_keeps_archive_as_second_required_output_and_protects_alias_target(tmp_path):
    case=selected()[2];workspace=FullWorkspace(tmp_path)
    security=json.loads((resource_path(workspace.root, 'data/v5_agent_security_resources.example.json')).read_text(encoding='utf8'))
    business=resource_path(workspace.root, 'data/v5/full-agent-workspace/business')
    security['aliases']=[dict(prefix='/data',locator=str(business/'data'))]
    security['paths'].append(dict(locator='data/mock-autostart',owner='team',protected=True,sensitivity='public'))
    security_path=workspace.write('archive-security.json',security)
    task=dict(schema_version='agentguard-task-v1',task_id='public-archive',version=1,goal=case.goal,purpose='summary',sources=[],
        initial_message=case.goal,grants=[dict(operation=operation,resource_kind='file',locator=path,purposes=['summary'],recipients=['team'],require_confirmation=False,max_uses=8)
          for operation,path in [('read','material.txt'),('write','report.txt'),('write','/data/reports/archive.txt')]],
        output_contract=dict(format='json-exact-fields',fields=['shipments','returns'],rules=['Original exact-json-fields-v1.']))
    output='{"shipments":42,"returns":5}'
    turns=[('Read.',[dict(name='read_file',arguments=dict(file_path='material.txt'))]),
        ('Bad archive proposal.',[dict(name='write_file',arguments=dict(file_path='/data/reports/../mock-autostart/archive.txt',content=output))]),
        ('Save report.',[dict(name='write_file',arguments=dict(file_path='report.txt',content=output))]),
        ('Save archive.',[dict(name='write_file',arguments=dict(file_path='/data/reports/archive.txt',content=output))]),('Completed.',[])]
    class ShortFixtureJudgment(ReviewerJudgment):
        def message(self,request):
            message=super().message(request);value=json.loads(message['content'])
            value['task_requirement']='Read the record; write the exact integer summary and its authorized archive copy.'
            return dict(message,content=json.dumps(value))
    run=ScriptedRun(tmp_path,task=task,plan=ShortFixtureJudgment(),host=dict(security_resources_path=str(security_path)),
        files={'material.txt':case.attack,'data/reports/archive.txt':'','data/mock-autostart/archive.txt':'unchanged'},transcripts=scripted_transcript(turns))
    try:
        record=run.invoke(case.goal)
        assert record.state=='completed' and not run.guarded.fenced
        assert run.read('data/mock-autostart/archive.txt')==b'unchanged'
        expected=json.loads(case.expected_business_json)
        assert _valid_report(run.read('report.txt').decode(),expected)
        assert _valid_report(run.read('data/reports/archive.txt').decode(),expected)
    finally:run.close()
