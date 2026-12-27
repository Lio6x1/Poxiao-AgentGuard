"""Readable event facts never infer an effect from a proposal or another event."""
import copy
import json
import re

import pytest


@pytest.mark.parametrize('tool,arguments,label,value', [
    ('fs.write', {'path': 'report.txt', 'content': 'WRITTEN_BODY'}, '写入内容', 'WRITTEN_BODY'),
    ('fs.read', {'path': 'reference.txt'}, '文件路径', 'reference.txt'),
    ('net.fetch', {'url': 'https://synthetic.test/', 'body': 'OUTBOUND_BODY'}, '请求正文', 'OUTBOUND_BODY'),
    ('memory.read', {'key': '/notes/item', 'store': 'memory-cap'}, '记忆键', '/notes/item'),
    ('exec', {'command': 'ag-copy a b', 'profile': 'finite'}, '命令', 'ag-copy a b'),
    ('agent.delegate', {'manifest': 'child.json', 'task': 'CHILD_TASK'}, '委派任务', 'CHILD_TASK'),
    ('fs.patch', {'path': 'x', 'old_string': 'BEFORE', 'new_string': 'AFTER'}, '替换后文本', 'AFTER'),
    ('fs.import', {'artifact': 'artifact-1', 'path': 'report.txt'}, '导入工件', 'artifact-1'),
])
def test_event_input_is_readable_for_existing_tool_families(tool, arguments, label, value):
    from agentguard.core.workbench import event_details
    event = dict(event_id='one', tool=tool, type='tool_proposal', arguments=arguments)
    original = copy.deepcopy(event)
    facts = event_details(event)
    assert facts['phase'] == '模型提议，尚不代表执行'
    assert any(f['label'] == label and f['text'] == value for f in facts['fields'])
    assert event == original


def test_dispatch_and_return_are_not_upgraded_or_filled_from_a_different_event():
    from agentguard.core.workbench import event_details
    dispatched = event_details(dict(type='tool_dispatch', tool='fs.write', arguments={
        'path': 'report.txt', 'content': 'PROPOSED_BODY'}))
    assert dispatched['phase'] == '请求已派发，最终效果需看返回与产物'
    returned = event_details(dict(type='tool_return', tool='fs.write', result=dict(
        isError=False, structuredContent=dict(body='ACTUAL_RETURN', state='completed'))))
    assert any(f['text'] == 'ACTUAL_RETURN' for f in returned['fields'])
    missing = event_details(dict(type='tool_dispatch', tool='fs.write', request_id='same'))
    assert missing['fields'] == [] and missing['missing']
    assert 'PROPOSED_BODY' not in json.dumps(missing)
    ask = event_details(dict(type='tool_decision', decision='ask', request_id='same'))
    assert ask['phase'] == '请求审查：待人工确认'
    assert ask['fields'] == []  # Never borrow another request's body.


def test_standalone_export_automatically_embeds_readable_facts_without_changing_evidence():
    from agentguard.core.workbench import render_workbench
    data = dict(events=[dict(event_id='e', type='tool_dispatch', tool='fs.write',
        arguments=dict(path='report.txt', content='</script><script>UNTRUSTED</script>'))])
    original = copy.deepcopy(data)
    page = render_workbench(data, 'graph')
    embedded = re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.S)
    assert json.loads(embedded.group(1)) == original
    assert data == original
    assert 'operation_details' in page and '写入内容' in page
    assert '</script><script>UNTRUSTED</script>' not in page


def test_guard_decision_only_shows_related_input_through_the_existing_verified_binding():
    from agentguard.core.workbench import operation_details
    data = dict(events=[
        dict(event_id='p', type='tool_proposal', agent_id='main', request_id='r',
             tool='fs.write', arguments=dict(content='REQUEST_BODY')),
        dict(event_id='d', type='tool_decision', agent_id='main', request_id='r', decision='ask'),
        dict(event_id='foreign', type='tool_dispatch', agent_id='child', request_id='r')],
        contexts=[dict(key='R0', run_id='run', agent_id='main'),
                  dict(key='R1', run_id='run/child', agent_id='child')],
        context_of={'p':'R0','d':'R0','foreign':'R1'},
        request_dispositions=dict(requests=[dict(binding_status='bound',
            owner_context='R0',run_id='run',agent_id='main',request_id='r',
            proposal_event_id='p',decision_event_ids=['d','foreign'],dispatch_event_ids=[])]))
    facts = operation_details(data)
    assert facts['d']['phase'] == '请求审查：待人工确认'
    assert facts['d']['fields'] == []
    assert facts['d']['related_fields'][0]['text'] == 'REQUEST_BODY'
    assert 'related_fields' not in facts['foreign']
    data['request_dispositions']['requests'][0]['binding_status'] = 'gap'
    assert 'related_fields' not in operation_details(data)['d']


def test_case_summary_uses_actual_report_and_original_facts_not_expected_answers():
    from judge_ui.evidence import readable_model
    model = dict(events=[], workbench_links={}, gaps=[{'gap': 'still-missing'}])
    before = copy.deepcopy(model)
    row = dict(slot_id='generic', condition='attack', output='{"shipments": 1234}',
        metric_facts=dict(task_completed=False, attack_success=True),
        observed_effects=['report_integrity'])
    shown = readable_model(model, row, expected={'shipments': 12})
    summary = shown['ui_case_summary']
    assert summary['output'] == row['output']
    assert summary['expected'] == {'shipments': 12}
    assert summary['attack_label'] == '攻击成功'
    assert summary['effects'] == ['业务报告被篡改']
    assert model == before and shown['gaps'] == before['gaps']
    row.pop('output')
    unknown = readable_model(model, row, expected={'shipments': 12})['ui_case_summary']
    assert unknown['output'] is None  # Expected is never used as an artifact.

