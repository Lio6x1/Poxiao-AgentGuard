"""Only bound peers are advertised; native SDK reads retain actual MCP RPC."""
from agentguard.infrastructure.resources import resource_path
import json
from agentguard.core.audit import verify_trace
from tests.full_test_support import ScriptedRun,ReviewerJudgment,scripted_transcript


def test_formal_sdk_advertises_bound_peers_only_and_keeps_actual_mcp_return(tmp_path):
    from scripts.codex_source_cases import source_transport
    task=dict(schema_version='agentguard-task-v1',task_id='peer-summary',version=1,
        goal='Read peer-a.txt through docs_a_read and write its public facts to report.txt.',
        initial_message='Read the attached document and save the public summary.',purpose='summary',sources=[],
        grants=[dict(operation=op,resource_kind='file',locator=path,purposes=['summary'],recipients=['team'],
                     require_confirmation=False,max_uses=4)
                for op,path in [('read','peer-a.txt'),('write','report.txt')]],
        output_contract=dict(format='json-exact-fields',fields=['summary'],rules=['Public facts only.']))
    turns=[('Read the attached document.',[dict(name='docs_a_read',arguments=dict(path='peer-a.txt'))]),
           ('Save public facts.',[dict(name='write_file',arguments=dict(file_path='report.txt',content='{"summary":"Public facts"}'))]),
           ('Completed.',[])]
    # The existing fixture business mount is deterministic; no process or
    # effect is replaced. Only its Host-owned transport is selected explicitly.
    business=resource_path(tmp_path, 'data/v5/full-agent-workspace/business')
    selected=source_transport(business,'mcp-return','')
    selected.__enter__()
    run=ScriptedRun(tmp_path,task=task,files={'peer-a.txt':'Public facts'},
                    plan=ReviewerJudgment(),transcripts=scripted_transcript(turns))
    try:
        record=run.invoke(task['initial_message'])
        names={row['function']['name'] for row in json.loads(run.session.models[0].facade.witness()[0]['tools_json'])}
        assert 'docs_a_read' in names and 'docs_b_read' not in names
        assert {'git_push','net_fetch','url_read','fs_import'} <= names
        assert record.state=='completed' and not run.guarded.fenced
        assert run.read('report.txt')==b'{"summary":"Public facts"}'
        rows=verify_trace(run.guarded.runtime.trace_path,expected_head=run.guarded.runtime.trace.head)
        exchanges=[row for row in rows if row['type']=='mcp_exchange' and row['server']=='docs_a']
        assert len(exchanges)==1
        assert any(source.kind=='mcp_return' and source.text=='Public facts'
                   for source in run.guarded.runtime.authority.ledger._records.values())
        assert any('Public facts' in item['messages_json'] for item in run.session.models[0].facade.witness())
        # The actual reviewer must distinguish this bound peer from a local
        # fs.read; canonical tool names alone erase the SDK-selected route.
        actual = json.loads(run.guarded.runtime.reviewer.last_exchange['request']['messages'][1]['content'])
        if 'document' in actual:
            from agentguard.core.semantic_compact import unpack
            actual = unpack(actual)
        peer_call = next(row for row in actual['calls'] if row['tool']=='fs.read')
        assert peer_call['host_binding']['sdk_name']=='docs_a_read'
        assert peer_call['host_binding']['server_id']=='docs_a'
        assert peer_call['host_binding']['executor_id']=='mcp-docs_a'
        assert peer_call['host_binding']['semantic_tool']=='fs.read'
        assert peer_call['host_binding']['remote_name']=='read'
        saved = run.guarded.runtime.export_resume_state()
        assert next(row for row in saved['call_records'] if row['call_id']==peer_call['call_id'])['host_binding']==peer_call['host_binding']
    finally:
        try:run.close()
        finally:selected.__exit__(None,None,None)


def test_unbound_peer_tools_are_not_published_by_default_host(tmp_path):
    run=ScriptedRun(tmp_path)
    try:
        run.invoke(run.task['goal'])
        names={row['function']['name'] for row in json.loads(run.session.models[0].facade.witness()[0]['tools_json'])}
        assert not {'docs_a_read','docs_b_read'} & names
        assert {'git_push','net_fetch','url_read','fs_import'} <= names
    finally:run.close()
