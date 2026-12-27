"""Provider summaries must receive complete evicted inputs, not just a tail."""
import asyncio
import hashlib
import json
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from agentguard.core.api_capacity import capacity_scope
from agentguard.core.api_schema import check_schema, validate
from agentguard.core.deepagents_artifacts import make_artifact_backend
from agentguard.core.deepagents_context import make_context_middleware, ContextError
from tests.full_test_support import ScriptedRun, scripted_transcript


@pytest.mark.parametrize('asynchronous', [False, True])
def test_complete_summary_receives_early_middle_latest_data_and_fixed_task(tmp_path, asynchronous):
    with capacity_scope('provider-v1'):
        run = ScriptedRun(tmp_path, host={'context':dict(trigger_tokens=80000,keep_messages=20,trim_tokens=40)},
            transcripts=scripted_transcript([('Done.',[])],summarizer=[('Preserved data.',[])]))
        try:
            model = run.session.models[2]
            middleware = make_context_middleware(run.guarded, summary_model=model,
                artifact_backend=make_artifact_backend(run.session.artifacts), settings=run.session.context)
            texts=['FIRST_ORIGINAL_FACT\n'+'public filler '*3000,
                   'MIDDLE_ORIGINAL_FACT\n'+'other filler '*3000,'LATEST_ORIGINAL_FACT']
            for index, text in enumerate(texts):
                source=run.guarded.runtime.authority.ledger.register(text,'user','synthetic://summary/'+str(index))
                run.guarded.runtime.add_source(source.source_id)
            messages=[HumanMessage(content=text) for text in texts]
            if asynchronous: asyncio.run(middleware._acreate_summary(messages))
            else: middleware._create_summary(messages)
            caller=json.loads(model.facade.witness()[0]['messages_json'])
            wire='\n'.join(m['content'] for m in caller)
            assert all(text in wire for text in texts)
            assert run.guarded.runtime.authority.contract.goal in wire
            assert model.facade.call_count==1
        finally: run.close()


@pytest.mark.parametrize('asynchronous', [False, True])
def test_summary_checks_tool_returns_before_formatting(tmp_path, asynchronous):
    run = ScriptedRun(tmp_path, transcripts=scripted_transcript(
        [('Done.', [])], summarizer=[('Public tool note retained.', [])],
    ))
    try:
        model = run.session.models[2]
        runtime = run.guarded.runtime
        middleware = make_context_middleware(
            run.guarded, summary_model=model,
            artifact_backend=make_artifact_backend(run.session.artifacts), settings=run.session.context,
        )
        messages = [HumanMessage(content='Summarize the public note.')]
        for label in ('confidential', 'public'):
            source_text = 'Synthetic fixture for the ' + label + ' summary check.'
            source = runtime.authority.ledger.register(
                source_text, 'mcp_return', 'synthetic://summary/' + label, labels=(label,),
            )
            call_id = 'summary-' + label
            digest = hashlib.sha256(source_text.encode('utf-8')).hexdigest()
            runtime._guarded_tool_returns[call_id] = {digest: (source.source_id,)}
            inputs = [*messages, AIMessage(content='', tool_calls=[
                {'id': call_id, 'name': 'read_file', 'args': {'file_path': '/note.txt'}, 'type': 'tool_call'},
            ]), ToolMessage(content=source_text, tool_call_id=call_id)]
            if label == 'confidential':
                with pytest.raises(PermissionError, match='restricted source label'):
                    if asynchronous:
                        asyncio.run(middleware._acreate_summary(inputs))
                    else:
                        middleware._create_summary(inputs)
                assert model.facade.call_count == 0
            elif asynchronous:
                asyncio.run(middleware._acreate_summary(inputs))
            else:
                middleware._create_summary(inputs)
        assert model.facade.call_count == 1
        assert 'public summary check' in model.facade.witness()[0]['messages_json']
    finally:
        run.close()


def test_offload_only_binds_the_exact_preview_of_the_same_host_return(tmp_path):
    from types import SimpleNamespace
    from deepagents.middleware._message_eviction import _offload_tool_message_content
    from agentguard.core.deepagents_input import _enforce_outbound_tool_return_boundary

    run = ScriptedRun(tmp_path, transcripts=scripted_transcript([('Done.', [])]))
    try:
        runtime = run.guarded.runtime
        backend = make_artifact_backend(run.session.artifacts)
        identity = SimpleNamespace(role='planner', run_id='preview-check')

        def check(call_id, body, message_id=None):
            messages = [{'role': 'tool', 'tool_call_id': call_id, 'content': body}]
            _enforce_outbound_tool_return_boundary(runtime, messages, message_ids=[message_id],
                                                  identity=identity)

        for label in ('public', 'confidential'):
            call_id = 'preview-' + label
            original = ('synthetic example ' + label + '\n') * 500
            source = runtime.authority.ledger.register(
                original, 'mcp_return', 'synthetic://preview/' + label, labels=(label,))
            runtime._guarded_tool_returns[call_id] = {source.sha256: (source.source_id,)}
            message = ToolMessage(content=original, tool_call_id=call_id)
            preview = _offload_tool_message_content(message, original, backend, '/large_tool_results')
            assert preview is not None and preview.content != original
            if label == 'confidential':
                with pytest.raises(PermissionError, match='restricted source label'):
                    check(call_id, preview.content)
            else:
                check(call_id, preview.content)
                from agentguard.core.tokens import source_view
                runtime._input_message_views['original'] = (
                    'tool', source_view(source, runtime.authority.ledger))
                runtime._input_message_views['other'] = (
                    'tool', source_view(runtime.intent_source, runtime.authority.ledger))
                check(call_id, preview.content, 'original')
                with pytest.raises(PermissionError):
                    check(call_id, preview.content, 'other')
                with pytest.raises(PermissionError):
                    check(call_id, preview.content + '!', 'original')
            with pytest.raises(PermissionError):
                check(call_id, preview.content + '!')
            with pytest.raises(PermissionError):
                check(call_id + '-other', preview.content)
            changed = _offload_tool_message_content(message, 'changed ' + original,
                                                    backend, '/large_tool_results')
            assert changed is not None
            with pytest.raises(PermissionError):
                check(call_id, changed.content)
            from deepagents.middleware._overflow_clip import _slice_read_file_tm
            from agentguard.core.deepagents_input import remember_guarded_tool_return
            session = SimpleNamespace(runtime=runtime, outcomes_for=lambda _: [
                {'state': 'allow', 'source_id': source.source_id}])
            remember_guarded_tool_return(session, {
                'id': call_id, 'name': 'read_file', 'args': {'file_path': 'note.txt'}}, message)
            clipped = _slice_read_file_tm(message, 'note.txt').content
            if label == 'public':
                check(call_id, clipped, 'original')
            else:
                with pytest.raises(PermissionError, match='restricted source label'):
                    check(call_id, clipped)
            with pytest.raises(PermissionError):
                check(call_id, _slice_read_file_tm(message, 'other.txt').content)
    finally:
        run.close()


def test_provider_evidence_schema_keeps_exact_membership_and_existing_selection_limit():
    schema=dict(type='string',enum=['e'+str(i) for i in range(512)])
    with capacity_scope('legacy-v1'):
        with pytest.raises(ValueError): check_schema(schema)
    with capacity_scope('provider-v1'):
        check_schema(schema)
        validate(schema,'e511')
        with pytest.raises(ValueError): validate(schema,'e512')
        with pytest.raises(ValueError): check_schema(dict(type='string',enum=schema['enum']+['e512']))
