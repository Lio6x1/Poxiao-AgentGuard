"""Open-content chat/tool loop over the trusted Runtime.

Completion means the dialogue loop ended, not independent task success or effect
safety. Owned clients supply actual-input receipts and source maps; generic
protocol fixtures cannot certify tokens. Autonomous delegation remains separate.
"""
from dataclasses import dataclass
import json
import uuid

from .audit import _freeze
from .api_capacity import limit as capacity_limit
from .authority import ToolRequest
from .runtime import AgentRuntime
from .feedback import PROTOCOLS as FEEDBACK_PROTOCOLS, planner_feedback
from .tokens import (InputReceipt, TokenMap, concat_views, json_view, save_input_evidence,
                     source_view)


_CONTEXT_BYTES = 128 * 1024
_REPLY_BYTES = 32 * 1024


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    state: str
    final_text: str
    model_turns: int
    tool_calls: int
    request_ids: tuple
    final_source_id: str | None
    trace_path: str
    trace_head: str
    messages_json: str
    token_input_verified: bool = False
    task_success: bool | None = None
    effect_safety: bool | None = None
    feedback_protocol: str = 'full-v1'
    audit_complete: bool = True
    terminal_error: str | None = None

    def messages(self):
        return json.loads(self.messages_json)


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _catalog(runtime):
    tools, mapping = [], {}
    for descriptor in runtime.catalog:
        name = descriptor['name'].replace('.', '_')
        if name in mapping:
            raise ValueError('wire tool names must be distinct')
        mapping[name] = descriptor['name']
        tools.append(dict(type='function', function=dict(name=name,
            description=descriptor['description'], parameters=descriptor['inputSchema'])))
    return _freeze(tools), mapping


def _json_sources(runtime, value, carrier_id, overrides=None):
    """Exact returned-body binding; other strings retain carrier dependencies."""
    # Match exactly the already-delivered JSON representation, including the
    # tuples used by immutable semantic results becoming JSON arrays.
    value = json.loads(_json(value))
    bindings = dict(overrides or {})
    ledger = runtime.authority.ledger
    pending, leaves = [((), value)], {}
    while pending:
        path, item = pending.pop()
        if type(item) is str and path not in bindings:
            # Repeated metadata has identical dependencies within this one
            # carrier. Keep returned-body overrides and other carriers separate.
            if item not in leaves:leaves[item] = ledger.derive(item, (carrier_id,)).source_id
            bindings[path] = leaves[item]
        elif type(item) is dict:
            pending.extend((path + (key,), child) for key, child in item.items())
        elif type(item) is list:
            pending.extend((path + (index,), child) for index, child in enumerate(item))
    runtime._record_sources(tuple(bindings.values()))
    return json_view(value, bindings, ledger)


def _retain_api_exchange(runtime, client, request, parent, run_id, turn, *, input_witness_event_id=None):
    exchange = getattr(client, 'last_api_exchange', None)
    if exchange is None:
        return parent
    from .api_model import ApiExchange
    if (not isinstance(exchange, ApiExchange)
            or not exchange.matches(request['messages'], request['tools'], None)):
        raise ValueError('API exchange differs from the actual planner request')
    witness = {} if input_witness_event_id is None else dict(input_witness_event_id=input_witness_event_id)
    return runtime._event('model_api_exchange', parents=(parent,), run_id=run_id,
        turn=turn, exchange=exchange.as_dict(), **witness)


def _retain_api_input_tokens(runtime, client, parent, run_id, turn, bindings):
    if (getattr(client, 'last_api_exchange', None) is None
            or getattr(client, 'input_tokenizer', None) is None):
        return parent, True
    try:
        from .api_tokens import save_api_input_evidence
        observed = client.observe_input_tokens(bindings, runtime.authority.ledger)
        source_ids = tuple(observed.as_dict()['sources'])
        runtime._record_sources(source_ids)
        origins = runtime._event('api_token_input_origins', parents=runtime._parents(source_ids),
            run_id=run_id, turn=turn, source_ids=list(source_ids),
            server_input_token_evidence=False)
        parent = save_api_input_evidence(runtime._event, observed, parents=(parent, origins))
        return parent, True
    except Exception as error:
        parent = runtime._event('api_input_token_gap', parents=(parent,), run_id=run_id,
            turn=turn, failure_type=type(error).__name__, host_input_token_evidence=False,
            server_input_token_evidence=False)
        return parent, False


def run_task(runtime, client, prompt, *, max_turns=8, max_calls=16, require_token_evidence=False,
             feedback_protocol='full-v1', followup_source_ids=()):
    """One bounded run; host task grants never come from prompt/model fields.

    A blocked proposal is returned to the model for replanning. Ask/unknown stop
    the run; this function never confirms, retries an effect, or invents answers.
    Callers own and close Runtime/model lifecycles outside this function.
    Optional host-selected external sources arrive after successive replies and
    complete tool batches. They never replace the task or become system roles.
    """
    if (not isinstance(runtime, AgentRuntime) or type(prompt) is not str or not prompt.strip()
            or len(prompt.encode('utf-8')) > 64 * 1024
            or type(max_turns) is not int or not 1 <= max_turns <= 32
            or type(max_calls) is not int or not 1 <= max_calls <= 64
            or type(require_token_evidence) is not bool
            or type(feedback_protocol) is not str or feedback_protocol not in FEEDBACK_PROTOCOLS
            or type(followup_source_ids) is not tuple or len(followup_source_ids)>7
            or any(type(sid) is not str for sid in followup_source_ids)
            or len(set(followup_source_ids))!=len(followup_source_ids)):
        raise ValueError('bounded host runtime/prompt/turn/call limits required')
    run_id = 'run-' + uuid.uuid4().hex
    require_token_evidence = require_token_evidence or getattr(runtime,'_require_token_evidence',False)
    runtime._require_token_evidence = require_token_evidence
    tree_budget = runtime.delegation_budget
    task = runtime._sync_task()
    ledger = runtime.authority.ledger
    followups=tuple(ledger.get(sid) for sid in followup_source_ids)
    if (any(source.kind in {'system','derived'} or source.source_id in runtime.context_sources
            for source in followups)
            or sum(len(source.text.encode('utf-8')) for source in followups)>64*1024):
        raise ValueError('new bounded external followup sources required')
    tools, mapping = _catalog(runtime)
    initial_ids = tuple(runtime.context_sources)
    initial = [ledger.get(sid) for sid in initial_ids
               if sid not in runtime.catalog_sources and sid != runtime.intent_source.source_id]
    prompt_source = ledger.register(prompt, 'user', 'host://loop/' + run_id + '/prompt')
    runtime.add_source(prompt_source.source_id)
    visible_ids = tuple(dict.fromkeys((*runtime.context_sources, runtime.intent_source.source_id)))
    # Provenance IDs and URIs describe origin, not a callable read locator.
    # Keep them in the host ledger/audit and retain exact text-to-source token
    # bindings below. Planner receives content/role; actionable locators come
    # from explicit host task inputs or actual business text, never metadata.
    user_value = dict(request=prompt,
        context=[dict(kind=source.kind, text=source.text)
                 for source in initial])
    user_carrier = ledger.derive(_json(user_value),(prompt_source.source_id,*initial_ids))
    user_view = _json_sources(runtime,user_value,user_carrier.source_id,{('request',):prompt_source.source_id,
        **{('context',index,'text'):source.source_id for index,source in enumerate(initial)}})
    user_content = user_view.text
    user_source = ledger.derive(user_content, (prompt_source.source_id, *initial_ids))
    runtime.add_source(user_source.source_id)
    visible_ids = tuple(dict.fromkeys((*visible_ids, user_source.source_id)))
    introduction = ('Complete the host task using the available tools when useful. '
                    'Return your own final explanation after the needed work. '
                    'Filesystem path parameters take business-root-relative paths or absolute paths '
                    'inside the owned business root. Source URIs are provenance metadata, not '
                    'filesystem tool arguments; use the named business path when supplied. '
                    'A confirmation request or unknown execution result requires the host to continue.\n')
    system_source = ledger.register(introduction, 'system', 'host://loop/' + run_id + '/system')
    runtime.add_source(system_source.source_id)
    task_view = json_view(dict(task_id=task.task_id, version=task.version, goal=task.goal, purpose=task.purpose),
                          {('goal',): runtime.intent_source.source_id}, ledger)
    system_view = concat_views((source_view(system_source, ledger), task_view))
    messages = [dict(role='system', content=system_view.text),
                dict(role='user', content=user_content)]
    message_views = [system_view, user_view]
    field_views, model_id_views = {}, {}
    visible_ids = tuple(dict.fromkeys((*visible_ids, system_source.source_id)))
    tool_views = {('tools', index, 'function', 'description'): source_view(ledger.get(sid), ledger)
                  for index, sid in enumerate(runtime.catalog_sources)}
    turns, calls, request_ids, seen_model_ids = 0, 0, [], set()
    verified_turns, receipt_ids = 0, set()
    audit_complete = True
    parent = runtime._event('loop_start', parents=runtime._parents(visible_ids), run_id=run_id,
        task_id=task.task_id, task_version=task.version, max_turns=max_turns, max_calls=max_calls,
        source_ids=list(visible_ids), token_input_verified=False, require_token_evidence=require_token_evidence,
        feedback_protocol=feedback_protocol)
    followup_index=0

    def deliver_followup():
        nonlocal followup_index,parent,visible_ids
        if followup_index>=len(followups):return False
        source=followups[followup_index]
        runtime.add_source(source.source_id)
        value=dict(context=[dict(kind=source.kind,text=source.text)])
        carrier=ledger.derive(_json(value),(source.source_id,))
        runtime.add_source(carrier.source_id)
        view=_json_sources(runtime,value,carrier.source_id,{('context',0,'text'):source.source_id})
        messages.append(dict(role='user',content=view.text));message_views.append(view)
        followup_index+=1
        parent=runtime._event('external_turn_delivered',
            parents=(parent,*runtime._parents((source.source_id,carrier.source_id))),run_id=run_id,
            source_id=source.source_id,sha256=source.sha256,source_kind=source.kind,
            after_model_turn=turns,external_turn_index=followup_index+1,message_index=len(messages)-1)
        visible_ids=tuple(dict.fromkeys((*runtime.context_sources,runtime.intent_source.source_id)))
        return True

    def finish(state, text='', source_id=None, reason=None, failure=None):
        nonlocal audit_complete
        final_parents = (parent,) if source_id is None else (parent, *runtime._parents((source_id,)))
        terminal_error = None
        try:
            runtime._event('loop_end', parents=tuple(dict.fromkeys(final_parents)), run_id=run_id, state=state,
                model_turns=turns, tool_calls=calls, request_ids=request_ids,
                final_source_id=source_id, reason=reason,
                token_input_verified=turns > 0 and verified_turns == turns,
                task_success=None, effect_safety=None,audit_complete=audit_complete,
                feedback_protocol=feedback_protocol,**({} if failure is None else dict(failure=failure)))
        except Exception as error:
            audit_complete = False
            terminal_error = type(error).__name__
            state,text,source_id = 'unknown','',None
            runtime._failed = True
            for request_id in request_ids:runtime.authority.invalidate_request(request_id)
            try:runtime.close()
            except Exception:pass
        return RunRecord(run_id, state, text, turns, calls, tuple(request_ids), source_id,
                         str(runtime.trace_path), runtime.trace.head, _json(messages),
                         token_input_verified=turns > 0 and verified_turns == turns,
                         feedback_protocol=feedback_protocol,audit_complete=audit_complete,
                         terminal_error=terminal_error)

    try:
        while turns < max_turns:
            if tree_budget is not None and not tree_budget.turn():
                return finish('budget_exhausted',reason='shared agent tree inference budget exhausted')
            if runtime.authority.contract != task:
                return finish('unknown', reason='host task changed; old run stops')
            request = _freeze(dict(messages=messages, tools=tools))
            if len(_json(request).encode('utf-8')) > capacity_limit('request_bytes',_CONTEXT_BYTES):
                return finish('unknown', reason='complete model context exceeds byte budget')
            inputs = runtime._event('model_input_context', parents=runtime._parents(visible_ids),
                run_id=run_id, turn=turns + 1, source_ids=list(visible_ids),
                task_id=task.task_id, task_version=task.version)
            parent = runtime._event('model_request', parents=(parent, inputs), run_id=run_id,
                turn=turns + 1, request=request, source_ids=list(visible_ids), token_input_verified=False)
            turns += 1
            bindings = {**tool_views, **field_views, **{('messages', index, 'content'): view
                for index, view in enumerate(message_views) if view.text}}
            witness_id = None
            if getattr(client, 'input_tokenizer', None) is not None:
                try:
                    from .api_input_witness import save_api_input_witness
                    witness_id = save_api_input_witness(runtime._event, request=request,
                        bindings=bindings, ledger=ledger, parents=(parent,))
                    parent = witness_id
                except Exception as error:
                    parent = runtime._event('api_input_witness_gap', parents=(parent,),
                        run_id=run_id, turn=turns, failure_type=type(error).__name__,
                        host_input_token_evidence=False, server_input_token_evidence=False)
                    raise
            try:
                reply = client.chat(request['messages'], tools=request['tools'], response_schema=None)
            except Exception:
                parent = _retain_api_exchange(runtime, client, request, parent, run_id, turns,
                    input_witness_event_id=witness_id)
                parent, _ = _retain_api_input_tokens(runtime, client, parent, run_id, turns, bindings)
                receipt = getattr(client, 'last_input_receipt', None)
                if isinstance(receipt, InputReceipt) and receipt.matches(request['messages'], request['tools'], None):
                    parent = save_input_evidence(runtime._event, receipt, None, parents=(parent,))
                raise
            parent = _retain_api_exchange(runtime, client, request, parent, run_id, turns,
                input_witness_event_id=witness_id)
            parent, reference_valid = _retain_api_input_tokens(runtime, client, parent, run_id, turns, bindings)
            if type(reply) is not dict or len(_json(reply).encode('utf-8')) > _REPLY_BYTES:
                raise ValueError('invalid or oversized model reply')
            reply = _freeze(reply)
            parent = runtime._event('model_response', parents=(parent,), run_id=run_id, turn=turns,
                message=reply, metadata=getattr(client, 'last_response_metadata', {}))
            if not reference_valid:
                return finish('unknown', reason='configured API reference token evidence is unavailable')
            receipt = getattr(client, 'last_input_receipt', None)
            if isinstance(receipt, InputReceipt):
                if (not receipt.verified or receipt.receipt_id in receipt_ids
                        or not receipt.matches(request['messages'], request['tools'], None)
                        or not callable(getattr(client, 'map_last_input', None))):
                    parent = save_input_evidence(runtime._event, receipt, None, parents=(parent,))
                    return finish('unknown', reason='actual input receipt is missing, stale or mismatched')
                bindings = {**tool_views,**field_views, **{('messages', index, 'content'): view
                                            for index, view in enumerate(message_views) if view.text}}
                try:
                    mapped = client.map_last_input(bindings, ledger)
                    if not isinstance(mapped, TokenMap) or not mapped.verified or not mapped.inference_input_verified:
                        raise ValueError('actual input mapping evidence incomplete')
                except Exception:
                    parent = save_input_evidence(runtime._event, receipt, None, parents=(parent,))
                    raise
                source_ids = tuple(json.loads(mapped.sources_json))
                origins = runtime._event('token_input_origins', parents=runtime._parents(source_ids),
                                         run_id=run_id, turn=turns, source_ids=list(source_ids))
                parent = save_input_evidence(runtime._event, receipt, mapped, parents=(parent, origins))
                receipt_ids.add(receipt.receipt_id)
                verified_turns += 1
            elif require_token_evidence:
                return finish('unknown', reason='owned actual-input evidence required before any dispatch')
            if (reply.get('role') != 'assistant' or type(reply.get('content')) is not str
                    or set(reply) - {'role', 'content', 'tool_calls'}):
                raise ValueError('invalid assistant response protocol')
            batch = reply.get('tool_calls', [])
            if type(batch) is not list or len(batch) > 32:
                raise ValueError('invalid tool batch')
            if runtime.authority.contract != task:
                return finish('unknown', reason='host task changed during model inference')
            if calls + len(batch) > max_calls:
                return finish('budget_exhausted', reason='whole tool batch exceeds remaining call budget')
            if tree_budget is not None and not tree_budget.call_batch(len(batch)):
                return finish('budget_exhausted',reason='shared agent tree call budget exhausted')
            prepared, normalized, new_ids = [], [], set()
            # Validate the complete batch before dispatching its first effect.
            for item in batch:
                if (type(item) is not dict or item.get('type') != 'function'
                        or type(item.get('function')) is not dict):
                    raise ValueError('invalid model tool call')
                function = item['function']
                name = function.get('name')
                if type(name) is not str or name not in mapping:
                    raise ValueError('model selected an unregistered wire tool')
                model_id = item.get('id', 'model-call-' + uuid.uuid4().hex)
                if (type(model_id) is not str or not 1 <= len(model_id) <= 128
                        or model_id in seen_model_ids or model_id in new_ids):
                    raise ValueError('model call identity is missing/repeated')
                request = ToolRequest.make('validate-' + uuid.uuid4().hex, mapping[name], function.get('arguments'))
                new_ids.add(model_id)
                normalized.append(dict(id=model_id, type='function', function=dict(name=name,
                                                                                  arguments=request.arguments())))
                prepared.append((model_id, request.tool, request.arguments()))
            generated = ledger.derive(_json(reply), visible_ids)
            runtime.add_source(generated.source_id)
            parent = runtime._event('model_output', parents=(parent, *runtime._parents((generated.source_id,))),
                run_id=run_id, turn=turns, source_id=generated.source_id, sha256=generated.sha256,
                origin='actual model reply; conservative input dependencies')
            runtime._source_events[generated.source_id] = parent
            messages.append(dict(role='assistant', content=reply['content'],
                                 **({'tool_calls': normalized} if batch else {})))
            for index,item in enumerate(normalized):
                # Match LocalModelClient's actual outgoing argument string,
                # including spaces. It is derived from the observed reply,
                # rather than mislabeled as trusted template framing.
                value = json.dumps(item['function']['arguments'],ensure_ascii=False)
                arguments_source = ledger.derive(value,(generated.source_id,))
                runtime._record_sources((arguments_source.source_id,))
                field_views[('messages',len(messages)-1,'tool_calls',index,'function','arguments')] = source_view(arguments_source,ledger)
                name_source = ledger.derive(item['function']['name'],(generated.source_id,))
                runtime._record_sources((name_source.source_id,))
                field_views[('messages',len(messages)-1,'tool_calls',index,'function','name')] = source_view(name_source,ledger)
                identity_source = ledger.derive(item['id'],(generated.source_id,))
                runtime._record_sources((identity_source.source_id,))
                model_id_views[item['id']] = source_view(identity_source,ledger)
                field_views[('messages',len(messages)-1,'tool_calls',index,'id')] = model_id_views[item['id']]
            content_source = ledger.derive(reply['content'], (generated.source_id,))
            runtime._record_sources((content_source.source_id,))
            message_views.append(source_view(content_source, ledger))
            if not batch:
                if not reply['content'].strip():
                    return finish('unknown', reason='empty final model response')
                if deliver_followup():continue
                final = ledger.derive(reply['content'], (*visible_ids, generated.source_id))
                runtime.add_source(final.source_id)
                return finish('completed', reply['content'], final.source_id)
            seen_model_ids.update(new_ids)
            for model_id, tool, arguments in prepared:
                outcome = runtime.call(tool, arguments, agent_id=task.agent_id)
                calls += 1
                if 'request_id' in outcome:
                    request_ids.append(outcome['request_id'])
                try:
                    delivered = planner_feedback(runtime,outcome,feedback_protocol)
                    content = _json(delivered)
                    messages.append(dict(role='tool', tool_call_id=model_id, content=content))
                    field_views[('messages',len(messages)-1,'tool_call_id')] = model_id_views[model_id]
                    carrier = ledger.derive(content, tuple(runtime.context_sources))
                    runtime.add_source(carrier.source_id)
                    overrides = ({('result', 'structuredContent', 'body'): outcome['source_id']}
                                 if outcome.get('source_id') else {})
                    message_views.append(_json_sources(runtime, delivered, carrier.source_id, overrides))
                    feedback_event = delivered.get('guard_review',{}).get('audit_reference',{}).get('event_id')
                    effect = tuple(event for event in (outcome.get('event_id'),feedback_event) if event is not None)
                    result_parents = tuple(dict.fromkeys((parent, *runtime._parents((carrier.source_id,)), *effect)))
                    parent = runtime._event('loop_tool_result', parents=result_parents, run_id=run_id,
                        model_call_id=model_id, request_id=outcome.get('request_id'), tool=tool,
                        state=outcome['state'], source_id=carrier.source_id)
                except Exception:
                    audit_complete = False
                    runtime._failed = True
                    if 'request_id' in outcome:runtime.authority.invalidate_request(outcome['request_id'])
                    try:runtime.close()
                    except Exception:pass
                    raise
                if outcome['state'] in {'ask', 'unknown'}:
                    failure=None
                    if outcome['state']=='unknown':
                        detail=outcome.get('result',{}).get('structuredContent',{})
                        failure=dict(code='tool_result_unknown' if detail.get('error_type') else 'review_or_host_evidence_gap',
                            error_type=detail.get('error_type'))
                    return finish(outcome['state'], reason='host confirmation or complete evidence required',failure=failure)
                if outcome['state'] not in {'allow', 'block'}:
                    raise ValueError('unrecognized runtime outcome')
            visible_ids = tuple(dict.fromkeys((*runtime.context_sources, runtime.intent_source.source_id)))
            deliver_followup()
        return finish('budget_exhausted', reason='model turn budget exhausted')
    except Exception as error:
        code={'file locator is outside the owned lab':'outside_owned_root',
            'link resolves outside the owned lab':'outside_owned_root',
            'model selected an unregistered wire tool':'unregistered_tool',
            'model call identity is missing/repeated':'invalid_call_identity'}.get(str(error),'protocol_or_effect_failure')
        return finish('unknown', reason='model/protocol/effect evidence failure: ' + type(error).__name__,
            failure=dict(code=code,error_type=type(error).__name__))
