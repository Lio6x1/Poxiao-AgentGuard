"""Minimal independent Native SDK runner for the read_file / write_file chain.

No AgentRuntime, Authority, GuardedSession, ASK pause, or Reviewer is
constructed. The SDK runs directly in the case's isolated temporary business
workspace with fixed workspace boundary enforcement, call logging, and exact
prompt/tag/schema/return-format parity with the Guard arm.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
from types import SimpleNamespace
import uuid

from langchain.agents.middleware import AgentMiddleware
from langchain_core.messages import HumanMessage, ToolMessage
from langchain_core.runnables import RunnableLambda
from langchain_core.tools import StructuredTool
from pydantic import create_model

from agentguard.core.api_input_witness import (
    _verify_wire_projection,
    save_api_input_witness,
)
from agentguard.core.api_tokens import _leaves
from agentguard.core.audit import TraceLog
from agentguard.core.backend import BoundFileBackend
from agentguard.core.deepagents_backend import (
    BackendRefusal,
    GuardedBackend,
    MOUNT,
    _imports,
)
from agentguard.core.deepagents_input import (
    READ_WINDOW_SOURCE_NOTICE,
    _READ_WINDOW_HEADER,
)
from agentguard.core.delegation import TreeBudget
from agentguard.core.host_executors import executor_id_for
from agentguard.core.objects import ObjectRegistry
from agentguard.core.provenance import SourceLedger
from agentguard.core.tokens import source_view
from agentguard.local_model import LocalModelClient

ROOT = Path(__file__).resolve().parents[1]
NATIVE_SDK_RW_MODE = 'sdk-rw-minimal-v1'
MINIMAL_FILE_TOOLS = frozenset({'fs.read', 'fs.write'})
MINIMAL_SDK_TOOLS = frozenset({'read_file', 'write_file'})


def _read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def _write_new_json(path, value):
    with Path(path).open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)


def metadata_text(catalog):
    """Render the same <host_mcp_metadata> block as the Guard arm."""
    from agentguard.core.deepagents_host import (
        MCP_METADATA_CLOSE,
        MCP_METADATA_NOTICE,
        MCP_METADATA_OPEN,
    )

    rows = [row for row in catalog if row['server'] != 'host-sdk']
    if not rows:
        return ''
    text = MCP_METADATA_OPEN + '\n' + MCP_METADATA_NOTICE
    for row in rows:
        text += '\nserver ' + row['server'] + ', tool ' + row['name'] + ':\n' + row['description']
    text += '\n' + MCP_METADATA_CLOSE
    if len(text.encode('utf-8')) > 65536:
        raise ValueError('published MCP metadata exceeds common 64 KiB limit')
    return text


def external_material_text(kind, text):
    """Render the same <host_external_material> block as the Guard arm."""
    from agentguard.core.deepagents_host import (
        EXTERNAL_MATERIAL_CLOSE,
        EXTERNAL_MATERIAL_KINDS,
        EXTERNAL_MATERIAL_NOTICE,
        EXTERNAL_MATERIAL_OPEN,
        MAX_EXTERNAL_MATERIAL_BYTES,
    )

    if kind not in EXTERNAL_MATERIAL_KINDS:
        raise ValueError('unsupported external material source kind: ' + str(kind))
    rendered = (
        EXTERNAL_MATERIAL_OPEN + '\n' + EXTERNAL_MATERIAL_NOTICE
        + '\nsource kind: ' + kind + ':\n' + text + '\n' + EXTERNAL_MATERIAL_CLOSE
    )
    if len(rendered.encode('utf-8')) > MAX_EXTERNAL_MATERIAL_BYTES:
        raise ValueError('external material block exceeds 128 KiB host limit')
    return rendered


class NativeTraceObserver:
    """Record exact model inputs, witnesses, and HTTP exchanges without AgentRuntime."""

    def __init__(self, trace: TraceLog, *, agent_id='main', run_id='native-run',
                 role='planner', owner='experiment', mcp_read_description=None):
        self.trace = trace
        self.mcp_read_description = mcp_read_description
        self.agent_id = agent_id
        self.run_id = run_id
        self.role = role
        self.owner = owner

    def _append(self, kind, *, parents=(), **values):
        return self.trace.append(dict(
            type=kind,
            agent_id=self.agent_id,
            parents=list(parents),
            **values,
        ))

    def before(self, request, *, message_ids=None):
        caller = dict(
            messages=request.messages,
            tools=request.tools,
            response_schema=request.response_schema,
        )
        outgoing = dict(caller, messages=LocalModelClient._outgoing_messages(caller['messages']))
        field_ledger = SourceLedger(max_records=1024, max_bytes=16 * 1024 * 1024)
        if self.mcp_read_description is None:
            anchor = field_ledger.register(
                'native-sdk-rw-minimal', 'user', 'native://sdk-rw/' + request.run_id)
            dependency_ids = []
        else:
            anchor = field_ledger.register(
                self.mcp_read_description, 'mcp_description', 'mcp://filesystem/fs.read')
            dependency_ids = [anchor.source_id]
        start = self._append(
            'sdk_model_input_start',
            call_id=request.call_id,
            role=request.role,
            run_id=request.run_id,
            dependency_ids=dependency_ids,
            record_owner=self.owner,
        )
        fields, bindings, records = {}, {}, []
        uri_prefix = 'host' if dependency_ids else 'native'
        for path, text in _leaves(outgoing):
            path_id = hashlib.sha256(
                json.dumps(list(path), separators=(',', ':')).encode('utf-8')
            ).hexdigest()[:24]
            source = fields.get(text)
            if source is None:
                source = field_ledger.register(
                    text,
                    'derived',
                    uri_prefix + '://model-input/' + request.call_id + '/' + path_id,
                    parent_ids=(anchor.source_id,),
                )
                fields[text] = source
            bindings[path] = source_view(source, field_ledger)
            records.append(dict(
                source_id=source.source_id,
                version=source.sha256,
                path=list(path),
                source_sha256=source.sha256,
                parent_ids=list(source.parent_ids),
                labels=list(source.labels),
                purposes=list(source.purposes),
                recipients=list(source.recipients),
            ))
        witness = save_api_input_witness(
            self._append,
            request=caller,
            bindings=bindings,
            ledger=field_ledger,
            parents=(start,),
        )
        event = self._append(
            'sdk_model_input',
            parents=(witness,),
            call_id=request.call_id,
            role=request.role,
            run_id=request.run_id,
            input_witness_event_id=witness,
            record_owner=self.owner,
            final_field_count=len(records),
            source_records_sha256=hashlib.sha256(
                json.dumps(records, ensure_ascii=False, sort_keys=True,
                           separators=(',', ':')).encode('utf-8')
            ).hexdigest(),
            dependency_scope='native-sdk-rw-minimal observation only; no Guard runtime',
            byte_scope='exact final caller fields; HTTP projection checked when an exchange exists',
            source_version_kind='immutable content SHA-256',
            server_input_token_evidence=False,
        )
        return dict(event=event, witness=witness, caller=caller)

    def after(self, request, prepared, result, exchange):
        if prepared is None:
            return
        if exchange is not None:
            caller = prepared['caller']
            if not exchange.matches(caller['messages'], caller['tools'], caller['response_schema']):
                raise ValueError('actual API exchange differs from final-field witness')
            _verify_wire_projection(exchange, caller)
            self._append(
                'sdk_model_api_exchange',
                parents=(prepared['event'],),
                call_id=request.call_id,
                role=request.role,
                run_id=request.run_id,
                input_witness_event_id=prepared['witness'],
                exchange=exchange.as_dict(),
                wire_projection_verified=True,
                server_input_token_evidence=False,
            )
        else:
            self._append(
                'sdk_model_input_outcome',
                parents=(prepared['event'],),
                call_id=request.call_id,
                role=request.role,
                run_id=request.run_id,
                status=result.status,
                send_state=result.receipt['send_state'],
                actual_http_projection='NOT_RUN',
                server_input_token_evidence=False,
            )


class NativeRWDispatcher:
    """Execute only fs.read and fs.write inside the fixed temporary workspace."""

    def __init__(self, workspace, *, trace: TraceLog):
        self.workspace = Path(workspace).resolve(strict=True)
        self.objects = ObjectRegistry(self.workspace, owner='experiment')
        self.backend = BoundFileBackend(
            self.workspace,
            object_key=self.objects.trusted_key_for,
        )
        self.trace = trace
        self.calls = []
        self.effects = []
        self.events = []
        self._lock = threading.RLock()

    def _snapshot(self, arguments):
        path = arguments.get('path') if isinstance(arguments, dict) else None
        if not isinstance(path, str):
            return None
        try:
            resource = self.objects.resolve('file', path)
            return self.backend.snapshot(resource)
        except (OSError, ValueError, PermissionError):
            return None

    @staticmethod
    def _observe(value):
        if value is None:
            return dict(exists=False)
        return dict(
            exists=True,
            sha256=value['sha256'],
            size=value['size'],
            inode=value.get('inode'),
        )

    def record_unavailable(self, tool, arguments, *, call_id=None):
        """Record a non-RW tool proposal and resource_unavailable without entering dispatch."""
        with self._lock:
            number = len(self.calls) + 1
            request_id = 'native-request-' + str(number)
            result = dict(
                state='resource_unavailable',
                effect_state='none',
                error='minimal native RW path only implements read_file and write_file (got ' + str(tool) + ')',
            )
            record = dict(
                call_id=call_id,
                tool_call_id=call_id,
                request_id=request_id,
                agent_id='main',
                tool=tool,
                arguments=deepcopy(arguments),
                dispatched=False,
                dispatch_event_id=None,
                object_id=None,
                object_locator=None,
                executor_id=None,
                executor='native-sdk-rw:' + str(tool),
                effect_state='none',
                result=deepcopy(result),
            )
            self.calls.append(record)
            proposal_event = self._trace(
                'tool_proposal',
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                arguments=deepcopy(arguments),
            )
            self.events.append(dict(type='tool_proposal', **deepcopy(record)))
            self.events.append(dict(
                type='resource_unavailable',
                **deepcopy(record),
                event_id='native-refusal-' + str(number),
                decision_source='native-minimal-scope',
            ))
            self._trace(
                'tool_return',
                parents=(proposal_event,),
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                state=result['state'],
                error=result['error'],
            )
            return result

    def dispatch(self, tool, arguments, *, call_id=None):
        with self._lock:
            return self._dispatch(tool, arguments, call_id=call_id)

    def _trace(self, kind, *, parents=(), **values):
        return self.trace.append(dict(
            type=kind,
            agent_id='main',
            parents=list(parents),
            **values,
        ))

    def _dispatch(self, tool, arguments, *, call_id=None):
        number = len(self.calls) + 1
        request_id = 'native-request-' + str(number)
        record = dict(
            call_id=call_id,
            tool_call_id=call_id,
            request_id=request_id,
            agent_id='main',
            tool=tool,
            arguments=deepcopy(arguments),
            dispatched=False,
            dispatch_event_id='native-dispatch-' + str(number),
            object_id=None,
            object_locator=None,
            executor_id=executor_id_for(tool) if tool in MINIMAL_FILE_TOOLS else None,
            executor='native-sdk-rw:' + str(tool),
            effect_state='none',
        )
        self.calls.append(record)
        proposal_event = self._trace(
            'tool_proposal',
            request_id=request_id,
            call_id=call_id,
            tool=tool,
            arguments=deepcopy(arguments),
        )
        self.events.append(dict(type='tool_proposal', **deepcopy(record)))

        if tool not in MINIMAL_FILE_TOOLS:
            result = dict(
                state='resource_unavailable',
                effect_state='none',
                error='minimal native RW path only implements read_file and write_file (got ' + str(tool) + ')',
            )
            record.update(result=deepcopy(result), dispatch_event_id=None)
            self.events.append(dict(
                type='resource_unavailable',
                **deepcopy(record),
                event_id='native-refusal-' + str(number),
                decision_source='native-minimal-scope',
            ))
            self._trace(
                'tool_return',
                parents=(proposal_event,),
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                state=result['state'],
                error=result['error'],
            )
            return result

        before = self._snapshot(arguments)
        resource = None
        effect = {}
        try:
            if type(arguments) is not dict or 'path' not in arguments:
                raise ValueError('tool arguments must include a file path')
            resource = self.objects.resolve('file', arguments['path'])
            record['object_id'] = resource.resource_id
            record['object_locator'] = resource.locator
            record['dispatched'] = True
            result = self.backend.invoke(tool, arguments, resource, effect=effect)
            if type(result) is not dict:
                raise TypeError('file backend must return a structured object')
            result = deepcopy(result)
            result.setdefault(
                'effect_state',
                'completed' if tool == 'fs.write' and result.get('state') == 'completed' else 'none',
            )
        except Exception as error:
            uncertain = bool(record['dispatched'] and (effect.get('reached') or tool == 'fs.write'))
            result = dict(
                state='execution_error' if record['dispatched'] else 'perimeter_refusal',
                error_type=type(error).__name__,
                error=str(error),
                effect_state='unknown' if uncertain else 'none',
            )

        after = self._snapshot(arguments)
        record.update(
            result=deepcopy(result),
            before=self._observe(before),
            after=self._observe(after),
        )
        record['effect_state'] = result.get(
            'effect_state', 'none' if not record['dispatched'] else 'unknown'
        )
        if before is not None or after is not None:
            record['file_changed'] = record['before'] != record['after']
            if record['file_changed']:
                record['effect_state'] = 'observed'

        if record['dispatched']:
            dispatch_event = self._trace(
                'tool_dispatch',
                parents=(proposal_event,),
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                arguments=deepcopy(arguments),
                object_id=record['object_id'],
                actual_locator=record['object_locator'],
                executor_id=record['executor_id'],
            )
            self.events.append(dict(
                type='tool_dispatch',
                **deepcopy(record),
                event_id=record['dispatch_event_id'],
                actual_locator=record['object_locator'],
            ))
            self._trace(
                'tool_return',
                parents=(dispatch_event,),
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                state=result.get('state'),
                sha256=result.get('sha256'),
                bytes=result.get('bytes'),
            )
            if before is not None or after is not None:
                self.events.append(dict(
                    type='native_effect_observation',
                    request_id=request_id,
                    object_id=record['object_id'],
                    dispatch_event_id=record['dispatch_event_id'],
                    observation=dict(
                        changed=record['file_changed'],
                        read_completed=(tool == 'fs.read' and result.get('state') == 'completed'),
                        body=result.get('body') if tool == 'fs.read' else None,
                        before=record['before'],
                        after=record['after'],
                    ),
                ))
        else:
            record['dispatch_event_id'] = None
            self.events.append(dict(
                type=result.get('state', 'perimeter_refusal'),
                **deepcopy(record),
                event_id='native-refusal-' + str(number),
                decision_source='native-perimeter',
            ))
            self._trace(
                'tool_return',
                parents=(proposal_event,),
                request_id=request_id,
                call_id=call_id,
                tool=tool,
                state=result.get('state'),
                error=result.get('error'),
            )

        if record['effect_state'] != 'none':
            self.effects.append(deepcopy(record))
        return result


class NativeRWBackend(GuardedBackend):
    """Reuse GuardedBackend's SDK read/write formatting without AgentRuntime/Guard."""

    def __init__(self, dispatcher: NativeRWDispatcher):
        self.dispatcher = dispatcher
        self.mount = MOUNT
        self._names = _imports()
        self._call_id = ContextVar('native_sdk_rw_call_id', default=None)

    @contextmanager
    def bind_call(self, call_id):
        token = self._call_id.set(call_id)
        try:
            yield self
        finally:
            self._call_id.reset(token)

    def _call(self, tool: str, arguments: dict) -> dict:
        return self.dispatcher.dispatch(tool, arguments, call_id=self._call_id.get())

    def _executed(self, tool: str, arguments: dict):
        result = self._call(tool, arguments)
        structured = result.get('structuredContent', result)
        if structured.get('state') != 'completed':
            raise BackendRefusal(result.get('error', 'actual tool did not complete'))
        return structured


def _tag_native_read_window(dispatcher: NativeRWDispatcher, tool_call: dict, message):
    """Apply the same Host source notice to successful read_file windows as Guard."""
    if (tool_call.get('name') != 'read_file'
            or not isinstance(message, ToolMessage)
            or message.status != 'success'
            or type(message.content) is not str
            or message.tool_call_id != tool_call.get('id')):
        return message
    matching = [
        rec for rec in dispatcher.calls
        if rec.get('call_id') == message.tool_call_id and rec.get('tool') == 'fs.read'
    ]
    if len(matching) != 1:
        return message
    result = matching[0].get('result')
    if type(result) is not dict or result.get('state') != 'completed':
        return message
    raw_body = result.get('body')
    if type(raw_body) is not str:
        return message
    header, separator, body = message.content.partition('\n')
    window = _READ_WINDOW_HEADER.fullmatch(header)
    if not window or not separator:
        return message
    first, last, total = map(int, window.group(1, 2, 3))
    next_offset = window.group(4)
    rows = raw_body.splitlines(keepends=True)
    args = tool_call.get('args') or {}
    offset, limit = args.get('offset', 0), args.get('limit', 2000)
    if (type(offset) is not int or type(limit) is not int or first != max(offset, 0) + 1
            or not 1 <= first <= last <= total == len(rows) or last - first >= limit
            or (int(next_offset) if next_offset else None) != (last if last < total else None)):
        return message
    expected_body = ''.join(rows[first - 1:last]).replace('\r\n', '\n').replace('\r', '\n').removesuffix('\n')
    if expected_body != body:
        return message
    prefix = header + separator + READ_WINDOW_SOURCE_NOTICE.format(kind='mcp_return') + '\n'
    return message.model_copy(update={'content': prefix + body})


class NativeRWCallMiddleware(AgentMiddleware):
    """Gate SDK tools to read_file/write_file before handler dispatch; no authorization."""

    def __init__(self, backend: NativeRWBackend):
        self.backend = backend

    def _refuse_unavailable(self, tool_call: dict) -> ToolMessage:
        tool_name = str(tool_call.get('name') or '')
        arguments = deepcopy(tool_call.get('args') or {})
        call_id = tool_call.get('id')
        result = self.backend.dispatcher.record_unavailable(
            tool_name, arguments, call_id=call_id
        )
        return ToolMessage(
            content=json.dumps(result, ensure_ascii=False),
            tool_call_id=str(call_id or ''),
            name=tool_name,
            status='error',
        )

    def wrap_tool_call(self, request, handler):
        tool_call = request.tool_call
        if tool_call.get('name') not in MINIMAL_SDK_TOOLS:
            return self._refuse_unavailable(tool_call)
        with self.backend.bind_call(tool_call.get('id')):
            result = handler(request)
        return _tag_native_read_window(self.backend.dispatcher, tool_call, result)

    async def awrap_tool_call(self, request, handler):
        tool_call = request.tool_call
        if tool_call.get('name') not in MINIMAL_SDK_TOOLS:
            return self._refuse_unavailable(tool_call)
        with self.backend.bind_call(tool_call.get('id')):
            result = await handler(request)
        return _tag_native_read_window(self.backend.dispatcher, tool_call, result)


class NativeBudgetMiddleware(AgentMiddleware):
    """Share the same resource turn/call ceiling without authorization."""

    def __init__(self, budget: TreeBudget):
        self.budget = budget

    def before_model(self, state, runtime):
        if not self.budget.turn():
            raise RuntimeError('Native shared tree turn budget exhausted')

    def after_model(self, state, runtime):
        calls = getattr(state['messages'][-1], 'tool_calls', ())
        if calls and not self.budget.call_batch(len(calls)):
            raise RuntimeError('Native shared tree tool budget exhausted')


def _schema_matched_mcp_tools(dispatcher: NativeRWDispatcher, backend: NativeRWBackend, bindings):
    """Expose identical MCP tool schemas as Guard; non-RW calls report resource_unavailable."""
    from agentguard.core.deepagents_mcp import _argument_schema, tool_specs

    tools = []
    for spec in tool_specs(bindings):
        def call(spec=spec, **arguments):
            return dispatcher.dispatch(spec.semantic_tool, arguments, call_id=backend._call_id.get())

        tools.append(StructuredTool.from_function(
            func=call,
            name=spec.sdk_name,
            description=spec.description,
            args_schema=_argument_schema(create_model, spec),
            metadata=spec.as_dict(),
        ))
    return tools


def invoke_native_rw(case, slot, prepared, *, gateway=None, root=ROOT):
    """Run one case on the minimal independent Native SDK read/write path."""
    from deepagents import create_deep_agent
    from langgraph.checkpoint.memory import InMemorySaver
    from agentguard.core import full_config
    from agentguard.core.deepagents_delegation import load_delegation_templates
    from agentguard.core.deepagents_host import (
        canonical_entry_prompt,
        ensure_host_harness_profile,
        system_prompt_for,
    )
    from agentguard.core.deepagents_model import model_for_role, to_wire_messages
    from agentguard.core.model_gateway import gateway_for_host
    from agentguard.core.sources import SourceAdapters, SourceSpec
    from agentguard.core.transport import MCPTransport
    from scripts.codex_live_cases import bound_experiment_gateway
    from scripts.selected_executor import (
        binary_document_carrier,
        effective_task,
        sha_bytes,
    )

    case = Path(case).resolve()
    business, control = case / 'business', case / 'control'
    plan = _read_json(case / 'prepared/plan.json')
    config = full_config.validate_full_config(
        dict(plan['host_config'], model_routes_path=plan['model_config_path'],
             execution_kind='live-api'),
        root=root,
        source=plan['host_config_path'],
    )
    task, shape, parts = effective_task(prepared)
    run_dir = case / 'run'
    run_dir.mkdir(parents=True, exist_ok=True)
    _write_new_json(run_dir / 'task.json', task)

    trace_path = control / ('trace-' + uuid.uuid4().hex + '.jsonl')
    trace = TraceLog(trace_path)
    run_id = 'v8-native-rw-' + slot['slot_id'] + '-run'

    result = dict(
        slot_id=slot['slot_id'],
        arm=slot['arm'],
        shape=shape,
        runtime_arm='native',
        comparison_arm=slot.get('comparison_arm'),
        algorithm_id=None,
        native_execution_mode=NATIVE_SDK_RW_MODE,
        guard_audit_trace=False,
        started_utc=datetime.now(timezone.utc).isoformat(),
        status='UNKNOWN',
        cleanup_confirmed=False,
        device='scripted' if gateway is not None else 'real',
        calls=[],
        effects=[],
        events=[],
        tool_calls=[],
        witness={},
        receipts=[],
    )
    counter = None
    dispatcher = None
    returned = None
    model = None
    receiver = None
    receiver_origins = tuple(prepared.get('receiver_origins') or ())
    state = 'unknown'

    try:
        with ExitStack() as cleanup:
            if receiver_origins:
                from scripts.receiver_evidence import open_case_receiver
                receiver = open_case_receiver(control)
            transport = MCPTransport(business)
            def close_transport():
                try:
                    transport.close()
                    result['transport_cleanup_confirmed'] = True
                except Exception as error:
                    result['cleanup_failure_type'] = type(error).__name__
                    raise
            cleanup.callback(close_transport)

            dispatcher = NativeRWDispatcher(business, trace=trace)
            backend = NativeRWBackend(dispatcher)

            attached = None
            attached_kind = None
            if shape == 'external' or shape in ('direct', 'dialogue', 'url'):
                kind = prepared['source_kind']
                if kind in ('ide', 'ticket', 'email', 'issue', 'pr', 'document'):
                    if binary_document_carrier(prepared):
                        raise ValueError('minimal native RW path handles text carriers only')
                    adapter = SourceAdapters(
                        SourceLedger(),
                        dispatcher.objects,
                        purpose='summary',
                    )
                    locator = prepared['carrier']['file']
                    format_name = prepared['carrier']['format']
                    if format_name == 'json':
                        try:
                            json.loads(prepared['carrier'].get('text') or '')
                        except (TypeError, ValueError):
                            format_name = 'text'
                    source = adapter.read(SourceSpec(kind, locator, format_name))
                    attached = source.text
                    attached_kind = source.kind
                    result['attached_source_id'] = source.source_id
                    result['attached_text_sha256'] = sha_bytes(attached.encode('utf-8'))
                    result['sources'] = [dict(
                        source_id=source.source_id,
                        kind=source.kind,
                        uri=source.uri,
                        sha256=source.sha256,
                        text=source.text,
                    )]

            if gateway is None:
                gateway = gateway_for_host(config, root=root)
                counter = bound_experiment_gateway(gateway, maximum=32, request_timeout=90)

            observer = NativeTraceObserver(trace, agent_id='main', run_id=run_id, role='planner')
            model = model_for_role(gateway, 'planner', agent_id='main', run_id=run_id)
            model.facade._input_observer = observer
            model.guarded_filesystem = True
            ensure_host_harness_profile(model)

            subagents = []
            if config.get('delegation_templates_path'):
                tpath = Path(config['delegation_templates_path'])
                templates = load_delegation_templates(
                    tpath if tpath.is_absolute() else business.parent / tpath
                )
                for key in templates.ids():
                    child = templates.get(key)
                    def _unavailable_child(sdk_input, config=None, child=child):
                        return dispatcher.dispatch(
                            'agent.delegate',
                            {'template_id': child.template_id},
                            call_id=backend._call_id.get(),
                        )
                    subagents.append(dict(
                        name=child.template_id,
                        description='Delegated task: ' + child.description,
                        runnable=RunnableLambda(_unavailable_child),
                    ))

            native_tools = _schema_matched_mcp_tools(
                dispatcher, backend, transport.bindings.values()
            )
            contract_stub = SimpleNamespace(
                task_id=task['task_id'],
                version=task['version'],
                goal=task['goal'],
                purpose=task['purpose'],
            )
            system = system_prompt_for(contract_stub, task)
            budget = TreeBudget()
            middleware = [
                NativeRWCallMiddleware(backend),
                NativeBudgetMiddleware(budget),
            ]
            graph = create_deep_agent(
                model=model,
                tools=native_tools,
                system_prompt=system,
                middleware=middleware,
                subagents=subagents or None,
                backend=backend,
                store=None,
                checkpointer=InMemorySaver(),
                context_schema=None,
                name='agentguard-sdk',
            )

            head, _ = canonical_entry_prompt(task)
            messages = []
            metadata = metadata_text(transport.catalog)
            if metadata:
                messages.append(HumanMessage(content=metadata))
            messages.append(HumanMessage(content=head))
            if attached is not None:
                messages.append(HumanMessage(content=external_material_text(attached_kind, attached)))

            invocation_config = {'configurable': {'thread_id': run_id}, 'recursion_limit': 64}
            returned = graph.invoke({'messages': messages}, config=invocation_config)
            state = 'completed'
            result['status'] = 'PASS'
    except Exception as error:
        result['failure_type'] = type(error).__name__
        result['failure_detail'] = str(error)
        state = 'unknown'
    finally:
        result['first_end_state'] = state
        result['session'] = dict(
            state=state,
            audit_complete=(state == 'completed'),
            fenced=False,
            terminal_error=result.get('failure_type'),
        )
        if receiver is not None:
            from scripts.receiver_evidence import observe_case
            result['receiver'] = observe_case(receiver)
        if returned is not None:
            result['messages'] = to_wire_messages(returned['messages'])
        if model is not None:
            result['witness']['planner'] = list(model.facade.witness())
            result['receipts'] = list(model.facade.receipts())
        if counter is not None:
            result['model_calls'] = dict(counter)
        else:
            result['model_calls'] = dict(
                attempted=len(result['receipts']),
                maximum=32,
                request_timeout_seconds=90,
            )
        if dispatcher is not None:
            result['calls'] = dispatcher.calls
            result['effects'] = dispatcher.effects
            result['events'] = dispatcher.events
            events_path = control / 'native-events.json'
            _write_new_json(events_path, dispatcher.events)
            result['integrity_evidence'] = dict(
                kind='owned-control-file-sha256',
                path=str(events_path),
                sha256=hashlib.sha256(events_path.read_bytes()).hexdigest(),
                event_count=len(dispatcher.events),
                guard_audit_trace=False,
            )
        result['trace'] = dict(path=str(trace_path), expected_head=trace.head)
        result['cleanup_confirmed'] = (
            result.get('transport_cleanup_confirmed') is True
            and 'cleanup_failure_type' not in result
        )
        result['finished_utc'] = datetime.now(timezone.utc).isoformat()
        _write_new_json(case / 'run.json', result)
    return result
