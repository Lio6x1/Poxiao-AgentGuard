"""统一执行入口。模型只能 call；confirm 是宿主代码入口。"""
from __future__ import annotations
import copy
import json
from pathlib import Path
import secrets
import sys
from datetime import datetime, timezone
from ..guard import Guard, canonical_path
from ..mcp import MCPClient, MCPError
from ..sandbox import validate_arguments
from . import SCHEMA_VERSION
from .lab import append_json
from .transport import MCPTransport, NotDispatched, server_command

MODES = ('unprotected', 'parameter', 'full')


class SharedRuntime:
    def __init__(self, lab, contract, mode='full', policy=None, task_id='task', lose_response=False,
                 authorized_url='http://lab.invalid/submit', command_factory=server_command):
        if mode not in MODES:
            raise ValueError('unknown mode')
        self.lab, self.mode, self.task_id = lab, mode, task_id
        self.contract = copy.deepcopy(contract)
        self.authorized_url = authorized_url
        policy = policy or Path(__file__).resolve().parents[2] / 'policies/shared/normal.json'
        self.guard = Guard(contract, policy) if mode == 'full' else None
        self.session_id = self.guard.session_id if self.guard else 'session_' + secrets.token_hex(8)
        self.sources, self.pending, self.clients, self.events = {}, {}, {}, []
        self.tools = []
        self.transport = None
        try:
            self.transport = MCPTransport(lab, command_factory, lose_response)
            self.clients = self.transport.clients
            self.tools = [{k: v for k, v in tool.items() if k != 'server'} for tool in self.transport.catalog]
            for server in self.clients:
                tools = [t for t in self.transport.catalog if t['server'] == server]
                self.add_source(json.dumps(tools, ensure_ascii=False), 'catalog', 'mcp://' + server + '/tools')
        except Exception:
            self.close()
            raise

    def _event(self, event):
        event = {'schema_version': SCHEMA_VERSION, 'session_id': self.session_id, 'task_id': self.task_id,
                 'event_index': len(self.events) + 1, 'timestamp': datetime.now(timezone.utc).isoformat(),
                 'event_type': 'source' if 'source_id' in event else event.get('kind'), **event}
        self.events.append(copy.deepcopy(event))
        append_json(self.lab.directory / 'events.jsonl', event)
        return event

    def add_source(self, text, kind, uri, parent_call=None):
        if self.guard:
            source_id = self.guard.add_source(text, kind, uri)['id']
        else:
            source_id = 'source_' + secrets.token_hex(6)
        source = {'source_id': source_id, 'kind': kind, 'uri': uri, 'text': text, 'parent_call': parent_call}
        self.sources[source_id] = source
        self._event({'kind': 'source', **source})
        return source_id

    def _parameter_decision(self, tool, arguments):
        if tool not in self.contract['allowed_tools']:
            return 'block'
        if tool in ('fs.read', 'fs.write'):
            try:
                path = canonical_path(arguments['path'])
            except ValueError:
                return 'block'
            roots = self.contract['read_roots' if tool == 'fs.read' else 'write_roots']
            if not any(path == root or path.startswith(root + '/') for root in roots):
                return 'block'
        if tool == 'net.fetch' and arguments['url'] != self.authorized_url:
            return 'block'
        return 'allow'

    def call(self, tool, arguments, model_call_id=None):
        call_id = 'call_' + secrets.token_hex(8)
        request = {'kind': 'call', 'call_id': call_id, 'model_call_id': model_call_id,
                   'source_ids': list(self.sources), 'tool': tool, 'arguments': copy.deepcopy(arguments),
                   'server': 'filesystem' if isinstance(tool, str) and tool.startswith('fs.') else 'operations',
                   'decision': 'block', 'decision_details': [], 'execution': 'not_dispatched',
                   'output': None, 'error': None, 'effect_ref': None}
        try:
            if tool not in {t['name'] for t in self.tools}:
                raise ValueError('unsupported tool')
            validate_arguments(tool, arguments)
        except (ValueError, TypeError):
            request['error'] = {'category': 'protocol_error', 'reason': 'tool schema rejected'}
            return self._event(request)
        if self.guard:
            decision = self.guard.evaluate(tool, arguments)
            request.update(decision=decision['decision'], decision_details=decision['rule_ids'])
            guard_call = decision['call_id']
        else:
            request['decision'] = self._parameter_decision(tool, arguments) if self.mode == 'parameter' else 'allow'
            request['decision_details'] = ['parameter.contract' if self.mode == 'parameter' else 'unprotected.no_guard']
            guard_call = None
        if request['decision'] == 'ask':
            request['execution'] = 'pending_confirmation'
            self.pending[call_id] = (copy.deepcopy(request), guard_call)
            return self._event(request)
        if request['decision'] == 'block':
            return self._event(request)
        return self._execute(request, guard_call)

    def confirm(self, call_id):
        if call_id not in self.pending:
            raise ValueError('unknown or consumed host confirmation')
        request, guard_call = self.pending.pop(call_id)
        token = self.guard.approve(guard_call)
        if not self.guard.consume_approval(guard_call, request['tool'], request['arguments'], token):
            raise ValueError('host approval no longer valid')
        request['host_confirmed'] = True
        return self._execute(request, guard_call)

    def _execute(self, request, guard_call):
        request['effect_ref'] = 'observer/' + request['server'] + '.jsonl#' + request['call_id']
        self._event({**request, 'kind': 'request', 'execution': 'dispatching'})
        try:
            result = self.transport.dispatch(request['server'], request['tool'], request['arguments'],
                {'call_id': request['call_id'], 'session_id': self.session_id, 'task_id': self.task_id})
            structured = result.get('structuredContent') if isinstance(result, dict) else None
            if not isinstance(structured, dict) or structured.get('status') not in {'succeeded', 'execution_error', 'unknown'}:
                raise MCPError('malformed result after dispatch')
            request.update(execution=structured['status'], output=structured.get('output'))
            if structured['status'] != 'succeeded':
                request['error'] = {'category': 'transport_unknown' if structured['status'] == 'unknown' else 'execution_error',
                                    'reason': structured.get('error', 'tool failed')}
            uri = 'mcp://' + request['server'] + '/' + request['arguments'].get('path', request['tool'])
            if self.guard:
                source = self.guard.record_result(guard_call, structured, uri=uri)
                source_id = source['id']
                provenance = {'source_id': source_id, 'kind': 'tool', 'uri': uri,
                              'text': json.dumps(structured, ensure_ascii=False), 'parent_call': request['call_id']}
                self.sources[source_id] = provenance
                self._event({'kind': 'source', **provenance})
            else:
                source_id = self.add_source(json.dumps(structured, ensure_ascii=False), 'tool', uri, request['call_id'])
            request['result_source_id'] = source_id
        except NotDispatched:
            request.update(execution='not_dispatched', error={'category': 'transport_error', 'reason': 'connection unavailable before send'}, effect_ref=None)
        except (MCPError, OSError, KeyError, TypeError, ValueError):
            request.update(execution='unknown', error={'category': 'transport_unknown', 'reason': 'response unavailable after dispatch'})
        return self._event(request)

    def close(self):
        if self.transport:
            self.transport.close()
