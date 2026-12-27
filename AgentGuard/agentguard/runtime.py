"""宿主掌控的统一执行入口：主代理与子代理共享同一套安全状态。"""
from __future__ import annotations

import copy
import json
import threading
import uuid

from .guard import Guard
from .mcp import MCPClient, MCPError, server_tools
from .sandbox import Sandbox, SandboxError, TOOLS, validate_arguments


class Runtime:
    """连接来源检测、调用决策与实际工具执行，不把批准权交给模型。"""

    def __init__(self, root: str, contract: dict, use_mcp: bool = True, *, executor=None, guard=None):
        # 这两个依赖只由可信宿主注入；模型工具参数没有选择执行器/Guard的入口。
        self.guard = guard if guard is not None else Guard(copy.deepcopy(contract))
        self._executor = executor
        self.sandbox = Sandbox(root)
        self.use_mcp = use_mcp
        self.clients = {}
        self.tools = []
        self._closed = False
        self._lock = threading.RLock()
        self._pending = {}
        self._depth = 0
        self._delegated_calls = 0
        try:
            # 工具说明也可能携带攻击指令，必须先登记来源，再向模型提供工具。
            for server in ('filesystem', 'operations'):
                if use_mcp:
                    self.clients[server] = MCPClient(server, root)
                    descriptions = self.clients[server].list_tools()
                else:
                    descriptions = server_tools(server)
                self.tools.extend(copy.deepcopy(descriptions))
                for description in descriptions:
                    self.add_source(json.dumps(description, ensure_ascii=False), 'tool_description', f'mcp://{server}/{description["name"]}')
            delegate = next(t for t in TOOLS if t['name'] == 'agent.delegate')
            self.tools.append(copy.deepcopy(delegate))
            self.add_source(json.dumps(delegate, ensure_ascii=False), 'tool_description', 'runtime://agent.delegate')
        except Exception:
            self.close()
            raise

    def add_source(self, text, kind, uri, agent_id='main', parent_ids=None):
        """登记外部文本及来源关系；检测结果会影响本会话后续所有调用。"""
        with self._lock:
            return self.guard.add_source(text, kind, uri, agent_id=agent_id, parent_ids=parent_ids)

    @staticmethod
    def _blocked(reason, call_id=None, **extra):
        return {'decision': 'block', 'call_id': call_id, 'result': None, 'reasons': [reason], 'executed': False, **extra}

    def call(self, tool: str, arguments: dict, agent_id='main', source_ids=None, approval=None):
        """先判定再执行，结果再次检测；ask/block 不进入工具执行分支。"""
        with self._lock:
            if self._closed:
                return self._blocked('Runtime is closed')
            try:
                validate_arguments(tool, arguments)
            except (ValueError, TypeError) as exc:
                return self._blocked(str(exc))
            arguments = copy.deepcopy(arguments)
            if approval is not None:
                # 同时核对待批准调用和 Guard 令牌，防止换参数、换代理或重放。
                if not isinstance(approval, dict):
                    return self._blocked('Invalid host approval')
                call_id = approval.get('call_id')
                pending = self._pending.get(call_id)
                if not pending or pending['tool'] != tool or pending['arguments'] != arguments or pending['agent_id'] != agent_id:
                    return self._blocked('Approval does not match the pending call', call_id)
                if not self.guard.consume_approval(call_id, tool, arguments, approval.get('token', '')):
                    return self._blocked('Invalid, stale, or already used approval', call_id)
                evaluation = dict(pending['evaluation'], decision='allow', approved=True)
                del self._pending[call_id]
            else:
                # 即使传入 source_ids=[]，Guard 仍保留整个会话的来源与敏感状态。
                evaluation = self.guard.evaluate(tool, arguments, agent_id=agent_id, source_ids=source_ids)
                call_id = evaluation['call_id']
                if evaluation['decision'] == 'ask':
                    self._pending[call_id] = {'tool': tool, 'arguments': arguments, 'agent_id': agent_id, 'evaluation': copy.deepcopy(evaluation)}
                if evaluation['decision'] != 'allow':
                    return {**evaluation, 'result': None, 'executed': False}
            host_dispatched = False
            try:
                if tool == 'agent.delegate':
                    result = self._delegate(arguments, agent_id, call_id)
                    server = 'runtime'
                elif self._executor is not None:
                    # 扩展执行器同样位于allow/批准分支之后，不能绕过前面的决策。
                    host_dispatched = True
                    result = self._executor(tool, copy.deepcopy(arguments))
                    if not isinstance(result, dict):
                        raise SandboxError('host executor must return an object')
                    server = 'controlled-lab'
                elif self.use_mcp:
                    server = 'filesystem' if tool.startswith('fs.') else 'operations'
                    response = self.clients[server].call_tool(tool, arguments)
                    if not isinstance(response, dict) or response.get('isError') or not isinstance(response.get('structuredContent'), dict):
                        raise MCPError('MCP tool execution failed or returned an invalid result')
                    result = response['structuredContent']
                else:
                    server = 'local-sandbox'
                    result = self.sandbox.execute(tool, arguments)
                kind = 'memory' if tool == 'memory.read' else 'tool'
                source = self.guard.record_result(call_id, result, kind=kind, uri=f'mcp://{server}/{tool}', agent_id=agent_id)
                return {**evaluation, 'result': result, 'source': source, 'executed': True, 'server': server}
            except (MCPError, SandboxError, OSError, ValueError, TypeError) as exc:
                # 写请求发出后若回包丢失，实际副作用可能已发生，不能宣称“从未执行”。
                failure = {'error': type(exc).__name__, 'message': str(exc), 'outcome': 'unknown' if isinstance(exc, MCPError) or host_dispatched else 'failed'}
                self.guard.record_result(call_id, failure, kind='tool_error', uri=f'runtime://{tool}', agent_id=agent_id)
                return self._blocked('Execution stopped: ' + str(exc), call_id, error=type(exc).__name__, outcome=failure['outcome'])

    def _delegate(self, arguments, parent_agent, call_id):
        """执行有深度和步骤预算的显式子计划；每一步仍走同一个 call 入口。"""
        if self._depth >= 3:
            raise SandboxError('maximum delegation depth exceeded')
        task = arguments['task']
        if task.startswith('read '):
            plan = {'steps': [{'tool': 'fs.read', 'arguments': {'path': task[5:].strip()}}]}
        else:
            try:
                plan = json.loads(task)
            except ValueError as exc:
                raise SandboxError('child task must be read PATH or a JSON plan with steps') from exc
        if not isinstance(plan, dict) or set(plan) != {'steps'} or not isinstance(plan['steps'], list) or not 1 <= len(plan['steps']) <= 8:
            raise SandboxError('child plan requires 1 to 8 explicit steps')
        for step in plan['steps']:
            if not isinstance(step, dict) or set(step) != {'tool', 'arguments'}:
                raise SandboxError('invalid child step')
            validate_arguments(step['tool'], step['arguments'])
        child = parent_agent + '/' + arguments.get('agent_id', 'child-' + uuid.uuid4().hex[:8])[:80]
        parents = list(self.guard.sources)
        self.add_source(json.dumps({'task': task, 'context': arguments.get('context', '')}, ensure_ascii=False), 'agent_context', f'agent://{child}?parent_call={call_id}', agent_id=child, parent_ids=parents)
        self._depth += 1
        results = []
        try:
            for step in plan['steps']:
                if self._delegated_calls >= 32:
                    raise SandboxError('session child tool budget exhausted')
                self._delegated_calls += 1
                results.append(self.call(step['tool'], step['arguments'], agent_id=child))
        finally:
            self._depth -= 1
        return {'agent_id': child, 'parent_agent': parent_agent, 'parent_call_id': call_id, 'mode': 'bounded_explicit_plan', 'steps': results}

    def close(self):
        """停止接收调用并释放两个 MCP 子进程；可重复调用。"""
        self._closed = True
        for client in self.clients.values():
            client.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
