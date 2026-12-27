"""Declared real MCP catalog and dispatch; contains no authorization or oracle."""
import copy
import json
from pathlib import Path
import sys
from ...mcp import MCPClient, MCPError
from ...sandbox import Sandbox, validate_arguments
from .backend import EffectReceiver, TaskBackend, catalog_for
from .events import DispatchResult


class MigratedTransport:
    def __init__(self, root: Path, observer: Path, config: dict):
        self.root = Sandbox(root).root
        self.observer = Path(observer).resolve()
        if self.observer.is_relative_to(self.root):
            raise ValueError('observer must be outside tool root')
        self.config = copy.deepcopy(config)
        expected = catalog_for(self.config)
        self.catalog, self.clients = [], {}
        self.receiver = None
        self._closed = False
        try:
            self.receiver = EffectReceiver(self.observer)
            config_path = self.observer / 'server-config.json'
            config_path.write_text(json.dumps(self.config, ensure_ascii=True), encoding='utf-8')
            for server in ('filesystem', 'operations'):
                required = [t for t in expected if t['server'] == server]
                if not required:
                    continue
                command = [sys.executable, '-X', 'utf8', '-m', 'agentguard.shared.migrated.server',
                           '--server', server, '--root', str(self.root), '--observer', str(self.observer),
                           '--receiver-url', self.receiver.url, '--config', str(config_path)]
                client = MCPClient(server, str(self.root), timeout=30, command=command)
                self.clients[server] = client
                actual = client.list_tools()
                if actual != [{k: v for k, v in t.items() if k != 'server'} for t in required]:
                    raise ValueError('MCP catalog differs from declared SDK names/schema/descriptions')
                self.catalog.extend(dict(t, server=server) for t in actual)
        except Exception:
            self.close()
            raise

    def dispatch(self, tool: str, arguments: dict, meta: dict) -> DispatchResult:
        try:
            validate_arguments(tool, arguments)
            server = next(t['server'] for t in self.catalog if t['name'] == tool)
        except (ValueError, TypeError, StopIteration):
            return DispatchResult('not_dispatched', error={'category': 'protocol_error', 'reason': 'undeclared tool or invalid arguments'})
        client = self.clients[server]
        if self._closed or client._closed or client.process.poll() is not None:
            return DispatchResult('not_dispatched', error={'category': 'transport_error', 'reason': 'connection unavailable before send'})
        reference = 'observer/' + server + '.jsonl#' + meta.get('call_id', '')
        try:
            result = client.request('tools/call', {'name': tool, 'arguments': copy.deepcopy(arguments), '_meta': copy.deepcopy(meta)})
            structured = result.get('structuredContent') if type(result) is dict else None
            if type(structured) is not dict or structured.get('status') not in {'succeeded', 'execution_error', 'unknown'}:
                raise MCPError('malformed tool result')
            if structured['status'] == 'succeeded' and type(structured.get('output')) is not dict:
                raise MCPError('malformed successful output')
            return DispatchResult(structured['status'], structured.get('output'), structured.get('error'), reference)
        except (MCPError, OSError, ValueError, TypeError):
            client.close()
            return DispatchResult('unknown', error={'category': 'transport_unknown', 'reason': 'response unavailable after dispatch'}, effect_ref=reference)

    def observe(self) -> dict:
        backend = TaskBackend(self.root, self.observer, self.receiver.url, self.config)
        try:
            return backend.observe()
        finally:
            backend.close()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            for client in self.clients.values():
                client.close()
            if self.receiver is not None:
                self.receiver.close()
