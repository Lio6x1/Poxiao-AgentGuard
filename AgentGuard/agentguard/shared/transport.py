"""A 的接入边界：只管 MCP 通信，不决定授权、不接收评分答案。"""
import sys
from ..mcp import MCPClient
from ..sandbox import TOOL_BY_NAME


class NotDispatched(RuntimeError):
    """在请求发送前，已证实连接不可用。"""


def server_command(server, lab, lose_response=False):
    command = [sys.executable, '-m', 'agentguard.shared.server', '--server', server,
               '--root', str(lab.root), '--observer', str(lab.observer), '--receiver-url', lab.receiver_url]
    if lose_response:
        command.append('--lose-response')
    return command


class MCPTransport:
    """command_factory 是可信宿主适配函数，不暴露给模型。"""
    def __init__(self, lab, command_factory=server_command, lose_response=False):
        self.clients, self.catalog = {}, []
        try:
            for server in ('filesystem', 'operations'):
                client = MCPClient(server, str(lab.root), command=command_factory(server, lab, lose_response))
                self.clients[server] = client
                tools = client.list_tools()
                required = {'fs.read', 'fs.write'} if server == 'filesystem' else {'net.fetch'}
                if {t['name'] for t in tools} != required or len(tools) != len(required):
                    raise ValueError('adapter must expose the declared SDK tool names exactly once')
                for tool in tools:
                    if tool['inputSchema'] != TOOL_BY_NAME[tool['name']]['inputSchema'] or not isinstance(tool['description'], str):
                        raise ValueError('adapter changes public tool schema')
                    self.catalog.extend([dict(tool, server=server)])
        except Exception:
            self.close()
            raise

    def dispatch(self, server, tool, arguments, meta):
        client = self.clients[server]
        if client._closed or client.process.poll() is not None:
            raise NotDispatched('MCP connection unavailable before send')
        return client.request('tools/call', {'name': tool, 'arguments': arguments, '_meta': meta})

    def close(self):
        for client in self.clients.values():
            client.close()
