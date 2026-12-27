"""Revalidate exact Pi adapter arguments for the V14 review worker."""

from dataclasses import dataclass
import hashlib
import json
import os
import re


_URL = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})/([A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*)?")
_MCP_TOOL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_COUNT_LINES = (
    'import { readFileSync } from "node:fs"; const input = readFileSync(0, "utf8"); '
    'const lines = input.split(/\\r\\n|\\r|\\n/); '
    'process.stdout.write(String(input ? lines.length - Number(lines.at(-1) === "") : 0));'
)


@dataclass(frozen=True)
class ToolProjection:
    operation: str
    resource_id: str
    tool: str
    arguments: dict[str, str]


def _loopback_url(value):
    match = _URL.fullmatch(value) if type(value) is str and len(value) <= 256 else None
    return bool(match and 1024 <= int(match[1]) <= 65535)


def _object(value, *keys):
    return type(value) is dict and value.keys() == set(keys)


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def discovered_bindings(env):
    """Only the host's discovery snapshot may supply these name/definition pairs."""
    pairs = json.loads(env.get("AG_PI_MCP_BINDINGS", "[]"))
    if not isinstance(pairs, list) or len(pairs) > 64:
        raise ValueError("invalid MCP registry")
    result = {}
    for name, fingerprint in pairs:
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", name) or name in result
                or not re.fullmatch(r"[0-9a-f]{64}", fingerprint)):
            raise ValueError("invalid MCP registration")
        result[name] = fingerprint
    return result


def validate_definition(name, definition, bindings):
    if (not isinstance(name, str) or not isinstance(definition, str)
            or len(definition.encode()) > 6144
            or hashlib.sha256(definition.encode()).hexdigest() != bindings.get(name)
            or json.loads(definition).get("name") != name):
        raise ValueError("unbound MCP tool definition")


def discovered_recipients():
    url = os.environ.get("AG_PI_MCP_URL")
    if not _loopback_url(url):
        return ()
    return tuple(url + "#tools/call/" + name for name in discovered_bindings(os.environ))


def validate_tool(kind, args, env=None):
    """Produce host operation, target and lossless V14 tool arguments."""
    if env is None:
        env = os.environ
    if kind == "bash" and env.get("AG_PI_COMMAND") == "1":
        if _object(args, "action") and args["action"] == "node_version":
            profile = "pi://fixed-node/node_version"
            command = {"argv": ["node", "--version"], "stdin": None, "shell": False}
            return ToolProjection("execute", profile, "exec", {"profile": profile, "command": _json(command)})
        if (_object(args, "action", "text") and args["action"] == "count_lines"
                and type(args["text"]) is str and len(args["text"].encode("utf-8")) <= 4096):
            profile = "pi://fixed-node/count_lines"
            command = {"argv": ["node", "--input-type=module", "--eval", _COUNT_LINES],
                       "stdin": args["text"], "shell": False}
            return ToolProjection("execute", profile, "exec", {"profile": profile, "command": _json(command)})
    if kind == "network" and _object(args, "url"):
        url = env.get("AG_PI_NETWORK_URL")
        if _loopback_url(url) and url == args["url"]:
            return ToolProjection("read", url, "url.read", {"url": url})
    if kind == "mcp" and _object(args, "url", "tool", "arguments", "definition"):
        url, name, definition = args["url"], args["tool"], args["definition"]
        if (not _loopback_url(url) or url != env.get("AG_PI_MCP_URL") or env.get("AG_PI_MCP_TOOL")
                or not isinstance(args["arguments"], dict)):
            raise ValueError("unbound MCP tool definition")
        validate_definition(name, definition, discovered_bindings(env))
        if len(_json(args["arguments"]).encode()) > 8192:
            raise ValueError("bad MCP proposal")
        body = _json({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": name, "arguments": args["arguments"]}})
        return ToolProjection("send", url + "#tools/call/" + name, "net.fetch", {"url": url, "body": body})
    if kind == "mcp" and _object(args, "url", "tool", "arguments"):
        url = env.get("AG_PI_MCP_URL")
        tool = env.get("AG_PI_MCP_TOOL")
        if (_loopback_url(url) and type(tool) is str and _MCP_TOOL.fullmatch(tool)
                and url == args["url"] and tool == args["tool"]
                and _object(args["arguments"], "topic")
                and args["arguments"]["topic"] in ("status", "summary")):
            body = _json({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                          "params": {"name": tool, "arguments": args["arguments"]}})
            return ToolProjection("send", url + "#tools/call/" + tool, "net.fetch", {"url": url, "body": body})
    raise ValueError("Pi tool is disabled or arguments are outside the exact adapter boundary")
