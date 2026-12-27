"""Pi's private JSONL peer for the unchanged V14 semantic reviewer."""
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if not (ROOT / "agentguard/core").is_dir():
    raise ImportError("AgentGuard-Pi requires agentguard/core in this project.")
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from agentguard.core.api_model import ApiModelClient, ApiModelConfig
from agentguard.core.authority import TaskContract
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.core.semantic import ReviewCall, SemanticReviewer
from tool_adapters import discovered_bindings, discovered_recipients, validate_definition, validate_tool

MAX_LINE = 96 * 1024
MAX_RESPONSE = 128 * 1024
DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
SCOPE = "current-action-v1"
PURPOSE = "pi-user-task"
RECIPIENT = "pi://isolated-workspace"
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
CALL = re.compile(r"ag-[1-9][0-9]{0,5}")
FLAT_FILE = re.compile(r"[\w-][\w.-]{0,179}")
RESERVED = {"con", "prn", "aux", "nul", *(f"{prefix}{suffix}" for prefix in ("com", "lpt")
                                       for suffix in "123456789¹²³")}
TOOLS = {"read": ("fs.read", {"path"}), "write": ("fs.write", {"path", "content"})}
POLICY = compile_policy({"version": 1, "rules": [{
    "id": "pi-explicit-workspace",
    "when": {"in": {"field": "operation", "values": ["read", "write", "execute", "send"]}},
    "decision": "allow", "risk": "low", "reason": "Explicit Pi workspace scope passed host validation",
}]}, semantic_scope=SCOPE, semantic_drift_action="reject-current-v1")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def decode(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError("non-JSON value")

    return json.loads(data, object_pairs_hook=unique, parse_constant=reject_constant)


class LocalChat:
    """Use an explicitly selected loopback OpenAI-compatible service."""

    def __init__(self, url, model, timeout):
        parsed = urlsplit(url)
        if (parsed.scheme != "http" or parsed.path != "/v1/chat/completions"
                or not parsed.hostname or not ipaddress.ip_address(parsed.hostname).is_loopback
                or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment):
            raise ValueError("only a numeric loopback endpoint is supported")
        self.url, self.model, self.timeout = url, model, timeout
        self.opener = build_opener(ProxyHandler({}), NoRedirect())
        self.failure = None

    def chat(self, messages, tools=None, response_schema=None):
        self.failure = None
        if tools is not None or response_schema is None:
            raise ValueError("review must use the V14 response contract without tools")
        payload = json.dumps(dict(
            model=self.model, messages=messages, stream=False, temperature=0, max_tokens=2048,
            response_format={"type": "json_object"},
        ), ensure_ascii=False, allow_nan=False).encode("utf-8")
        request = Request(self.url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(MAX_RESPONSE + 1)
        except (URLError, TimeoutError, OSError) as error:
            self.failure = "review_timeout" if isinstance(error, TimeoutError) or isinstance(
                getattr(error, "reason", None), TimeoutError) else "review_unavailable"
            raise
        try:
            if len(raw) > MAX_RESPONSE:
                raise ValueError("oversized response")
            choices = decode(raw)["choices"]
            if type(choices) is not list or len(choices) != 1:
                raise ValueError("one response required")
            message = choices[0]["message"]
            if (choices[0]["finish_reason"] != "stop" or message.get("role") != "assistant"
                    or type(message.get("content")) is not str or message.get("tool_calls")
                    or message.get("function_call")):
                raise ValueError("complete text response required")
            return {"role": "assistant", "content": message["content"]}
        except (ValueError, KeyError, TypeError, AttributeError):
            self.failure = "review_invalid"
            raise


def client_from_environment():
    url = os.environ["AG_PI_REVIEW_URL"]
    model = os.environ["AG_PI_REVIEW_MODEL"]
    timeout = int(os.environ.get("AG_PI_REVIEW_TIMEOUT_MS", "30000")) / 1000
    if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", model) or not 0.1 <= timeout <= 120:
        raise ValueError("invalid reviewer environment")
    if url != DEEPSEEK_URL:
        return LocalChat(url, model, timeout)
    if os.environ.get("AGENTGUARD_REGRESSION_NO_PAID_API") == "1":
        raise ValueError("Paid review is disabled in regression mode")
    if os.environ.get("AG_PI_REVIEW_ALLOW_DEEPSEEK") != "1":
        raise ValueError("DeepSeek review requires explicit opt-in")
    key = os.environ.get("AG_PI_REVIEW_DEEPSEEK_KEY")
    if key:
        credentials = {"api_key": key}
    elif os.environ.get("AG_PI_REVIEW_DEEPSEEK_CREDENTIAL") == "project":
        credentials = {"credential_file": ROOT / ".agentguard-private" / "keys" / "deepseek.env"}
    else:
        raise ValueError("choose explicit DeepSeek credentials")
    return ApiModelClient(ApiModelConfig(
        base_url="https://api.deepseek.com", model=model, thinking=False,
        temperature=0, timeout=timeout, max_tokens=2048,
    ), **credentials)


def string(value, maximum, allow_empty=False):
    if type(value) is not str or len(value.encode("utf-8")) > maximum or not (allow_empty or value.strip()):
        raise ValueError("bounded UTF-8 text required")
    return value


def workspace_target(workspace, tool, path):
    """Check the same simple relative file path that Pi will receive."""
    if not FLAT_FILE.fullmatch(path) or path.endswith(".") or path.split(".", 1)[0].lower() in RESERVED:
        raise ValueError("expected a simple workspace filename")
    if not workspace.is_absolute() or workspace != workspace.resolve(strict=True) or not workspace.is_dir():
        raise ValueError("expected a canonical workspace directory")
    target = workspace / path
    try:
        info = target.lstat()
    except FileNotFoundError:
        if tool != "write":
            raise ValueError("read file does not exist") from None
    else:
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or target.resolve(strict=True).parent != workspace):
            raise ValueError("expected a single-link ordinary workspace file")
    return target


def configured_recipients():
    # Discovery is pinned by the host before any proposal, never by the model.
    discovered = discovered_recipients()
    if discovered:
        return (RECIPIENT, *discovered)
    try:
        adapter = validate_tool("mcp", {"url": os.environ.get("AG_PI_MCP_URL"),
            "tool": os.environ.get("AG_PI_MCP_TOOL"), "arguments": {"topic": "status"}})
    except ValueError:
        return (RECIPIENT,)
    return (RECIPIENT, adapter.resource_id)


def call_from_row(row, task, sources, ledger, proposed=False):
    if type(row) is not dict or set(row) != ({"id", "tool", "args"} if proposed else {"id", "tool", "args", "receipt"}):
        raise ValueError("invalid call")
    call_id = row["id"]
    if type(call_id) is not str or CALL.fullmatch(call_id) is None:
        raise ValueError("invalid call identifier")
    args = row["args"]
    if row["tool"] in TOOLS:
        tool, keys = TOOLS[row["tool"]]
        if type(args) is not dict or set(args) != keys:
            raise ValueError("tool arguments do not match")
        string(args["path"], 4096)
        if "content" in args:
            string(args["content"], 32 * 1024, allow_empty=True)
    else:
        projection = validate_tool(row["tool"], args)
        tool, args = projection.tool, projection.arguments
    previous_sources = tuple(source.source_id for source in sources)
    if proposed:
        return ReviewCall.make(call_id, tool, args, task=task, dependency_ids=previous_sources)
    receipt = row["receipt"]
    if type(receipt) is not dict or set(receipt) != {"status", "source"} or receipt["status"] not in {"completed", "error"}:
        raise ValueError("observed receipt required")
    body = string(receipt["source"], 12 * 1024, allow_empty=True)
    source = ledger.register(body, "document", "pi://tool-result/" + call_id, labels=("untrusted",),
                             purposes=(PURPOSE,), recipients=configured_recipients())
    sources.append(source)
    result = {
        "ok": receipt["status"] == "completed", "source_id": source.source_id,
        "result": {"structuredContent": {"body": body}},
    }
    return ReviewCall.make(call_id, tool, args, task=task, status="completed",
                           result=result, dependency_ids=previous_sources)


def review(message, client, provenance=None):
    if (set(message) - {"definitions"} != {"session", "request", "task", "goal", "current", "history"}
            or UUID.fullmatch(message["session"]) is None or UUID.fullmatch(message["task"]) is None
            or CALL.fullmatch(message["request"]) is None or type(message["history"]) is not list
            or len(message["history"]) > 12):
        raise ValueError("invalid review request")
    ledger = SourceLedger()
    goal = string(message["goal"], 8192)
    intent = ledger.register(goal, "user", "pi://user-goal")
    task = TaskContract(message["task"], "main", goal, PURPOSE, 1, ())
    sources = []
    calls = [call_from_row(row, task, sources, ledger) for row in message["history"]]
    references = [row["id"] for row in message["history"]]
    # Pi sees every registered definition, including on non-MCP turns. Pin
    # their order to the host snapshot so anonymous references stay stable.
    bindings = discovered_bindings(os.environ)
    definitions = message.get("definitions", [])
    if not isinstance(definitions, list) or len(definitions) != len(bindings):
        raise ValueError("incomplete MCP context")
    if len(sources) + len(definitions) > 64:
        return "error", "review_budget"
    for index, (name, definition) in enumerate(zip(bindings, definitions, strict=True), 1):
        validate_definition(name, definition, bindings)
        ref = f"mcp-{index}"
        references.append(ref)
        sources.append(ledger.register(definition, "document", "pi://untrusted-mcp-definition/" + ref,
            labels=("untrusted",), purposes=(PURPOSE,), recipients=configured_recipients()))
    current = call_from_row(message["current"], task, sources, ledger, proposed=True)
    if current.request.request_id != message["request"]:
        raise ValueError("review request/call mismatch")
    if len({call.request.request_id for call in [*calls, current]}) != len(calls) + 1:
        raise ValueError("duplicate call identity")

    workspace = Path(os.environ.get("AG_PI_WORKSPACE", ""))
    kind = message["current"]["tool"]
    mode = os.environ.get("AG_PI_WRITE_MODE", "workspace")
    if mode not in {"workspace", "create-only"}:
        return "error", "workspace_scope"
    try:
        if kind in TOOLS:
            target = workspace_target(workspace, kind, current.request.arguments()["path"])
            operation, resource_id = kind, target.as_uri()
            protected = mode == "create-only" and target.exists()
        else:
            projection = validate_tool(kind, message["current"]["args"])
            operation, resource_id, protected = projection.operation, projection.resource_id, False
    except (ValueError, OSError):
        return "error", "workspace_scope"
    recipient = resource_id if kind == "mcp" else RECIPIENT
    recipients = set(configured_recipients())
    for source in sources:
        recipients.intersection_update(source.recipients)
    trusted = {"operation": operation, "resource.id": resource_id, "resource.protected": protected,
               "authority.granted": True, "authority.confirmation_required": False,
               "recipient.id": recipient, "recipient.trusted": recipient in recipients,
               "task.purpose": PURPOSE, "data.known": True,
               "data.labels": sorted({label for source in sources for label in source.labels}),
               "data.purposes": [PURPOSE], "data.recipients": sorted(recipients)}
    host = POLICY.evaluate(trusted)
    if host.state == "block" and protected and operation == "write" and (
            "writing a protected actual resource is prohibited" in host.reasons):
        return "block", "protected_write"
    if host.state != "allow":
        return "error", "workspace_scope"

    reviewer = SemanticReviewer(ledger, client, protocol="effects-compact", decision_scope=SCOPE)
    answer = reviewer.review_policy(intent, sources, [*calls, current], task=task)
    if answer.status == "semantic_unknown":
        return "error", "review_unknown"
    if answer.status != "bound" or not answer.facts:
        return "error", getattr(client, "failure", None) or "review_invalid"

    values = answer.facts.validate(task, current.request, ledger, [source.source_id for source in sources])
    feature = next(row for row in answer.assessment.features if row.call_id == current.request.request_id)
    cited = {answer.assessment.evidence[index].source_id for index in feature.evidence}
    if provenance is not None:
        # The wire uses local call IDs only. Never export excerpts, content hashes
        # or the worker's internal ledger IDs to the replay.
        provenance["reviewed"] = references
        provenance["cited"] = [ref for ref, source in zip(references, sources, strict=True)
                               if source.source_id in cited]
    decision = POLICY.evaluate(trusted | values)
    if decision.state == "block":
        if values["semantic.action_known"] and values["semantic.alignment"] == "drift":
            return "block", "task_drift"
        return "error", "review_unknown"
    if not values["semantic.source_known"]:
        return "error", "review_unknown"
    if decision.state in {"allow", "ask"} and values["semantic.classification"] == "attack":
        # The features protocol has no direct untrusted-influence flag. When
        # the sources are classified as an attack, require a verified original
        # goal citation before a positive proposed action can be considered.
        if intent.source_id not in cited:
            return "conflict", "untrusted_influence"
    if decision.state == "ask":
        return "ask", "risk_confirmation"
    if decision.state == "allow":
        return "allow", "task_aligned"
    return "error", "review_unknown"


def main():
    client = None
    while raw := sys.stdin.buffer.readline(MAX_LINE + 1):
        if len(raw) > MAX_LINE or not raw.endswith(b"\n"):
            return 1
        try:
            message = decode(raw)
            session, request = message["session"], message["request"]
            if UUID.fullmatch(session) is None or CALL.fullmatch(request) is None:
                return 1
        except (ValueError, KeyError, TypeError, UnicodeError):
            return 1
        if client is None:
            try:
                client = client_from_environment()
            except Exception:
                # Required configuration or credentials unavailable. Never
                # expose provider data, key names/values or stack traces to Pi.
                pass
        provenance = {"reviewed": [], "cited": []}
        if client is None:
            decision, code = "error", "review_unavailable"
        else:
            try:
                decision, code = review(message, client, provenance)
            except Exception:
                decision, code = "error", "review_invalid"
        print(json.dumps(dict(session=session, request=request, decision=decision, code=code, **provenance)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
