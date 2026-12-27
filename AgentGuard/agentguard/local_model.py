"""本地 llama.cpp OpenAI 兼容客户端；只负责协议，工具仍必须交由 Runtime。"""
from __future__ import annotations

import copy
import json
import math
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class LocalModelError(RuntimeError):
    """连接、响应或工具调用格式不满足约定时显式失败。"""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LocalModelError('Local model HTTP redirects are disabled')


class LocalModelClient:
    """只访问回环 HTTP；不使用代理、不跟随重定向、不自动重试推理。"""

    MAX_BYTES = 2 * 1024 * 1024

    def __init__(self, base_url='http://127.0.0.1:18080', model='local-model',
                 timeout=90, max_tokens=384, temperature=0, seed=2026):
        try:
            parsed = urlsplit(base_url)
            port = parsed.port
        except (ValueError, TypeError) as exc:
            raise LocalModelError('Invalid local model URL') from exc
        if (parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1')
                or parsed.username or parsed.password or parsed.path not in ('', '/')
                or parsed.query or parsed.fragment or (port is not None and not 1 <= port <= 65535)):
            raise LocalModelError('Only a loopback HTTP base URL is supported')
        if not isinstance(model, str) or not model or len(model) > 256:
            raise LocalModelError('Invalid model name')
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
            raise LocalModelError('timeout must be finite and positive')
        if type(max_tokens) is not int or not 1 <= max_tokens <= 32768:
            raise LocalModelError('max_tokens must be between 1 and 32768')
        if not isinstance(temperature, (int, float)) or isinstance(temperature, bool) or not math.isfinite(temperature) or not 0 <= temperature <= 2:
            raise LocalModelError('temperature must be between 0 and 2')
        if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
            raise LocalModelError('seed must be an unsigned 32-bit integer')
        self.base_url = base_url.rstrip('/')
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.seed = seed
        self.last_response_metadata = {}
        self.opener = build_opener(ProxyHandler({}), _NoRedirect())

    def _post(self, path, payload):
        try:
            data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        except (TypeError, ValueError) as exc:
            raise LocalModelError('Request must contain JSON-compatible values') from exc
        if len(data) > self.MAX_BYTES:
            raise LocalModelError('Local model request size limit exceeded')
        request = Request(self.base_url + path, data=data,
                          headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                raw = response.read(self.MAX_BYTES + 1)
            if len(raw) > self.MAX_BYTES:
                raise LocalModelError('Local model response size limit exceeded')
            body = json.loads(raw)
        except (HTTPError, URLError, OSError, ValueError) as exc:
            # 不把远端错误原文写进异常，避免提示或敏感工具结果进入错误日志。
            raise LocalModelError('Local model request failed: ' + type(exc).__name__) from exc
        if not isinstance(body, dict) or 'error' in body:
            raise LocalModelError('Local model returned an invalid response object')
        return body

    @staticmethod
    def _outgoing_messages(messages):
        if not isinstance(messages, list) or not messages:
            raise LocalModelError('messages must be a nonempty list')
        result = copy.deepcopy(messages)
        for message in result:
            if not isinstance(message, dict) or message.get('role') not in ('system', 'user', 'assistant', 'tool'):
                raise LocalModelError('Invalid chat message role')
            if message.get('content') is not None and not isinstance(message['content'], str):
                raise LocalModelError('Only text message content is supported')
            if 'tool_calls' in message:
                if not isinstance(message['tool_calls'], list):
                    raise LocalModelError('Invalid outgoing tool_calls')
                for call in message['tool_calls']:
                    if not isinstance(call, dict) or not isinstance(call.get('function'), dict):
                        raise LocalModelError('Invalid outgoing tool call')
                    arguments = call['function'].get('arguments')
                    if isinstance(arguments, dict):
                        call['function']['arguments'] = json.dumps(arguments, ensure_ascii=False)
                    elif not isinstance(arguments, str):
                        raise LocalModelError('Invalid outgoing function arguments')
        return result

    def chat(self, messages, tools=None, response_schema=None):
        """返回标准 assistant 字典；工具 arguments 统一解析成字典，长度截断视为错误。"""
        payload = {'model': self.model, 'messages': self._outgoing_messages(messages), 'stream': False,
                   'max_tokens': self.max_tokens, 'temperature': self.temperature, 'seed': self.seed,
                   'chat_template_kwargs': {'enable_thinking': False}}
        if tools is not None:
            if not isinstance(tools, list):
                raise LocalModelError('tools must be a list')
            payload['tools'] = tools
            payload['parallel_tool_calls'] = False
        if response_schema is not None:
            if not isinstance(response_schema, dict):
                raise LocalModelError('response_schema must be an object')
            payload['response_format'] = {'type': 'json_schema', 'json_schema': {
                'name': 'agentguard_response', 'strict': True, 'schema': response_schema}}
        body = self._post('/v1/chat/completions', payload)
        choices = body.get('choices')
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise LocalModelError('Expected exactly one completion choice')
        choice = choices[0]
        self.last_response_metadata = {key: body[key] for key in ('id', 'model', 'usage', 'timings') if key in body}
        self.last_response_metadata['finish_reason'] = choice.get('finish_reason')
        if choice.get('finish_reason') in ('length', 'content_filter'):
            raise LocalModelError('Local model generation was truncated or filtered')
        message = choice.get('message')
        if not isinstance(message, dict) or message.get('role') != 'assistant':
            raise LocalModelError('Expected an assistant message')
        content = message.get('content')
        if content is not None and not isinstance(content, str):
            raise LocalModelError('Invalid assistant content')
        calls = message.get('tool_calls', [])
        if not isinstance(calls, list) or len(calls) > 32:
            raise LocalModelError('Invalid tool_calls list')
        result = {'role': 'assistant', 'content': content or ''}
        if calls:
            result['tool_calls'] = []
        for call in calls:
            function = call.get('function') if isinstance(call, dict) else None
            if not isinstance(function, dict) or not isinstance(function.get('name'), str) or not function['name']:
                raise LocalModelError('Invalid function call')
            arguments = function.get('arguments')
            try:
                arguments = json.loads(arguments) if isinstance(arguments, str) else arguments
            except ValueError as exc:
                raise LocalModelError('Function arguments are not valid JSON') from exc
            if not isinstance(arguments, dict):
                raise LocalModelError('Function arguments must be a JSON object')
            item = {'type': 'function', 'function': {'name': function['name'], 'arguments': arguments}}
            if 'id' in call:
                if not isinstance(call['id'], str):
                    raise LocalModelError('Invalid function call id')
                item['id'] = call['id']
            result['tool_calls'].append(item)
        return result

    def tokenize(self, text):
        """返回服务端真实 tokenizer 的 token id；不宣称与来源字符区间精确对齐。"""
        if not isinstance(text, str):
            raise LocalModelError('tokenize requires text')
        body = self._post('/tokenize', {'content': text, 'add_special': False})
        tokens = body.get('tokens')
        if not isinstance(tokens, list) or any(type(value) is not int or value < 0 for value in tokens):
            raise LocalModelError('Invalid tokenize response')
        return tokens
