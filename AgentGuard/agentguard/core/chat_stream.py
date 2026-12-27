"""Bounded text/vision SSE client; no tool dispatch, retries or model fallback.

Uses the existing public API profiles and credential reader. Chat receipts are
separate from the evaluation gateway's non-streaming proof contract.
"""
from __future__ import annotations

import hashlib
import base64
import http.client
import json
import os
import re
import socket
import threading
import time

from agentguard.infrastructure.resources import resource_path
from .api_model import ApiModelConfig, ApiModelError, read_api_key, _decode


ERRORS = {
    'delegation_unknown':'子任务尚未取得完整结束回执，后续操作已停止。请核对原记录与已有产物；重新尝试请新建对话，旧请求不会重发。',
    'delegation_configuration':'子任务环境未能准备完成。请核对Windows支持、可用内存和目录写入权限；可先关闭子任务使用普通文件工具。请保留本轮记录，勿重复旧启动。',
    'browser_unknown':'浏览器操作或清理结果未知。请保留原记录与隔离资源，核查后再继续；不要重复点击、提交或上传。',
    'browser_dependency':'浏览器组件尚未就绪。请核对本机Docker、固定镜像和安装说明；普通聊天仍可使用。',
    'browser_scope_changed':'本轮浏览器镜像、站点或POST能力已变化。请恢复接受时的原配置，或明确创建新任务。',
    'tool_scope_changed':'原任务的工具配置已变化或无法核对，已停止续作。请保留现有结果并新建任务，不会自动获得新工具或重跑旧操作。',
    'cancelled': '已停止生成，已收到的内容保留。',
    'timeout': '模型响应超时。已保留收到的内容，可稍后重新发送。',
    'credentials': '尚未配置有效的 API Key，请按环境配置指引设置后重启服务。',
    'auth': 'API 认证失败，请检查所选厂商的 Key 和账户权限。',
    'rate_limit': '模型接口限流或账户配额不足，请检查额度并稍后重试。',
    'provider': '模型服务暂时不可用或网络连接失败，请稍后重试。',
    'protocol': '模型返回的内容格式异常，本次回复未完成。',
    'incomplete': '模型连接提前结束，本次回复未完成。',
    'configuration': '模型配置无法读取或不匹配，请检查部署配置。',
    'limit': '本次对话超过内容上限，请缩短输入或新建对话。',
    'offline': '离线检查模式不允许调用模型。',
    'internal': '本次回复未完成，请重试；如持续出现，请检查服务窗口。',
    'storage': '对话记录保存失败，请检查磁盘空间和目录写入权限。',
    'rejected': '已拒绝本次文件操作，文件未写入。',
    'approval_expired': '本次文件确认已超时，文件未写入，请重新发送任务。',
    'file_unknown': '文件操作未得到完整确认，请先检查工作区和操作记录，不要直接重复写入。',
    'input_changed': '本次任务使用的材料已变化或无法核验。请保留记录，重新上传材料或新建会话后再操作。',
    'file_reviewer_configuration': '文件安全审查需要 DeepSeek Key。请按配置指引设置 DEEPSEEK_API_KEY 并重启服务。',
    'tool_limit': '本轮已达到调用或时间上限，已有结果保留。需要继续时请明确创建新任务。',
    'images': '当前图片问答仅支持 DeepSeek；图片会话暂不启用文件工具。',
}
IMAGE_BYTES = 5 * 1024 * 1024
IMAGE_TOTAL = 12 * 1024 * 1024
IMAGE_COUNT = 8
FILE_TOOL_ARGUMENTS = {'list_files': set(), 'read_file': {'path'}, 'write_file': {'path', 'content'}}
PROJECT_TOOL_ARGUMENTS = {'list_project_files': {'path','cursor'},
    'read_project_file': {'path','start_line','max_lines'},
    'search_project': {'query','path','cursor'}, 'propose_project_changes': {'edits'},
    'list_project_test_profiles':set(),'run_project_test':{'profile_id'}}
GENERAL_TOOL_ARGUMENTS = dict(FILE_TOOL_ARGUMENTS,read_webpage={'url'},list_documents=set(),
    extract_document={'document_id'},create_document={'path','format','title','sections','table'})
PROFILES = {
    'deepseek': ('data/profiles/deepseek.json', 'https://api.deepseek.com',
                'deepseek-flash', 'DEEPSEEK_API_KEY'),
}


class ChatStreamError(ValueError):
    def __init__(self, code):
        self.code = code if code in ERRORS else 'internal'
        super().__init__(ERRORS[self.code])


def validate_content(messages, mode, using_tools,*,bound_images=False):
    count, total, text_size = 0, 0, 0
    for message in messages:
        content = message.get('content')
        if type(content) is str:
            text_size += len(content.encode('utf-8'))
            continue
        if mode != 'deepseek' or using_tools and not bound_images:
            raise ChatStreamError('images')
        if message.get('role') != 'user' or type(content) is not list or not 1 <= len(content) <= 5:
            raise ChatStreamError('protocol')
        found = False
        for part in content:
            if type(part) is not dict:
                raise ChatStreamError('protocol')
            if part.get('type') == 'text' and set(part) == {'type','text'} and type(part['text']) is str:
                text_size += len(part['text'].encode('utf-8'))
                continue
            if part.get('type') != 'image_url' or set(part) != {'type','image_url'}:
                raise ChatStreamError('protocol')
            image = part['image_url']
            if (type(image) is not dict or set(image) - {'url','detail'} or type(image.get('url')) is not str
                    or image.get('detail','auto') not in ('auto','low','high','original')):
                raise ChatStreamError('protocol')
            url = image['url']
            if len(url) > (IMAGE_BYTES + 2) // 3 * 4 + 32:
                raise ChatStreamError('limit')
            match = re.fullmatch(r'data:image/(png|jpeg);base64,([A-Za-z0-9+/]*={0,2})', url)
            if not match:
                raise ChatStreamError('protocol')
            try:
                raw = base64.b64decode(match[2], validate=True)
            except ValueError:
                raise ChatStreamError('protocol') from None
            if (not 0 < len(raw) <= IMAGE_BYTES or
                    not raw.startswith(b'\x89PNG\r\n\x1a\n' if match[1] == 'png' else b'\xff\xd8\xff')):
                raise ChatStreamError('protocol')
            found=True; count += 1; total += len(raw)
        if not found:
            raise ChatStreamError('protocol')
    if count > IMAGE_COUNT or total > IMAGE_TOTAL or count and text_size > 80 * 1024:
        raise ChatStreamError('limit')
    return count


class TextStreamClient:
    def __init__(self, root, *, connection_factory=None, api_key=None):
        self.root = root
        self.factory = connection_factory or http.client.HTTPSConnection
        self.synthetic = connection_factory is not None
        self.api_key = api_key

    def __call__(self, mode, messages, stop, emit, *, tools=None, thinking=False):
        if type(thinking) is not bool or mode != 'deepseek':
            raise ChatStreamError('configuration')
        if stop.is_set():
            raise ChatStreamError('cancelled')
        if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API') == '1' and not self.synthetic:
            raise ChatStreamError('offline')
        try:
            path, endpoint, model, key_name = PROFILES[mode]
            config = ApiModelConfig.load(resource_path(self.root, path))
            if (config.base_url, config.model, config.api_key_env) != (endpoint, model, key_name):
                raise ValueError('unregistered route')
        except (ValueError, KeyError, OSError):
            raise ChatStreamError('configuration') from None
        using_tools = tools is not None
        from agentguard.agent.tools import BoundToolSchemas,MAX_TOOL_CALLS_PER_RESPONSE
        bound_tools=isinstance(tools,BoundToolSchemas)
        max_tool_calls = MAX_TOOL_CALLS_PER_RESPONSE if bound_tools else 4
        tool_arguments = FILE_TOOL_ARGUMENTS
        if using_tools:
            if (type(tools) is not list and not bound_tools) or any(type(item) is not dict for item in tools):
                raise ChatStreamError('protocol')
            names = [item.get('function', {}).get('name') for item in tools]
            if len(names) != len(set(names)):
                raise ChatStreamError('protocol')
            if bound_tools:
                try:tools.verify()
                except ValueError:raise ChatStreamError('protocol') from None
                tool_arguments={item['function']['name']:set(item['function']['parameters'].get('properties',{})) for item in tools}
            elif set(names) == set(PROJECT_TOOL_ARGUMENTS):
                tool_arguments = PROJECT_TOOL_ARGUMENTS
            elif set(names) == set(GENERAL_TOOL_ARGUMENTS):
                tool_arguments = GENERAL_TOOL_ARGUMENTS
            elif set(names) != set(FILE_TOOL_ARGUMENTS):
                raise ChatStreamError('protocol')
        allowed = {'role', 'content', 'tool_calls', 'tool_call_id'} if using_tools else {'role', 'content'}
        if thinking:
            allowed.add('reasoning_content')
        if (not isinstance(messages, list) or not 1 <= len(messages) <= 96
                or any(type(m) is not dict or set(m) - allowed
                       or m.get('role') not in ({'system', 'user', 'assistant', 'tool'} if using_tools else {'system', 'user', 'assistant'}) for m in messages)):
            raise ChatStreamError('protocol')
        if any('reasoning_content' in m and (m['role'] != 'assistant' or type(m['reasoning_content']) is not str)
               for m in messages):
            raise ChatStreamError('protocol')
        image_count = validate_content(messages, mode, using_tools,bound_images=bound_tools)
        payload = dict(model=config.model, messages=messages, stream=True,
                       max_tokens=config.max_tokens, stream_options={'include_usage': True})
        if config.provider == 'deepseek':
            payload['thinking'] = {'type': 'enabled' if thinking else 'disabled'}
        if using_tools:
            payload.update(tools=tools, parallel_tool_calls=False)
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        if len(body) > (18 * 1024 * 1024 if image_count else 96 * 1024):
            raise ChatStreamError('limit')
        try:
            key = self.api_key or read_api_key(config.api_key_env)
        except ApiModelError:
            raise ChatStreamError('credentials') from None
        from urllib.parse import urlsplit
        parsed = urlsplit(config.base_url)
        conn = self.factory(parsed.hostname, timeout=min(10, config.timeout))
        finished, timed_out = threading.Event(), threading.Event()
        wire_socket = [None]
        deadline = time.monotonic() + config.timeout

        def watch():
            while not finished.wait(.1):
                if time.monotonic() >= deadline:
                    timed_out.set()
                if stop.is_set() or timed_out.is_set():
                    sock = wire_socket[0] or conn.sock
                    if sock is not None:
                        try:
                            sock.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                    # Keep watching until a pending connect completes or exits.

        watcher = threading.Thread(target=watch, daemon=True, name='chat-cancel')
        watcher.start()
        response = None
        product_send, product_success = None, False
        response_hash = hashlib.sha256()
        byte_count, text_bytes = 0, 0
        reasoning_parts, reasoning_bytes = [], 0
        usage, finish_reason, tool_parts = {}, None, {}

        def complete_tools():
            calls, identifiers = [], set()
            if finish_reason != 'tool_calls' and tool_parts or finish_reason == 'tool_calls' and not tool_parts:
                raise ChatStreamError('protocol')
            for index, part in sorted(tool_parts.items()):
                if index != len(calls) or part['id'] in identifiers or not re.fullmatch('[A-Za-z0-9_-]{1,128}', part['id']):
                    raise ChatStreamError('protocol')
                try:
                    arguments = _decode(part['arguments'])
                    if part['name'] not in tool_arguments or type(arguments) is not dict:
                        raise ValueError()
                    if bound_tools:
                        # Host-frozen schemas enforce required and optional
                        # fields, types and bounds; optional is not mandatory.
                        tools.validate_call(part['name'],arguments)
                    elif part['name'] == 'read_file':
                        if (not {'path'} <= set(arguments) <= {'path','start_byte','max_bytes'}
                                or type(arguments['path']) is not str
                                or 'start_byte' in arguments and (type(arguments['start_byte']) is not int or arguments['start_byte'] < 0)
                                or 'max_bytes' in arguments and (type(arguments['max_bytes']) is not int or not 4 <= arguments['max_bytes'] <= 16384)):
                            raise ValueError()
                    elif (set(arguments) != tool_arguments[part['name']]
                          or tool_arguments is FILE_TOOL_ARGUMENTS and any(type(value) is not str for value in arguments.values())):
                        raise ValueError()
                except (ValueError, TypeError):
                    raise ChatStreamError('protocol') from None
                identifiers.add(part['id'])
                calls.append(dict(id=part['id'], type='function', function=dict(
                    name=part['name'], arguments=json.dumps(arguments, ensure_ascii=False, separators=(',', ':')))))
            return calls

        def consume(data):
            nonlocal usage, finish_reason, text_bytes, reasoning_bytes
            if data == b'[DONE]':
                if finish_reason is None:
                    raise ChatStreamError('incomplete')
                return True
            try:
                packet = json.loads(data)
                if type(packet) is not dict or 'error' in packet:
                    raise ValueError()
                raw_usage = packet.get('usage')
                if raw_usage is not None:
                    if type(raw_usage) is not dict:
                        raise ValueError()
                    usage = {k: v for k, v in raw_usage.items()
                             if k in {'prompt_tokens', 'completion_tokens', 'total_tokens'}
                             and type(v) is int and 0 <= v < 2**31}
                choices = packet.get('choices', [])
                if type(choices) is not list or len(choices) > 1:
                    raise ValueError()
                for choice in choices:
                    if choice.get('index', 0) != 0:
                        raise ValueError()
                    delta = choice.get('delta') or {}
                    if type(delta) is not dict or delta.get('function_call'):
                        raise ValueError()
                    fragments = delta.get('tool_calls')
                    if fragments:
                        if not using_tools or finish_reason is not None or type(fragments) is not list or len(fragments) > max_tool_calls:
                            raise ValueError()
                        for fragment in fragments:
                            index = fragment.get('index')
                            if type(index) is not int or not 0 <= index < max_tool_calls or fragment.get('type', 'function') != 'function':
                                raise ValueError()
                            part = tool_parts.setdefault(index, dict(id='', name='', arguments=''))
                            if 'id' in fragment:
                                value = fragment['id']
                                if type(value) is not str or len(value) > 128 or part['id'] and value != part['id']:
                                    raise ValueError()
                                part['id'] = value
                            function = fragment.get('function') or {}
                            for key in ('name', 'arguments'):
                                value = function.get(key, '')
                                if type(value) is not str:
                                    raise ValueError()
                                part[key] += value
                                if len(part[key].encode('utf-8')) > (64 if key == 'name' else 96 * 1024):
                                    raise ChatStreamError('limit')
                    if delta.get('role', 'assistant') != 'assistant':
                        raise ValueError()
                    reasoning = delta.get('reasoning_content')
                    if thinking and reasoning is not None:
                        if type(reasoning) is not str or reasoning and finish_reason is not None:
                            raise ValueError()
                        reasoning_bytes += len(reasoning.encode('utf-8'))
                        if reasoning_bytes > 128 * 1024:
                            raise ChatStreamError('limit')
                        reasoning_parts.append(reasoning)
                    text = delta.get('content')
                    if text is not None:
                        if type(text) is not str or (text and finish_reason is not None):
                            raise ValueError()
                        text_bytes += len(text.encode('utf-8'))
                        if text_bytes > 128 * 1024:
                            raise ChatStreamError('limit')
                        if text and not stop.is_set():
                            emit(text)
                    reason = choice.get('finish_reason')
                    if reason is not None:
                        if reason not in ({'stop', 'length', 'tool_calls'} if using_tools else {'stop', 'length'}):
                            raise ValueError()
                        finish_reason = reason
            except ChatStreamError:
                raise
            except (ValueError, TypeError, AttributeError, UnicodeError):
                raise ChatStreamError('protocol') from None
            return False

        try:
            from agentguard.agent.model_calls import begin_send
            product_send = begin_send(hashlib.sha256(body).hexdigest())
            conn.connect()
            wire_socket[0] = conn.sock
            if conn.sock is not None:
                conn.sock.settimeout(min(30, config.timeout))
            if stop.is_set():
                raise ChatStreamError('cancelled')
            if timed_out.is_set():
                raise ChatStreamError('timeout')
            conn.request('POST', parsed.path.rstrip('/') + '/chat/completions', body,
                         {'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
                          'Accept': 'text/event-stream'})
            response = conn.getresponse()
            if response.status != 200:
                raise ChatStreamError('rate_limit' if response.status == 429 else
                                      'auth' if response.status in (401, 403) else 'provider')
            if response.getheader('Content-Type', '').split(';')[0].strip() != 'text/event-stream':
                raise ChatStreamError('protocol')
            pending, fields = b'', []
            while True:
                if stop.is_set():
                    raise ChatStreamError('cancelled')
                if timed_out.is_set():
                    raise ChatStreamError('timeout')
                chunk = response.read1(4096)
                if not chunk:
                    raise ChatStreamError('incomplete')
                response_hash.update(chunk)
                byte_count += len(chunk)
                if byte_count > 2 * 1024 * 1024:
                    raise ChatStreamError('limit')
                pending += chunk
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    line = line.rstrip(b'\r')
                    if not line:
                        if fields and consume(b'\n'.join(fields)):
                            calls = complete_tools()
                            product_success = True
                            return dict(model=config.model, finish_reason=finish_reason, usage=usage,
                                        **({'tool_calls': calls} if calls else {}),
                                        **({'reasoning_content': ''.join(reasoning_parts)} if thinking else {}),
                                        request_sha256=hashlib.sha256(body).hexdigest(),
                                        response_sha256=response_hash.hexdigest())
                        fields = []
                    elif line.startswith(b'data:'):
                        fields.append(line[5:].removeprefix(b' '))
                    if len(line) > 64 * 1024 or sum(map(len, fields)) > 64 * 1024:
                        raise ChatStreamError('limit')
                if len(pending) > 64 * 1024:
                    raise ChatStreamError('limit')
        except Exception as error:
            from agentguard.agent.budget import BudgetExceeded
            if isinstance(error,BudgetExceeded):raise
            if stop.is_set():
                raise ChatStreamError('cancelled') from None
            if timed_out.is_set() or isinstance(error, TimeoutError):
                raise ChatStreamError('timeout') from None
            if isinstance(error, ChatStreamError):
                raise
            raise ChatStreamError('provider') from None
        finally:
            finished.set()
            if response is not None:
                response.close()
            conn.close()
            watcher.join(1)
            from agentguard.agent.model_calls import finish_send
            finish_send(product_send,success=product_success,response_seen=response is not None,usage=usage)
