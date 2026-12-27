"""Deterministic, bounded text context; history never grants new authority."""
from __future__ import annotations

import copy
import json
import re


MESSAGE_BYTES = 80 * 1024


class ContextLimitError(ValueError):
    """The host authority and newest complete message group cannot fit."""


def _encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode('utf-8')


def _text(value, maximum, field):
    if type(value) is not str or len(value.encode('utf-8')) > maximum:
        raise ValueError('Invalid ' + field + '.')
    return value


def _groups(messages, system_permissions):
    """Validate protocol before dropping anything, including older tool groups."""
    groups, index, seen = [], 0, set()
    if messages and messages[0].get('role') == 'system':
        if (set(messages[0]) != {'role', 'content'}
                or messages[0]['content'] != system_permissions):
            raise ValueError('History cannot change host system permissions.')
        index = 1
    while index < len(messages):
        message = messages[index]
        role = message.get('role')
        if role not in ('user', 'assistant') or set(message) - {'role', 'content', 'tool_calls', 'reasoning_content'}:
            raise ValueError('Invalid history role or orphan tool message.')
        _text(message.get('content'), 1024 * 1024, 'message content')
        if 'reasoning_content' in message:
            if role != 'assistant':
                raise ValueError('Reasoning must belong to an assistant message.')
            _text(message['reasoning_content'], 128 * 1024, 'assistant reasoning')
        calls = message.get('tool_calls')
        if calls is None:
            if 'tool_calls' in message:
                raise ValueError('Invalid tool calls.')
            groups.append([copy.deepcopy(message)])
            index += 1
            continue
        if role != 'assistant' or type(calls) is not list or not 1 <= len(calls) <= 32:
            raise ValueError('Invalid assistant tool call group.')
        expected = set()
        for call in calls:
            if (type(call) is not dict or set(call) != {'id', 'type', 'function'}
                    or call['type'] != 'function' or type(call['function']) is not dict
                    or set(call['function']) != {'name', 'arguments'}):
                raise ValueError('Invalid tool call.')
            identifier = _text(call['id'], 128, 'tool call ID')
            if not identifier or identifier in seen:
                raise ValueError('Duplicate tool call ID.')
            seen.add(identifier)
            expected.add(identifier)
            _text(call['function']['name'], 128, 'tool name')
            _text(call['function']['arguments'], 96 * 1024, 'tool arguments')
        group = [copy.deepcopy(message)]
        index += 1
        while expected:
            if index >= len(messages):
                raise ValueError('Missing tool response.')
            response = messages[index]
            if (response.get('role') != 'tool'
                    or set(response) != {'role', 'tool_call_id', 'content'}
                    or type(response['tool_call_id']) is not str
                    or response['tool_call_id'] not in expected):
                raise ValueError('Tool response does not match its assistant call.')
            _text(response['content'], 1024 * 1024, 'tool content')
            expected.remove(response['tool_call_id'])
            group.append(copy.deepcopy(response))
            index += 1
        groups.append(group)
    return groups


def compact_messages(messages, *, original_goal, system_permissions,
                     unresolved_constraints=(), trusted_event_refs=(),
                     max_bytes=MESSAGE_BYTES, recent_messages=12):
    """Retain immutable host assertions and recent complete protocol groups.

    The caller supplies freshly validated host permissions and trusted references.
    No text is extracted from tool output to form the authority memo. A caller
    still must enforce chat_stream's independent 96 KiB full request-body bound.
    """
    if (type(messages) is not list or len(messages) > 2048
            or any(type(message) is not dict for message in messages)
            or type(max_bytes) is not int or not 1 <= max_bytes <= MESSAGE_BYTES
            or type(recent_messages) is not int or not 1 <= recent_messages <= 2048):
        raise ValueError('Invalid context bounds or messages.')
    _text(original_goal, 16 * 1024, 'accepted original goal')
    _text(system_permissions, 48 * 1024, 'host system permissions')
    if not original_goal.strip() or not system_permissions.strip():
        raise ValueError('The accepted goal and host permissions are required.')
    if (type(unresolved_constraints) not in (tuple, list) or len(unresolved_constraints) > 64
            or type(trusted_event_refs) not in (tuple, list) or len(trusted_event_refs) > 128):
        raise ValueError('Invalid host constraints or trusted references.')
    constraints = [_text(value, 2000, 'unresolved constraint') for value in unresolved_constraints]
    refs = [_text(value, 256, 'trusted event reference') for value in trusted_event_refs]
    if any(not re.fullmatch(r'[A-Za-z0-9_.:/-]{1,256}', value) for value in refs):
        raise ValueError('Trusted references must be host identifiers, not source text.')
    if len(_encoded(messages)) > 1024 * 1024:
        raise ContextLimitError('Input history exceeds the bounded compaction input.')
    groups = _groups(messages, system_permissions)
    prefix = [dict(role='system', content=system_permissions), dict(role='user', content=json.dumps(
        dict(accepted_original_goal=original_goal, unresolved_constraints=constraints,
             trusted_event_refs=refs), ensure_ascii=False, sort_keys=True, allow_nan=False))]
    # Keep complete assistant/tool groups even when one spans the recent window.
    retained, count = [], 0
    for group in reversed(groups):
        if count >= recent_messages:
            break
        retained.insert(0, group)
        count += len(group)
    result = lambda: prefix + [message for group in retained for message in group]
    while len(_encoded(result())) > max_bytes and len(retained) > 1:
        retained.pop(0)
    if len(_encoded(result())) > max_bytes:
        raise ContextLimitError('Host authority and latest message group cannot fit.')
    return result()
