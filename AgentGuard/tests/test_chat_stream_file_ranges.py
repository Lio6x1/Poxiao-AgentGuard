"""Published optional read ranges remain optional and strictly bounded on wire."""
import json
import threading

import pytest

from agentguard.core.chat_stream import ChatStreamError, TextStreamClient
from judge_ui.chat_files import FILE_TOOLS
from tests.test_judge_chat import Connection, Response, ROOT, event


@pytest.mark.parametrize('bound', [False, True])
@pytest.mark.parametrize('arguments', [
    dict(path='inputs/large.txt'),
    dict(path='inputs/large.txt', start_byte=16384),
    dict(path='inputs/large.txt', start_byte=16384, max_bytes=16384),
])
def test_stream_accepts_published_optional_read_range_without_requiring_it(bound, arguments):
    tools = FILE_TOOLS
    if bound:
        from agentguard.agent.tools import BoundToolSchemas
        from tests.test_artifact_store import context
        tools = BoundToolSchemas(tools, context())
    call = dict(index=0, id='read-1', type='function', function=dict(name='read_file', arguments=json.dumps(arguments)))
    wire = event(dict(choices=[dict(index=0, delta=dict(tool_calls=[call]), finish_reason='tool_calls')]))
    conn = Connection(Response([wire + b'data: [DONE]\r\n\r\n']))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    result = client('deepseek', [dict(role='user', content='Read a page')], threading.Event(), lambda text: None, tools=tools)
    assert json.loads(result['tool_calls'][0]['function']['arguments']) == arguments


@pytest.mark.parametrize('arguments', [
    dict(path='inputs/large.txt', start_byte=True),
    dict(path='inputs/large.txt', start_byte=-1),
    dict(path='inputs/large.txt', max_bytes=3),
    dict(path='inputs/large.txt', max_bytes=16385),
    dict(path='inputs/large.txt', max_bytes='1024'),
    dict(path='inputs/large.txt', unexpected=1),
])
def test_legacy_stream_rejects_invalid_read_range(arguments):
    call = dict(index=0, id='read-1', type='function', function=dict(name='read_file', arguments=json.dumps(arguments)))
    wire = event(dict(choices=[dict(index=0, delta=dict(tool_calls=[call]), finish_reason='tool_calls')]))
    conn = Connection(Response([wire + b'data: [DONE]\r\n\r\n']))
    client = TextStreamClient(ROOT, connection_factory=lambda *a, **k: conn, api_key='synthetic-key')
    with pytest.raises(ChatStreamError) as failure:
        client('deepseek', [dict(role='user', content='Read a page')], threading.Event(), lambda text: None, tools=FILE_TOOLS)
    assert failure.value.code == 'protocol'
