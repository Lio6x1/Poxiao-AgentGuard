"""Portable SDK wire aliases preserve the original semantic operations."""
import re

import pytest

from agentguard.core import deepagents_mcp
from agentguard.core.api_model import ApiModelClient, ApiModelError
from tests.full_test_support import WireFixture


def test_all_sdk_tool_names_are_portable_and_operations_are_unchanged():
    specs = deepagents_mcp.tool_specs()
    assert len({row.sdk_name for row in specs}) == len(specs)
    assert all(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', row.sdk_name) for row in specs)
    assert set(deepagents_mcp.HOST_OPERATIONS) <= {row.semantic_tool for row in specs}
    for spec in specs:
        if spec.semantic_tool in deepagents_mcp.HOST_OPERATIONS:
            assert spec.executor_id == deepagents_mcp.host_executors.executor_id_for(spec.semantic_tool)


def test_bad_provider_function_name_is_rejected_before_any_send():
    wire = WireFixture()
    client = ApiModelClient(api_key='SYNTHETIC_ONLY', _opener=wire)
    with pytest.raises(ApiModelError):
        client.chat([{'role': 'user', 'content': 'synthetic'}], tools=[{'type': 'function',
            'function': {'name': 'net.fetch', 'description': 'synthetic', 'parameters': {'type': 'object'}}}])
    assert wire.call_count == 0 and client.requests_attempted == 0
