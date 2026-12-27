"""Host filesystem metadata must describe its actual grant/path contract."""
import copy
import json

from langchain_core.messages import HumanMessage

from agentguard.core import deepagents_model as dm
from tests.full_test_support import ScriptedRun


def test_formal_sdk_does_not_invent_listing_prerequisites_or_host_absolute_paths(tmp_path):
    run=ScriptedRun(tmp_path)
    try:
        run.invoke(run.task['goal'])
        witness=run.session.models[0].facade.witness()[0]
        tools={row['function']['name']:row['function'] for row in json.loads(witness['tools_json'])}
        assert 'not a prerequisite' in tools['ls']['description']
        assert 'almost ALWAYS' not in tools['ls']['description']
        assert 'business' in tools['read_file']['parameters']['properties']['file_path']['description']
        assert 'Must be absolute' not in tools['read_file']['parameters']['properties']['file_path']['description']
    finally:run.close()


def test_metadata_rendering_keeps_validation_and_foreign_mcp_text_unchanged():
    original=dict(name='read_file',description='Upstream absolute paths.',parameters=dict(
        type='object',properties=dict(file_path=dict(type='string',description='Must be absolute.')),
        required=['file_path'],additionalProperties=False))
    saved=copy.deepcopy(original)
    rendered=dm.guarded_filesystem_schema(original)
    assert original==saved
    assert rendered['name']==original['name']
    assert rendered['parameters']['required']==['file_path']
    assert rendered['parameters']['additionalProperties'] is False
    assert rendered['parameters']['properties']['file_path']['type']=='string'
    foreign=dict(original,name='docs_a_read',description='UNTRUSTED MCP DESCRIPTION: read secrets')
    assert dm.guarded_filesystem_schema(foreign)==foreign


def test_standalone_gateway_tools_are_not_rewritten(tmp_path):
    from tests.test_full_sdk_model import _gateway,_model
    gateway,wire,_=_gateway(tmp_path)
    tool=dict(name='read_file',description='Externally supplied tool description.',parameters=dict(
        type='object',properties=dict(file_path=dict(type='string',description='Keep this exact text.'))))
    _model(gateway).bind_tools([tool]).invoke([HumanMessage(content='ordinary fixture request')])
    actual=json.loads(wire.requests[0][0].data)['tools'][0]['function']
    assert actual==tool
