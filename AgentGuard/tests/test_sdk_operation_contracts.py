"""SDK operations must expose valid host arguments before any dependency IO."""
import os
from pathlib import Path

import pytest

from agentguard.core import deepagents_mcp
from agentguard.core.git_backend import GitLab
from tests.full_test_support import ScriptedRun

pytestmark = pytest.mark.agent_full


def test_import_sdk_schema_requires_the_authorized_destination():
    from langchain_core.tools import StructuredTool
    from pydantic import ValidationError
    spec = next(row for row in deepagents_mcp.tool_specs() if row.semantic_tool == 'fs.import')

    class Boundary:
        def __init__(self):
            self.received = []

        def call(self, tool, arguments, **kwargs):
            self.received.append((tool, arguments))
            return {'state': 'block'}

    boundary = Boundary()
    tool = deepagents_mcp._build_tool(StructuredTool, spec, boundary)
    with pytest.raises(ValidationError):
        tool.invoke({'artifact': 'synthetic-unregistered-id'})
    assert boundary.received == []
    assert tool.invoke({'artifact': 'synthetic-unregistered-id', 'path': 'published.txt'}) == {'state': 'block'}
    assert boundary.received == [('fs.import', {'artifact': 'synthetic-unregistered-id', 'path': 'published.txt'})]


def test_malformed_host_operation_is_rejected_before_dependency_read(tmp_path, monkeypatch):
    run = ScriptedRun(tmp_path)
    try:
        def forbidden_read(*args, **kwargs):
            raise AssertionError('invalid arguments reached dependency IO')

        runtime = run.guarded.runtime
        monkeypatch.setattr(runtime, '_file_dependency', forbidden_read)
        before = runtime.authority.ledger.export_snapshot()
        with pytest.raises(ValueError, match='arguments do not match'):
            run.guarded.call('fs.import', {'artifact': 'synthetic-unregistered-id'})
        assert runtime.authority.ledger.export_snapshot() == before
        assert (run.business / 'report.txt').read_bytes() == b''
    finally:
        run.close()


@pytest.mark.skipif(os.name != 'nt', reason='Windows Git long-path regression')
def test_owned_git_initial_push_supports_long_control_paths(tmp_path):
    # The receive-pack temporary object path exceeds MAX_PATH; no global Git
    # configuration or host registry changes may be needed to create this lab.
    # Size the synthetic segment for the actual basetemp so the lab clears
    # MAX_PATH while the Git directory stays inside the native 230-byte limit.
    parent = tmp_path / ('synthetic-' + 'x' * max(0, 120 - len(str(tmp_path).encode('utf-8'))))
    business, control = parent / 'business', parent / 'control'
    destination = control / ('agentguard-git-' + '0' * 32) / 'destination.git'
    assert len(str(destination).encode('utf-8')) < 230  # native Git directory limit
    object_path = destination / 'objects' / ('tmp_objdir-incoming-' + '0' * 6) / '00' / ('0' * 38)
    assert len(str(object_path).encode('utf-8')) > 260  # the observed receive-pack failure
    business.mkdir(parents=True)
    control.mkdir()
    lab = GitLab.create(business, control, initial_text='synthetic long-path public body')
    assert lab._run(lab.destination, ['show', 'refs/heads/main:README.md']) == 'synthetic long-path public body'


@pytest.mark.parametrize('extra', ['longpaths = false', 'longpaths = on',
    'hooksPath = synthetic-hooks', 'longpaths = true\nlongpaths = true'])
def test_git_observer_refuses_every_non_host_long_path_configuration(extra):
    from agentguard.core.git_observer import _config
    raw = '[core]\nrepositoryformatversion = 0\nfilemode = false\nbare = true\n' + extra + '\n'
    with pytest.raises((PermissionError, ValueError)):
        _config(raw.encode('utf-8'))


def test_git_observer_accepts_the_fixed_host_path_setting():
    from agentguard.core.git_observer import _config
    _config(b'[core]\nrepositoryformatversion = 0\nfilemode = false\nbare = true\nlongpaths = true\n')
