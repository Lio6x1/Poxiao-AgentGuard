"""Invalid local capability grants fail before state, network or credential I/O."""
import asyncio
from pathlib import Path

import pytest


@pytest.mark.parametrize('flags',[
    ['--agent-tools','--guarded-project-tools'],['--allow-commands'],['--deepseek-credentials-file','missing.env'],
])
def test_incompatible_connector_capabilities_refused_before_io(tmp_path,flags):
    from agentguard.remote.__main__ import parser,main_async
    state=tmp_path/'state';project=tmp_path/'project';project.mkdir()
    args=parser().parse_args(['connector','--url','ws://127.0.0.1:1','--allow-insecure-loopback',
        '--state',str(state),'--project',str(project),'--confirm-local-access',*flags])
    with pytest.raises((ValueError,PermissionError)):asyncio.run(main_async(args))
    assert not state.exists()


def test_key_file_inside_shared_project_is_not_opened_or_registered(tmp_path):
    from agentguard.remote.__main__ import parser,main_async
    state=tmp_path/'state';project=tmp_path/'project';project.mkdir();key=project/'must-not-read.txt'
    args=parser().parse_args(['connector','--url','ws://127.0.0.1:1','--allow-insecure-loopback',
        '--state',str(state),'--project',str(project),'--confirm-local-access','--agent-tools',
        '--deepseek-credentials-file',str(key)])
    with pytest.raises(PermissionError):asyncio.run(main_async(args))
    assert not state.exists() and not key.exists()
