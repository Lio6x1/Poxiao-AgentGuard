"""The isolated peer's protocol must not pull in host credential/state code."""
import os
from pathlib import Path
import subprocess
import sys
from agentguard.core.model_process import minimal_child_environment


def test_protocol_import_does_not_load_host_storage_or_model_configuration():
    code="import sys; from agentguard.agent.browser_protocol import encode_frame; assert not {'agentguard.agent.storage','agentguard.workspaces.tasks','agentguard.core.api_model'}.intersection(sys.modules)"
    result=subprocess.run([sys.executable,'-B','-X','utf8','-c',code],cwd=Path(__file__).resolve().parents[1],
        env=minimal_child_environment(),capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr
