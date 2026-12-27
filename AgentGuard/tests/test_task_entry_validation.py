"""Task preparation and canonical fallback must agree with the host loader."""
import json

import pytest

from agentguard.core import full_config
from tests.test_agent_framework_cli import _workspace, _prepare
from agentguard.core.deepagents_host import canonical_entry_prompt


def test_empty_declared_entry_uses_the_required_goal(tmp_path):
    workspace, task_path = _workspace(tmp_path)
    task = json.loads(task_path.read_text(encoding='utf-8'))
    task['initial_message'] = ''
    task_path.write_text(json.dumps(task), encoding='utf-8')
    actual = full_config.load_task_spec(task_path, root=workspace.root)
    assert canonical_entry_prompt(actual) == (task['goal'], 'goal')


def test_prepare_rejects_invalid_task_before_writing_plan(tmp_path):
    workspace, task_path = _workspace(tmp_path)
    task = json.loads(task_path.read_text(encoding='utf-8'))
    task['goal'] = ''
    task_path.write_text(json.dumps(task), encoding='utf-8')
    with pytest.raises(full_config.FullConfigError):
        _prepare(workspace, task_path, tmp_path)
    assert not (tmp_path / 'plan/plan.json').exists()
