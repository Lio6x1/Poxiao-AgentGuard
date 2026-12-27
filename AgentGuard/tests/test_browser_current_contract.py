"""Current chat browser surface, with a local in-memory page only."""
from inspect import signature
from pathlib import Path
import threading

from agentguard.agent.artifacts import ArtifactStore
from agentguard.agent.browser_supervisor import BrowserSupervisor
from agentguard.agent.contracts import TaskContext, TaskSpec
from judge_ui.chat_browser_service import BROWSER_TOOLS, BrowserServiceHost
from judge_ui.chat_files import Workspace
from judge_ui.chat_general import GeneralToolHost


def test_personal_browser_control_is_not_an_entry_point():
    assert 'control' not in signature(BrowserServiceHost).parameters
    assert not hasattr(BrowserServiceHost, 'handover_owner')
    for entry in ('login_open', 'login_submit', 'login_close'):
        assert not hasattr(BrowserSupervisor, entry)
    names = {item['function']['name'] for item in BROWSER_TOOLS}
    assert not any(part in name for name in names for part in ('login', 'handover'))
    assert {'browser_snapshot', 'verify_browser_citations'} <= names


def test_snapshot_retains_public_source_without_native_browser(tmp_path):
    class LocalSupervisor:
        def __init__(self, path, sessions):
            self.sessions = sessions

        def bind_action_authorizer(self, callback):
            pass

        def start(self, *args, **kwargs):
            raise AssertionError('Native startup is outside this offline fixture')

    sid = 'chat-' + 'a' * 24
    task = 'task-' + 'b' * 24
    ctx = TaskContext('owner-test', sid, task, task, 'c' * 64)
    base = GeneralToolHost(Workspace(tmp_path / 'chat', sid),
                           project_root=Path(__file__).resolve().parents[1],
                           goal='Read the saved public page.', stop=threading.Event(),
                           confirm=lambda _: False, report=lambda _: None)
    host = BrowserServiceHost(base, context=ctx, task_spec=TaskSpec(
        sid, 'snapshot', 'Read the saved public page.', tool_set_id='browser'),
        artifacts=ArtifactStore(tmp_path / 'artifacts'), state_root=tmp_path / 'state',
        configuration={'image_id': 'sha256:' + 'c' * 64,
                       'origins': ['https://example.com'], 'methods': ['GET', 'HEAD']},
        supervisor_factory=LocalSupervisor)
    try:
        url = 'https://example.com/report'
        source = base.ledger.register('Public report.', 'url', url)
        ref = source.source_id
        page = 'page-' + 'a' * 24
        host.bound._retained_snapshots[ref] = dict(source_ref=ref, url=url, revision='d' * 64,
                                                   observed_at=1)
        host._start = lambda: None
        host.bound.snapshot = lambda page_id: dict(page_id=page_id, source_ref=ref)
        result = host.call('browser_snapshot', {'page_id': page})
        assert result == dict(ok=True, page_id=page, source_ref=ref, accepted_artifacts=[])
        assert host.citations.resolve(ctx, ref)['url'] == url
    finally:
        host.close()
        base.close()
