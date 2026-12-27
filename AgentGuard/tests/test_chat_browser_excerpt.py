"""The manual handback passes selected text through the original browser tool."""
from pathlib import Path
import threading
import time

from agentguard.agent.artifacts import ArtifactStore
from agentguard.agent.contracts import TaskContext, TaskSpec
from judge_ui.chat_browser_control import BrowserControl
from judge_ui.chat_browser_service import BrowserServiceHost
from judge_ui.chat_files import Workspace
from judge_ui.chat_general import GeneralToolHost


def test_human_excerpt_reaches_waiting_browser_tool_as_restricted_material(tmp_path):
    class Supervisor:
        def __init__(self, path, sessions):
            self.sessions = sessions
            self.calls = []

        def bind_action_authorizer(self, callback):
            pass

        def start(self, context, sid, image, *, stop_requested):
            self.calls.append('start')

        def close(self, context, sid):
            self.calls.append('close')
            return {'cleanup_confirmed': True}

    sid = 'chat-' + 'a' * 24
    task = 'task-' + 'a' * 24
    ctx = TaskContext('owner-test', sid, task, task, 'c' * 64)
    stop = threading.Event()
    base = GeneralToolHost(Workspace(tmp_path / 'chat', sid),
        project_root=Path(__file__).resolve().parents[1], goal='Summarize the selected shipment total.',
        stop=stop, confirm=lambda _: False, report=lambda _: None)
    control = BrowserControl(lambda active: active == ctx)
    origin = 'https://example.com'
    service = BrowserServiceHost(base, context=ctx,
        task_spec=TaskSpec(sid, 'original', 'Summarize the total.', tool_set_id='browser'),
        artifacts=ArtifactStore(tmp_path / 'artifacts'), state_root=tmp_path / 'state',
        configuration={'image_id': 'sha256:' + 'b' * 64, 'origins': [origin], 'methods': ['GET', 'HEAD']},
        supervisor_factory=Supervisor, control=control)
    page = service.sessions.reserve_page(ctx, service.session_id, origin)['id']
    initial = 'd' * 64
    claimed_revision = 'e' * 64
    view = dict(page_id=page, revision=initial, title='Public landing page', url=origin + '/overview',
                text='Public snapshot', nodes=[], truncated=False, network_complete=True, blocked_resources=0)
    service.sessions.accept_snapshot(ctx, service.session_id, view)
    public = base.ledger.register(view['text'], 'url', view['url'],
                                  purposes=('read',), recipients=('example-recipient',))
    service._page_sources[page] = public.source_id
    service.bound.human_snapshot = lambda _: service.sessions.accept_snapshot(
        ctx, service.session_id, dict(view, revision=claimed_revision))
    observed = []
    worker = threading.Thread(target=lambda: observed.append(service.call('browser_request_human',
                              {'page_id': page, 'revision': initial})), daemon=True)
    worker.start()
    try:
        expires = time.monotonic() + 3
        lease = control.status(sid)
        while lease is None and time.monotonic() < expires:
            time.sleep(0.01)
            lease = control.status(sid)
        assert lease is not None
        claimed = control.claim(sid, task, lease['id'])
        assert claimed['page']['revision'] == claimed_revision
        text = 'Shipment total\nConfirmed units: 42'
        assert control.share_text(sid, task, lease['id'], claimed_revision, text) == {'state': 'shared'}
        worker.join(3)
        assert not worker.is_alive()
        result, = observed
        assert set(result) == {'ok', 'status', 'untrusted_user_excerpt'}
        assert result['ok'] and result['status'] == 'shared'
        excerpt = result['untrusted_user_excerpt']
        record = base.ledger.get(excerpt['source_ref'])
        assert record.labels == ('restricted',) and record.recipients == () and record.purposes == ()
        assert record.text == text and record.kind == 'document'
        assert record.uri == 'browser-handover:' + origin and record.parent_ids == ()
        assert excerpt['handover_origin'] == origin and excerpt['text'] == text
        assert service.supervisor.calls == ['start']
    finally:
        stop.set()
        worker.join(3)
        service.close()
        base.close()
    assert service.supervisor.calls == ['start', 'close']
