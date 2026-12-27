import io
import json
from types import SimpleNamespace

from judge_ui.chat_http import ChatHTTP


def test_task_stream_drains_terminal_event_committed_after_last_page():
    task_id = 'synthetic-task'
    events = [dict(task_id=task_id, sequence=1, kind='delta', payload={'text': 'Done.'})]

    def read_events(sid, task_id, after):
        return dict(events=events[after:], sequence=len(events), next_after=len(events), has_more=False)

    def task_view(sid, requested_task_id):
        # The worker commits its terminal event after the stream reads the page.
        if len(events) == 1:
            events.append(dict(task_id=requested_task_id, sequence=2, kind='task_finished',
                               payload={'state': 'completed', 'error_code': None}))
        return dict(state='complete', event_sequence=len(events))

    manager = SimpleNamespace(task_events=read_events, task_view=task_view)
    handler = SimpleNamespace(wfile=io.BytesIO(), connection=SimpleNamespace(settimeout=lambda _: None),
                              send_response=lambda _: None, send_header=lambda *_: None,
                              end_headers=lambda: None)
    ChatHTTP(manager, 'synthetic-token').task_events(handler, 'synthetic-session', task_id, 0)

    lines = handler.wfile.getvalue().decode('utf-8').splitlines()
    payloads = [json.loads(line.removeprefix('data: ')) for line in lines if line.startswith('data: ')]
    assert [(event['sequence'], event['kind']) for event in payloads] == [(1, 'delta'), (2, 'task_finished')]
    assert [line for line in lines if line.startswith('id: ')] == ['id: 1', 'id: 2']
