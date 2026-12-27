import base64
import json
from pathlib import Path
import threading

from judge_ui.chat_attachments import attachment_kind
from judge_ui.chat_files import FileToolHost, Workspace
from test_semantic_compact import CompactClient


ROOT = Path(__file__).resolve().parents[1]
SID = 'chat-' + '2' * 24


def test_standard_attachment_and_guarded_read_record_import_origins(tmp_path):
    workspace = Workspace(tmp_path, SID)
    decoded = '确认订单共四件。'
    raw = (b'Subject: Exported order\r\nMIME-Version: 1.0\r\n'
           b'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n'
           + base64.b64encode(decoded.encode('utf-8')) + b'\r\n')
    assert attachment_kind('orders.eml') == 'text'
    workspace.upload('orders.eml', raw)
    workspace.upload('sprint.issue.json', b'{"title":"Inventory discrepancy"}')
    workspace.upload('general.txt', b'Ordinary material')
    host = FileToolHost(workspace, project_root=ROOT, goal='Read the supplied business records.',
                        stop=threading.Event(), confirm=lambda _: False, report=lambda _: None,
                        reviewer=CompactClient())
    try:
        message = host.call('read_file', {'path': 'inputs/orders.eml'})
        assert message['content'].encode('utf-8') == raw
        assert message['imported_source']['kind'] == 'email'
        assert message['imported_source']['intake'] == 'user_export'
        assert decoded in message['mail_text']
        email = host.ledger.get(message['imported_source']['source_ref'])
        projection = host.ledger.get(message['mail_text_source_ref'])
        assert email.kind == 'email' and email.parent_ids
        assert projection.kind == 'email' and projection.parent_ids == (email.source_id,)
        assert email.source_id in host.runtime.context_sources
        assert projection.source_id in host.runtime.context_sources

        issue = host.call('read_file', {'path': 'inputs/sprint.issue.json'})
        assert issue['imported_source']['kind'] == 'issue'
        assert host.ledger.get(issue['imported_source']['source_ref']).text == issue['content']
        ordinary = host.call('read_file', {'path': 'inputs/general.txt'})
        assert 'imported_source' not in ordinary
        assert workspace.download('inputs/orders.eml') == raw
    finally:
        host.close()


def test_incomplete_mail_is_marked_without_decoding_unseen_content(tmp_path):
    workspace = Workspace(tmp_path, SID)
    workspace.upload('partial.eml', b'Subject: Test\r\n\r\nOnly the requested range is covered.')
    host = FileToolHost(workspace, project_root=ROOT, goal='Read the requested page.',
                        stop=threading.Event(), confirm=lambda _: False, report=lambda _: None,
                        reviewer=CompactClient())
    try:
        result = host.call('read_file', {'path': 'inputs/partial.eml', 'max_bytes': 20})
        assert result['imported_source']['kind'] == 'email'
        assert result['mail_text_status'] == 'raw_incomplete'
        assert 'mail_text' not in result
    finally:
        host.close()


def test_mail_body_preserves_eight_bit_utf8_and_excludes_named_inline_parts():
    from judge_ui.chat_source_imports import _mail_text

    raw = ('MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="message"\r\n\r\n'
           '--message\r\nContent-Type: text/plain; charset=utf-8\r\n'
           'Content-Transfer-Encoding: 8bit\r\n\r\n正文是中文。\r\n'
           '--message\r\nContent-Type: text/plain; name="notes.txt"\r\n'
           'Content-Disposition: inline; filename="notes.txt"\r\n\r\n'
           'Fixture attachment contents.\r\n--message--\r\n')
    text, status, omitted = _mail_text(raw)
    assert text == '正文是中文。'
    assert status == 'decoded' and omitted == 1


def test_ordinary_chat_can_audit_the_observed_imported_source(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_provenance import task_provenance
    from tests.test_chat_task_manager import settled

    path = 'inputs/sprint.issue.json'
    received = []

    def provider(mode, messages, stop, emit, *, tools=None):
        if messages[-1]['role'] == 'user':
            return dict(tool_calls=[dict(id='read-1', type='function', function=dict(
                name='read_file', arguments=json.dumps({'path': path})))])
        received.append(json.loads(messages[-1]['content']))
        emit('已读入合成工单。')
        return {'finish_reason': 'stop'}

    def file_host(*args, **kwargs):
        return FileToolHost(*args, **kwargs, reviewer=CompactClient())

    manager = ChatManager(tmp_path/'chats', project_root=ROOT, project_state_root=tmp_path/'state',
                          provider=provider, file_host_factory=file_host)
    try:
        sid = manager.create()['id']
        original = manager.upload_file(sid, 'sprint.issue.json', b'{"title":"Reserved fixture work item"}')
        manager.send(sid, 'Read the uploaded Issue.', 'read-issue', files=True,
                     attachments=[dict(kind='text', path=path, sha256=original['sha256'])])
        row = settled(manager, sid)
        assert row['state'] == 'completed'
        assert received[0]['imported_source']['kind'] == 'issue'
        view = task_provenance(manager, sid, row['turns'][-1]['task_id'])
        assert any(node['label'] == 'Issue 来源' and node['kind'] == 'source' for node in view['nodes'])
        assert any(node.get('artifact_id') for node in view['nodes'])
        assert 'Reserved fixture work item' not in json.dumps(view)
    finally:
        manager.close()
