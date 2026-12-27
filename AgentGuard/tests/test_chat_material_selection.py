"""Removing a draft attachment changes actual per-task read scope."""
import hashlib
import json
import time

import pytest


def wait(manager,sid):
    manager.thread.join(30)
    assert not manager.thread.is_alive()
    return manager.read(sid)


def reference(name,raw):return dict(kind='text',path='inputs/'+name,sha256=hashlib.sha256(raw).hexdigest())


def manager_at(tmp_path,provider):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    from tests.test_semantic_compact import CompactClient
    return ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=provider,
        file_host_factory=lambda *a,**k:FileToolHost(*a,reviewer=CompactClient(),**k))


def test_only_selected_original_is_accepted_and_listed(tmp_path):
    responses=[]
    def provider(mode,messages,stop,emit,**kwargs):
        tools=[m for m in messages if m['role']=='tool']
        if not tools:return {'tool_calls':[dict(id='list',type='function',function=dict(name='list_files',arguments='{}'))]}
        responses.append(json.loads(tools[-1]['content']));emit('Listed accepted materials.');return {}
    manager=manager_at(tmp_path,provider)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'chosen.txt',b'chosen');manager.upload_file(sid,'removed.txt',b'removed')
        selected=[reference('chosen.txt',b'chosen')]
        manager.send(sid,'list selected materials','request',files=True,attachments=selected)
        row=wait(manager,sid);assert row['state']=='completed'
        assert [x['path'] for x in responses[0]['files']]==['inputs/chosen.txt']
        spec=manager._task_store().get(row['turns'][-1]['task_id'])['spec']
        originals=[manager._artifact_store().metadata(manager._intake_context(sid),i) for i in spec['artifact_ids']]
        assert len(originals)==1 and originals[0]['sha256']==selected[0]['sha256']
        assert manager.download_file(sid,'inputs/removed.txt')==b'removed'
    finally:manager.close()


def test_removed_original_cannot_be_read_by_direct_path(tmp_path):
    calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        calls.append(True)
        return {'tool_calls':[dict(id='read',type='function',function=dict(name='read_file',arguments=json.dumps(dict(path='inputs/removed.txt'))))]}
    manager=manager_at(tmp_path,provider)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'removed.txt',b'not accepted')
        manager.send(sid,'read materials','request',files=True,attachments=[])
        row=wait(manager,sid);assert row['state']=='failed' and len(calls)==1
        assert 'not accepted' not in row['turns'][-1]['assistant']
    finally:manager.close()


def test_changed_or_foreign_material_rejects_before_provider(tmp_path):
    manager=manager_at(tmp_path,lambda *a,**k:pytest.fail('No provider dispatch'))
    try:
        sid=manager.create()['id'];other=manager.create()['id'];manager.upload_file(other,'private.txt',b'private')
        for selected in [[reference('private.txt',b'private')],[dict(kind='text',path='../other.txt',sha256='a'*64)]]:
            with pytest.raises((ValueError,PermissionError,FileNotFoundError)):manager.send(sid,'read','bad',files=True,attachments=selected)
        manager.upload_file(sid,'chosen.txt',b'current')
        with pytest.raises((ValueError,PermissionError)):manager.send(sid,'read','bad',files=True,attachments=[reference('chosen.txt',b'old')])
        assert manager.read(sid)['turns']==[]
    finally:manager.close()


def test_attachment_set_is_part_of_idempotent_request(tmp_path):
    def provider(mode,messages,stop,emit,**kwargs):emit('Done');return {}
    manager=manager_at(tmp_path,provider)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'one.txt',b'one')
        chosen=[reference('one.txt',b'one')]
        manager.send(sid,'hello','same',files=True,attachments=chosen);wait(manager,sid)
        manager.send(sid,'hello','same',files=True,attachments=chosen)
        with pytest.raises(ValueError):manager.send(sid,'hello','same',files=True,attachments=[])
        assert len(manager.read(sid)['turns'])==1
    finally:manager.close()


def test_office_materials_are_selected_instead_of_entire_library(tmp_path):
    from io import BytesIO
    from judge_ui.chat_office import office_service
    from tests.test_chat_office import Parser
    def provider(mode,messages,stop,emit,**kwargs):emit('Selected materials accepted.');return dict(finish_reason='stop')
    manager=manager_at(tmp_path,provider)
    manager.office_parser_factory=lambda:Parser()
    try:
        sid=manager.create()['id'];service=office_service(manager)
        chosen=service.upload(sid,'chosen.docx',BytesIO(b'chosen'),expected_size=6)
        removed=service.upload(sid,'removed.docx',BytesIO(b'removed'),expected_size=7)
        selected=[dict(kind='office',id=chosen['id'],sha256=chosen['sha256'])]
        manager.send(sid,'Read chosen office file.','office',office=True,attachments=selected)
        row=wait(manager,sid);assert row['state']=='completed',row['turns'][-1].get('error')
        assert manager._task_store().get(row['turns'][-1]['task_id'])['spec']['artifact_ids']==[chosen['id']]
        assert removed['id'] in [x['id'] for x in service.list(sid)]
    finally:manager.close()


def test_resume_keeps_original_material_selection_and_rejects_removed_path(tmp_path):
    from judge_ui.chat import ChatManager
    sent=[]
    class SyntheticFiles:
        def __init__(self,*a,**k):pass
        def call(self,name,args):manager.stop(sid);return dict(ok=True,files=[])
        def close(self):pass
    def first(mode,messages,stop,emit,**kwargs):
        sent.append('first');return dict(tool_calls=[dict(id='list',type='function',function=dict(name='list_files',arguments='{}'))])
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=first,file_host_factory=SyntheticFiles)
    chosen=[reference('chosen.txt',b'chosen')]
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'chosen.txt',b'chosen');manager.upload_file(sid,'removed.txt',b'never selected')
        manager.send(sid,'Read selected files.','first',files=True,attachments=chosen)
        row=wait(manager,sid);assert row['state']=='cancelled';tid=row['turns'][-1]['task_id']
    finally:manager.close()
    def resumed(mode,messages,stop,emit,**kwargs):
        sent.append('resumed');return dict(tool_calls=[dict(id='forbidden',type='function',function=dict(name='read_file',arguments=json.dumps(dict(path='inputs/removed.txt'))))])
    restored=manager_at(tmp_path,resumed)
    try:
        restored.resume_task(sid,tid);row=wait(restored,sid)
        assert row['turns'][-1]['attachments']==chosen and row['state']=='failed'
        assert sent==['first','resumed'] and 'never selected' not in row['turns'][-1]['assistant']
    finally:restored.close()


def test_child_dispatch_cannot_request_removed_original(tmp_path):
    import os
    if os.name!='nt':pytest.skip('Native child file family currently Windows only')
    child_calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        if messages[0]['content'].startswith('Follow the accepted host task'):child_calls.append(True);pytest.fail('Removed material must not reach a child')
        results=[m for m in messages if m.get('role')=='tool']
        if results:emit('Child could not access removed original.');return {}
        return dict(tool_calls=[dict(id='delegate',type='function',function=dict(name='delegate_task',arguments=json.dumps(dict(template='summary',handoff='Read original.',paths=['inputs/removed.txt']))))])
    manager=manager_at(tmp_path,provider)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'chosen.txt',b'chosen');manager.upload_file(sid,'removed.txt',b'removed')
        manager.send(sid,'Delegate original reading.','child',files=True,delegation=True,attachments=[reference('chosen.txt',b'chosen')])
        row=wait(manager,sid);assert not child_calls and row['state'] in {'completed','failed'}
        assert manager.task_view(sid,row['turns'][-1]['task_id'])['children']==[]
    finally:manager.close()


def test_selected_output_must_match_current_bytes_before_read(tmp_path):
    import threading
    from judge_ui.chat import ChatManager
    entered=threading.Event();release=threading.Event();reads=[]
    class Files:
        def __init__(self,workspace,**kwargs):self.workspace=workspace
        def close(self):pass
        def call(self,name,args):reads.append(args['path']);return dict(ok=True,content=self.workspace.download(args['path']).decode())
    def provider(mode,messages,stop,emit,**kwargs):
        if any(m['role']=='tool' for m in messages):emit('Read.');return {}
        entered.set();assert release.wait(10)
        return dict(tool_calls=[dict(id='read',type='function',function=dict(name='read_file',arguments=json.dumps(dict(path='outputs/report.txt'))))])
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=provider,file_host_factory=Files)
    try:
        sid=manager.create()['id'];workspace=manager._workspace(sid);workspace.prepare();path=workspace.path('outputs/report.txt');path.write_bytes(b'accepted')
        selected=[dict(kind='text',path='outputs/report.txt',sha256=hashlib.sha256(b'accepted').hexdigest())]
        manager.send(sid,'Read selected output.','output',files=True,attachments=selected);assert entered.wait(5)
        path.write_bytes(b'changed externally');release.set();row=wait(manager,sid)
        assert row['state']=='failed' and reads==[]
    finally:release.set();manager.close()


def test_child_inventory_and_parent_report_read_inherit_selection(tmp_path):
    import os
    if os.name!='nt':pytest.skip('Native child file family currently Windows only')
    observed=[]
    def provider(mode,messages,stop,emit,**kwargs):
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        child=messages[0]['content'].startswith('Follow the accepted host task')
        if child:
            if not results:name='list_files';args={}
            elif len(results)==1:
                observed.extend(row['path'] for row in results[-1]['files']);assert observed==['inputs/facts.txt']
                name='read_file';args=dict(path='inputs/facts.txt')
            elif len(results)==2:name='write_file';args=dict(path='outputs/summary-report.md',content='Verified child report.')
            else:emit('Saved report.');return {}
        elif not results:name='delegate_task';args=dict(template='summary',handoff='Read original and save report.',paths=['inputs/facts.txt'])
        elif results[-1].get('state')=='queued':name='collect_task';args=dict(launch_id=results[-1]['launch_id'])
        elif results[-1].get('state')=='completed':name='read_file';args=dict(path='outputs/summary-report.md')
        else:assert 'Verified child report.' in str(results[-1]);emit('Parent read verified report.');return {}
        return dict(tool_calls=[dict(id='step-'+str(len(results)),type='function',function=dict(name=name,arguments=json.dumps(args)))])
    manager=manager_at(tmp_path,provider);diagnostics=[];original=manager._file_loop
    def trace(*args):
        try:return original(*args)
        except BaseException:
            import traceback
            diagnostics.append(traceback.format_exc());(tmp_path/'failure-trace.txt').write_text(diagnostics[-1],encoding='utf-8');raise
    manager._file_loop=trace
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'Original fact.');manager.upload_file(sid,'removed.txt',b'not selected')
        manager.send(sid,'Read selected material and save report.','family',files=True,delegation=True,child_write=True,attachments=[reference('facts.txt',b'Original fact.')])
        deadline=time.monotonic()+60;approved=set()
        while manager.thread.is_alive() and time.monotonic()<deadline:
            with manager.condition:
                proposal=manager.records[sid]['turns'][-1].get('pending_tool')
                if proposal and proposal['request_id'] not in approved:
                    approved.add(proposal['request_id']);manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
                manager.condition.wait(.03)
        row=wait(manager,sid);assert row['state']=='completed',(row['turns'][-1].get('error'),diagnostics)
        assert observed==['inputs/facts.txt'] and len(approved)==1
        assert manager.download_file(sid,'outputs/summary-report.md')==b'Verified child report.'
    finally:manager.close()


def test_selected_output_cannot_change_between_scope_check_and_guard_registration(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    from tests.test_semantic_compact import CompactClient
    results=[]
    class RacingFiles(FileToolHost):
        def _review_configuration(self):
            self.workspace.path('outputs/report.txt').write_bytes(b'not accepted replacement')
            return super()._review_configuration()
    def provider(mode,messages,stop,emit,**kwargs):
        seen=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        if seen:results.extend(seen);emit('Read result inspected.');return {}
        return dict(tool_calls=[dict(id='read',type='function',function=dict(name='read_file',arguments=json.dumps(dict(path='outputs/report.txt'))))])
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=provider,
        file_host_factory=lambda *a,**k:RacingFiles(*a,reviewer=CompactClient(),**k))
    try:
        sid=manager.create()['id'];workspace=manager._workspace(sid);workspace.prepare();workspace.path('outputs/report.txt').write_bytes(b'accepted')
        manager.send(sid,'Read chosen original.','race',files=True,attachments=[dict(kind='text',path='outputs/report.txt',sha256=hashlib.sha256(b'accepted').hexdigest())])
        wait(manager,sid)
        assert 'not accepted replacement' not in json.dumps(results)
        assert not any(row.get('ok') is True for row in results)
    finally:manager.close()


def test_accepted_legacy_document_keeps_verified_pagination(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from agentguard.core.documents import DocumentParser
    from judge_ui.chat import ChatManager
    from judge_ui.chat_general import GeneralToolHost,upload_document
    from tests.test_semantic_compact import CompactClient
    text='Original document paragraph.\n'*800;seen=[]
    monkeypatch.setattr(DocumentParser,'parse',lambda *a:SimpleNamespace(text=text,coverage_complete=False,coverage_gaps=('No OCR',),receipt={'cleanup_confirmed':True}))
    def provider(mode,messages,stop,emit,**kwargs):
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        if not results:name='extract_document';args=dict(document_id=item['id'])
        elif len(results)==1 and results[-1].get('ok'):
            seen.append(results[-1]);name='read_file';args=dict(path=item['text_path'],start_byte=results[-1]['next_byte'])
        else:seen.append(results[-1]);emit('Document result inspected.');return {}
        return dict(tool_calls=[dict(id='page-'+str(len(results)),type='function',function=dict(name=name,arguments=json.dumps(args)))])
    import judge_ui.chat_general as general
    monkeypatch.setattr(general,'GeneralToolHost',lambda *a,**k:GeneralToolHost(*a,reviewer=CompactClient(),**k))
    manager=ChatManager(tmp_path/'chats',project_state_root=tmp_path/'state',provider=provider)
    try:
        sid=manager.create()['id'];item=upload_document(manager.directory,sid,'report.docx',b'original binary')
        manager.send(sid,'Read this document.','doc',files=True,attachments=[dict(kind='document',id=item['id'],sha256=item['sha256'])]);row=wait(manager,sid)
        assert row['state']=='completed' and len(seen)==2 and all(r.get('ok') for r in seen),seen
        assert seen[0]['sha256']==item['text_sha256'] and seen[0]['next_byte']==16384 and not seen[0]['coverage_complete']
        assert seen[0]['content']+seen[1]['content']==text
    finally:manager.close()
