"""Stage-A integration: scripted planner/reviewer/test observations, real files.

This proves orchestration and approval behavior, not real model quality or a
Docker test run. All synthetic test receipts explicitly identify their scope.
"""
import hashlib
import json
import threading
import time
from pathlib import Path

from tests.test_chat_images import picture
from tests.test_semantic_compact import CompactClient


def wait_state(manager,sid,states):
    until=time.monotonic()+20
    while time.monotonic()<until:
        row=manager.read(sid)
        if row['state'] in states:return row
        time.sleep(.02)
    raise AssertionError(manager.read(sid))


def test_mixed_inputs_rejection_resume_fix_and_observed_validation(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    from judge_ui.chat_general import GeneralToolHost
    hosts=[];requests=[];root=tmp_path/'sample';root.mkdir()
    initial=b'def add(a, b):\n    return a - b\n'
    fixed=b'def add(a, b):\n    return a + b\n'
    (root/'maths.py').write_bytes(initial)
    class FixtureProjectHost(ProjectToolHost):
        def run_test(self,profile_id):
            assert profile_id=='fixture-validation'
            self.report({'phase':'test_run'})
            good=self.workspace.download('maths.py')==fixed
            receipt=dict(run_id='fixture-'+str(len(requests)),status='completed',exit_code=0 if good else 1,
                cleanup_confirmed=True,stdout='Synthetic fixture validator: '+('expected bytes observed' if good else 'expected bytes absent'),
                stderr='',synthetic_fixture=True)
            self.report({'test_run':receipt})
            return {'ok':True,'test_run':receipt}
    def factory(*args,**kwargs):
        value=FixtureProjectHost(*args,**kwargs,reviewer=CompactClient());hosts.append(value);return value
    def provider(mode,messages,stop,emit,*,tools=None):
        requests.append(messages);n=len(requests)
        assert any(isinstance(m.get('content'),list) for m in messages)
        names={r['function']['name'] for r in tools}
        assert {'read_file','read_project_file','propose_project_changes','run_project_test'}<=names
        if n==1:name,args='read_file',dict(path='inputs/facts.txt')
        elif n==2:
            assert 'INPUT_FACTS_MARKER' in messages[-1]['content']
            name,args='read_project_file',dict(path='maths.py',start_line=1,max_lines=200)
        elif n==3:name,args='run_project_test',dict(profile_id='fixture-validation')
        elif n in (4,5):
            if n==4:assert json.loads(messages[-1]['content'])['test_run']['exit_code']==1
            name,args='propose_project_changes',dict(edits=[dict(path='maths.py',expected_sha256=hashlib.sha256(initial).hexdigest(),new_content=fixed.decode())])
        elif n==6:name,args='run_project_test',dict(profile_id='fixture-validation')
        else:
            assert json.loads(messages[-1]['content'])['test_run']['exit_code']==0
            emit('The fixture validator observed the requested bytes.');return {'finish_reason':'stop'}
        return {'tool_calls':[dict(id='call-'+str(n),type='function',function=dict(name=name,arguments=json.dumps(args)))]}
    manager=ChatManager(tmp_path/'chats',provider=provider,project_host_factory=factory,
        file_host_factory=lambda *a,**k:GeneralToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'INPUT_FACTS_MARKER: repair addition only.')
        image=manager.upload_image(sid,'sample.png',picture())
        project=manager.register_project(str(root),allow_write=True);manager.select_project(sid,project['id'])
        manager.send(sid,'Read the screenshot and uploaded facts, inspect maths.py, validate, repair addition and validate again.','first',files=True,images=[image['id']])
        row=wait_state(manager,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        tid=row['turns'][-1]['task_id'];proposal=row['turns'][-1]['pending_tool']
        assert manager.task_view(sid,tid)['steps'][-1]['state']=='waiting_approval'
        manager.approve_file(sid,proposal['request_id'],proposal['digest'],False)
        row=wait_state(manager,sid,{'cancelled','failed'});assert row['state']=='cancelled'
        assert (root/'maths.py').read_bytes()==initial
        manager.resume_task(sid,tid)
        row=wait_state(manager,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        proposal=row['turns'][-1]['pending_tool'];manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        row=wait_state(manager,sid,{'completed','failed'});assert row['state']=='completed'
        assert (root/'maths.py').read_bytes()==fixed
        task=manager._task_store().get(tid)
        assert task['used']==dict(model_requests=7,tool_calls=6)
        assert any('INPUT_FACTS_MARKER' in record.text for record in hosts[-1].ledger.records()),'Resume must carry the model-visible checkpoint material into review sources.'
        receipts=[run for turn in row['turns'] for run in turn.get('test_runs',[])]
        assert [r['exit_code'] for r in receipts]==[1,0] and all(r['synthetic_fixture'] for r in receipts)
        view=manager.task_view(sid,tid)
        assert view['budget']['tool_used']==6 and view['budget']['api_reserved']==0
        assert any(a['task_id']==tid and a['mime']=='application/json' for a in manager.list_artifacts(sid))
        assert 'base64' not in json.dumps(task)
    finally:manager.close()


def test_progress_write_failure_prevents_guarded_file_effect(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_files import FileToolHost
    def provider(*args,**kwargs):
        return {'tool_calls':[dict(id='write-one',type='function',function=dict(name='write_file',arguments='{"path":"outputs/report.txt","content":"approved content"}'))]}
    manager=ChatManager(tmp_path/'chats',provider=provider,
        file_host_factory=lambda *a,**k:FileToolHost(*a,**k,reviewer=CompactClient()))
    try:
        sid=manager.create()['id'];event_store=manager._engine().event_store;append=event_store.append
        def bounded(ctx,kind,payload,*args,**kwargs):
            if kind=='operation' and payload.get('phase')=='tool_execute':raise OSError('synthetic event disk full')
            return append(ctx,kind,payload,*args,**kwargs)
        monkeypatch.setattr(event_store,'append',bounded)
        manager.send(sid,'Create a report after exact approval.','first',files=True)
        row=wait_state(manager,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        p=row['turns'][-1]['pending_tool'];manager.approve_file(sid,p['request_id'],p['digest'],True)
        assert wait_state(manager,sid,{'failed','completed'})['state']=='failed'
        assert not manager._workspace(sid).path('outputs/report.txt').exists()
    finally:manager.close()
