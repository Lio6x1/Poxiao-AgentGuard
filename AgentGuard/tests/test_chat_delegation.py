"""The real chat entry binds optional children into its original task profile."""
import json
import os
import pytest
from judge_ui.chat import ChatManager
from judge_ui.chat_files import FileToolHost
from tests.test_semantic_compact import CompactClient
from tests.test_judge_chat import wait_done


def files(*args,**kwargs):return FileToolHost(*args,reviewer=CompactClient(),**kwargs)


@pytest.mark.skipif(os.name!='nt',reason='Native child file family currently Windows only')
def test_chat_parent_and_child_use_one_engine_and_original_quota(tmp_path):
    calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        child=messages[0]['content'].startswith('Follow the accepted host task')
        names={r['function']['name'] for r in kwargs.get('tools',[])}
        if child:
            assert names=={'list_files','read_file'};calls.append('child')
            from agentguard.agent.model_calls import begin_send,finish_send
            send=begin_send('f'*64);finish_send(send,success=True,response_seen=True,usage={'prompt_tokens':1,'completion_tokens':1})
            if not any(m.get('role')=='tool' for m in messages):
                return {'tool_calls':[{'id':'read-original','type':'function','function':{'name':'read_file','arguments':json.dumps({'path':'inputs/facts.txt'})}}]}
            assert 'Authorized original fact.' in messages[-1]['content'];emit('Read actual original.');return {}
        assert {'delegate_task','collect_task'}<=names
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        if not results:
            name='delegate_task';args={'template':'summary','handoff':'Review the uploaded original.','paths':['inputs/facts.txt']}
        elif results[-1].get('state')=='queued':name='collect_task';args={'launch_id':results[-1]['launch_id']}
        else:
            assert results[-1]['state']=='completed';emit('Child result verified.');return {}
        return {'tool_calls':[{'id':name,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
    manager=ChatManager(tmp_path/'chats',provider=provider,file_host_factory=files)
    original_loop=manager._file_loop;diagnostics=[]
    def observe(*args):
        try:return original_loop(*args)
        except BaseException as error:
            import traceback
            diagnostics.append((str(error),traceback.format_exc(limit=7)));raise
    manager._file_loop=observe
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'Authorized original fact.')
        manager.send(sid,'Review the uploaded original.','first',files=True,delegation=True)
        manager.thread.join(15)
        assert not manager.thread.is_alive(),repr(diagnostics)
        row=manager.read(sid);assert row['state']=='completed',repr((row['turns'][-1].get('error'),diagnostics))
        tid=row['turns'][-1]['task_id'];view=manager.task_view(sid,tid)
        assert len(view['children'])==1 and view['children'][0]['state']=='completed'
        assert any(step['title']=='读取材料' and step['state']=='completed' for step in view['children'][0]['steps'])
        assert calls==['child','child']
        task=manager._task_store().get(tid);assert '--profile-' in task['spec']['tool_set_id']
        assert manager._engine().budget.view(manager._engine().context(task,manager._host_context(sid))).roles=={'child':2}
        manager.send(sid,'Review the uploaded original.','first',files=True,delegation=True)
        with pytest.raises(ValueError):manager.send(sid,'Review the uploaded original.','first',files=True,delegation=True,child_write=True)
    finally:manager.close()


@pytest.mark.skipif(os.name!='nt',reason='Native child file family currently Windows only')
def test_parent_stop_reaches_the_child_and_closed_child_handles_cannot_resume(tmp_path):
    import threading
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.workspaces.execution import ExecutionCapacity
    entered=threading.Event();observed=threading.Event()
    def provider(mode,messages,stop,emit,**kwargs):
        if messages[0]['content'].startswith('Follow the accepted host task'):
            entered.set()
            if stop.wait(10):observed.set()
            raise ChatStreamError('cancelled')
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        name='collect_task' if results else 'delegate_task'
        args={'launch_id':results[-1]['launch_id']} if results else {'template':'summary','handoff':'Review original.','paths':['inputs/facts.txt']}
        return {'tool_calls':[{'id':name,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
    manager=ChatManager(tmp_path/'chats',provider=provider,file_host_factory=files)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'Authorized original fact.')
        manager.send(sid,'Review original.','stopped',files=True,delegation=True)
        assert entered.wait(5)
        # Wait until the parent actually entered its read-only collection wait.
        with manager.condition:
            manager.condition.wait_for(lambda:any(e['tool']=='collect_task' for e in manager._task_store().get(manager.records[sid]['turns'][-1]['task_id'])['events']),timeout=2)
        manager.stop(sid);manager.thread.join(15)
        assert observed.is_set() and not manager.thread.is_alive()
        row=manager.read(sid);tid=row['turns'][-1]['task_id'];view=manager.task_view(sid,tid)
        assert row['state']!='completed' and all(c['state']!='completed' for c in view['children'])
        assert 'new_task' in view['recovery']['actions'] and 'resume' not in view['recovery']['actions']
        with pytest.raises(ValueError,match='子任务'):manager.resume_task(sid,tid)
        collection=[e for e in manager._task_store().get(tid)['events'] if e['tool']=='collect_task']
        assert collection and collection[0]['effectful'] is False
        assert not ExecutionCapacity(manager.project_state_root/'agent'/'execution-capacity').active()
    finally:manager.close()


@pytest.mark.skipif(os.name!='nt',reason='Native child file family currently Windows only')
def test_slow_child_exit_keeps_owned_cleanup_and_session_lock_until_it_really_exits(tmp_path,monkeypatch):
    import threading,time
    from agentguard.agent.delegation import DelegationHost
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.workspaces.execution import ExecutionCapacity
    from judge_ui.chat import ChatBusy
    monkeypatch.setattr(DelegationHost,'CLOSE_TIMEOUT',.05,raising=False)
    entered=threading.Event();release=threading.Event()
    def provider(mode,messages,stop,emit,**kwargs):
        if messages[0]['content'].startswith('Follow the accepted host task'):
            entered.set();release.wait(10);raise ChatStreamError('cancelled')
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        name='collect_task' if results else 'delegate_task'
        args={'launch_id':results[-1]['launch_id']} if results else {'template':'summary','handoff':'Review original.','paths':['inputs/facts.txt']}
        return {'tool_calls':[{'id':name,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
    manager=ChatManager(tmp_path/'chats',provider=provider,file_host_factory=files)
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'Authorized original fact.')
        manager.send(sid,'Review original.','slow',files=True,delegation=True);assert entered.wait(5)
        manager.stop(sid);manager.thread.join(3)
        assert not manager.thread.is_alive(),'Return an honest cleanup-pending state instead of losing owned handles'
        capacity=ExecutionCapacity(manager.project_state_root/'agent'/'execution-capacity');assert capacity.active()
        with pytest.raises(ChatBusy):manager.send(sid,'Another task.','next')
        with pytest.raises(ChatBusy):manager.close()
        assert manager.owner_file is not None
        release.set();until=time.monotonic()+8
        # Native process exit and the durable cleanup receipt are separate
        # commits. Await both before asserting that the session owner released.
        while (capacity.active() or getattr(manager,'_delegation_owners',{})) and time.monotonic()<until:time.sleep(.05)
        assert not capacity.active() and not getattr(manager,'_delegation_owners',{})
        manager.close();assert manager.owner_file is None
    finally:release.set();manager.close()


def test_child_options_are_explicit_and_never_enable_unselected_file_tools(tmp_path):
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:pytest.fail('No model may run'))
    try:
        sid=manager.create()['id']
        for values in ({'delegation':'yes'},{'child_write':True},{'delegation':True},{'delegation':True,'files':True}):
            with pytest.raises((ValueError,PermissionError)):manager.send(sid,'Test.','first',**values)
        assert not manager.list_tasks(sid)
    finally:manager.close()


@pytest.mark.skipif(os.name!='nt',reason='Native child file family currently Windows only')
@pytest.mark.parametrize('_iteration',range(3))
def test_two_child_reports_are_confirmed_one_at_a_time_and_download_as_formal_artifacts(tmp_path,monkeypatch,_iteration):
    import time,threading
    approvals=[]
    def provider(mode,messages,stop,emit,**kwargs):
        child=messages[0]['content'].startswith('Follow the accepted host task')
        results=[json.loads(m['content']) for m in messages if m.get('role')=='tool']
        if child:
            template='code_review' if messages[0]['content'].endswith('\n子任务：代码复核') else 'summary'
            if not results:name='read_file';args={'path':'inputs/facts.txt'}
            elif len(results)==1:name='write_file';args={'path':'outputs/'+template+'-report.md','content':'Actual '+template+' report: Authorized original fact.'}
            else:emit('Confirmed report saved.');return {}
        elif not results:
            return {'tool_calls':[{'id':'delegate-'+t,'type':'function','function':{'name':'delegate_task',
                'arguments':json.dumps({'template':t,'handoff':'Review original and save the confirmed report.','paths':['inputs/facts.txt']})}} for t in ('summary','code_review')]}
        elif results[-1].get('state')=='queued':
            return {'tool_calls':[{'id':'collect-'+str(i),'type':'function','function':{'name':'collect_task','arguments':json.dumps({'launch_id':r['launch_id']})}} for i,r in enumerate(results) if r.get('state')=='queued']}
        else:emit('Both confirmed reports are available.');return {}
        return {'tool_calls':[{'id':name,'type':'function','function':{'name':name,'arguments':json.dumps(args)}}]}
    manager=ChatManager(tmp_path/'chats',provider=provider,file_host_factory=files)
    diagnostics=[];original_run=manager._engine().run;original_dispatch=FileToolHost.dispatch_operation
    from agentguard.core.runtime import AgentRuntime
    original_gap=AgentRuntime._pre_dispatch_gap
    def observe_gap(self,*args,**kwargs):
        import traceback
        error=args[-1] if args else kwargs['error']
        diagnostics.append(('pre_dispatch_original',getattr(error,'winerror',None),getattr(error,'filename',None),
            ''.join(traceback.format_exception(type(error),error,error.__traceback__))))
        return original_gap(self,*args,**kwargs)
    monkeypatch.setattr(AgentRuntime,'_pre_dispatch_gap',observe_gap)
    def observe_run(*args,**kwargs):
        try:return original_run(*args,**kwargs)
        except BaseException as error:
            import traceback
            diagnostics.append((getattr(error,'code',type(error).__name__),str(error),traceback.format_exc(limit=10)));raise
    def observe_dispatch(*args,**kwargs):
        outcome=original_dispatch(*args,**kwargs)
        if outcome.get('state')=='unknown':diagnostics.append(('core_unknown',str(outcome)[:2000]))
        return outcome
    manager._engine().run=observe_run;monkeypatch.setattr(FileToolHost,'dispatch_operation',observe_dispatch)
    polling_stop=threading.Event();polling_errors=[];poller=None
    try:
        sid=manager.create()['id'];manager.upload_file(sid,'facts.txt',b'Authorized original fact.')
        goal='读取原件，生成资料整理与代码复核报告。' if _iteration==0 else 'Read the uploaded original and save two confirmed reports.'
        manager.send(sid,goal,'reports',files=True,delegation=True,child_write=True)
        def poll_actual_task_panel():
            while not polling_stop.wait(.05):
                try:
                    turn=manager.read(sid)['turns'][-1]
                    manager.task_view(sid,turn['task_id']);manager.list_artifacts(sid)
                except BaseException:
                    import traceback
                    polling_errors.append(traceback.format_exc())
        poller=threading.Thread(target=poll_actual_task_panel,daemon=True);poller.start()
        deadline=time.monotonic()+60
        while manager.thread.is_alive() and time.monotonic()<deadline:
            with manager.condition:
                row=manager.records[sid];proposal=row['turns'][-1].get('pending_tool')
                if proposal and proposal['request_id'] not in approvals:
                    assert proposal['owner_task_id']!=row['turns'][-1]['task_id']
                    assert proposal['tool']=='write_file' and proposal['path'] in {'outputs/summary-report.md','outputs/code_review-report.md'}
                    approvals.append(proposal['request_id'])
                    manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
                    manager.condition.wait_for(lambda:manager.records[sid]['turns'][-1].get('pending_tool')!=proposal,timeout=1)
                else:manager.condition.wait(.05)
        manager.thread.join(2);row=manager.read(sid)
        if row['state']!='completed':
            (tmp_path/'diagnostics.json').write_text(json.dumps(diagnostics,ensure_ascii=False,indent=2),encoding='utf-8')
        assert not manager.thread.is_alive() and row['state']=='completed',(row['state'],row['turns'][-1].get('error'),diagnostics)
        assert len(approvals)==2 and manager.download_file(sid,'inputs/facts.txt')==b'Authorized original fact.'
        artifacts=[r for r in manager.list_artifacts(sid) if 'parent-task:'+row['turns'][-1]['task_id'] in r['source_refs']]
        assert len(artifacts)==2
        for artifact in artifacts:
            metadata,raw=manager.download_artifact(sid,artifact['id']);assert raw.startswith(b'Actual ') and metadata['parent_ids']
        assert all(c['state']=='completed' for c in manager.task_view(sid,row['turns'][-1]['task_id'])['children'])
        assert not polling_errors,polling_errors
    finally:
        polling_stop.set()
        if poller is not None:poller.join(3)
        manager.close()
