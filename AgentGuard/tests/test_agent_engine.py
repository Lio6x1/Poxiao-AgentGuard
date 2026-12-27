"""All product conversation inputs enter the same durable engine."""
import pytest
from tests.test_judge_chat import wait_done


@pytest.mark.parametrize('kind',['text','files','project'])
def test_text_file_project_share_engine(tmp_path,kind):
    from judge_ui.chat import ChatManager
    calls=[]
    def provider(mode,messages,stop,emit,**kwargs):
        turn=manager.read(sid)['turns'][-1]
        task=manager._task_store().get(turn['task_id'])
        assert task['schema']=='agent-task-v2' and task['pending']['kind']=='model'
        calls.append(task['goal']);emit('Observed answer');return {'finish_reason':'stop'}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id']
        if kind=='project':
            project=tmp_path/'project';project.mkdir();(project/'example.py').write_text('x=1')
            info=manager.register_project(str(project));manager.select_project(sid,info['id'])
        manager.send(sid,'Explain this task','first',files=kind=='files')
        row=wait_done(manager,sid)
        assert row['state']=='completed' and calls==['Explain this task']
        assert manager._task_store().get(row['turns'][-1]['task_id'])['state']=='complete'
        assert len(manager.list_tasks(sid))==1
        manager.send(sid,'Explain this task','first',files=kind=='files')
        assert len(calls)==1
    finally:manager.close()


def test_compat_entry_point_delegates_to_one_engine():
    from judge_ui.chat_tools import run_tool_loop
    assert run_tool_loop.__module__=='agentguard.agent.engine'


def test_real_protocol_failure_not_relabelled_as_budget_exhaustion(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.core.api_model import ApiModelClient,ApiModelError
    from agentguard.core.chat_stream import ChatStreamError,ERRORS
    from tests.test_api_model import WireFixture
    def provider(*args,**kwargs):
        try:ApiModelClient(api_key='synthetic',_opener=WireFixture(body={'invalid':'response'})).chat([dict(role='user',content='task')])
        except ApiModelError:raise ChatStreamError('protocol') from None
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];manager.send(sid,'task','first',budget={'api_requests':1})
        row=wait_done(manager,sid)
        assert row['turns'][-1]['error']==ERRORS['protocol']
    finally:manager.close()


def test_duplicate_send_cannot_change_accepted_budget(tmp_path):
    from judge_ui.chat import ChatManager
    calls=[]
    def provider(mode,messages,stop,emit):calls.append(1);emit('answer');return {}
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];manager.send(sid,'task','first',budget={'api_requests':1})
        assert wait_done(manager,sid)['state']=='completed'
        with pytest.raises(ValueError):manager.send(sid,'task','first',budget={'api_requests':2})
        assert calls==[1]
    finally:manager.close()


def test_engine_cancel_sets_running_transport_stop_before_journal_interrupt(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.core.chat_stream import ChatStreamError
    import threading
    entered=threading.Event();observed=threading.Event()
    def provider(mode,messages,stop,emit):
        entered.set()
        if stop.wait(3):observed.set()
        raise ChatStreamError('cancelled')
    manager=ChatManager(tmp_path/'chats',provider=provider)
    try:
        sid=manager.create()['id'];manager.send(sid,'task','first');assert entered.wait(2)
        tid=manager.read(sid)['turns'][-1]['task_id']
        manager._engine().cancel(tid,host_context=manager._host_context(sid))
        assert observed.wait(.5),'Engine cancellation must reach the in-flight transport.'
        wait_done(manager,sid)
        assert manager.task_view(sid,tid)['steps'][-1]['state']=='unknown'
    finally:manager.close()


def test_manual_operation_uses_same_engine_cancellation_lifecycle(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.agent.contracts import TaskSpec
    import threading
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:None)
    entered=threading.Event();stop=threading.Event();observed=[];errors=[]
    sid=manager.create()['id'];host=manager._host_context(sid);engine=manager._engine()
    tid=engine.start(TaskSpec(sid,'manual','test cancellation'),host_context=host).id
    def operation():
        entered.set();observed.append(stop.wait(2));return {'ok':False,'state':'BLOCK'}
    def run():
        try:engine.perform(tid,host_context=host,name='run_project_test',arguments={},operation=operation,messages=[],stop=stop)
        except Exception as error:errors.append(type(error).__name__)
    thread=threading.Thread(target=run)
    try:
        thread.start();assert entered.wait(1);engine.cancel(tid,host_context=host)
        thread.join(3);assert observed==[True]
    finally:stop.set();thread.join(3);manager.close()


def test_manual_command_uses_root_deadline_and_preserves_known_receipt(tmp_path):
    from judge_ui.chat import ChatManager
    from agentguard.agent.contracts import TaskSpec,TaskBudget
    from agentguard.core.chat_stream import ChatStreamError
    import threading
    manager=ChatManager(tmp_path/'chats',provider=lambda *a,**k:None);stop=threading.Event();observed=[]
    try:
        sid=manager.create()['id'];host=manager._host_context(sid);engine=manager._engine()
        tid=engine.start(TaskSpec(sid,'manual-deadline','bounded manual command',budget=TaskBudget(deadline_seconds=1)),host_context=host).id
        def operation():
            observed.append(stop.wait(2));return {'ok':False,'state':'block','reason':'known cancelled process'}
        with pytest.raises(ChatStreamError):engine.perform(tid,host_context=host,name='run_project_command',arguments={},operation=operation,messages=[],stop=stop)
        row=manager._task_store().get(tid)
        assert observed==[True] and row['state']=='paused' and row['reason']=='deadline'
        assert row['pending'] is None and row['requires_reconciliation'] is False
    finally:stop.set();manager.close()
