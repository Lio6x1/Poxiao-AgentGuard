"""Completion cannot precede cleanup proof, including restored final cursors."""
import threading
import pytest
from judge_ui.chat import ChatManager
from agentguard.agent.contracts import TaskSpec
from agentguard.agent.tools import ToolCatalog


@pytest.mark.parametrize('restored',[False,True])
def test_cleanup_failure_keeps_final_cursor_interrupted_without_replaying_model(tmp_path,restored):
    manager=ChatManager(tmp_path/'chat',provider=lambda *a:None);calls=[];sequence=[]
    try:
        sid=manager.create()['id'];actor=manager._host_context(sid);engine=manager._engine()
        tid=engine.start(TaskSpec(sid,'completion','Answer.'),host_context=actor).id
        row=manager._task_store().get(tid);ctx=engine.context(row,actor);catalog=ToolCatalog(ctx)
        class Owned:
            def call(self,*args):raise AssertionError('No tool replay')
            def prepare_completion(self):sequence.append('prepare');raise RuntimeError('Cleanup is unconfirmed')
            def close(self):sequence.append('close')
        definition=dict(type='function',function=dict(name='owned',parameters=dict(type='object',properties={},additionalProperties=False)))
        catalog.register(definition,Owned());messages=[dict(role='system',content='Answer.'),dict(role='user',content='Answer.')]
        if restored:
            manager._task_store().checkpoint(tid,dict(schema='chat-task-loop-v1',phase='complete',messages=messages,
                next_tool=0,response_text='Answer.',model_metadata={}))
        def provider(*args,**kwargs):calls.append(1);return {}
        with pytest.raises(RuntimeError,match='Cleanup'):
            engine.run(tid,host_context=actor,provider=provider,messages=messages,host=catalog,
                tools=catalog.schemas(ctx),stop=threading.Event(),emit=lambda _:None,report=lambda _:None)
        final=manager._task_store().get(tid)
        assert final['state']=='interrupted' and final['checkpoint']['phase']=='complete'
        assert sequence==['prepare','close'] and len(calls)==(0 if restored else 1)
    finally:manager.close()


def test_restored_completion_cannot_ignore_cancellation_during_cleanup(tmp_path):
    from agentguard.core.chat_stream import ChatStreamError
    manager=ChatManager(tmp_path/'chat',provider=lambda *a:None);stop=threading.Event()
    try:
        sid=manager.create()['id'];actor=manager._host_context(sid);engine=manager._engine()
        tid=engine.start(TaskSpec(sid,'cancel-cleanup','Answer.'),host_context=actor).id
        row=manager._task_store().get(tid);ctx=engine.context(row,actor);catalog=ToolCatalog(ctx)
        class Owned:
            def call(self,*args):raise AssertionError('No tool replay')
            def prepare_completion(self):stop.set()
            def close(self):pass
        catalog.register(dict(type='function',function=dict(name='owned',parameters=dict(type='object',properties={},additionalProperties=False))),Owned())
        messages=[dict(role='system',content='Answer.')]
        manager._task_store().checkpoint(tid,dict(schema='chat-task-loop-v1',phase='complete',messages=messages,next_tool=0,response_text='Answer.',model_metadata={}))
        with pytest.raises(ChatStreamError):engine.run(tid,host_context=actor,provider=lambda *a,**k:pytest.fail('No model replay'),messages=messages,
            host=catalog,tools=catalog.schemas(ctx),stop=stop,emit=lambda _:None,report=lambda _:None)
        assert manager._task_store().get(tid)['state']=='interrupted'
    finally:manager.close()
