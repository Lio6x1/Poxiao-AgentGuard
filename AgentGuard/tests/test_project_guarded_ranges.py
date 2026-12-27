"""Model source projections must traverse the installed guard and observation."""
from pathlib import Path
import threading
import pytest
from tests.test_project_ranges import project,context
from tests.test_semantic_compact import CompactClient


def make_host(project,**kwargs):
    from judge_ui.chat_projects import ProjectToolHost
    return ProjectToolHost(project,project_root=Path(__file__).resolve().parents[1],goal='Read authorized source and propose the requested change.',
        history=[],stop=threading.Event(),confirm=lambda p:True,report=kwargs.pop('report',lambda p:None),reviewer=CompactClient(),task_context=context(),**kwargs)


def arguments(**kwargs):
    result=dict(path='large.py',start_line=16000,max_lines=10,start_byte=None,expected_sha256=None);result.update(kwargs);return result


def test_model_reads_large_projection_through_installed_guard_and_source_chain(project):
    (project.root/'large.py').write_bytes(b'ordinary\n'*16000+b'actual_symbol = 7\n')
    host=make_host(project)
    try:
        result=host.call('read_project_range',arguments())
        assert result['ok'] and 'actual_symbol' in result['text']
        assert host.runtime.executors.for_tool('project.read_range')
        calls=list(host.runtime._call_records.values())
        assert any(row.request.tool=='project.read_range' and row.status=='completed' for row in calls)
        assert any('actual_symbol' in r.text for r in host.ledger.records())
        with pytest.raises(ValueError):project.download('large.py')
    finally:host.close()


def test_project_read_rejects_unbound_call_and_observer_change(project,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.guarded_operations import GuardedOperationError
    (project.root/'large.py').write_bytes(b'ordinary\n'*16000+b'first\n')
    host=make_host(project)
    try:
        assert host.call('read_project_range',arguments())['ok']
        with pytest.raises(GuardedOperationError):host.runtime.call('project.read_range',{'path':'large.py','read_contract':'{}','expected_sha256':'a'*64})
        original=project.read_source;reads=[]
        def changed(path):
            reads.append(path)
            if len(reads)==3:(project.root/path).write_bytes(b'changed\n'*16000)
            return original(path)
        monkeypatch.setattr(project,'read_source',changed)
        with pytest.raises(ChatStreamError):host.call('read_project_range',arguments())
    finally:host.close()


def test_range_first_keeps_legacy_write_confirmation_and_before_effect_storage_gate(project):
    from agentguard.core.chat_stream import ChatStreamError
    (project.root/'large.py').write_bytes(b'ordinary\n'*16000+b'first\n')
    phases=[];armed=[]
    def report(event):
        phases.append(event)
        if armed and event.get('phase')=='tool_execute':raise OSError('Synthetic progress store full before effect')
    host=make_host(project,report=report)
    try:
        assert host.call('read_project_range',arguments())['ok']
        armed.append(True)
        with pytest.raises((OSError,ChatStreamError,ValueError)):
            host.call('propose_project_changes',dict(edits=[dict(path='new.py',expected_sha256=None,new_content='x=1\n')]))
        assert not (project.root/'new.py').exists()
        assert any(e.get('phase')=='tool_execute' for e in phases)
    finally:host.close()


def test_internal_reviewer_budget_exhaustion_returns_partial_page_without_approval(project,tmp_path):
    from agentguard.agent.budget import BudgetLedger
    from agentguard.agent.contracts import TaskBudget
    from agentguard.agent.model_calls import ModelCallScope,begin_send,finish_send
    class BudgetedClient(CompactClient):
        def chat(self,*args,**kwargs):
            send=begin_send('a'*64)
            result=super().chat(*args,**kwargs)
            finish_send(send,success=True,response_seen=True,usage=None)
            return result
    for path in ('a.py','b.py'):(project.root/path).write_bytes(b'needle\n')
    host=make_host(project);host.reviewer=BudgetedClient()
    host.user_confirm=lambda p:pytest.fail('API exhaustion must not masquerade as an approval request.')
    ledger=BudgetLedger(tmp_path/'budget');ledger.open_root(context(),TaskBudget(api_requests=1))
    try:
        with ModelCallScope(context(),'reviewer',ledger,stop=host.stop):
            result=host.call('search_project_sources',dict(query='needle',path='',cursor=None))
        assert result['ok'] and result['budget_limited'] and result['next_cursor']
        assert [r['path'] for r in result['hits']]==['a.py']
        assert ledger.view(context()).api_reserved==1
    finally:host.close()
