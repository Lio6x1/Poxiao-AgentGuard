"""Durable root budgets, including nested and concurrent reservations."""
from concurrent.futures import ThreadPoolExecutor
import pytest


def setup_budget(tmp_path, **limits):
    from agentguard.agent.contracts import TaskContext,TaskBudget
    from agentguard.agent.budget import BudgetLedger
    ctx=TaskContext('owner-test','chat-test','task-'+'a'*24,'task-'+'a'*24,'b'*64)
    ledger=BudgetLedger(tmp_path/'budgets')
    ledger.open_root(ctx,TaskBudget(**limits))
    return ledger,ctx


def test_33rd_send_never_reaches_transport(tmp_path):
    from agentguard.agent.budget import BudgetExceeded
    ledger,ctx=setup_budget(tmp_path); sent=[]
    def send(role):
        row=ledger.reserve(ctx,role=role,request_digest='c'*64)
        ledger.mark_sent(row.id);sent.append(row.id)
        ledger.settle(row.id,state='completed',usage={'input_tokens':1,'output_tokens':1})
    for i in range(32):send('planner' if i%2==0 else 'reviewer')
    with pytest.raises(BudgetExceeded):send('summary')
    assert len(sent)==ledger.view(ctx).api_reserved==32
    assert ledger.view(ctx).input_tokens==32


def test_nested_reviewer_counts_under_tool_pending(tmp_path):
    ledger,ctx=setup_budget(tmp_path)
    ledger.reserve(ctx,role='planner',request_digest='c'*64)
    ledger.reserve_tool(ctx,'read-1')
    ledger.reserve(ctx,role='reviewer',request_digest='d'*64)
    assert ledger.view(ctx).api_reserved==2 and ledger.view(ctx).tool_used==1


def test_timeout_and_restart_do_not_refund_or_reset_deadline(tmp_path):
    from agentguard.agent.budget import BudgetLedger,BudgetExceeded
    from agentguard.agent.contracts import TaskBudget
    ledger,ctx=setup_budget(tmp_path,api_requests=1)
    row=ledger.reserve(ctx,role='planner',request_digest='c'*64)
    ledger.mark_sent(row.id);deadline=ledger.view(ctx).deadline
    again=BudgetLedger(ledger.directory)
    again.open_root(ctx,TaskBudget(api_requests=1))
    assert again.view(ctx).deadline==deadline and again.view(ctx).api_reserved==1
    with pytest.raises(BudgetExceeded):again.reserve(ctx,role='reviewer',request_digest='d'*64)
    again.settle(row.id,state='unknown',usage=None)
    assert again.view(ctx).api_unknown==1 and not again.view(ctx).usage_complete


def test_child_uses_root_budget_and_needs_host_registration(tmp_path):
    from agentguard.agent.contracts import TaskContext
    from agentguard.agent.budget import BudgetExceeded
    ledger,ctx=setup_budget(tmp_path,api_requests=1)
    child=TaskContext(ctx.owner_id,ctx.session_id,'task-'+'c'*24,ctx.root_task_id,'d'*64)
    with pytest.raises(PermissionError):ledger.reserve(child,role='child',request_digest='e'*64)
    ledger.bind_child(ctx,child)
    ledger.reserve(child,role='child',request_digest='e'*64)
    with pytest.raises(BudgetExceeded):ledger.reserve(ctx,role='planner',request_digest='e'*64)


def test_concurrent_reservation_and_duplicate_settlement(tmp_path):
    from agentguard.agent.budget import BudgetExceeded
    ledger,ctx=setup_budget(tmp_path,api_requests=1)
    def reserve(_):
        try:return ledger.reserve(ctx,role='reviewer',request_digest='c'*64)
        except (BudgetExceeded,OSError):return None
    with ThreadPoolExecutor(2) as pool:rows=list(pool.map(reserve,range(2)))
    selected=[r for r in rows if r]
    assert len(selected)==1 and ledger.view(ctx).api_reserved==1
    row=selected[0];ledger.mark_sent(row.id)
    ledger.settle(row.id,state='completed',usage=None)
    ledger.settle(row.id,state='completed',usage=None)
    assert not ledger.view(ctx).usage_complete
    with pytest.raises(ValueError):ledger.settle(row.id,state='failed',usage=None)


def test_new_tool_ids_share_limit_and_never_refund(tmp_path):
    from agentguard.agent.budget import BudgetExceeded
    ledger,ctx=setup_budget(tmp_path,tool_calls=1)
    ledger.reserve_tool(ctx,'write-1')
    with pytest.raises((ValueError,PermissionError)):ledger.reserve_tool(ctx,'write-1')
    with pytest.raises(BudgetExceeded):ledger.reserve_tool(ctx,'write-2')


def test_clock_deadline_and_storage_failure_stop_dispatch(tmp_path,monkeypatch):
    from agentguard.agent.contracts import TaskBudget,TaskContext
    from agentguard.agent.budget import BudgetLedger,BudgetExceeded
    tick=[100.0];ctx=TaskContext('owner-test','chat-test','task-'+'a'*24,'task-'+'a'*24,'b'*64)
    ledger=BudgetLedger(tmp_path/'state',clock=lambda:tick[0]);ledger.open_root(ctx,TaskBudget(deadline_seconds=1))
    tick[0]=102
    with pytest.raises(BudgetExceeded):ledger.reserve(ctx,role='planner',request_digest='c'*64)
    tick[0]=100
    def failed(*args):raise OSError('synthetic disk full')
    monkeypatch.setattr(ledger.storage,'write',failed)
    with pytest.raises(OSError):ledger.reserve(ctx,role='planner',request_digest='c'*64)
    assert ledger.view(ctx).api_reserved==0
