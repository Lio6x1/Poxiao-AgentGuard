"""Product child context inherits the accepted root, sources, deadline and quota."""
from dataclasses import replace
import copy
import pytest

from agentguard.agent.contracts import HostContext,TaskContext,TaskSpec,TaskBudget,ExecutionTarget
from agentguard.agent.budget import BudgetLedger,BudgetExceeded
from agentguard.workspaces.tasks import TaskStore


TOOLS=('list_files','read_file','write_file')


def setup_tree(tmp_path,*,budget=None):
    from agentguard.agent.child_tasks import ChildTasks
    actor=HostContext('owner','chat-test','identity-ref')
    tasks=TaskStore(tmp_path/'tasks',target_resolver=lambda target,host:dict(identity=target.project_id))
    spec=TaskSpec(actor.session_id,'root','Review the accepted original sources.',artifact_ids=('artifact-original',),
        tool_set_id='general',budget=budget or TaskBudget())
    row=tasks.create_general(spec,actor);parent=TaskContext(actor.owner_id,actor.session_id,row['id'],row['id'],row['scope_digest'])
    ledger=BudgetLedger(tmp_path/'budgets');ledger.open_root(parent,spec.budget,deadline=row['deadline'])
    bindings=ChildTasks(tmp_path/'children',tasks,ledger)
    return bindings,tasks,ledger,actor,parent,row


def child(bindings,tasks,actor,parent_row,request='first',*,tools=('list_files','read_file'),**changes):
    from agentguard.agent.child_tasks import child_tool_set
    spec=TaskSpec(actor.session_id,request,'Read only accepted sources.',
        target=ExecutionTarget(**parent_row['spec']['target']),artifact_ids=tuple(parent_row['spec']['artifact_ids']),
        tool_set_id=child_tool_set(tools),budget=TaskBudget(**parent_row['spec']['budget']))
    spec=replace(spec,**changes)
    row=tasks.create_general(spec,actor,accepted_at=parent_row['created'])
    return row


def bind(bindings,tasks,actor,parent,parent_row,request='first',*,tools=('list_files','read_file'),**changes):
    row=child(bindings,tasks,actor,parent_row,request,tools=tools,**changes)
    return bindings.register(parent,row['id'],actor,tool_ids=tools,parent_tool_ids=TOOLS),row


def test_child_context_is_original_root_and_stable_registration_never_opens_a_root(tmp_path,monkeypatch):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    monkeypatch.setattr(ledger,'open_root',lambda *a,**k:pytest.fail('Children never get a root allowance'))
    ctx,row=bind(bindings,tasks,actor,parent,parent_row)
    assert ctx.task_id==row['id'] and ctx.root_task_id==parent.task_id and ctx.scope_digest==row['scope_digest']
    assert bindings.context(row,actor)==ctx and bindings.context(parent_row,actor)==parent
    assert bindings.register(parent,row['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)==ctx
    assert len(bindings.children(parent,actor))==1
    proof=bindings.record(ctx,actor)
    assert proof['child_deadline']==parent_row['deadline'] and proof['child_created']==parent_row['created']
    assert proof['child_spec']['artifact_ids']==['artifact-original'] and proof['state']=='bound'
    assert ledger.view(ctx).api_reserved==0 and ledger.view(ctx).deadline==ledger.view(parent).deadline


def test_root_32_calls_includes_two_children_and_all_reviewers_before_send(tmp_path):
    from agentguard.agent.model_calls import ModelCallScope,begin_send,finish_send
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    first,_=bind(bindings,tasks,actor,parent,parent_row,'first');second,_=bind(bindings,tasks,actor,parent,parent_row,'second')
    sent=[];contexts=(parent,first,second);roles=('planner','child','reviewer')
    def transport(context,role):
        with ModelCallScope(context,role,ledger):
            token=begin_send('a'*64);sent.append(context.task_id)
            finish_send(token,success=True,response_seen=True,usage=dict(prompt_tokens=1,completion_tokens=1))
    for index in range(32):transport(contexts[index%3],roles[index%3])
    with pytest.raises(BudgetExceeded):transport(second,'reviewer')
    assert len(sent)==32 and {ctx.task_id for ctx in contexts}==set(sent)
    view=ledger.view(parent);assert view.api_reserved==view.api_completed==32 and view.input_tokens==32
    assert view.roles==dict(planner=11,child=11,reviewer=10)
    assert ledger.view(first)==view and ledger.view(second)==view


def test_tool_calls_share_root_budget_without_duplicate_refund(tmp_path):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path,budget=TaskBudget(tool_calls=3))
    first,_=bind(bindings,tasks,actor,parent,parent_row,'first');second,_=bind(bindings,tasks,actor,parent,parent_row,'second')
    for ctx in (parent,first,second):ledger.reserve_tool(ctx,'same-protocol-id')
    with pytest.raises((PermissionError,BudgetExceeded)):ledger.reserve_tool(first,'same-protocol-id')
    with pytest.raises(BudgetExceeded):ledger.reserve_tool(second,'new-call')
    assert ledger.view(first).tool_used==ledger.view(parent).tool_used==3


def test_third_child_and_grandchild_are_refused(tmp_path):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    first,first_row=bind(bindings,tasks,actor,parent,parent_row,'first');bind(bindings,tasks,actor,parent,parent_row,'second')
    third=child(bindings,tasks,actor,parent_row,'third')
    with pytest.raises(PermissionError):bindings.register(parent,third['id'],actor,tool_ids=('list_files','read_file'),parent_tool_ids=TOOLS)
    with pytest.raises(PermissionError):bindings.register(first,third['id'],actor,tool_ids=('read_file',),parent_tool_ids=TOOLS)
    with pytest.raises(PermissionError):bindings.children(first,actor)
    assert len(bindings.children(parent,actor))==2


@pytest.mark.parametrize('kind',['artifact','target','model-budget','tool-budget','deadline','tool-set','tool-subset'])
def test_child_spec_cannot_expand_parent_scope(tmp_path,kind):
    from agentguard.agent.child_tasks import child_tool_set
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    changes={};tools=('read_file',);parent_tools=TOOLS
    if kind=='artifact':changes['artifact_ids']=('artifact-other',)
    elif kind=='target':changes['target']=ExecutionTarget('local_project','project-'+'a'*24)
    elif kind=='model-budget':changes['budget']=TaskBudget(api_requests=33)
    elif kind=='tool-budget':changes['budget']=TaskBudget(tool_calls=33)
    elif kind=='deadline':changes['budget']=TaskBudget(deadline_seconds=901)
    elif kind=='tool-set':changes['tool_set_id']='child-files-'+'0'*32
    else:parent_tools=('list_files',)
    row=child(bindings,tasks,actor,parent_row,kind,tools=tools,**changes)
    with pytest.raises(PermissionError):bindings.register(parent,row['id'],actor,tool_ids=tools,parent_tool_ids=parent_tools)
    assert bindings.children(parent,actor)==[]


@pytest.mark.parametrize('tools',[('delegate_task',),('read_project_file',),('read_file','read_file'),(),['read_file']])
def test_child_tools_are_distinct_closed_host_file_subset(tmp_path,tools):
    from agentguard.agent.child_tasks import child_tool_set
    with pytest.raises(ValueError):child_tool_set(tools)


def test_new_creation_timestamp_cannot_extend_original_deadline(tmp_path):
    from agentguard.agent.child_tasks import child_tool_set
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    spec=TaskSpec(actor.session_id,'late-child','Read.',artifact_ids=('artifact-original',),tool_set_id=child_tool_set(('read_file',)))
    row=tasks.create_general(spec,actor)
    assert row['created']!=parent_row['created'] and row['deadline']>parent_row['deadline']
    with pytest.raises(PermissionError):bindings.register(parent,row['id'],actor,tool_ids=('read_file',),parent_tool_ids=TOOLS)


def test_cross_owner_session_identity_and_forged_root_context_refused(tmp_path):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);row=child(bindings,tasks,actor,parent_row)
    for other in (replace(actor,owner_id='other'),replace(actor,session_id='other'),replace(actor,authenticated_identity_ref='other')):
        with pytest.raises(PermissionError):bindings.register(parent,row['id'],other,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)
        with pytest.raises(PermissionError):bindings.context(parent_row,other)
    for fake in (replace(parent,scope_digest='f'*64),replace(parent,root_task_id='task-'+'f'*24)):
        with pytest.raises(PermissionError):bindings.register(fake,row['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)
    foreign=HostContext('other','chat-other','other-identity')
    other_row=tasks.create_general(TaskSpec(foreign.session_id,'foreign','Read.',tool_set_id=row['spec']['tool_set_id']),foreign,accepted_at=parent_row['created'])
    with pytest.raises(PermissionError):bindings.register(parent,other_row['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)


def test_orphan_or_pending_child_never_becomes_root_and_pending_slot_is_retained(tmp_path,monkeypatch):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);orphan=child(bindings,tasks,actor,parent_row,'orphan')
    with pytest.raises(PermissionError):bindings.context(orphan,actor)
    original=ledger.bind_child
    def interrupted(*args):raise OSError('Lost budget binding write')
    monkeypatch.setattr(ledger,'bind_child',interrupted)
    with pytest.raises(OSError):bindings.register(parent,orphan['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)
    monkeypatch.setattr(ledger,'bind_child',original)
    with pytest.raises(PermissionError):bindings.context(orphan,actor)
    with pytest.raises(PermissionError):bindings.register(parent,orphan['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)
    bind(bindings,tasks,actor,parent,parent_row,'second')
    third=child(bindings,tasks,actor,parent_row,'third')
    with pytest.raises(PermissionError):bindings.register(parent,third['id'],actor,tool_ids=('read_file','list_files'),parent_tool_ids=TOOLS)


def test_restart_preserves_child_root_budget_and_original_binding(tmp_path):
    from agentguard.agent.child_tasks import ChildTasks
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);ctx,row=bind(bindings,tasks,actor,parent,parent_row)
    ledger.reserve(ctx,role='child',request_digest='a'*64)
    restored_tasks=TaskStore(tasks.directory,target_resolver=lambda target,host:dict(identity=target.project_id))
    restored_budget=BudgetLedger(ledger.directory);restored=ChildTasks(bindings.storage.directory,restored_tasks,restored_budget)
    assert restored.context(restored_tasks.get_general(row['id'],actor),actor)==ctx
    assert restored.record(ctx,actor)==bindings.record(ctx,actor)
    assert restored_budget.view(ctx).api_reserved==1 and restored_budget.view(ctx).deadline==parent_row['deadline']


def test_bound_record_mutation_and_copied_row_cannot_change_root_or_sources(tmp_path):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);ctx,row=bind(bindings,tasks,actor,parent,parent_row)
    fake=copy.deepcopy(row);fake['spec']['artifact_ids']=['artifact-other']
    with pytest.raises(PermissionError):bindings.context(fake,actor)
    name='child-'+ctx.task_id[5:]+'.json';record=bindings.storage.read(name);record['child_spec']['artifact_ids']=['artifact-other'];bindings.storage.write(name,record)
    with pytest.raises(PermissionError):bindings.context(row,actor)
    with pytest.raises(PermissionError):bindings.record(ctx,actor)


def test_bound_child_context_cannot_be_forged_from_equal_owner_with_different_scope(tmp_path):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);ctx,row=bind(bindings,tasks,actor,parent,parent_row)
    with pytest.raises(PermissionError):bindings.record(replace(ctx,scope_digest='f'*64),actor)
    with pytest.raises(PermissionError):bindings.record(replace(ctx,root_task_id='task-'+'f'*24),actor)
    with pytest.raises(PermissionError):bindings.record(parent,actor)


@pytest.mark.parametrize('budget',[TaskBudget(api_requests=4),TaskBudget(tool_calls=4),TaskBudget(deadline_seconds=60)])
def test_product_children_inherit_fixed_root_budget_without_unimplemented_independent_limits(tmp_path,budget):
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path)
    row=child(bindings,tasks,actor,parent_row,'fixed-budget',budget=budget)
    with pytest.raises(PermissionError):bindings.register(parent,row['id'],actor,tool_ids=('list_files','read_file'),parent_tool_ids=TOOLS)


def test_original_engine_uses_registered_child_context_and_one_root_sender_ledger(tmp_path):
    import threading
    from agentguard.agent.engine import AgentEngine
    from agentguard.agent.tools import ToolCatalog
    from agentguard.agent.model_calls import begin_send,finish_send
    bindings,tasks,ledger,actor,parent,parent_row=setup_tree(tmp_path);ctx,row=bind(bindings,tasks,actor,parent,parent_row)
    engine=AgentEngine(tasks,ledger,children=bindings)
    assert engine.context(row,actor)==ctx
    catalog=ToolCatalog(ctx);sent=[]
    def provider(messages,stop,emit,**kwargs):
        send=begin_send('c'*64);sent.append(send[1]);finish_send(send,success=True,response_seen=True,usage=dict(prompt_tokens=2,completion_tokens=3))
        emit('Bound child answer.');return {}
    engine.run(ctx.task_id,host_context=actor,provider=provider,messages=[dict(role='system',content='Read the accepted child sources.'),dict(role='user',content=row['goal'])],
        host=catalog,tools=catalog.schemas(ctx),stop=threading.Event(),emit=lambda _:None,report=lambda _:None)
    assert len(sent)==1 and sent[0].startswith(parent.task_id+':')
    assert ledger.view(parent).api_reserved==1 and ledger.view(ctx).roles=={'child':1}
    assert tasks.get(ctx.task_id)['state']=='complete' and tasks.get(parent.task_id)['state']=='running'


def test_detached_child_history_context_is_readable_but_execution_binding_is_refused(tmp_path):
    from agentguard.agent.child_tasks import ChildTasks,child_tool_set
    active=[True];actor=HostContext('owner','chat-test','identity');project='project-'+'a'*24
    def resolver(target,host):
        if not active[0]:raise PermissionError('Project detached')
        return dict(identity=project)
    tasks=TaskStore(tmp_path/'tasks',target_resolver=resolver);target=ExecutionTarget('local_project',project)
    spec=TaskSpec(actor.session_id,'root','Read.',target=target,tool_set_id='project')
    row=tasks.create_general(spec,actor);parent=TaskContext(actor.owner_id,actor.session_id,row['id'],row['id'],row['scope_digest'])
    ledger=BudgetLedger(tmp_path/'budgets');ledger.open_root(parent,spec.budget,deadline=row['deadline']);bindings=ChildTasks(tmp_path/'children',tasks,ledger)
    child_row=tasks.create_general(TaskSpec(actor.session_id,'child','Read.',target=target,tool_set_id=child_tool_set(('read_file',))),actor,accepted_at=row['created'])
    ctx=bindings.register(parent,child_row['id'],actor,tool_ids=('read_file',),parent_tool_ids=('read_file',))
    active[0]=False
    assert bindings.context(child_row,actor)==ctx and bindings.context(row,actor)==parent
    with pytest.raises(PermissionError):bindings.record(ctx,actor)
