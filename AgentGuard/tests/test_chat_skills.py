"""A selected workflow stays ordinary source material under original task grants."""
import json
import time
import pytest
from judge_ui.chat import ChatManager,ChatBusy
from tests.test_semantic_compact import CompactClient
from tests.test_judge_chat import wait_done
from tests.test_chat_office import host


def configured(tmp_path):
    from judge_ui.chat_skills import skill_service
    from judge_ui.chat_files import FileToolHost
    def factory(workspace,**options):return FileToolHost(workspace,reviewer=CompactClient(),**options)
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:{},file_host_factory=factory)
    sid=manager.create()['id'];manager.upload_file(sid,'fact.txt',b'Original workflow fact.')
    return manager,sid,skill_service(manager)


def accept(service,sid,builtin='research_report'):
    preview=service.prepare(sid,builtin);return service.accept(sid,preview['id'],preview['digest'])['skill']['id']


def test_fixed_workflow_preview_requires_accept_and_disable_revokes_profile(tmp_path):
    from judge_ui.chat_extensions import extension_service
    manager,sid,service=configured(tmp_path)
    try:
        items=service.list(sid);assert len(items['available'])==2 and items['installed']==[]
        preview=service.prepare(sid,'research_report')
        assert 'list_files' in preview['required_tool_ids']
        other=manager.create()['id']
        with pytest.raises(PermissionError):service.accept(other,preview['id'],preview['digest'])
        skill=service.accept(sid,preview['id'],preview['digest'])['skill'];ref=service.reference(sid,skill['id'])
        extensions=extension_service(manager);toolset=extensions.profiles().create(manager._host_context(sid),'general',references=(ref,),workflow_inputs={'topic':'Literal <script>input</script>'})
        assert '--profile-' in toolset
        service.disable(sid,skill['id'])
        with pytest.raises(PermissionError):extensions.verify_reference(manager._host_context(sid),ref)
    finally:manager.close()


def test_workflow_http_exact_auth_and_assets(host):
    path='/api/chat/skills?session_id='+host.sid
    assert host.request('GET',path)[0]==403
    assert host.request('GET',path+'&path=private',headers=host.headers)[0]==400
    code,raw,_=host.request('GET',path,headers=host.headers);assert code==200,raw
    assert len(json.loads(raw)['available'])==2
    headers={**host.headers,'Content-Type':'application/json'}
    request=dict(session_id=host.sid,builtin_id='research_report')
    assert host.request('POST','/api/chat/skills/prepare',json.dumps(dict(request,command='bad')).encode(),headers)[0]==400
    code,raw,_=host.request('POST','/api/chat/skills/prepare',json.dumps(request).encode(),headers);assert code==200,raw
    preview=json.loads(raw);assert preview['manifest']['id']=='research_report'
    assert host.request('POST','/api/chat/skills/accept',json.dumps(dict(session_id=host.other,id=preview['id'],digest=preview['digest'])).encode(),headers)[0]==403
    for name in ('chat_mcp.js','chat_skills.js'):
        code,raw,_=host.request('GET','/assets/'+name);assert code==200 and b'AgentGuardChat' in raw


@pytest.mark.parametrize('kind',['research_report','code_check'])
def test_two_workflows_create_real_guarded_outputs_and_keep_originals(tmp_path,monkeypatch,kind):
    import judge_ui.chat_general as general
    from judge_ui.chat_projects import ProjectToolHost
    from judge_ui.chat_skills import skill_service
    parent=general.GeneralToolHost
    class Reviewed(parent):
        def __init__(self,*args,**kwargs):super().__init__(*args,reviewer=CompactClient(),**kwargs)
    monkeypatch.setattr(general,'GeneralToolHost',Reviewed)
    def project_factory(*args,**kwargs):return ProjectToolHost(*args,reviewer=CompactClient(),**kwargs)
    manager=ChatManager(tmp_path/'chat',project_host_factory=project_factory);rounds=[];approvals=[]
    sid=manager.create()['id'];manager.upload_file(sid,'fact.txt',b'Original workflow fact.')
    code=b'def add(a, b):\n    return a + b\n';project=tmp_path/'business';project.mkdir();(project/'maths.py').write_bytes(code)
    if kind=='code_check':
        registration=manager.register_project(str(project));manager.select_project(sid,registration['id'])
    artifact='outputs/research-report.md' if kind=='research_report' else 'outputs/code-check.md'
    sequence=[('read_workflow',{}),('list_files',{}),('read_file',{'path':'inputs/fact.txt'}),
        ('create_document',dict(path=artifact,format='md',title='Evidence report',sections=['Original workflow fact. Source: inputs/fact.txt.'],table=[]))] if kind=='research_report' else [
        ('read_workflow',{}),('list_project_files',dict(path='',cursor=0)),('read_project_file',dict(path='maths.py',start_line=1,max_lines=20)),
        ('write_file',dict(path=artifact,content='Checked maths.py lines 1-2: return a + b. Tests not run.'))]
    def provider(mode,messages,stop,emit,**kwargs):
        index=len(rounds);rounds.append(index)
        if index:
            result=json.loads(messages[-1]['content']);assert result.get('ok'),result
        if index<len(sequence):
            name,args=sequence[index]
            return dict(tool_calls=[dict(id='workflow-step-'+str(index),type='function',function=dict(name=name,arguments=json.dumps(args)))])
        emit('The confirmed report file is available.');return {}
    manager.provider=provider
    try:
        service=skill_service(manager);identifier=accept(service,sid,kind)
        manager.send(sid,'Read the original evidence and save the report.','real-workflow',files=True,skill_config_id=identifier,
            workflow_inputs={'topic':'Evidence report'} if kind=='research_report' else {'focus':'Check add implementation'})
        until=time.monotonic()+35
        while time.monotonic()<until:
            row=manager.read(sid)
            if row['state'] not in {'running','awaiting_approval','stopping'}:break
            proposal=row['turns'][-1].get('pending_tool')
            if proposal:
                approvals.append(proposal);manager.approve_file(sid,proposal['request_id'],proposal['digest'],True)
            time.sleep(.02)
        row=wait_done(manager,sid);assert row['state']=='completed',row['turns'][-1]
        raw=manager.download_file(sid,artifact)
        assert (b'Original workflow fact.' if kind=='research_report' else b'Tests not run.') in raw
        assert (project/'maths.py').read_bytes()==code and manager.download_file(sid,'inputs/fact.txt')==b'Original workflow fact.'
        assert approvals and any(p['path']==artifact for p in approvals)
        task=manager._task_store().get(row['turns'][-1]['task_id']);ctx=manager._engine().context(task,manager._host_context(sid))
        assert task['state']=='complete' and task['used']['tool_calls']==4 and manager._engine().budget.view(ctx).api_reserved==0
        assert any(meta['name']==artifact.split('/')[-1] for meta in manager.list_artifacts(sid))
    finally:manager.close()


def test_workflow_requirements_never_turn_on_unselected_tools_or_start_model(tmp_path):
    manager,sid,service=configured(tmp_path);manager.provider=lambda *a,**k:pytest.fail('No planner before capabilities match')
    try:
        identifier=accept(service,sid)
        with pytest.raises(ChatBusy,match='工具'):manager.send(sid,'Make a report.','no-tools',skill_config_id=identifier,workflow_inputs={'topic':'A fact'})
        assert manager.read(sid)['turns']==[] and manager.list_tasks(sid)==[]
        with pytest.raises((ValueError,PermissionError)):manager.send(sid,'Make a report.','bad-inputs',files=True,skill_config_id=identifier,workflow_inputs={'command':'no'})
    finally:manager.close()


def test_workflow_body_is_tool_source_not_system_and_scope_binds_input(tmp_path):
    # The original custom FILE_TOOLS fixture has no create_document; choose a
    # fixed code-check acceptance below only when all required tools are open.
    from judge_ui.chat_general import GeneralToolHost
    manager,sid,service=configured(tmp_path);manager.file_host_factory=None
    rounds=[]
    def provider(mode,messages,stop,emit,**kwargs):
        rounds.append(1)
        assert 'Literal <script>input</script>' not in messages[0]['content']
        if len(rounds)==1:
            assert any(d['function']['name']=='read_workflow' for d in kwargs['tools'])
            return dict(tool_calls=[dict(id='workflow-once',type='function',function=dict(name='read_workflow',arguments='{}'))])
        result=json.loads(messages[-1]['content'])
        assert result['ok'] and result['source_ref'] and result['workflow']['inputs']['topic']=='Literal <script>input</script>'
        emit('Workflow read; no report has been created.');return {}
    manager.provider=provider
    try:
        identifier=accept(service,sid);manager.send(sid,'Inspect the workflow.','workflow-task',files=True,skill_config_id=identifier,workflow_inputs={'topic':'Literal <script>input</script>'})
        row=wait_done(manager,sid);assert row['state']=='completed',row['turns'][-1]
        task=manager._task_store().get(row['turns'][-1]['task_id'])
        assert '--profile-' in task['spec']['tool_set_id'] and task['used']['tool_calls']==1 and len(rounds)==2
        assert not [f for f in manager.list_files(sid) if f['kind']=='outputs']
        with pytest.raises(ValueError):manager.send(sid,'Inspect the workflow.','workflow-task',files=True,skill_config_id=identifier,workflow_inputs={'topic':'Changed input'})
    finally:manager.close()
