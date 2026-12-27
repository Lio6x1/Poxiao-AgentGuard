"""Environment commands share normal task approval, artifacts and progress."""
from tests.test_chat_project_tasks import wait_state
from tests.test_semantic_compact import CompactClient
from tests.test_command_contracts import CommandDocker
import pytest


def manager(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    from agentguard.workspaces.execution import WorkspaceRunner
    def runner(project):
        cli=CommandDocker();instance=WorkspaceRunner(project,project.registry.state_root,cli=cli,capacity=lambda:8*1024**3)
        cli.volume_directory=instance.directory/'fake-volume-data';return instance
    return ChatManager(tmp_path/'chats',provider=lambda *a,**k:(_ for _ in ()).throw(AssertionError('Manual command must not call planner.')),
        project_host_factory=lambda *a,**k:ProjectToolHost(*a,**k,reviewer=CompactClient()),command_runner_factory=runner)


def test_manual_environment_run_stages_exact_confirmation_and_records_real_exit(tmp_path):
    root=tmp_path/'project';root.mkdir();(root/'main.py').write_bytes(b'print(1)\n');m=manager(tmp_path)
    try:
        sid=m.create()['id'];project=m.register_project(str(root),allow_write=True);m.select_project(sid,project['id'])
        profile=m.configure_project_environment(sid,kind='python',image='fixture:local',commands={'test':['python3','main.py']})
        assert m.project_environments(sid)[0]['id']==profile['id']
        m.run_project_command(sid,profile['id'],'test')
        row=wait_state(m,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        pending=row['turns'][-1]['pending_tool'];assert pending['tool']=='run_project_command' and pending['argv']==['python3','main.py']
        with pytest.raises(ValueError):m.configure_project_environment(sid,kind='python',image='fixture:local',commands={'test':['python3','main.py']})
        m.approve_file(sid,pending['request_id'],pending['digest'],True)
        row=wait_state(m,sid,{'completed','failed'});assert row['state']=='completed'
        assert row['turns'][-1]['command_runs'][0]['exit_code']==0
        assert any(a['name'].endswith('.txt') for a in m.list_artifacts(sid))
        assert (root/'main.py').read_bytes()==b'print(1)\n'
    finally:m.close()


def test_new_tool_set_adds_commands_without_changing_saved_older_capabilities():
    from judge_ui.chat_projects import project_tool_definitions
    newer={r['function']['name'] for r in project_tool_definitions('project-environments')}
    assert {'list_project_environments','run_project_command'}<=newer
    for old in ('project','project-source','project-edit','project-paths'):
        assert 'run_project_command' not in {r['function']['name'] for r in project_tool_definitions(old)}


def test_environment_http_routes_and_ui_asset_require_existing_session_token(tmp_path):
    import http.client,json,threading
    from pathlib import Path
    from judge_ui.server import create_server
    m=manager(tmp_path);root=tmp_path/'project';root.mkdir();sid=m.create()['id'];p=m.register_project(str(root));m.select_project(sid,p['id'])
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=m)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    def request(method,path,body=None,token=None):
        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        headers={'Content-Type':'application/json','Origin':'http://127.0.0.1:'+str(server.server_port)}
        if token:headers['X-Judge-Token']=token
        conn.request(method,path,None if body is None else json.dumps(body),headers)
        reply=conn.getresponse();raw=reply.read();code=reply.status;conn.close();return code,raw
    try:
        token=json.loads(request('GET','/api/chat/bootstrap')[1])['token'];url='/api/chat/projects/environments?session_id='+sid
        assert request('GET',url)[0]==403
        code,raw=request('GET',url,token=token);assert code==200 and json.loads(raw)['environments']==[]
        code,raw=request('POST','/api/chat/projects/environments',dict(session_id=sid,kind='python',image='fixture:local',commands={'test':['python3','-m','unittest']}),token)
        assert code==201 and json.loads(raw)['image_id'].startswith('sha256:')
        code,raw=request('GET','/assets/chat_environments.js');assert code==200 and b'AgentGuardEnvironments' in raw
    finally:m.close();server.shutdown();server.server_close();worker.join(3)
