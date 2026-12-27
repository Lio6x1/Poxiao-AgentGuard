"""Human Git actions use the existing task, confirmation and artifact flow."""
import pytest
from tests.test_git_tools import repo,pytestmark
from tests.test_git_commits import AUTHOR
from tests.test_chat_project_tasks import wait_state
from tests.test_chat_environments import manager


def bind(m,root):
    sid=m.create()['id'];p=m.register_project(str(root),allow_write=True);m.select_project(sid,p['id']);return sid


def test_manual_git_diff_and_exact_commit_are_tasks_without_planner(repo,tmp_path):
    root,_,git=repo;(root/'app.py').write_bytes(b'value=2\n');m=manager(tmp_path)
    try:
        sid=bind(m,root);m.run_project_git_query(sid,'diff',paths=['app.py'])
        # Observe the asynchronous local Git fixture for the same bounded
        # interval as the other project integration tests on Windows.
        row=wait_state(m,sid,{'completed','failed','awaiting_approval'}, timeout=45)
        assert row['state']=='completed'
        assert 'value=2' in row['turns'][-1]['git_queries'][0]['result']['text']
        artifacts=m.list_artifacts(sid);assert any(a['name'].endswith('.diff') for a in artifacts)
        proposal=m.prepare_project_git_commit(sid,['app.py'],'change selected source',AUTHOR)
        head=git('rev-parse','HEAD');m.run_project_git_commit(sid,proposal['id'],proposal['digest'])
        row=wait_state(m,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval'
        pending=row['turns'][-1]['pending_tool'];assert pending['tool']=='commit_project_changes'
        assert pending['author']==AUTHOR and pending['parent_oid']==head.strip().decode()
        assert git('rev-parse','HEAD')==head
        m.approve_file(sid,pending['request_id'],pending['digest'],True)
        row=wait_state(m,sid,{'completed','failed'}, timeout=45);assert row['state']=='completed'
        assert row['turns'][-1]['git_commits'][0]['commit_oid']==git('rev-parse','HEAD').strip().decode()
        assert not git('diff','--cached','--name-only')
    finally:m.close()


def test_commit_proposal_cannot_be_used_by_another_session_or_after_edit(repo,tmp_path):
    root,_,git=repo;(root/'app.py').write_bytes(b'value=2\n');m=manager(tmp_path)
    try:
        first=bind(m,root);proposal=m.prepare_project_git_commit(first,['app.py'],'selected',AUTHOR);second=bind(m,root)
        with pytest.raises(ValueError):m.run_project_git_commit(second,proposal['id'],proposal['digest'])
        (root/'app.py').write_bytes(b'value=3\n')
        with pytest.raises(ValueError):m.run_project_git_commit(first,proposal['id'],proposal['digest'])
        assert git('log','-1','--format=%s').strip()==b'initial fixture'
    finally:m.close()


def test_git_http_routes_keep_token_boundary_and_preview_changes_no_head(repo,tmp_path):
    import http.client,json,threading
    from pathlib import Path
    from judge_ui.server import create_server
    root,_,git=repo;(root/'app.py').write_bytes(b'value=2\n');m=manager(tmp_path);sid=bind(m,root)
    server=create_server({'modes':{}},root=Path(__file__).resolve().parents[1],output=tmp_path/'ui',port=0,chat=m)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    def request(method,path,body=None,token=None):
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=30)
        headers={'Content-Type':'application/json','Origin':'http://127.0.0.1:'+str(server.server_port)}
        if token:headers['X-Judge-Token']=token
        connection.request(method,path,None if body is None else json.dumps(body),headers)
        reply=connection.getresponse();raw=reply.read();status=reply.status;connection.close();return status,raw
    try:
        token=json.loads(request('GET','/api/chat/bootstrap')[1])['token'];head=git('rev-parse','HEAD')
        body=dict(session_id=sid,paths=['app.py'],message='HTTP preview',author=AUTHOR)
        assert request('POST','/api/chat/projects/git-prepare',body)[0]==403
        code,raw=request('POST','/api/chat/projects/git-prepare',body,token);assert code==201
        proposal=json.loads(raw);assert proposal['author']==AUTHOR and git('rev-parse','HEAD')==head
        assert request('POST','/api/chat/projects/git-commit',dict(session_id=sid,proposal_id=proposal['id'],digest='wrong'),token)[0]==400
        code,raw=request('GET','/assets/chat_git.js');assert code==200 and b'AgentGuardGit' in raw
        code,raw=request('GET','/chat');assert code==200 and b'id="git-panel"' in raw
    finally:m.close();server.shutdown();server.server_close();worker.join(3)


def test_manual_git_flow_with_default_execution_components(repo,tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_projects import ProjectToolHost
    from tests.test_semantic_compact import CompactClient
    root,_,git=repo;(root/'app.py').write_bytes(b'value=2\n');errors=[]
    m=ChatManager(tmp_path/'native-chats',provider=lambda *a,**k:(_ for _ in ()).throw(AssertionError('No planner')),
        project_host_factory=lambda *a,**k:ProjectToolHost(*a,**k,reviewer=CompactClient()))
    original=m._file_loop
    def capture(*args,**kwargs):
        try:return original(*args,**kwargs)
        except Exception as error:errors.append(repr(error));raise
    m._file_loop=capture
    try:
        sid=bind(m,root);m.run_project_git_query(sid,'diff',paths=['app.py'])
        assert wait_state(m,sid,{'completed','failed'})['state']=='completed',errors
        proposal=m.prepare_project_git_commit(sid,['app.py'],'native components',AUTHOR)
        m.run_project_git_commit(sid,proposal['id'],proposal['digest'])
        row=wait_state(m,sid,{'awaiting_approval','failed'});assert row['state']=='awaiting_approval',errors
        pending=row['turns'][-1]['pending_tool'];m.approve_file(sid,pending['request_id'],pending['digest'],False)
        wait_state(m,sid,{'cancelled','failed'});assert git('log','-1','--format=%s').strip()==b'initial fixture'
    finally:m.close()
