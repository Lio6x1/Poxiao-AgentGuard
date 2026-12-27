"""Operator preparation is inert by default, minimal-context and literal."""
import json
from pathlib import Path
import pytest

ROOT=Path(__file__).resolve().parents[1]


def test_browser_plan_locks_matching_package_and_revision_without_calling_docker():
    from scripts.prepare_agent_browser import plan
    proposal=plan()
    assert proposal['playwright_version']=='1.63.0' and proposal['chromium_revision']=='1243'
    assert proposal['base_image']=='mcr.microsoft.com/playwright/python:v1.63.0-noble'
    assert proposal['worker_verified'] is False and proposal['model_api_calls']==0
    assert set(proposal['context_files'])=={'Dockerfile','requirements-agent-browser.txt'}
    requirements=(ROOT/'requirements-agent-browser.txt').read_text(encoding='utf-8')
    assert 'playwright==1.63.0' in requirements and all('==' in line for line in requirements.splitlines() if line and not line.startswith('#'))


def test_printing_browser_plan_does_not_create_private_state(tmp_path,capsys,monkeypatch):
    from scripts import prepare_agent_browser as module
    monkeypatch.setattr(module,'prepare',lambda *a,**k:pytest.fail('Printing cannot prepare images'))
    state=tmp_path/'state';module.main(['--state-root',str(state)])
    shown=json.loads(capsys.readouterr().out)
    assert len(shown['approval_digest'])==64 and not state.exists()


def test_changed_plan_or_missing_exact_approval_dispatches_nothing(tmp_path):
    from scripts.prepare_agent_browser import plan,prepare
    calls=[];proposal=plan()
    with pytest.raises(PermissionError):prepare(proposal,'wrong',tmp_path/'state',cli=lambda *a,**k:calls.append(a))
    proposal['base_image']='attacker.invalid/browser:latest'
    with pytest.raises(ValueError):prepare(proposal,'wrong',tmp_path/'state',cli=lambda *a,**k:calls.append(a))
    assert not calls and not (tmp_path/'state').exists()


def test_preparation_builds_only_two_approved_files_and_records_immutable_id(tmp_path):
    from scripts.prepare_agent_browser import plan,prepare
    from agentguard.agent.storage import digest
    calls=[]
    def cli(argv,**kwargs):
        calls.append((argv,kwargs))
        if 'build' in argv:
            context=Path(argv[-1]);assert {p.name for p in context.iterdir()}=={'Dockerfile','requirements-agent-browser.txt'}
            dockerfile=(context/'Dockerfile').read_text(encoding='utf-8')
            assert 'USER 10001:10001' in dockerfile and '--no-deps' in dockerfile and 'COPY . ' not in dockerfile
            assert kwargs['timeout']==900
            Path(argv[argv.index('--iidfile')+1]).write_text('sha256:'+'a'*64,encoding='ascii')
            return dict(returncode=0,stdout='',stderr='')
        return dict(returncode=0,stdout=json.dumps([dict(Id='sha256:'+'a'*64,Config=dict(User='10001:10001'))]),stderr='')
    proposal=plan();result=prepare(proposal,digest(proposal),tmp_path/'state',cli=cli)
    assert len(calls)==2 and result['status']=='image_prepared' and result['image_id']=='sha256:'+'a'*64
    assert result['worker_verified'] is False and all('--privileged' not in row[0] for row in calls)


def test_lost_preparation_reply_is_unknown_and_does_not_remove_images(tmp_path):
    from scripts.prepare_agent_browser import plan,prepare
    from agentguard.agent.storage import digest
    calls=[]
    def cli(argv,**kwargs):calls.append(argv);raise TimeoutError('synthetic lost build reply')
    proposal=plan()
    with pytest.raises(TimeoutError):prepare(proposal,digest(proposal),tmp_path/'state',cli=cli)
    assert len(calls)==1 and calls[0][1]=='build'
    saved=list((tmp_path/'state').glob('preparation-*.json'));assert len(saved)==1
    from agentguard.agent.storage import PrivateStore
    assert PrivateStore(tmp_path/'state').read(saved[0].name)['status']=='unknown'


def test_browser_image_refuses_root_user_and_forces_prepare_fact_to_unknown(tmp_path):
    from scripts.prepare_agent_browser import plan,prepare
    from agentguard.agent.storage import digest
    def cli(argv,**kw):
        if 'build' in argv:Path(argv[argv.index('--iidfile')+1]).write_text('sha256:'+'a'*64,encoding='ascii')
        return dict(returncode=0,stdout=json.dumps([dict(Id='sha256:'+'a'*64,Config=dict(User='root'))]) if 'inspect' in argv else '',stderr='')
    p=plan()
    with pytest.raises(ValueError):prepare(p,digest(p),tmp_path/'state',cli=cli)
    from agentguard.agent.storage import PrivateStore
    name=next((tmp_path/'state').glob('preparation-*.json')).name
    assert PrivateStore(tmp_path/'state').read(name)['status']=='unknown'
