"""Optional backend selection does not change Planner or old runs."""
import threading

import pytest

from judge_ui.chat import ChatManager


@pytest.mark.parametrize('backend', [None, True, 'other', {}])
def test_invalid_reviewer_rejected_before_task(tmp_path, backend):
    m=ChatManager(tmp_path,provider=lambda *a,**k:pytest.fail('No dispatch'))
    try:
        sid=m.create()['id']
        with pytest.raises(ValueError):m.send(sid,'hello','invalid',reviewer_backend=backend)
        assert m.read(sid)['turns']==[]
    finally:m.close()


def test_jev_without_key_does_not_accept_tool_task(tmp_path,monkeypatch):
    monkeypatch.delenv('JEV_API_KEY',raising=False)
    m=ChatManager(tmp_path,provider=lambda *a,**k:pytest.fail('No dispatch'))
    try:
        sid=m.create()['id']
        with pytest.raises(ValueError,match='JEV_API_KEY'):m.send(sid,'read','missing',files=True,reviewer_backend='jev')
        assert m.read(sid)['turns']==[]
    finally:m.close()


def test_unsupported_tool_family_does_not_silently_switch(tmp_path,monkeypatch):
    monkeypatch.setenv('JEV_API_KEY','fixture')
    m=ChatManager(tmp_path,provider=lambda *a,**k:pytest.fail('No dispatch'))
    try:
        sid=m.create()['id']
        with pytest.raises(ValueError,match='Jev'):m.send(sid,'browse','unsupported',browser=True,reviewer_backend='jev')
    finally:m.close()


def test_chat_only_choice_preserves_planner_and_records_backend(tmp_path):
    seen=[]
    def provider(mode,messages,stop,emit,**kwargs):seen.append(mode);emit('ok');return {}
    m=ChatManager(tmp_path,provider=provider)
    try:
        sid=m.create()['id'];m.send(sid,'hi','jev-chat',reviewer_backend='jev')
        with m.condition:assert m.condition.wait_for(lambda:m.active is None,timeout=30)
        r=m.read(sid)
        assert seen==['deepseek']
        assert r['turns'][-1]['reviewer_backend']=='jev'
        m.send(sid,'hi','jev-chat',reviewer_backend='jev')
        with pytest.raises(ValueError):m.send(sid,'hi','jev-chat',reviewer_backend='deepseek')
        assert seen==['deepseek']
    finally:m.close()


def test_file_configuration_switches_only_review_route(tmp_path,monkeypatch):
    from judge_ui.reviewer_config import configuration
    root=__import__('pathlib').Path(__file__).resolve().parents[1]
    from agentguard.core.full_config import load_model_routes
    from agentguard.core.algorithm_registry import resolve_algorithm
    for backend,algorithm in [('deepseek','agentguard-unified-v1'),('jev','jev-reviewer')]:
        c=configuration(root,backend)
        spec=resolve_algorithm(algorithm,host_config=c,root=root)
        routes=load_model_routes(c['model_routes_path'],root=root)
        assert spec.algorithm_id==algorithm
        assert routes['routes']['planner']=='current-api'
        assert routes['profiles'][routes['routes']['reviewer']]['adapter']==('jev-system-one-v1' if backend=='jev' else 'existing-api-v1')
