"""Explicit fixed component preparation never runs a task or reads API keys."""
import json
import pytest


def test_plan_only_and_wrong_approval_do_not_pull_or_run(tmp_path):
    from scripts.prepare_agent_mcp import plan,prepare
    value=plan();assert value['model_api_calls']==0 and value['worker_verified'] is False
    assert value['runtime_network']=='none' and 'sha256:' in value['base_image']
    with pytest.raises(PermissionError):prepare('0'*64,state_root=tmp_path,cli=lambda *a,**k:pytest.fail('No CLI before approval'))
    assert not list(tmp_path.iterdir())


def test_explicit_preparation_pulls_only_fixed_public_digest_and_records_actual_image(tmp_path):
    from scripts.prepare_agent_mcp import plan,prepare
    calls=[];value=plan()
    def cli(args,**kwargs):
        calls.append(args)
        if args[1]=='pull':return dict(returncode=0,stdout='Pulled fixed image.',stderr='')
        assert args[1:3]==['image','inspect']
        return dict(returncode=0,stdout=json.dumps([dict(Id='sha256:'+'a'*64,Os='linux',
            RepoDigests=['python@'+value['base_image'].split('@')[1]],Config={'Env':['PATH=/usr/local/bin:/usr/bin','LANG=C.UTF-8']})]),stderr='')
    result=prepare(value['approval_digest'],state_root=tmp_path,cli=cli)
    assert calls==[['docker','pull',value['base_image']],['docker','image','inspect',value['base_image']]]
    assert result['status']=='component_prepared' and result['image_id']=='sha256:'+'a'*64 and result['worker_verified'] is False
    assert len(result['worker_sha256'])==64


def test_preparation_does_not_accept_substituted_image_or_credential_environment(tmp_path):
    from scripts.prepare_agent_mcp import plan,prepare
    value=plan()
    def cli(args,**kwargs):
        if args[1]=='pull':return dict(returncode=0,stdout='',stderr='')
        return dict(returncode=0,stdout=json.dumps([dict(Id='sha256:'+'a'*64,Os='linux',RepoDigests=['untrusted@sha256:'+'b'*64],Config={'Env':['FAKE_SECRET=never']})]),stderr='')
    with pytest.raises((PermissionError,ValueError)):prepare(value['approval_digest'],state_root=tmp_path,cli=cli)
    assert not (tmp_path/'mcp-image.json').exists()
