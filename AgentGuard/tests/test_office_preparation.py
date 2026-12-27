"""An office build uses a reviewed positive source list and fixed public assets."""
from pathlib import Path
import pytest


def test_office_image_plan_has_only_fixed_renderer_sources_and_no_host_private_modules():
    from scripts.prepare_agent_office import plan
    value=plan()
    assert value['base_image'].startswith('python:3.11-slim-bookworm@sha256:')
    assert value['model_api_calls']==0 and value['worker_verified'] is False
    files=value['context_files']
    assert 'agentguard/agent/office_render_worker.py' in files
    assert 'agentguard/agent/table_operations.py' in files
    assert not any(name.startswith(('data/','tests/','judge_ui/','agentguard/core/','agentguard/workspaces/')) for name in files)
    assert not any('storage.py' in name or name.endswith('.env') for name in files)
    assert value['font']['sha256']=='450625c8d46ab3df97b7904ded955ec2746d17ec76740cb1e91d1ba63a0f89af'
    assert value['runtime_network']=='none'


def test_changed_preparation_or_wrong_confirmation_never_calls_docker(tmp_path):
    from scripts.prepare_agent_office import plan,prepare
    from agentguard.agent.storage import digest
    value=plan();calls=[]
    def cli(*args,**kwargs):calls.append(args);raise AssertionError('No build without exact confirmation')
    with pytest.raises(PermissionError):prepare(value,'0'*64,tmp_path,cli=cli)
    changed=dict(value,image='unreviewed:tag')
    with pytest.raises(ValueError):prepare(changed,digest(changed),tmp_path,cli=cli)
    assert calls==[]


def test_exact_preparation_copies_no_project_data_and_retains_not_yet_verified_fact(tmp_path):
    from scripts.prepare_agent_office import plan,prepare
    from agentguard.agent.storage import digest
    font=Path(__file__).resolve().parents[1]/'.tmp/office-components/fonts'
    if not (font/'report.ttf').is_file():pytest.skip('Optional public office font has not been provisioned.')
    value=plan();seen=[];image='sha256:'+'d'*64
    def cli(args,**kwargs):
        seen.append(args)
        if args[1]=='build':
            folder=Path(args[-1]);names={p.relative_to(folder).as_posix() for p in folder.rglob('*') if p.is_file()}
            assert names==set(value['context_files'])|{'fonts/report.ttf','fonts/OFL.txt'}
            Path(args[args.index('--iidfile')+1]).write_text(image,encoding='ascii')
            return dict(returncode=0,stdout='Synthetic build protocol',stderr='')
        assert args[1:3]==['image','inspect']
        import json
        return dict(returncode=0,stdout=json.dumps([{'Id':image,'Config':{'User':'65534:65534'}}]),stderr='')
    row=prepare(value,digest(value),tmp_path,cli=cli,font_root=font)
    assert row['image_id']==image and row['worker_verified'] is False and row['status']=='image_prepared'
    assert len(seen)==2
