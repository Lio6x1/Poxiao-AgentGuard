"""Real temporary repositories; production repository is never modified."""
import os
from pathlib import Path
import shutil
import subprocess
import pytest
from agentguard.workspaces.projects import ProjectRegistry

GIT=shutil.which('git')
pytestmark=pytest.mark.skipif(not GIT or os.name!='nt',reason='This bounded Git adapter currently requires verified Windows file pinning.')


@pytest.fixture
def repo(tmp_path):
    root=tmp_path/'project';root.mkdir();empty=tmp_path/'hooks';empty.mkdir()
    env={k:v for k,v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP'}}
    env.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_SYSTEM=os.devnull,GIT_CONFIG_NOSYSTEM='1',GIT_TERMINAL_PROMPT='0')
    def git(*args):
        return subprocess.run([GIT,'-C',str(root),'-c','core.hooksPath='+str(empty),'-c','user.name=Fixture',
            '-c','user.email=fixture@example.invalid',*args],env=env,check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE).stdout
    git('init','-b','main');(root/'app.py').write_bytes(b'value=1\n');git('add','--','app.py');git('commit','-m','initial fixture')
    projects=ProjectRegistry(tmp_path/'state');project=projects.get(projects.register(str(root),allow_write=True)['id'])
    return root,project,git


def test_status_diff_and_log_preserve_real_index_head_and_private_files(repo):
    from agentguard.tools.git import GitTools
    root,project,git=repo;before_index=(root/'.git/index').read_bytes();head=git('rev-parse','HEAD')
    (root/'app.py').write_bytes(b'value=2\n');(root/'notes.txt').write_bytes(b'new file\n')
    (root/'.env').write_bytes(b'FAKE_FIXTURE_NEVER_SHOW')
    tools=GitTools(project)
    status=tools.status();assert {r['path'] for r in status['entries']}=={'app.py','notes.txt'}
    assert 'value=2' in tools.diff(['app.py'])['text']
    assert tools.log(limit=2)['commits'][0]['subject']=='initial fixture'
    assert 'FAKE_FIXTURE' not in str(status) and not (root/'.git/index.lock').exists()
    assert (root/'.git/index').read_bytes()==before_index and git('rev-parse','HEAD')==head


def test_external_hooks_filters_and_includes_cannot_execute(repo):
    from agentguard.tools.git import GitTools
    root,project,git=repo;marker=root/'should-not-exist'
    git('config','diff.external','cmd /c echo unsafe > '+str(marker))
    (root/'app.py').write_bytes(b'changed\n')
    with pytest.raises(ValueError):GitTools(project).diff(['app.py'])
    git('config','--unset','diff.external')
    git('config','include.path',str(root/'outside-config'))
    with pytest.raises(ValueError):GitTools(project).status()
    assert not marker.exists()


@pytest.mark.parametrize('path',['.env','../outside','app.py\x00','--output=outside'])
def test_paths_are_explicit_literals_and_private_paths_never_diffed(repo,path):
    from agentguard.tools.git import GitTools
    root,project,git=repo
    with pytest.raises((ValueError,PermissionError)):GitTools(project).diff([path])


def test_linked_metadata_or_external_gitdir_is_rejected(repo):
    from agentguard.tools.git import GitTools
    root,project,git=repo;(root/'.git/objects/info/alternates').write_text(str(root.parent/'external-objects'))
    with pytest.raises(ValueError):GitTools(project).status()
