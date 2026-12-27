"""Only human-registered immutable environments can produce command specs."""
import copy
import pytest
from tests.test_project_ranges import project
from tests.test_command_contracts import CommandDocker,IMAGE


def registry(project):
    from agentguard.agent.environments import EnvironmentRegistry
    from agentguard.workspaces.execution import WorkspaceRunner
    cli=CommandDocker();runner=WorkspaceRunner(project,project.registry.state_root,cli=cli,capacity=lambda:8*1024**3)
    return EnvironmentRegistry(project,project.registry.state_root,runner=runner),cli


@pytest.mark.parametrize('kind,exe',[('python','python3'),('node','node')])
def test_python_and_node_profiles_dispatch_only_registered_exact_argv(project,kind,exe):
    reg,cli=registry(project);argv=[exe,'scripts/verify.py' if kind=='python' else 'scripts/verify.mjs','literal; not shell']
    profile=reg.register(kind=kind,image='fixture:local',commands={'test':argv},cwd='/workspace',timeout_seconds=60)
    assert profile['image_id']==IMAGE and reg.list()[0]['id']==profile['id']
    spec=reg.spec(profile['id'],'test');assert list(spec.argv)==argv and spec.network_profile=='none'
    with pytest.raises(ValueError):reg.spec(profile['id'],'install')
    assert not any('pull' in args or 'create' in args for args in cli.calls)


def test_lockfile_change_invalidates_registered_preparation(project):
    (project.root/'package-lock.json').write_bytes(b'{"version":1}')
    reg,_=registry(project);profile=reg.register(kind='node',image='fixture:local',commands={'test':['node','--test']})
    (project.root/'package-lock.json').write_bytes(b'{"version":2}')
    with pytest.raises(ValueError):reg.spec(profile['id'],'test')


def test_new_dependency_file_also_invalidates_profile(project):
    reg,_=registry(project);profile=reg.register(kind='python',image='fixture:local',commands={'test':['python3','-m','unittest']})
    (project.root/'requirements.txt').write_bytes(b'example==1.0')
    with pytest.raises(ValueError):reg.spec(profile['id'],'test')


@pytest.mark.parametrize('commands',[{'install':['pip','install','x']},{'test':'python -m unittest'},{'test':[]},{'test':['python3','bad\x00arg']}])
def test_configuration_never_turns_into_shell_or_unregistered_action(project,commands):
    reg,_=registry(project)
    with pytest.raises(ValueError):reg.register(kind='python',image='fixture:local',commands=commands)


def test_missing_image_has_concrete_setup_action_and_never_pulls(project):
    from agentguard.agent.environments import EnvironmentSetupRequired
    reg,cli=registry(project)
    def missing(args,**kwargs):return dict(returncode=1,stdout='',stderr='No such image')
    reg.runner.cli=missing
    with pytest.raises(EnvironmentSetupRequired) as error:reg.register(kind='node',image='node:22-bookworm-slim',commands={'test':['node','--test']})
    assert 'docker pull' in str(error.value) and not reg.list()


def test_environment_ids_cannot_cross_project_or_replay_modified_profile(project,tmp_path):
    from agentguard.workspaces.projects import ProjectRegistry
    reg,_=registry(project);profile=reg.register(kind='python',image='fixture:local',commands={'test':['python3','-m','unittest']})
    other=tmp_path/'other';other.mkdir();projects=ProjectRegistry(tmp_path/'other-state');workspace=projects.get(projects.register(str(other),allow_write=True)['id'])
    foreign,_=registry(workspace)
    with pytest.raises((ValueError,OSError)):foreign.spec(profile['id'],'test')
    altered=copy.deepcopy(profile);altered['commands']['test'].append('changed')
    assert reg.spec(profile['id'],'test').argv==('python3','-m','unittest')
