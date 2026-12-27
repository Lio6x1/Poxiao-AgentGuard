"""Recovered bytes require a sealed command and a fresh exact write approval."""
import hashlib
import pytest
from tests.test_project_ranges import project,context
from tests.test_project_guarded_ranges import make_host
from tests.test_command_authority import setup_host
from tests.test_project_obligations import restricted


def completed(project):
    host,cli,spec=setup_host(project)
    restricted(host,'origin of generated candidate','confidential')
    def effect(cfg):
        (cli.root_for(cfg,'/workspace')/'app.py').write_bytes(b'print(2)\n')
        (cli.root_for(cfg,'/outputs')/'result.txt').write_bytes('产物\n'.encode())
    cli.effect=effect
    try:
        result=host.run_command(spec);assert result['ok']
        return result['command_run']['run_id'],host.command_runner
    finally:host.close()


def test_cross_host_candidate_keeps_source_and_requires_exact_diff(project):
    rid,runner=completed(project);confirmations=[]
    host=make_host(project,command_runner=runner);host.user_confirm=lambda p:confirmations.append(p) or True
    try:
        listing=host.list_command_outputs(rid)
        assert {r['path'] for r in listing['outputs']}=={'app.py','result.txt'}
        assert all('artifact_path' not in row for row in listing['outputs'])
        result=host.apply_command_output(rid,'workspace','app.py')
        assert result['ok'] and (project.root/'app.py').read_bytes()==b'print(2)\n'
        assert confirmations and confirmations[0]['diffs']
        assert any(s.text=='origin of generated candidate' and 'confidential' in s.labels for s in host.ledger.records())
    finally:host.close()
    third=make_host(project)
    try:
        third.call('read_project_range',dict(path='app.py',start_line=1,max_lines=10,start_byte=None,expected_sha256=None))
        assert any('confidential' in s.labels for s in third.ledger.records())
    finally:third.close()


def test_candidate_does_not_overwrite_manual_edit_or_declined_diff(project):
    rid,runner=completed(project);host=make_host(project,command_runner=runner)
    try:
        (project.root/'app.py').write_bytes(b'print(99)\n')
        with pytest.raises((ValueError,PermissionError)):host.apply_command_output(rid,'workspace','app.py')
        assert (project.root/'app.py').read_bytes()==b'print(99)\n'
        host.user_confirm=lambda p:False
        from agentguard.core.chat_stream import ChatStreamError
        with pytest.raises(ChatStreamError):host.apply_command_output(rid,'outputs','result.txt')
        assert not (project.root/'result.txt').exists()
    finally:host.close()


def test_new_tool_set_freezes_old_tasks_and_lists_candidates(project):
    from judge_ui.chat_projects import project_tool_definitions
    names=lambda key:{r['function']['name'] for r in project_tool_definitions(key)}
    assert {'list_command_outputs','apply_command_output'}<=names('project-command-outputs')
    assert 'apply_command_output' not in names('project-environments')
    rid,runner=completed(project);host=make_host(project,command_runner=runner)
    try:assert host.call('list_command_outputs',dict(run_id=rid))['ok']
    finally:host.close()


def test_binary_original_can_be_exported_without_becoming_a_text_patch(project):
    from agentguard.workspaces.command_outputs import CommandOutputs
    host,cli,spec=setup_host(project)
    from agentguard.workspaces.execution import WorkspaceRunner
    host.command_runner=WorkspaceRunner(project,project.registry.state_root,cli=cli,capacity=lambda:8*1024**3,output_profile='download-v1')
    binary=b'\x89PNG\r\n\x1a\n\x00\xfffixture-binary'
    cli.effect=lambda cfg:(cli.root_for(cfg,'/outputs')/'preview.png').write_bytes(binary)
    try:
        result=host.run_command(spec);assert result['ok'];rid=result['command_run']['run_id']
        originals=CommandOutputs(project,host.command_runner)
        assert callable(getattr(originals,'admit_original',None)),'binary original export reader missing'
        row,raw,source=originals.admit_original(rid,'outputs','preview.png',host.task_context,host.ledger)
        assert raw==binary and row['sha256']==hashlib.sha256(binary).hexdigest()
        assert host.ledger.get(source).kind=='derived'
        with pytest.raises(UnicodeError):originals.admit(rid,'outputs','preview.png',host.task_context,host.ledger)
    finally:host.close()


def test_download_output_profile_does_not_change_source_input_or_accept_arbitrary_binary(project):
    from agentguard.workspaces.execution import WorkspaceRunner
    from agentguard.workspaces.execution_storage import validate_output_bytes
    raw=b'\x89PNG\r\n\x1a\n\x00\xfforiginal'
    validate_output_bytes(raw,'preview.png','download-v1')
    for name,profile in [('program.exe','download-v1'),('preview.png','text-v1')]:
        with pytest.raises((ValueError,UnicodeError)):validate_output_bytes(raw,name,profile)
    (project.root/'preview.png').write_bytes(raw)
    with pytest.raises((ValueError,UnicodeError)):WorkspaceRunner._scan(project.root,inputs=True)
    with pytest.raises(ValueError):WorkspaceRunner._scan(project.root,inputs=True,output_profile='download-v1')


@pytest.mark.parametrize('before,after',[('值甲尾','值乙尾'),('abc中文尾','abc中尾'),('你好','你好！'),('甲','乙')])
def test_generated_patch_preserves_utf8_boundaries(before,after):
    from agentguard.workspaces.command_outputs import minimal_edit
    from agentguard.workspaces.patches import apply_edits
    edit=minimal_edit('app.py',before.encode(),after.encode())
    assert apply_edits(before.encode(),[edit])==after.encode()


@pytest.mark.parametrize('tamper',['artifact','association','session','trace'])
def test_candidate_cannot_launder_bytes_or_foreign_context(project,tamper):
    from agentguard.workspaces.command_outputs import CommandOutputs
    rid,runner=completed(project);host=make_host(project,command_runner=runner)
    try:
        outputs=CommandOutputs(project,runner)
        if tamper=='artifact':
            row=runner.observe(rid)['output_manifest'][0]
            from pathlib import Path
            Path(row['artifact_path']).write_bytes(b'forged')
        elif tamper=='association':outputs.store.write(rid+'.json',dict(operation='file-'+'f'*24,request_id='forged'))
        elif tamper=='session':host.task_context=context(session='different-session')
        else:next(project.control.glob('file-*/trace-*.jsonl')).write_bytes(b'forged')
        with pytest.raises((ValueError,OSError,RuntimeError,KeyError)):host.list_command_outputs(rid)
        assert (project.root/'app.py').read_bytes()==b'print(1)\n'
    finally:host.close()
