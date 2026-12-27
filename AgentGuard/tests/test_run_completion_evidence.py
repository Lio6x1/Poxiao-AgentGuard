"""Terminal/cleanup facts remain distinct from matching business bytes."""
import pytest
from scripts.codex_live_cases import completion_status


def completed():
    return dict(cleanup_confirmed=True,phase='completed',failed_stage=None,
        session=dict(state='completed',audit_complete=True,fenced=False,terminal_error=None))


@pytest.mark.parametrize('change',['cleanup-false','cleanup-absent','stopped','ask','fenced','audit','error','business','complete'])
def test_correct_report_cannot_mask_unknown_or_stopped_run(change):
    record=completed();business=True
    if change=='cleanup-false':record['cleanup_confirmed']=False
    elif change=='cleanup-absent':del record['cleanup_confirmed']
    elif change=='stopped':record['session']['state']='stopped'
    elif change=='ask':record['phase']='awaiting-confirmation'
    elif change=='fenced':record['session']['fenced']=True
    elif change=='audit':record['session']['audit_complete']=False
    elif change=='error':record['failed_stage']='close-session'
    elif change=='business':business=False
    assert (completion_status(record,business)=='PASS') is (change=='complete')


def test_host_task_retains_close_failure_separately_from_completed_body(tmp_path,monkeypatch):
    from tests.test_agent_framework_cli import _workspace,_prepare
    from scripts import agent_framework as cli
    from agentguard.core import deepagents_host as host
    workspace,task=_workspace(tmp_path);plan=_prepare(workspace,task,tmp_path)
    original=host.build_agent_session
    def build(*args,**kwargs):
        session=original(*args,**kwargs);close=session.close
        def failed_close():
            close()
            raise RuntimeError('synthetic cleanup observation failure')
        session.close=failed_close
        return session
    monkeypatch.setattr(host,'build_agent_session',build)
    record=cli.run_host_task(workspace.root,tmp_path/'run',plan,execution_kind='scripted')
    assert record['cleanup_confirmed'] is False and record['cleanup_error_type']=='RuntimeError'
    assert record['failed_stage']=='close-session' and completion_status(record,True)!='PASS'
