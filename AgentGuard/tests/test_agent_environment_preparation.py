"""Operator image preparation is explicit and never an agent-host shell."""
import pytest


def test_plan_is_inert_and_download_requires_exact_digest(tmp_path):
    from scripts.prepare_agent_environment import plan,prepare
    from agentguard.agent.storage import digest
    proposal=plan('node');calls=[]
    def cli(argv,**kwargs):
        calls.append(argv)
        return dict(returncode=0,stdout='sha256:'+'a'*64 if 'inspect' in argv else 'downloaded',stderr='')
    with pytest.raises(PermissionError):prepare(proposal,'wrong',tmp_path,cli=cli)
    assert calls==[]
    result=prepare(proposal,digest(proposal),tmp_path,cli=cli)
    assert result['status']=='completed' and result['image_id']=='sha256:'+'a'*64
    assert calls[0]==['docker','pull','node:24.19.0-bookworm-slim']
    assert not any('shell' in a for call in calls for a in call)


def test_download_failure_keeps_unknown_preparation_record(tmp_path):
    from scripts.prepare_agent_environment import plan,prepare
    from agentguard.agent.storage import digest
    proposal=plan('python')
    def lost(*a,**k):raise OSError('lost daemon reply')
    with pytest.raises(OSError):prepare(proposal,digest(proposal),tmp_path,cli=lost)
    import json
    records=list(tmp_path.glob('preparation-*.json'))
    assert len(records)==1 and json.loads(records[0].read_text())['payload']['status']=='unknown'


@pytest.mark.parametrize('kind,image',[('node','other.example/node:latest'),('python','node:24'),('node','node:24;curl'),([],None)])
def test_image_sources_are_fixed_operator_choices(kind,image):
    from scripts.prepare_agent_environment import plan
    with pytest.raises(ValueError):plan(kind,image)
