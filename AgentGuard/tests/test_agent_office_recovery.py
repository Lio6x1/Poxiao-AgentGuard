"""An observed office draft resumes with original sources, not a new generation."""
from io import BytesIO
import json
from pathlib import Path
import time
import pytest

from tests.test_office_publication_host import output_host,request,FixedRenderer


def test_old_draft_without_original_source_bundle_cannot_gain_fresh_authority(output_host):
    api=output_host;prepared=api.host.prepare(request(),format='txt',name='report.txt')
    row=api.host.storage.read(prepared['id']+'.json');row.pop('source_bundle',None)
    api.host.storage.write(row['id']+'.json',row)
    with pytest.raises((PermissionError,ValueError)):api.host.publish(row['id'])
    assert api.service.artifacts.list(api.ctx)==[]
    assert api.host.storage.read(row['id']+'.json')['state']=='ready'


def test_office_restart_resumes_original_draft_sources_and_deadline(tmp_path,monkeypatch):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_office import office_service
    from judge_ui.chat_general import GeneralToolHost
    from agentguard.agent.office_host import OfficeToolHost
    from tests.test_document_chunks import FixtureParser,docx
    from tests.test_semantic_compact import CompactClient
    from tests.test_chat_task_manager import settled
    hosts=[];initialize=OfficeToolHost.__init__
    def observed(self,*a,**k):initialize(self,*a,**k);hosts.append(self)
    monkeypatch.setattr(OfficeToolHost,'__init__',observed)
    factory=lambda *a,**k:GeneralToolHost(*a,**k,reviewer=CompactClient())
    manager=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',file_host_factory=factory)
    manager.office_parser_factory=lambda:FixtureParser();sid=manager.create()['id'];service=office_service(manager)
    raw=docx('Original public source for the report.');original=service.upload(sid,'facts.docx',BytesIO(raw),expected_size=len(raw))
    deadline=time.monotonic()+5
    while time.monotonic()<deadline and service.metadata(sid,original['id'])['state'] not in {'ready','failed'}:time.sleep(.01)
    generated=[]
    class StopAfterDraft(FixedRenderer):
        def generate(self,*a,**k):
            generated.append('first-only');result=super().generate(*a,**k);manager.stop(sid);return result
    service.generator=StopAfterDraft()
    def first(mode,messages,stop,emit,**kwargs):
        answers=[json.loads(m['content']) for m in messages if m['role']=='tool']
        if not answers:name='read_document_chunks';args=dict(artifact_id=original['id'])
        else:
            name='prepare_document';spec=request();spec['source_refs']=[answers[-1]['chunks'][0]['source_ref']]
            args=dict(spec=spec,format='txt',name='report.txt')
        return dict(tool_calls=[dict(id='before-stop-'+str(len(answers)),type='function',function=dict(name=name,arguments=json.dumps(args)))])
    manager.provider=first
    try:
        manager.send(sid,'Read the accepted original and publish its report.','initial',files=True,office=True)
        row=settled(manager,sid);assert row['state']=='cancelled',row
        tid=row['turns'][-1]['task_id'];before=manager._task_store().get(tid)
        prepared=service.outputs(sid)[0];saved=hosts[-1].outputs.storage.read(prepared['id']+'.json')
        source=next(r for r in saved['source_bundle']['sources'] if r['source_id']==saved['source_bundle']['root'])
        assert saved['input_bindings'][0]['sha256']==original['sha256'] and saved['source_bundle']['root']==saved['source_ref']
    finally:manager.close()
    restored=ChatManager(tmp_path/'chat',project_state_root=tmp_path/'state',file_host_factory=factory)
    restored.office_parser_factory=lambda:FixtureParser();reservice=office_service(restored)
    class NeverRender:
        def generate(self,*a,**k):pytest.fail('Observed draft must not be generated again on resume')
    reservice.generator=NeverRender();outcomes=[]
    def resumed(mode,messages,stop,emit,**kwargs):
        tools=[json.loads(m['content']) for m in messages if m['role']=='tool']
        if len(tools)==2:
            return dict(tool_calls=[dict(id='resume-publish',type='function',function=dict(name='publish_document',
                arguments=json.dumps(dict(prepared_id=prepared['id']))))])
        outcomes.append(tools[-1]);assert tools[-1]['ok'],tools[-1]
        emit('Original exact draft saved after current confirmation.');return dict(finish_reason='stop')
    restored.provider=resumed
    try:
        restored.resume_task(sid,tid)
        row=settled_or_approval(restored,sid);assert row['state']=='awaiting_approval',row
        proposal=row['turns'][-1]['pending_tool'];assert proposal['prepared_id']==prepared['id'] and proposal['sha256']==prepared['sha256']
        restored.approve_file(sid,proposal['request_id'],proposal['digest'],True)
        row=settled(restored,sid);assert row['state']=='completed',row
        after=restored._task_store().get(tid)
        assert after['deadline']==before['deadline'] and after['goal']==before['goal']
        assert after['used']['model_requests']==before['used']['model_requests']+2
        assert row['turns'][-1]['office_mode'] is True and generated==['first-only']
        artifact=outcomes[-1]['artifact'];actual=hosts[-1].ledger.get(artifact['source_refs'][0])
        assert actual.sha256==source['sha256'] and actual.labels==tuple(source['labels'])
        assert actual.parent_ids and actual.source_id!=source['source_id']
        assert restored.download_artifact(sid,artifact['id'])[0]['sha256']==prepared['sha256']
    finally:restored.close()


def settled_or_approval(manager,sid):
    with manager.condition:
        assert manager.condition.wait_for(lambda:manager.active is None or manager.records[sid]['state']=='awaiting_approval',timeout=15)
    return manager.read(sid)
