"""Document preparation and publication share the original conversation guard."""
from dataclasses import asdict
from pathlib import Path
import hashlib
import threading
from types import SimpleNamespace
import pytest


class FixedRenderer:
    """Offline TXT adapter; never a claim of isolated component execution."""
    def generate(self,context,format,spec,*,stop=None):
        from agentguard.agent.office_render import render_document
        from agentguard.agent.document_quality import inspect_output
        from agentguard.agent.storage import digest
        result=render_document(format,spec);raw=result['content'];quality=inspect_output(format,raw)
        previews=quality.pop('previews');quality['preview_refs']=[]
        return dict(result,quality=quality,previews=previews,receipt=dict(kind='office-generation-v1',
            context=asdict(context),cleanup_confirmed=True,image_id='sha256:'+'a'*64,
            worker_receipt=dict(spec_sha256=digest(spec),content_sha256=hashlib.sha256(raw).hexdigest(),
                format=format,size=len(raw),mime=result['mime'])))


@pytest.fixture
def output_host(tmp_path):
    from judge_ui.chat import ChatManager
    from judge_ui.chat_general import GeneralToolHost
    from judge_ui.chat_office import office_service
    from agentguard.agent.contracts import TaskSpec
    from agentguard.agent.office_outputs import OfficeOutputs
    from tests.test_semantic_compact import CompactClient
    manager=ChatManager(tmp_path/'chat',provider=lambda *a,**k:None,project_state_root=tmp_path/'state')
    from tests.test_document_chunks import FixtureParser
    manager.office_parser_factory=lambda:FixtureParser()
    sid=manager.create()['id'];ctx=manager._intake_context(sid)
    spec=TaskSpec(sid,'office-output','Create the requested public report.',tool_set_id='office-v1')
    base=GeneralToolHost(manager._workspace(sid),project_root=Path(__file__).resolve().parents[1],
        goal=spec.goal,stop=threading.Event(),confirm=lambda _:True,report=lambda _:None,reviewer=CompactClient())
    service=office_service(manager);service.generator=FixedRenderer()
    host=OfficeOutputs(base,context=ctx,task_spec=spec,service=service,table_service=None)
    try:yield SimpleNamespace(host=host,base=base,service=service,ctx=ctx,manager=manager,spec=spec)
    finally:base.close();manager.close()


def request():
    return dict(title='Public report',sections=[dict(heading='Result',text='An ordinary public report.')],
        tables=[],charts=[],source_refs=[])


def test_prepare_does_not_publish_and_approval_observes_catalog_bytes(output_host):
    api=output_host;previews=[];api.base.confirm=lambda proposal:previews.append(proposal) or True
    prepared=api.host.prepare(request(),format='txt',name='report.txt')
    assert prepared['state']=='ready' and prepared['sha256'] and api.service.artifacts.list(api.ctx)==[]
    result=api.host.publish(prepared['id'])
    assert result['ok'] and previews[0]['sha256']==prepared['sha256'] and previews[0]['prepared_id']==prepared['id']
    ref=result['artifact'];metadata=api.service.artifacts.metadata(api.ctx,ref['id'])
    assert metadata['sha256']==prepared['sha256'] and metadata['task_id']==api.ctx.task_id
    with api.service.artifacts.open_read(api.ctx,ref['id']) as stream:
        assert hashlib.sha256(stream.read()).hexdigest()==prepared['sha256']
    assert api.base.runtime is api.host.runtime and api.base.ledger is api.host.ledger
    api.base.runtime.effect_reconciler.require_resolved()
    assert any(row.request.tool=='artifact.publish' and row.status=='completed' for row in api.base.runtime._call_records.values())
    with pytest.raises((ValueError,PermissionError)):api.host.publish(prepared['id'])


def test_rejected_publication_keeps_draft_without_published_artifact(output_host):
    from agentguard.core.chat_stream import ChatStreamError
    api=output_host;api.base.confirm=lambda proposal:False
    prepared=api.host.prepare(request(),format='txt',name='report.txt')
    with pytest.raises(ChatStreamError):api.host.publish(prepared['id'])
    assert api.service.artifacts.list(api.ctx)==[]
    assert not list((api.manager._workspace(api.ctx.session_id).root/'office_outputs').glob('output-*'))


def test_draft_changed_during_confirmation_is_not_published(output_host):
    api=output_host;prepared=api.host.prepare(request(),format='txt',name='report.txt')
    def confirm(proposal):
        path=api.host.storage.directory/(prepared['id']+'.bin');path.write_bytes(b'changed after preview');return True
    api.base.confirm=confirm
    with pytest.raises((ValueError,PermissionError)):api.host.publish(prepared['id'])
    assert api.service.artifacts.list(api.ctx)==[]


def test_model_cannot_supply_table_values_or_an_unregistered_source(output_host):
    api=output_host;spec=request();spec['tables']=[dict(id='fake',title='Wrong total',rows=[['999']])]
    with pytest.raises((ValueError,PermissionError)):api.host.prepare(spec,format='txt',name='report.txt')
    spec=request();spec['source_refs']=['src-'+'f'*32]
    with pytest.raises((ValueError,PermissionError,KeyError)):api.host.prepare(spec,format='txt',name='report.txt')


def test_lost_catalog_observation_after_write_remains_unknown(output_host,monkeypatch):
    from agentguard.core.chat_stream import ChatStreamError
    api=output_host;prepared=api.host.prepare(request(),format='txt',name='report.txt')
    original=api.service.artifacts.open_read
    def lost(context,identifier):raise OSError('Synthetic lost independent catalog read')
    # Original draft reads use the preparation store. Catalog is read only by observer.
    monkeypatch.setattr(api.service.artifacts,'open_read',lost)
    with pytest.raises(ChatStreamError):api.host.publish(prepared['id'])
    monkeypatch.setattr(api.service.artifacts,'open_read',original)
    with pytest.raises((RuntimeError,ChatStreamError)):api.host.publish(prepared['id'])
    assert len(api.service.artifacts.list(api.ctx))==1


def test_invalid_preview_leaves_no_untracked_draft_bytes(output_host):
    api=output_host;generate=api.service.generator.generate
    def invalid(*args,**kwargs):
        result=generate(*args,**kwargs)
        result['previews']=[dict(name='preview-1.png',mime='image/png',page=1,sha256='0'*64,size=1,content=b'x')]
        return result
    api.service.generator.generate=invalid
    with pytest.raises(ValueError):api.host.prepare(request(),format='txt',name='report.txt')
    assert not list(api.host.storage.directory.glob('prepared-*'))


def test_project_task_publishes_only_to_conversation_and_can_keep_reading_project(output_host,tmp_path):
    from agentguard.agent.office_outputs import OfficeOutputs
    from judge_ui.chat_projects import ProjectToolHost
    from agentguard.agent.contracts import TaskSpec,ExecutionTarget
    from tests.test_semantic_compact import CompactClient
    api=output_host;root=tmp_path/'business';root.mkdir();(root/'memo.txt').write_text('Original project data.',encoding='utf-8')
    project=api.manager.register_project(str(root),allow_write=True)
    workspace=api.manager._projects().get(project['id'])
    spec=TaskSpec(api.ctx.session_id,'project-report','Create a conversation report and keep the project intact.',
        target=ExecutionTarget('local_project',project['id']),tool_set_id='project-office-v1')
    base=ProjectToolHost(workspace,project_root=Path(__file__).resolve().parents[1],goal=spec.goal,
        stop=threading.Event(),confirm=lambda _:True,report=lambda _:None,reviewer=CompactClient(),task_context=api.ctx)
    try:
        outputs=OfficeOutputs(base,context=api.ctx,task_spec=spec,service=api.service,table_service=None)
        item=outputs.prepare(request(),format='txt',name='report.txt');saved=outputs.publish(item['id'])
        assert saved['ok'] and outputs.verify(saved['artifact']['id'])['ok']
        assert sorted(path.name for path in root.iterdir())==['memo.txt']
        assert (root/'memo.txt').read_text(encoding='utf-8')=='Original project data.'
        read=base.call('read_project_file',dict(path='memo.txt',start_line=1,max_lines=20))
        assert read['ok'],read
        assert base.runtime is outputs.runtime and base.ledger is outputs.ledger
    finally:base.close()
