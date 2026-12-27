"""Browser actions use the original installed guard and synthetic observations."""
import copy
import time
import pytest
from tests.test_project_ranges import project,context
from tests.test_project_guarded_ranges import make_host
from tests.test_browser_contracts import scope


class Controller:
    def __init__(self,tmp_path,methods=('GET','HEAD')):
        from agentguard.agent.browser_sessions import BrowserSessions
        self.sessions=BrowserSessions(tmp_path/'browser-sessions');self.ctx=context()
        self.session=self.sessions.prepare(self.ctx,scope(self.ctx,methods=methods))['id']
        self.page=self.sessions.reserve_page(self.ctx,self.session,'https://example.com')['id']
        self.calls=[];self.private=[];self.lost=False;self.observer_lost=False
        self.view=dict(page_id=self.page,url='https://example.com/',revision='a'*64,title='Fixture',text='Fixture',
            nodes=[dict(node_id='node-'+'1'*24,tag='INPUT',role='textbox',name='Message',secret=False,
                input_type='text',disabled=False,destination=None,form_method=None,form_action=None)],
            truncated=False,network_complete=True,blocked_resources=0)
    def snapshot(self,ctx,session,page):
        assert (ctx,session,page)==(self.ctx,self.session,self.page)
        if self.observer_lost and self.calls:raise OSError('Synthetic independent observer loss')
        return copy.deepcopy(self.view)
    def action(self,ctx,session,contract,values,**private):
        assert ctx==self.ctx and session==self.session
        self.calls.append((copy.deepcopy(contract),copy.deepcopy(values)))
        self.private.append(private)
        if self.lost:raise OSError('Synthetic reply loss after action')
        self.view['revision']='b'*64
        return dict(page_id=self.page,before_revision=contract['revision'],node_id=contract['node_id'],
            action=contract['action'],approval_digest=contract['proposal_digest'],action_status='observed',
            observed_at=int(time.time()),network_complete=True,blocked_resources=0)
    def network_receipts(self,ctx,session,proposal_id):return []


def setup_host(project):
    from judge_ui.chat_browser import BrowserToolHost
    base=make_host(project);controller=Controller(project.registry.state_root)
    host=BrowserToolHost(base,context=context(),supervisor=controller,session_id=controller.session)
    return base,host,controller


def perform(host,controller,value='ordinary full message'):
    host.snapshot(controller.page)
    return host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':value})


def test_browser_original_runtime_ask_confirmation_observer_and_full_values(project):
    base,host,controller=setup_host(project);previews=[]
    base.confirm=lambda p:previews.append(p) or True
    try:
        result=perform(host,controller)
        assert result['ok'] and result['business_status']=='unverified' and len(controller.calls)==1
        assert host.runtime is base.runtime and host.ledger is base.ledger
        assert previews[0]['values']=={'text':'ordinary full message'}
        assert any('ordinary full message' in row.text for row in base.ledger.records())
        assert any(r.request.tool=='browser.action' and r.status=='completed' for r in base.runtime._call_records.values())
        base.runtime.effect_reconciler.require_resolved()
    finally:base.close()


def test_browser_rejection_no_dispatch_and_unbound_entry_refused(project):
    from agentguard.core.chat_stream import ChatStreamError
    from agentguard.core.guarded_operations import GuardedOperationError
    base,host,controller=setup_host(project);base.confirm=lambda p:False
    try:
        with pytest.raises(ChatStreamError):perform(host,controller)
        assert not controller.calls
        with pytest.raises(GuardedOperationError):base.runtime.call('browser.action',{})
    finally:base.close()


@pytest.mark.parametrize('failure',['lost','observer_lost'])
def test_browser_lost_response_or_second_snapshot_keeps_unknown_no_replay(project,failure):
    from agentguard.core.chat_stream import ChatStreamError
    base,host,controller=setup_host(project);setattr(controller,failure,True)
    try:
        with pytest.raises(ChatStreamError):perform(host,controller)
        assert len(controller.calls)==1
        with pytest.raises((RuntimeError,ChatStreamError)):base.runtime.effect_reconciler.require_resolved()
        with pytest.raises((RuntimeError,ChatStreamError,PermissionError)):perform(host,controller)
        assert len(controller.calls)==1
    finally:base.close()


def test_browser_stale_or_secret_target_and_raw_js_do_not_reach_confirmation(project):
    base,host,controller=setup_host(project);previews=[];base.confirm=lambda p:previews.append(p) or True
    try:
        host.snapshot(controller.page)
        for changes in ({'revision':'c'*64},{'action':'eval'},{'values':{'javascript':'alert(1)'}}):
            args=dict(page_id=controller.page,revision='a'*64,node_id='node-'+'1'*24,action='fill',values={'text':'x'});args.update(changes)
            with pytest.raises((ValueError,PermissionError)):host.act(**args)
        assert not previews and not controller.calls
    finally:base.close()


def test_browser_upload_only_host_keeps_original_runtime_and_full_semantic_values(tmp_path):
    from pathlib import Path
    import threading
    import json
    from judge_ui.chat_files import FileToolHost,Workspace
    from judge_ui.chat_browser import BrowserToolHost
    from tests.test_semantic_compact import CompactClient
    reviewer=CompactClient();controller=Controller(tmp_path)
    base=FileToolHost(Workspace(tmp_path,'chat-'+'a'*24),project_root=Path(__file__).resolve().parents[1],
        goal='Fill the requested ordinary message.',stop=threading.Event(),confirm=lambda p:True,report=lambda p:None,reviewer=reviewer)
    host=BrowserToolHost(base,context=context(),supervisor=controller,session_id=controller.session)
    try:
        assert perform(host,controller,'full original semantic value')['ok']
        assert host.runtime is base.runtime and host.runtime.authority.ledger is base.ledger
        assert 'full original semantic value' in json.dumps(reviewer.expanded,ensure_ascii=False)
        assert len(controller.calls)==1
    finally:base.close()


def test_browser_restricted_values_keep_recipient_obligations(project):
    base,host,controller=setup_host(project)
    source=base.ledger.register('restricted input','user','user://input',labels=('confidential',),
        purposes=('chat-files',),recipients=('user',))
    base.sources.append(source.source_id)
    try:
        result=perform(host,controller,'restricted full value')
        assert not result['ok'] and not controller.calls
        derived=next(row for row in base.ledger.records() if 'restricted full value' in row.text)
        assert derived.labels==('confidential',) and derived.recipients==('user',)
    finally:base.close()


def test_browser_confirmation_mutation_cannot_change_full_values(project):
    base,host,controller=setup_host(project)
    def confirm(proposal):
        proposal['values']['text']='modified by preview consumer'
        return True
    base.confirm=confirm
    try:
        assert perform(host,controller,'original exact value')['ok']
        assert controller.calls[0][1]=={'text':'original exact value'}
    finally:base.close()


def test_live_browser_snapshot_revision_cannot_be_recovered_from_edited_json(tmp_path):
    controller=Controller(tmp_path);sessions=controller.sessions
    accepted=sessions.accept_snapshot(controller.ctx,controller.session,controller.view)
    assert sessions.page(controller.ctx,controller.session,controller.page,revision=accepted['revision'])['revision']==accepted['revision']
    row=sessions.store.read(controller.session+'.json');row['pages'][0]['revision']='c'*64
    sessions.store.write(controller.session+'.json',row)
    with pytest.raises(PermissionError):sessions.page(controller.ctx,controller.session,controller.page)


def test_browser_supervisor_snapshot_rechecks_actual_container_and_live_scope(tmp_path):
    from tests.test_browser_supervisor import setup,IMAGE
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    supervisor.start(ctx,session,IMAGE)
    page=supervisor.sessions.reserve_page(ctx,session,'https://example.com')['id']
    controller=Controller(tmp_path/'fixture');view=copy.deepcopy(controller.view);view['page_id']=page
    original=streams[0].request
    streams[0].request=lambda operation,arguments,**options: copy.deepcopy(view) if operation=='snapshot' else original(operation,arguments,**options)
    try:
        assert supervisor.snapshot(ctx,session,page)==view
        docker.row['network']='host'
        with pytest.raises(PermissionError):supervisor.snapshot(ctx,session,page)
        docker.row['network']='none'
    finally:supervisor.close(ctx,session)


def test_browser_supervisor_json_contract_without_original_core_dispatch_is_refused(tmp_path):
    from tests.test_browser_supervisor import setup,IMAGE
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path)
    supervisor.start(ctx,session,IMAGE)
    try:
        with pytest.raises((PermissionError,ValueError)):
            supervisor.action(ctx,session,{}, {'text':'unapproved'})
        assert not any(operation=='action' for operation,args in streams[0].calls)
    finally:supervisor.close(ctx,session)


def test_browser_binding_installs_before_an_earlier_file_effect(project):
    base,host,controller=setup_host(project)
    (project.root/'source.py').write_text('ordinary = 1\n',encoding='utf-8')
    try:
        assert base.call('read_project_range',dict(path='source.py',start_line=1,max_lines=5,start_byte=None,expected_sha256=None))['ok']
        assert perform(host,controller)['ok']
        assert host.runtime is base.runtime
    finally:base.close()


def form_controller(tmp_path,*,post=True,upload=False,encoding='application/x-www-form-urlencoded'):
    controller=Controller(tmp_path,methods=('GET','HEAD','POST') if post else ('GET','HEAD'))
    shared=dict(disabled=False,secret=False,form_id='form-'+'4'*24,form_method='POST' if post else 'GET',
        form_action='https://example.com/submit',form_encoding=encoding,form_supported=True,destination=None)
    controller.view['nodes']=[dict(shared,node_id='node-'+'1'*24,tag='INPUT',role='textbox',name='',
        input_type='text',field_name='message'),dict(shared,node_id='node-'+'2'*24,tag='BUTTON',role='button',name='Send',
        input_type='submit',field_name='')]
    if upload:controller.view['nodes'].insert(1,dict(shared,node_id='node-'+'3'*24,tag='INPUT',role='textbox',name='',input_type='file',field_name='attachment'))
    return controller


def test_browser_submit_reviews_full_fields_and_binds_exact_post_body(project):
    import hashlib
    from judge_ui.chat_browser import BrowserToolHost
    base=make_host(project);controller=form_controller(project.registry.state_root)
    previews=[];base.confirm=lambda p:previews.append(p) or True
    host=BrowserToolHost(base,context=context(),supervisor=controller,session_id=controller.session)
    try:
        host.snapshot(controller.page)
        result=host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'2'*24,action='submit',
            values={'fields':[{'node_id':'node-'+'1'*24,'text':'full original message'}]})
        assert result['ok'] and result['business_status']=='unverified'
        request=controller.calls[0][0]['requests'][0]
        body=b'message=full+original+message'
        assert request['method']=='POST' and request['body_sha256']==hashlib.sha256(body).hexdigest()
        assert request['body_size']==len(body) and request['content_type']=='application/x-www-form-urlencoded'
        assert previews[0]['values']['fields'][0]['text']=='full original message'
        assert any('full original message' in row.text for row in base.ledger.records())
    finally:base.close()


@pytest.mark.parametrize('fault',['missing','duplicate','other_form','unlisted_upload'])
def test_browser_submit_refuses_incomplete_or_foreign_form_before_confirmation(project,fault):
    from judge_ui.chat_browser import BrowserToolHost
    base=make_host(project);controller=form_controller(project.registry.state_root,post=False,upload=fault=='unlisted_upload')
    previews=[];base.confirm=lambda p:previews.append(p) or True
    host=BrowserToolHost(base,context=context(),supervisor=controller,session_id=controller.session)
    values={'fields':[{'node_id':'node-'+'1'*24,'text':'message'}]}
    if fault=='missing':values['fields']=[]
    if fault=='duplicate':values['fields']*=2
    if fault=='other_form':controller.view['nodes'][0]['form_id']='form-'+'9'*24
    try:
        host.snapshot(controller.page)
        with pytest.raises((ValueError,PermissionError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'2'*24,action='submit',values=values)
        assert not previews and not controller.calls
    finally:base.close()


def artifact_host(project,*,accepted=True,source_known=True,source_locator=None,source_resolver=None):
    from io import BytesIO
    from agentguard.agent.artifacts import ArtifactStore
    from agentguard.agent.contracts import TaskSpec
    from judge_ui.chat_browser import BrowserToolHost
    base=make_host(project);controller=form_controller(project.registry.state_root,post=False,upload=True,encoding='multipart/form-data')
    source=base.ledger.register('actual accepted attachment material','user','user://accepted-attachment')
    base.sources.append(source.source_id)
    artifacts=ArtifactStore(project.registry.state_root/'accepted-artifacts')
    ref=artifacts.ingest(context(),BytesIO(b'original attachment bytes'),name='accepted.txt',mime='text/plain',
        source_refs=(source.source_id if source_known else source_locator or 'unresolved:attachment',),intake=True)
    spec=TaskSpec(context().session_id,'browser-test','Upload this accepted attachment.',artifact_ids=(ref.id,) if accepted else ())
    host=BrowserToolHost(base,context=context(),supervisor=controller,session_id=controller.session,task_spec=spec,artifacts=artifacts,
        **(dict(artifact_source_resolver=source_resolver) if source_resolver is not None else {}))
    return base,host,controller,artifacts,ref


def test_browser_upload_binds_original_accepted_artifact_and_transfers_private_bytes(project):
    base,host,controller,artifacts,ref=artifact_host(project)
    try:
        host.snapshot(controller.page)
        result=host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'3'*24,action='upload',values={'artifact_id':ref.id})
        assert result['ok'] and result['business_status']=='unverified'
        attachment=controller.private[0]['attachment']
        assert attachment==dict(artifact_id=ref.id,sha256=ref.sha256,mime_type=ref.mime,size=ref.size,body=b'original attachment bytes')
        assert controller.calls[0][0]['uploads'][0]['artifact_id']==ref.id
        assert 'body' not in controller.calls[0][0]['uploads'][0]
    finally:base.close()


@pytest.mark.parametrize('failure',['not_accepted','source_unknown','changed_bytes'])
def test_browser_upload_never_uses_conversation_membership_or_unproven_source_as_permission(project,failure):
    base,host,controller,artifacts,ref=artifact_host(project,accepted=failure!='not_accepted',source_known=failure!='source_unknown')
    previews=[];base.confirm=lambda p:previews.append(p) or True
    if failure=='changed_bytes':(artifacts.directory/(ref.id+'.blob')).write_bytes(b'changed attachment')
    try:
        host.snapshot(controller.page)
        with pytest.raises((ValueError,PermissionError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'3'*24,action='upload',values={'artifact_id':ref.id})
        assert not previews and not controller.calls
    finally:base.close()


def test_browser_citation_source_is_original_text_and_metadata_keeps_parent_chain(project):
    base,host,controller=setup_host(project)
    try:
        first=host.snapshot(controller.page);source=base.ledger.get(first['source_ref'])
        assert source.text==controller.view['text'] and source.kind=='url'
        assert any(source.source_id in row.parent_ids and 'node_id' in row.text for row in base.ledger.records())
        retained=host.resolve_snapshot(context(),source.source_id)
        controller.view['revision']='b'*64;host.snapshot(controller.page)
        assert host.resolve_snapshot(context(),source.source_id)==retained
        with pytest.raises(PermissionError):host.resolve_snapshot(context('other'),source.source_id)
    finally:base.close()


def test_browser_actual_driver_truncation_projection_keeps_text_and_node_flags(project):
    base,host,controller=setup_host(project)
    controller.view['truncated']={'text':False,'nodes':True}
    try:
        result=host.snapshot(controller.page)
        assert result['truncated']=={'text':False,'nodes':True}
    finally:base.close()


def test_browser_trusted_legacy_source_resolver_receives_only_original_verified_accepted_bytes(project):
    calls=[]
    def resolve(ctx,metadata,raw):
        calls.append((ctx,metadata,raw))
        assert metadata['source_refs']==['upload:inputs/accepted.txt'] or tuple(metadata['source_refs'])==('upload:inputs/accepted.txt',)
        source=base.ledger.register(raw.decode(),'document','artifact://'+metadata['id'],parent_ids=tuple(base.sources))
        return (source.source_id,)
    base,host,controller,artifacts,ref=artifact_host(project,source_known=False,
        source_locator='upload:inputs/accepted.txt',source_resolver=resolve)
    try:
        host.snapshot(controller.page)
        assert host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'3'*24,action='upload',values={'artifact_id':ref.id})['ok']
        assert calls and all(ctx==context() and raw==b'original attachment bytes' for ctx,metadata,raw in calls)
        assert any(row.text=='original attachment bytes' and row.parent_ids for row in base.ledger.records())
    finally:base.close()


@pytest.mark.parametrize('failure',['not_accepted','changed_bytes'])
def test_browser_legacy_source_resolver_never_reads_unaccepted_or_changed_material(project,failure):
    def resolve(*args):pytest.fail('Resolver must follow original acceptance and byte checks.')
    base,host,controller,artifacts,ref=artifact_host(project,accepted=failure!='not_accepted',source_known=False,
        source_locator='upload:inputs/accepted.txt',source_resolver=resolve)
    if failure=='changed_bytes':(artifacts.directory/(ref.id+'.blob')).write_bytes(b'changed')
    try:
        host.snapshot(controller.page)
        with pytest.raises((PermissionError,ValueError)):
            host.act(page_id=controller.page,revision='a'*64,node_id='node-'+'3'*24,action='upload',values={'artifact_id':ref.id})
    finally:base.close()


@pytest.mark.parametrize('bad_digest',[False,True])
def test_browser_supervisor_screenshot_rechecks_original_page_and_full_png_receipt(tmp_path,bad_digest):
    import base64
    import hashlib
    from tests.test_browser_supervisor import setup,IMAGE
    supervisor,ctx,session,docker,streams,capacity=setup(tmp_path);supervisor.start(ctx,session,IMAGE)
    page=supervisor.sessions.reserve_page(ctx,session,'https://example.com')['id']
    fixture=Controller(tmp_path/'screenshot-view');view=copy.deepcopy(fixture.view);view['page_id']=page
    supervisor.sessions.accept_snapshot(ctx,session,view)
    raw=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+j5ioAAAAASUVORK5CYII=')
    receipt=dict(page_id=page,revision=view['revision'],mime='image/png',content_base64=base64.b64encode(raw).decode(),
        size=len(raw),sha256='0'*64 if bad_digest else hashlib.sha256(raw).hexdigest())
    streams[0].request=lambda operation,arguments,**options:copy.deepcopy(receipt)
    try:
        if bad_digest:
            with pytest.raises((ValueError,PermissionError)):supervisor.screenshot(ctx,session,page)
        else:assert supervisor.screenshot(ctx,session,page)==receipt
    finally:supervisor.close(ctx,session)


def test_original_confirmation_describes_observed_target_without_model_relabeling(project):
    base,host,controller=setup_host(project);previews=[]
    base.confirm=lambda p:previews.append(p) or True
    try:
        perform(host,controller,'literal')
        target=previews[0]['target']
        assert target==dict(node_id='node-'+'1'*24,tag='INPUT',role='textbox',name='Message',
            field_name=None,input_type='text',form_action=None,form_method=None)
        assert previews[0]['fields']==[] and previews[0]['values']=={'text':'literal'}
    finally:base.close()


def test_browser_provider_trace_reopens_under_original_host_capacity_without_weakening_legacy(project):
    from agentguard.core.audit import verify_trace_bytes
    from agentguard.core.api_capacity import capacity_scope
    base,host,controller=setup_host(project)
    text=('Ordinary accepted public attachment facts. '*5000)[:190000]
    source=base.ledger.register(text,'user','user://accepted-large-facts');base.sources.append(source.source_id)
    try:
        for index in range(2):
            view=host.snapshot(controller.page)
            result=host.act(page_id=controller.page,revision=view['revision'],node_id=view['nodes'][0]['node_id'],
                action='fill',values={'text':'Exact '+str(index)})
            assert result['ok']
        raw=base.runtime.trace_path.read_bytes()
        assert max(map(len,raw.splitlines()))>256*1024
        # The generic legacy reader must still refuse the larger record.
        with capacity_scope('legacy-v1'):
            with pytest.raises(ValueError,match='record budget'):
                verify_trace_bytes(raw,expected_head=base.runtime.trace.head)
        base.workspace.require_resolved()
        assert host.snapshot(controller.page)['text']=='Fixture'
    finally:base.close()


def test_browser_multistep_full_history_keeps_ancestry_and_stops_at_existing_source_budget(project):
    from agentguard.core.chat_stream import ChatStreamError
    base,host,controller=setup_host(project);bounded=False
    try:
        for index in range(10):
            view=host.snapshot(controller.page)
            try:
                result=host.act(page_id=controller.page,revision=view['revision'],node_id=view['nodes'][0]['node_id'],
                    action='fill',values={'text':'Step '+str(index)})
            except ChatStreamError as error:
                # The fixed SourceLedger capacity remains authoritative. The
                # exhausted proposal must not dispatch or erase old sources.
                assert index==9 and error.code=='browser_unknown'
                bounded=True;break
            assert result['ok']
        assert bounded and len(controller.calls)==9
        newest=base.ledger.get(base.sources[-1]);seen=set();pending=[newest.source_id]
        while pending:
            identifier=pending.pop()
            if identifier in seen:continue
            seen.add(identifier);pending.extend(base.ledger.get(identifier).parent_ids)
        from judge_ui.chat_browser import source_frontier
        assert set(base.sources)<=seen
        assert source_frontier(base.ledger,newest.parent_ids)==newest.parent_ids
    finally:base.close()


def test_source_frontier_retains_every_original_identity_and_exact_obligation_meet():
    from judge_ui.chat_browser import source_frontier
    from agentguard.core.provenance import SourceLedger
    ledger=SourceLedger()
    first=ledger.register('Private original.','user','fixture://first',labels=('confidential',),
        purposes=('purpose-a',),recipients=('recipient-a','recipient-b'))
    child=ledger.derive('Exact derived text.',(first.source_id,))
    second=ledger.register('Other original.','user','fixture://second',labels=('sensitive',),
        purposes=('purpose-a',),recipients=('recipient-b','recipient-c'))
    original=(first.source_id,child.source_id,second.source_id)
    frontier=source_frontier(ledger,original)
    assert frontier==(child.source_id,second.source_id)
    compact=ledger.derive('Same material.',frontier);full=ledger.derive('Same material.',original)
    assert (compact.labels,compact.purposes,compact.recipients)==(full.labels,full.purposes,full.recipients)
    assert first.source_id in ledger.get(child.source_id).parent_ids
    assert all(ledger.get(identifier) for identifier in original)
