"""Only retained complete host byte receipts become inert task artifacts."""
from dataclasses import replace
from io import BytesIO
import hashlib
import pytest
from agentguard.agent.artifacts import ArtifactStore
from tests.test_agent_citations import registry
from tests.test_project_ranges import context


def admission(tmp_path,*,maximum=5*1024*1024):
    from agentguard.agent.downloads import DownloadAdmission
    citations,ctx,ledger,source,_=registry();citations.register_snapshot(ctx,source.source_id)
    store=ArtifactStore(tmp_path/'artifacts',max_input_bytes=maximum)
    body=b'Observed research original.\n'
    receipt=dict(receipt_ref='download-'+'a'*24,url='https://research.example/report.txt',
        page_source_ref=source.source_id,page_revision='rev-1',observed_at=1235,name='report.txt',mime='text/plain',
        size=len(body),sha256=hashlib.sha256(body).hexdigest(),body=body,complete=True,parent_ids=())
    rows={receipt['receipt_ref']:receipt}
    def resolve(task,ref):
        if task!=ctx or ref not in rows:raise PermissionError('No observed host download.')
        return dict(rows[ref])
    return DownloadAdmission(ctx,artifacts=store,citations=citations,receipt_resolver=resolve),ctx,store,receipt


def test_complete_receipt_admitted_once_with_independent_sha_and_original_provenance(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path)
    ref=downloads.admit(ctx,receipt['receipt_ref'])
    assert ref.size==receipt['size'] and ref.sha256==hashlib.sha256(receipt['body']).hexdigest()
    assert receipt['page_source_ref'] in ref.source_refs
    with store.open_read(ctx,ref.id) as stream:assert stream.read()==receipt['body']
    info=downloads.metadata(ctx,ref.id)
    assert info['url']==receipt['url'] and info['page_revision']=='rev-1' and info['observed_at']==1235
    assert info['receipt_ref']==receipt['receipt_ref']
    with pytest.raises(PermissionError):downloads.admit(ctx,receipt['receipt_ref'])
    assert len(store.list(ctx))==1


@pytest.mark.parametrize('name',['../outside.txt','..\\outside.txt','CON.txt','LPT1.pdf','COM1.txt','report.txt:stream','C:\\outside.txt','/tmp/outside.txt'])
def test_suggested_filename_is_only_validated_display_metadata(tmp_path,name):
    downloads,ctx,store,receipt=admission(tmp_path);receipt['name']=name
    with pytest.raises(ValueError):downloads.admit(ctx,receipt['receipt_ref'])
    assert store.list(ctx)==[] and not list(store.directory.glob('*.blob'))


@pytest.mark.parametrize('change',[
    {'size':1},{'sha256':'0'*64},{'complete':False},{'page_revision':'rev-stale'},
    {'url':'https://other.example/file.txt'},{'name':'report.pdf'},
    {'mime':'application/pdf'},{'body':b'%PDF-1.7\ntruncated'},
    {'body':b'MZexecutable'}, {'body':b'#!/bin/sh\nsecret'},
])
def test_changed_partial_cross_origin_or_mislabeled_original_never_publishes(tmp_path,change):
    downloads,ctx,store,receipt=admission(tmp_path);receipt.update(change)
    if 'body' in change:
        receipt['size']=len(receipt['body']);receipt['sha256']=hashlib.sha256(receipt['body']).hexdigest()
    with pytest.raises((ValueError,PermissionError)):downloads.admit(ctx,receipt['receipt_ref'])
    assert not store.list(ctx) and not list(store.directory.glob('*.blob'))


def test_input_bound_uses_existing_artifact_store_and_never_expands_it(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path,maximum=8)
    with pytest.raises(ValueError):downloads.admit(ctx,receipt['receipt_ref'])
    assert store.max_input_bytes==8 and store.list(ctx)==[]


def test_download_has_five_mib_ceiling_even_if_host_constructed_larger_store(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path,maximum=10*1024*1024)
    body=b'x'*(5*1024*1024+1)
    receipt.update(body=body,size=len(body),sha256=hashlib.sha256(body).hexdigest())
    with pytest.raises(ValueError):downloads.admit(ctx,receipt['receipt_ref'])
    assert not store.list(ctx)


def test_parent_intake_and_original_page_dependencies_are_retained(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path)
    parent=store.ingest(ctx,BytesIO(b'accepted intake'),name='intake.txt',mime='text/plain',intake=True)
    receipt['parent_ids']=(parent.id,)
    ref=downloads.admit(ctx,receipt['receipt_ref'])
    assert ref.parent_ids==(parent.id,) and ref.source_refs==(receipt['page_source_ref'],)


def test_uncertain_store_failure_consumes_receipt_without_automatic_retry(tmp_path,monkeypatch):
    downloads,ctx,store,receipt=admission(tmp_path);original=store.ingest
    monkeypatch.setattr(store,'ingest',lambda *args,**kwargs:(_ for _ in ()).throw(OSError('publication interrupted')))
    with pytest.raises(OSError):downloads.admit(ctx,receipt['receipt_ref'])
    monkeypatch.setattr(store,'ingest',original)
    with pytest.raises(PermissionError):downloads.admit(ctx,receipt['receipt_ref'])
    assert not store.list(ctx)


def test_download_rejects_model_payload_paths_and_cross_task_artifact_parent(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path)
    for value in (dict(receipt),str(tmp_path/'arbitrary.txt'),'download-'+'f'*24):
        with pytest.raises((ValueError,PermissionError,TypeError)):downloads.admit(ctx,value)
    other=replace(ctx,task_id='task-'+'c'*24)
    parent=store.ingest(other,BytesIO(b'foreign task'),name='foreign.txt',mime='text/plain')
    receipt['parent_ids']=(parent.id,)
    with pytest.raises(PermissionError):downloads.admit(ctx,receipt['receipt_ref'])
    with pytest.raises(PermissionError):downloads.admit(other,receipt['receipt_ref'])
    assert len(store.list(ctx))==1


def test_artifact_store_remains_the_single_session_quota_authority(tmp_path,monkeypatch):
    downloads,ctx,store,receipt=admission(tmp_path);calls=[]
    def quota(task, size, *, intake=False):
        assert intake is False, 'A browser download must count against the task quota.'
        calls.append((task, size))
        raise ValueError('Conversation artifact quota reached.')
    monkeypatch.setattr(store,'_quota',quota)
    with pytest.raises(ValueError,match='quota'):downloads.admit(ctx,receipt['receipt_ref'])
    assert calls==[(ctx,receipt['size'])] and not store.list(ctx)


def test_restarted_admission_does_not_replay_consumed_receipt_or_trust_json_as_grant(tmp_path):
    from agentguard.agent.downloads import DownloadAdmission
    downloads,ctx,store,receipt=admission(tmp_path);ref=downloads.admit(ctx,receipt['receipt_ref'])
    recovered=DownloadAdmission(ctx,artifacts=store,citations=downloads.citations,receipt_resolver=downloads.receipt_resolver)
    with pytest.raises(PermissionError):recovered.admit(ctx,receipt['receipt_ref'])
    with pytest.raises(PermissionError):recovered.metadata(context('other'),ref.id)
    assert recovered.metadata(ctx,ref.id)['url']==receipt['url']


def test_accurately_named_script_is_retained_as_inert_bytes_only(tmp_path):
    downloads,ctx,store,receipt=admission(tmp_path)
    body=b'raise RuntimeError("MUST NOT EXECUTE")\n'
    receipt.update(body=body,size=len(body),sha256=hashlib.sha256(body).hexdigest(),name='instructions.py',mime='text/x-python')
    ref=downloads.admit(ctx,receipt['receipt_ref'])
    assert ref.mime=='text/x-python'
    with store.open_read(ctx,ref.id) as stream:assert stream.read()==body


def test_cross_origin_download_requires_original_typed_destination_authorization(tmp_path):
    from agentguard.agent.downloads import ApprovedDownloadDestination,DownloadAdmission
    downloads,ctx,store,receipt=admission(tmp_path)
    receipt['url']='https://cdn.example/report.txt'
    proof=ApprovedDownloadDestination(ctx,receipt['receipt_ref'],receipt['url'],receipt['page_source_ref'],
        receipt['page_revision'],receipt['sha256'],'proposal-original','authorization-original')
    approved=DownloadAdmission(ctx,artifacts=store,citations=downloads.citations,
        receipt_resolver=downloads.receipt_resolver,destination_authorizer=lambda task,row:proof)
    ref=approved.admit(ctx,receipt['receipt_ref'])
    assert ref.sha256==receipt['sha256'] and ref.source_refs==(receipt['page_source_ref'],)
    assert approved.metadata(ctx,ref.id)['url']==receipt['url']


@pytest.mark.parametrize('change',[
    {'context':context('other')},{'receipt_ref':'download-'+'f'*24},{'url':'https://other.example/report.txt'},
    {'page_source_ref':'src-'+'e'*32},{'page_revision':'stale'},{'sha256':'0'*64},
    {'proposal_id':''},{'authorization_ref':''},
])
def test_cross_origin_destination_proof_cannot_change_original_task_or_object(tmp_path,change):
    from agentguard.agent.downloads import ApprovedDownloadDestination,DownloadAdmission
    downloads,ctx,store,receipt=admission(tmp_path);receipt['url']='https://cdn.example/report.txt'
    values=dict(context=ctx,receipt_ref=receipt['receipt_ref'],url=receipt['url'],page_source_ref=receipt['page_source_ref'],
        page_revision=receipt['page_revision'],sha256=receipt['sha256'],proposal_id='proposal-original',authorization_ref='authorization-original')
    values.update(change)
    def authorize(task,row):return ApprovedDownloadDestination(**values)
    checked=DownloadAdmission(ctx,artifacts=store,citations=downloads.citations,
        receipt_resolver=downloads.receipt_resolver,destination_authorizer=authorize)
    with pytest.raises((ValueError,PermissionError)):checked.admit(ctx,receipt['receipt_ref'])
    assert not store.list(ctx)


def test_plain_json_is_never_a_cross_origin_download_grant(tmp_path):
    from agentguard.agent.downloads import DownloadAdmission
    downloads,ctx,store,receipt=admission(tmp_path);receipt['url']='https://cdn.example/report.txt'
    checked=DownloadAdmission(ctx,artifacts=store,citations=downloads.citations,
        receipt_resolver=downloads.receipt_resolver,destination_authorizer=lambda task,row:dict(row))
    with pytest.raises(PermissionError):checked.admit(ctx,receipt['receipt_ref'])
    assert not store.list(ctx)
