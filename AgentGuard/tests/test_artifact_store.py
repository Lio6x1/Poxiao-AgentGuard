"""Stable artifact IDs bind original bytes and authenticated session ownership."""
from io import BytesIO
import hashlib
import pytest
from agentguard.agent.contracts import TaskContext


def context(session='chat-test',owner='owner-test'):
    return TaskContext(owner,session,'task-'+'a'*24,'task-'+'a'*24,'b'*64)


def test_original_bytes_roundtrip_and_cross_session_denied(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    store=ArtifactStore(tmp_path/'artifacts');ctx=context()
    ref=store.ingest(ctx,BytesIO(b'actual original'),name='facts.txt',mime='text/plain')
    assert ref.sha256==hashlib.sha256(b'actual original').hexdigest()
    with store.open_read(ctx,ref.id) as stream:assert stream.read()==b'actual original'
    assert store.metadata(ctx,ref.id)['name']=='facts.txt'
    for other in (context('chat-other'),context(owner='other-owner')):
        with pytest.raises(PermissionError):store.metadata(other,ref.id)
    with pytest.raises(ValueError):store.metadata(ctx,'../../private.json')


def test_legacy_attachment_is_referenced_without_copy_and_tamper_detected(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    source=tmp_path/'original.txt';source.write_bytes(b'original')
    def reader(ctx,key):assert key=='facts';return source.read_bytes()
    store=ArtifactStore(tmp_path/'artifacts',readers={'upload':reader});ctx=context()
    ref=store.register_legacy(ctx,'upload','facts',name='facts.txt',mime='text/plain',size=8,
        sha256=hashlib.sha256(b'original').hexdigest())
    again=store.register_legacy(ctx,'upload','facts',name='facts.txt',mime='text/plain',size=8,sha256=ref.sha256)
    assert again.id==ref.id and not list(store.directory.glob('*.blob'))
    with store.open_read(ctx,ref.id) as stream:assert stream.read()==b'original'
    source.write_bytes(b'tampered')
    with pytest.raises(ValueError):
        with store.open_read(ctx,ref.id):pass


@pytest.mark.parametrize('name',['../file.txt','bad\r\nheader.png','CON.txt','C:\\file.txt'])
def test_artifact_names_never_supply_a_host_locator(tmp_path,name):
    from agentguard.agent.artifacts import ArtifactStore
    with pytest.raises(ValueError):ArtifactStore(tmp_path/'state').ingest(context(),BytesIO(b'x'),name=name,mime='text/plain')


def test_model_binary_publish_without_bound_executor_is_refused(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    with pytest.raises(PermissionError):ArtifactStore(tmp_path/'state').publish(context(),{'content':'forged'},True)


def test_ingest_capacity_is_bounded_and_failed_original_not_published(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    store=ArtifactStore(tmp_path/'state',max_input_bytes=8)
    with pytest.raises(ValueError):store.ingest(context(),BytesIO(b'x'*9),name='facts.txt',mime='text/plain')
    assert store.list(context())==[] and not list(store.directory.glob('*.blob'))


def test_empty_generated_text_is_a_valid_immutable_artifact(tmp_path):
    from agentguard.agent.artifacts import ArtifactStore
    store=ArtifactStore(tmp_path/'state');ctx=context()
    ref=store.ingest(ctx,BytesIO(b''),name='empty.txt',mime='text/plain')
    with store.open_read(ctx,ref.id) as stream:assert stream.read()==b''
    assert ref.size==0
