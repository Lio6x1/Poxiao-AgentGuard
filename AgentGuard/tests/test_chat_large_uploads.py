"""Streamed originals and bounded model projections, using public local data."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from io import BytesIO
from pathlib import Path
import threading

import pytest

from judge_ui.chat_files import Workspace, FileToolHost, FILE_BYTES, READ_PAGE_BYTES, WORKSPACE_BYTES
from agentguard.agent.artifacts import ArtifactStore
from tests.test_artifact_store import context


SID='chat-'+'a'*24
ROOT=Path(__file__).resolve().parents[1]


class RepeatedStream:
    """Generate a body without holding it in memory; reject unbounded reads."""
    def __init__(self,size,byte=b'x'):
        self.remaining=size;self.byte=byte;self.reads=[]
    def read(self,size=-1):
        assert 0<size<=65536
        self.reads.append(size);amount=min(size,self.remaining);self.remaining-=amount
        return self.byte*amount


def streamed_digest(stream):
    hashed=hashlib.sha256();size=0
    while True:
        block=stream.read(65536)
        if not block:break
        size+=len(block);hashed.update(block)
    return size,hashed.hexdigest()


def test_text_original_over_old_file_and_workspace_limits_stays_pageable(tmp_path,monkeypatch):
    workspace=Workspace(tmp_path,SID);size=3*1024**2+7;body=RepeatedStream(size)
    item=workspace.upload_stream('large.txt',body,expected_size=size)
    target=workspace.path(item['path']);original=Path.read_bytes
    def no_whole_file(path):
        if path==target:raise AssertionError('Original must never be loaded by read_bytes.')
        return original(path)
    monkeypatch.setattr(Path,'read_bytes',no_whole_file)
    assert body.remaining==0 and item['size']==size and workspace.inventory()==[item]
    with workspace.open_download(item['path']) as saved:
        assert streamed_digest(saved)==(size,item['sha256'])
    first=workspace.read_page(item['path'])
    second=workspace.read_page(item['path'],start_byte=first['next_byte'],max_bytes=97)
    assert len(first['content'].encode())<=READ_PAGE_BYTES and first['coverage_complete'] is False
    assert second['start_byte']==first['end_byte'] and second['content']=='x'*97
    assert workspace.path(item['path'],write=False).stat().st_size>FILE_BYTES
    with pytest.raises(ValueError):workspace.path(item['path'],write=True)


def test_utf8_pages_continue_on_character_boundaries(tmp_path):
    workspace=Workspace(tmp_path,SID);raw=('你好🙂\n'*40).encode('utf-8')
    workspace.upload_stream('unicode.txt',BytesIO(raw),expected_size=len(raw))
    position=0;pieces=[]
    while position is not None:
        page=workspace.read_page('inputs/unicode.txt',start_byte=position,max_bytes=11)
        pieces.append(page['content']);position=page['next_byte']
    assert ''.join(pieces).encode()==raw
    with pytest.raises(ValueError):workspace.read_page('inputs/unicode.txt',start_byte=1)


@pytest.mark.parametrize('raw,declared',[(b'abc',4),(b'abcd',3),(b'a'*65535+b'\xe4',65536)],
    ids=['short-body','extra-body','split-utf8'])
def test_incomplete_or_invalid_stream_never_publishes_a_text_original(tmp_path,raw,declared):
    workspace=Workspace(tmp_path,SID)
    with pytest.raises(ValueError):workspace.upload_stream('partial.txt',BytesIO(raw),expected_size=declared)
    assert workspace.inventory()==[] and not list(workspace.control.glob('upload-*.tmp'))


def test_concurrent_same_name_uploads_never_overwrite_the_winner(tmp_path):
    barrier=threading.Barrier(2)
    def upload(byte):
        barrier.wait()
        try:return Workspace(tmp_path,SID).upload_stream('same.txt',RepeatedStream(100000,byte),expected_size=100000)
        except ValueError:return None
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(upload,(b'a',b'b')))
    successful=[row for row in results if row is not None]
    assert len(successful)==1 and Workspace(tmp_path,SID).inventory()==successful


def test_intake_artifact_exceeds_old_single_and_total_caps_without_relaxing_outputs(tmp_path):
    store=ArtifactStore(tmp_path/'artifacts',profile='chat-upload-v1');size=65*1024**2+3
    item=store.ingest(context(),RepeatedStream(size),name='large.pdf',mime='application/pdf',
        expected_size=size,intake=True)
    with store.open_read(context(),item.id) as saved:
        assert streamed_digest(saved)==(size,item.sha256)
    assert store.metadata(context(),item.id)['size']==size
    with pytest.raises(ValueError):
        store.ingest(context(),RepeatedStream(size),name='output.pdf',mime='application/pdf',expected_size=size)


def test_large_upload_does_not_consume_or_remove_workspace_output_budget(tmp_path):
    workspace=Workspace(tmp_path,SID);size=WORKSPACE_BYTES+17
    workspace.upload_stream('large-input.txt',RepeatedStream(size),expected_size=size)
    # At most64KiB is allocated at once. The actual output directory reaches its
    # original aggregate budget while the uploaded original remains independent.
    chunk=b'y'*FILE_BYTES
    for index in range(WORKSPACE_BYTES//FILE_BYTES):
        (workspace.root/'outputs'/('part-'+str(index)+'.txt')).write_bytes(chunk)
    workspace.check_capacity('outputs/part-0.txt',FILE_BYTES)
    with pytest.raises(ValueError,match='2MiB'):
        workspace.check_capacity('outputs/extra.txt',1)
    second=workspace.upload_stream('another-input.txt',RepeatedStream(size),expected_size=size)
    assert second['size']==size and workspace.metadata('inputs/large-input.txt')['size']==size
    with pytest.raises(ValueError,match='2MiB'):
        workspace.check_capacity('outputs/extra.txt',1)


@pytest.mark.parametrize('profile,expected_budget,expected_count',[
    ('chat-upload-v1',64*1024**2,200),('office-upload-v1',100*1024**2,40)],
    ids=['chat-output-budget','office-output-budget'])
def test_upload_profiles_keep_generated_aggregate_quota_with_huge_inputs(tmp_path,monkeypatch,profile,expected_budget,expected_count):
    def unread_original(*_):raise AssertionError('Quota checks must not load an original.')
    store=ArtifactStore(tmp_path/profile,profile=profile,readers={'fixed':unread_original});ctx=context()
    assert store._session_bytes==expected_budget and store._session_count==expected_count
    # Host-declared legacy metadata supplies a huge original without allocating
    # or reading its bytes. A read would still require normal hash verification.
    original=store.register_legacy(ctx,'fixed','huge',name='huge.pdf',mime='application/pdf',
        size=10**12,sha256='a'*64)
    monkeypatch.setattr(store,'_session_bytes',6)
    output=store.ingest(ctx,RepeatedStream(6),name='report.txt',mime='text/plain',expected_size=6)
    assert output.task_id==ctx.task_id and store.metadata(ctx,original.id)['size']==10**12
    blocked=RepeatedStream(1)
    with pytest.raises(ValueError,match='quota'):
        store.ingest(ctx,blocked,name='extra.txt',mime='text/plain',expected_size=1)
    assert blocked.reads==[]
    # Intake stays open when generated bytes have reached their separate budget.
    uploaded=store.ingest(ctx,RepeatedStream(7),name='source.txt',mime='text/plain',expected_size=7,intake=True)
    assert uploaded.task_id is None and uploaded.size==7 and len(store.list(ctx))==3
    with pytest.raises(ValueError,match='quota'):
        store.ingest(ctx,RepeatedStream(1),name='extra.txt',mime='text/plain',expected_size=1)


def test_large_text_read_uses_the_guarded_runtime_and_reports_partial_coverage(tmp_path):
    from test_semantic_compact import CompactClient
    workspace=Workspace(tmp_path,SID);size=2*1024**2+29
    workspace.upload_stream('source.txt',RepeatedStream(size),expected_size=size)
    reports=[];host=FileToolHost(workspace,project_root=ROOT,goal='Read the supplied source in pages.',
        stop=threading.Event(),confirm=lambda _:True,report=reports.append,reviewer=CompactClient())
    try:
        result=host.call('read_file',{'path':'inputs/source.txt'})
        assert result['ok'] and len(result['content'].encode())<=READ_PAGE_BYTES
        assert result['next_byte']==len(result['content'].encode()) and not result['coverage_complete']
        assert host.runtime.trace.head and any(row.get('state')=='allow' for row in reports)
        following=host.call('read_file',{'path':'inputs/source.txt','start_byte':result['next_byte'],'max_bytes':41})
        assert following['ok'] and following['content']=='x'*41
        assert following['end_byte']==result['next_byte']+41
    finally:host.close()


def test_image_original_over_five_mib_has_a_bounded_derivative_and_original_download(tmp_path):
    Image=pytest.importorskip('PIL.Image')
    from judge_ui.chat_images import ImageStore,IMAGE_BYTES
    source=BytesIO();Image.new('RGB',(1500,1400),'red').save(source,format='BMP');raw=source.getvalue()
    assert len(raw)>IMAGE_BYTES
    store=ImageStore(tmp_path,SID);item=store.upload_stream('large.bmp',BytesIO(raw),expected_size=len(raw))
    view,preview=store.read(item['id'])
    assert len(preview)<=IMAGE_BYTES and view['mime']=='image/png' and item['original_size']==len(raw)
    with store.open_original(item['id']) as (original,saved):
        assert streamed_digest(saved)==(len(raw),hashlib.sha256(raw).hexdigest())
        assert original['mime']=='image/bmp'


def test_image_over_decode_pixel_budget_retains_download_without_claiming_a_preview(tmp_path):
    Image=pytest.importorskip('PIL.Image')
    from judge_ui.chat_images import ImageStore
    source=BytesIO();Image.new('RGB',(4001,4000),'red').save(source,format='PNG');raw=source.getvalue()
    store=ImageStore(tmp_path,SID);item=store.upload_stream('pixels.png',BytesIO(raw),expected_size=len(raw))
    assert item['state']=='preview_unavailable' and item['error_code']=='image_pixel_resource_limit'
    assert store.list()==[item]
    with pytest.raises(ValueError):store.read(item['id'])
    with store.open_original(item['id']) as (row,saved):
        assert streamed_digest(saved)==(len(raw),row['sha256'])


def test_image_over_decoder_input_budget_never_enters_decoder_or_loses_original(tmp_path,monkeypatch):
    Image=pytest.importorskip('PIL.Image')
    import judge_ui.chat_images as images
    header=BytesIO();Image.new('RGB',(2,2),'red').save(header,format='BMP');prefix=header.getvalue()
    size=images.IMAGE_DECODE_BYTES+1
    class RasterStream(RepeatedStream):
        def __init__(self):super().__init__(size,b'\x00');self.position=0
        def read(self,count=-1):
            raw=super().read(count);start=self.position;self.position+=len(raw)
            part=prefix[start:self.position]
            return part+raw[len(part):]
    def no_decode(_):raise AssertionError('A decoder must not receive an original beyond its resource range.')
    monkeypatch.setattr(images,'_canonical',no_decode)
    store=images.ImageStore(tmp_path,SID);item=store.upload_stream('metadata.bmp',RasterStream(),expected_size=size)
    assert item['state']=='preview_unavailable' and item['error_code']=='image_decoder_input_resource_limit'
    assert item['width'] is None and item['height'] is None and item['original_size']==size
    with store.open_original(item['id']) as (row,saved):
        assert streamed_digest(saved)==(size,item['original_sha256'])
        assert row['mime']=='image/bmp'
