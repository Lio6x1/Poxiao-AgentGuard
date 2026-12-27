"""Office originals and package limits; generated public fixtures only."""
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
import hashlib
import stat
import threading
import zipfile

import pytest

from agentguard.agent.artifacts import ArtifactStore
from tests.test_artifact_store import context


MIB=1024*1024


class BoundedStream(BytesIO):
    def __init__(self,raw):super().__init__(raw);self.reads=[]
    def read(self,size=-1):
        assert 0<size<=65536,'An upload must never read an unbounded body.'
        self.reads.append(size);return super().read(size)


def test_office_ten_mib_original_is_streamed_and_matches_accepted_bytes(tmp_path):
    store=ArtifactStore(tmp_path/'artifacts',profile='office-v1');raw=b'x'*(10*MIB)
    stream=BoundedStream(raw)
    ref=store.ingest(context(),stream,name='source.pdf',mime='application/pdf',expected_size=len(raw),intake=True)
    assert ref.size==10*MIB and ref.sha256==hashlib.sha256(raw).hexdigest() and stream.reads
    with store.open_read(context(),ref.id) as saved:assert saved.read()==raw


def test_legacy_input_bound_is_not_increased_by_office_support(tmp_path):
    store=ArtifactStore(tmp_path/'legacy');stream=BoundedStream(b'x')
    with pytest.raises(ValueError):store.ingest(context(),stream,name='x.pdf',mime='application/pdf',expected_size=5*MIB+1)
    assert stream.reads==[] and not store.list(context())


@pytest.mark.parametrize('actual,announced',[(b'abc',4),(b'abcd',3)])
def test_partial_or_extra_body_never_commits_original(tmp_path,actual,announced):
    store=ArtifactStore(tmp_path/'artifacts',profile='office-v1')
    with pytest.raises(ValueError):
        store.ingest(context(),BoundedStream(actual),name='broken.pdf',mime='application/pdf',expected_size=announced)
    assert store.list(context())==[] and not list(store.directory.glob('*.blob'))
    assert not list(store.directory.glob('.artifact-*.tmp'))


def test_forty_office_originals_are_atomic_across_simultaneous_intakes(tmp_path):
    folder=tmp_path/'artifacts';one=ArtifactStore(folder,profile='office-v1');ctx=context()
    for index in range(39):one.ingest(ctx,BytesIO(b'x'),name=f'part-{index}.txt',mime='text/plain')
    barrier=threading.Barrier(2)
    def intake(index):
        store=ArtifactStore(folder,profile='office-v1');barrier.wait()
        try:return store.ingest(ctx,BytesIO(b'x'),name=f'last-{index}.txt',mime='text/plain',expected_size=1).id
        except ValueError:return None
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(intake,(0,1)))
    assert len([value for value in results if value])==1 and len(one.list(ctx))==40
    blocked=BoundedStream(b'x')
    with pytest.raises(ValueError):one.ingest(ctx,blocked,name='extra.txt',mime='text/plain',expected_size=1)
    assert blocked.reads==[]


def test_office_total_quota_counts_immutable_legacy_originals_before_reading_upload(tmp_path):
    raw=b'a'*(10*MIB);sha=hashlib.sha256(raw).hexdigest()
    store=ArtifactStore(tmp_path/'artifacts',profile='office-v1',readers={'fixed':lambda ctx,key:raw});ctx=context()
    for index in range(10):
        store.register_legacy(ctx,'fixed',str(index),name=f'part-{index}.pdf',mime='application/pdf',size=len(raw),sha256=sha)
    blocked=BoundedStream(b'x')
    with pytest.raises(ValueError):store.ingest(ctx,blocked,name='extra.txt',mime='text/plain',expected_size=1)
    assert blocked.reads==[] and len(store.list(ctx))==10


def package(extra=(),*,format='docx',compression=zipfile.ZIP_STORED):
    buffer=BytesIO()
    main='word/document.xml' if format=='docx' else 'xl/workbook.xml'
    with zipfile.ZipFile(buffer,'w',compression=compression) as archive:
        archive.writestr('[Content_Types].xml',b'<Types/>')
        archive.writestr(main,b'<root><p>Actual public text.</p></root>')
        for name,raw in extra:archive.writestr(name,raw)
    return buffer.getvalue()


def test_ooxml_inspection_checks_real_members_and_keeps_external_relationships_inert():
    from agentguard.agent.document_limits import inspect_package
    relationship=b'<Relationships><Relationship TargetMode="External" Target="https://example.com/not-fetched"/></Relationships>'
    result=inspect_package(package([('word/_rels/document.xml.rels',relationship)]),'docx')
    assert result['format']=='docx' and result['entries']==3 and result['external_references'] is True


@pytest.mark.parametrize('name',['../escape.xml','/absolute.xml','word/../../escape.xml','word\\escape.xml','C:/escape.xml','word/vbaProject.bin'])
def test_ooxml_rejects_unsafe_member_names_and_macros(name):
    from agentguard.agent.document_limits import inspect_package
    with pytest.raises(ValueError):inspect_package(package([(name,b'x')]),'docx')


def test_ooxml_rejects_actual_inflate_ratio_and_excess_member_count():
    from agentguard.agent.document_limits import inspect_package
    with pytest.raises(ValueError):inspect_package(package([('word/huge.txt',b'x'*100000)],compression=zipfile.ZIP_DEFLATED),'docx')
    with pytest.raises(ValueError):inspect_package(package([(f'media/{i}.txt',b'x') for i in range(1999)]),'docx')


def test_ooxml_duplicate_and_symlink_entries_are_not_accepted():
    from agentguard.agent.document_limits import inspect_package
    with pytest.warns(UserWarning):raw=package([('word/document.xml',b'<different/>')])
    with pytest.raises(ValueError):inspect_package(raw,'docx')
    link=zipfile.ZipInfo('word/link');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
    with pytest.raises(ValueError):inspect_package(package([(link,b'/etc/passwd')]),'docx')


@pytest.mark.parametrize('encoding',['utf-8','utf-16'])
def test_xml_entities_are_refused_after_decoding_not_by_byte_substring(encoding):
    from agentguard.agent.document_limits import safe_xml
    raw=('<?xml version="1.0" encoding="'+encoding+'"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///never-read">]><a>&x;</a>').encode(encoding)
    with pytest.raises(ValueError):safe_xml(raw)


def test_corrupt_package_is_not_a_successful_empty_document():
    from agentguard.agent.document_limits import inspect_package
    for raw in (b'not a package',package()[:-12]):
        with pytest.raises(ValueError):inspect_package(raw,'docx')
