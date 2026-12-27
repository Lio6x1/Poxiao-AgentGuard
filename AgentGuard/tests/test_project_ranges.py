"""Larger source reads have a distinct bound; old write/read contracts stay put."""
import hashlib
import threading
import pytest
from agentguard.agent.contracts import TaskContext
from agentguard.workspaces.projects import ProjectRegistry


@pytest.fixture
def project(tmp_path):
    root=tmp_path/'project';root.mkdir()
    registry=ProjectRegistry(tmp_path/'state')
    return registry.get(registry.register(str(root),allow_write=True)['id'])


def context(session='chat-test',scope='b'*64):
    return TaskContext('owner',session,'task-'+'a'*24,'task-'+'a'*24,scope)


def test_unicode_crlf_ranges_exact(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    raw='\ufeffαβ\r\n你好\r\nlast\n'.encode('utf-8');(project.root/'source.py').write_bytes(raw)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    result=search.read_range(context(),'source.py',start_line=2,max_lines=1)
    assert result.text=='你好\r\n' and result.total_lines==3
    assert (result.start_line,result.end_line)==(2,2)
    assert result.sha256==hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):search.read_range(context(),'source.py',start_line=1,max_lines=201)


def test_one_mib_read_does_not_raise_legacy_write_bound(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    raw=b'line\n'*(1024*1024//5-2)+b'TARGET\n';path=project.root/'large.py';path.write_bytes(raw)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    result=search.read_range(context(),'large.py',start_line=209710,max_lines=10)
    assert 'TARGET' in result.text and result.sha256==hashlib.sha256(raw).hexdigest()
    assert len(result.text.encode())<=32*1024
    assert project.read_source('large.py')==raw
    with pytest.raises(ValueError):project.download('large.py')
    with pytest.raises(ValueError):project.path('large.py',write=True)


def test_source_read_rejects_tamper_binary_oversize_and_cross_context(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    path=project.root/'source.py';path.write_bytes(b'accepted\n')
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    expected=hashlib.sha256(path.read_bytes()).hexdigest();path.write_bytes(b'changed\n')
    with pytest.raises(ValueError):search.read_range(context(),'source.py',start_line=1,max_lines=1,expected_sha256=expected)
    with pytest.raises(PermissionError):search.read_range(context('another'),'source.py',start_line=1,max_lines=1)
    for raw in (b'\x00binary',b'\xff',b'x'*(1024*1024+1)):
        path.write_bytes(raw)
        with pytest.raises((ValueError,UnicodeError)):search.read_range(context(),'source.py',start_line=1,max_lines=1)


def test_replaced_directory_and_hardlink_denied(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    (project.root/'source.py').write_bytes(b'one\n')
    outside=tmp_path/'outside.py';outside.write_bytes(b'private')
    (project.root/'alias.py').hardlink_to(outside)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    with pytest.raises((ValueError,PermissionError)):search.read_range(context(),'alias.py',start_line=1,max_lines=1)
    old=project.root.with_name('old-project');project.root.rename(old);project.root.mkdir()
    (project.root/'source.py').write_bytes(b'two\n')
    with pytest.raises((ValueError,PermissionError)):search.read_range(context(),'source.py',start_line=1,max_lines=1)


def test_long_unicode_line_has_lossless_byte_continuation(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    raw=('α'*20000+'needle'+'β'*20000+'\r\nnext\n').encode();(project.root/'long.py').write_bytes(raw)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    pieces=[];position=None
    while True:
        part=search.read_range(context(),'long.py',start_line=1,max_lines=200,start_byte=position)
        pieces.append(part.text);position=part.next_byte
        if position is None:break
    assert ''.join(pieces).encode()==raw
    hit=search.search(context(),'needle').hits[0]
    assert hit['start_byte']>32*1024 and 'needle' in hit['text']
    with pytest.raises(ValueError):search.read_range(context(),'long.py',start_line=1,max_lines=1,start_byte=1)


def test_invalid_range_never_reaches_reader(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    calls=[]
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index',reader=lambda *args:calls.append(args))
    with pytest.raises(ValueError):search.read_range(context(),'missing.py',start_line=True,max_lines=1)
    assert not calls


@pytest.mark.parametrize('extra',[{'start_byte':True},{'start_byte':-1},{'max_lines':False},{'expected_sha256':'wrong'}])
def test_all_range_syntax_is_validated_before_reader(project,tmp_path,extra):
    from agentguard.tools.project_search import ProjectSearch
    calls=[];search=ProjectSearch(project,context=context(),state_root=tmp_path/'index',reader=lambda *args:calls.append(args))
    options=dict(start_line=1,max_lines=1);options.update(extra)
    with pytest.raises(ValueError):search.read_range(context(),'source.py',**options)
    assert not calls


def test_business_overlapping_index_refused_without_creating_directory(project):
    from agentguard.tools.project_search import ProjectSearch
    index=project.root/'must-not-create'
    with pytest.raises(PermissionError):ProjectSearch(project,context=context(),state_root=index)
    assert not index.exists()


def test_bom_explicit_zero_preserves_original_byte_continuation(project,tmp_path):
    from agentguard.tools.project_search import ProjectSearch
    raw=('\ufeff'+'α'*20000+'\r\n').encode();(project.root/'bom.py').write_bytes(raw)
    search=ProjectSearch(project,context=context(),state_root=tmp_path/'index')
    parts=[];position=0
    while True:
        part=search.read_range(context(),'bom.py',start_line=1,max_lines=200,start_byte=position)
        parts.append(part.text);position=part.next_byte
        if position is None:break
    assert ''.join(parts).encode()==raw
