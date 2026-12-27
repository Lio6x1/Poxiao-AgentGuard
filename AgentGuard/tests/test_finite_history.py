import base64
import hashlib
import pytest
from agentguard.core import history_worker, finite_exec

EMPTY=hashlib.sha256(b'').hexdigest()
C=finite_exec.CopyContract('public.txt','work/report.txt',0,EMPTY)
SRC=dict(target='/lab/public.txt',inode=[7,11],mode=32768)
DST=dict(target='/lab/work/report.txt',inode=[7,12],mode=32768)
OBJECTS={SRC['target']:SRC,DST['target']:DST}

def test_finite_decoder_captures_close_and_metadata_fd_identity():
    cls=getattr(history_worker,'FiniteDecoder',None)
    assert cls is not None, 'finite decoder is not implemented'
    decoder=cls(lambda pid,addr,size: b'\0'*size, lambda pid,fd:SRC,
                lambda path: SRC)
    assert decoder.entry(100,3,[3,0,0,0,0,0])['fd']==SRC
    assert decoder.entry(100,5,[3,100,0,0,0,0])['fd']==SRC

def test_finite_decoder_retains_full_entry_even_when_kernel_short_writes():
    cls=getattr(history_worker,'FiniteDecoder',None)
    assert cls is not None
    decoder=cls(lambda pid,addr,size:b'abc'[:size],lambda pid,fd:DST,lambda path:DST)
    detail=decoder.entry(100,1,[3,100,3,0,0,0])
    detail=decoder.exit(100,1,[3,100,3,0,0,0],1,detail)
    assert detail['entry_body_b64']=='YWJj'
    assert detail['body_b64']=='YQ=='

def test_finite_decoder_does_not_resolve_anonymous_mmap_fd_and_decodes_int_dirfd():
    cls=history_worker.FiniteDecoder
    def no_fd(*a): raise AssertionError('anonymous mmap has no descriptor')
    decoder=cls(lambda pid,addr,size:b'/usr/lib\0'.ljust(size,b'\0'),no_fd,lambda path:None)
    assert 'fd' not in decoder.entry(100,9,[0,8192,3,0x22,2**32-1,0])
    assert decoder.entry(100,257,[2**32-100,100,0x80000,0,0,0])['dirfd']==-100

def records():
    rows=[dict(type='start',version=2,nonce='a'*32,observer_pid=90,abi='linux-x86_64',finite_sha256='b'*64),
          dict(type='process',pid=100,parent=90,kind='root')]
    def s(number,args,result,detail):
        i=len(rows)
        rows.append(dict(type='syscall',pid=100,number=number,args=args+[0]*(6-len(args)),
            result=result,detail=detail,started_ns=i*2,ended_ns=i*2+1))
    s(59,[1,2,3],0,dict(path=C.argv[0],argv=list(C.argv),
        executed_exe=dict(target='/usr/bin/python3.12',inode=[4,5],mode=32768)))
    for path,identity,flags in [(SRC['target'],SRC,0xA0000),(DST['target'],DST,0xA0001)]:
        s(257,[2**64-100,1,flags],3,dict(path=path,dirfd=-100,opened_fd=identity))
        if flags==0xA0000:
            s(0,[3,100,4097],0,dict(fd=identity,body_b64=''))
        else:
            s(5,[3,100],0,dict(fd=identity))
        s(3,[3],0,dict(fd=identity))
    s(231,[0],0,dict(result_kind='process_terminated_without_syscall_exit'))
    rows.extend([dict(type='exit',pid=100,returncode=0),
        dict(type='end',nonce='a'*32,status='completed',payload_started=True,returncode=0,
            history_complete=False,stdout_b64='',stderr_b64='',gaps=[])])
    return rows

def verify(rows):
    f=getattr(finite_exec,'verify_finite_records',None)
    assert callable(f), 'host finite replay is not implemented'
    return f(rows,C,OBJECTS,nonce='a'*32,binding_sha256='b'*64)

def test_host_replays_all_calls_and_actual_initial_exec_and_exit():
    result=verify(records())
    assert result['history_complete'] is True
    assert result['source_bytes']==result['target_bytes']==0

@pytest.mark.parametrize('change',['missing_exec','missing_exit','child','signal','gap','binding','unsupported','exe','wrong_exit'])
def test_file_result_or_terminal_bool_never_closes_missing_or_foreign_history(change):
    rows=records()
    if change=='missing_exec': rows.pop(2)
    if change=='missing_exit': rows.pop(-2)
    if change=='child': rows.insert(3,dict(type='process',pid=101,parent=100,kind='fork'))
    if change=='signal': rows.insert(3,dict(type='signal',pid=100))
    if change=='gap': rows[-1]['gaps']=['budget']
    if change=='binding': rows[0]['finite_sha256']='c'*64
    if change=='unsupported': rows[3]['number']=41
    if change=='exe': rows[2]['detail']['executed_exe']['target']='/tmp/python'
    if change=='wrong_exit': rows[-2]['returncode']=1
    with pytest.raises(ValueError): verify(rows)
