"""Finite Python startup must never turn into a permissive syscall fallback."""
import pytest
from agentguard.core import finite_exec

CONTRACT = finite_exec.CopyContract('public.txt','work/report.txt',3,
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
OBJECTS = {p:dict(target=p,inode=[7,n],mode=32768) for p,n in
    [('/lab/public.txt',11),('/lab/work/report.txt',12)]}
IMAGE = dict(target='/usr/lib/x86_64-linux-gnu/libc.so.6',inode=[4,55],mode=32768)

def policy():
    factory=getattr(finite_exec,'FiniteProcessPolicy',None)
    assert callable(factory), 'finite startup boundary is not implemented'
    return factory(CONTRACT,OBJECTS)

def args(*a): return list(a)+[0]*(6-len(a))

def test_initial_exec_is_exact_and_unique():
    value=policy()
    detail=dict(path='/usr/bin/python3',argv=list(CONTRACT.argv))
    assert value.enter(59,args(100,200,300),detail) is None
    value.leave(59,args(100,200,300),0,detail)
    assert value.enter(59,args(100,200,300),detail) is not None

@pytest.mark.parametrize('change',[{'path':'/bin/bash'},{'argv':['/usr/bin/python3','-c','print(1)']}])
def test_exec_cannot_substitute_program_or_arguments(change):
    value=policy()
    assert value.enter(59,args(100,200,300),dict(path='/usr/bin/python3',argv=list(CONTRACT.argv),**{})|change) is not None

def test_readonly_image_descriptor_may_back_only_private_mappings():
    value=policy()
    detail=dict(path=IMAGE['target'],dirfd=-100,path_object=IMAGE)
    a=args(2**64-100,100,0x80000)
    assert value.enter(257,a,detail) is None
    value.leave(257,a,3,detail|{'opened_fd':IMAGE})
    assert value.enter(9,args(0,4096,5,2,3,0),{'fd':IMAGE}) is None
    assert value.enter(9,args(0,4096,3,1,3,0),{'fd':IMAGE}) is not None

@pytest.mark.parametrize('path', ['/proc/1/environ','/proc/self/mem','/sys/x','/tmp/exec.py','/runner/input.json','/lab/other.txt'])
def test_startup_does_not_read_control_plane_or_other_task_objects(path):
    value=policy()
    assert value.enter(257,args(2**64-100,100,0x80000),
        dict(path=path,dirfd=-100,path_object=IMAGE)) is not None

@pytest.mark.parametrize('number', [41,42,56,57,58,85,101,157,275,285,310,311,322,326,425,426,435,437,999])
def test_process_and_external_effect_calls_stop_before_decode(number):
    value=policy()
    assert value.enter(number,args(),{}) is not None

def test_metadata_cannot_write_limits_or_ioctl_arbitrary_device():
    assert policy().enter(302,args(0,3,100,200),{}) is not None
    assert policy().enter(16,args(0,0x5412,100),{}) is not None

def test_file_mapping_cannot_address_unregistered_fd_or_mutable_task_file():
    assert policy().enter(9,args(0,4096,3,2,8,0),{'fd':IMAGE}) is not None
    assert policy().enter(9,args(0,4096,3,0x22,0,0),{}) is not None

def test_finish_requires_initial_exec_and_all_source_bytes_even_if_exit_is_zero():
    value=policy()
    with pytest.raises(ValueError): value.finish()

def test_actual_libc_zero_extended_negative_int_fd_keeps_anonymous_private_mmap():
    assert policy().enter(9,args(0,8192,3,0x22,2**32-1,0),{}) is None

def test_actual_libc_zero_extended_at_fdcwd_keeps_exact_task_open():
    assert policy().enter(257,args(2**32-100,100,0xA0000),
        dict(path='/lab/public.txt',dirfd=-100)) is None

def test_dynamic_loader_can_check_only_immutable_preload_metadata():
    assert policy().enter(21,args(100,4),dict(path='/etc/ld.so.preload',path_object=None)) is None
    assert policy().enter(21,args(100,2),dict(path='/etc/ld.so.preload',path_object=None)) is not None

def test_python_may_query_terminal_attributes_of_registered_readonly_file_only():
    value=policy();a=args(2**64-100,100,0x80000)
    d=dict(path=IMAGE['target'],dirfd=-100,path_object=IMAGE)
    value.leave(257,a,3,d|{'opened_fd':IMAGE})
    assert value.enter(16,args(3,0x5401,100),{'fd':IMAGE}) is None
    assert value.enter(16,args(3,0x5412,100),{'fd':IMAGE}) is not None

def test_readonly_sigaction_query_for_kernel_immutable_signals_is_not_handler_replacement():
    assert policy().enter(13,args(9,0,100,8),{}) is None
    assert policy().enter(13,args(19,0,100,8),{}) is None
    assert policy().enter(13,args(9,200,100,8),{}) is not None
