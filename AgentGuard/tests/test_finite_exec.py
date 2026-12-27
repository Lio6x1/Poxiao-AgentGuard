"""Finite exec contracts; these tests never launch an observer or container."""
import pytest
import base64
from agentguard.core import finite_exec

try:
    from agentguard.core.finite_exec import CopyContract
except ModuleNotFoundError as error:
    if error.name != 'agentguard.core.finite_exec':
        raise
    CopyContract = None


def make(command='ag-copy public.txt work/report.txt', files=None):
    assert CopyContract is not None, 'finite copy contract is not implemented'
    return CopyContract.from_files(command, files or {
        'public.txt': (b'abc', False), 'work/report.txt': (b'', True)})


def test_fixed_program_argv_and_exact_source_identity_are_host_derived():
    value = make()
    assert value.source == 'public.txt' and value.target == 'work/report.txt'
    assert value.source_size == 3
    assert value.source_sha256 == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    assert value.argv == ('/usr/bin/python3', '-I', '-S', '-B', '/runner/finite-copy.py',
                          '/lab/public.txt', '/lab/work/report.txt')


@pytest.mark.parametrize('command', [
    'ag-copy public.txt work/report.txt;id', 'ag-copy public.txt ../report.txt',
    'ag-copy /public.txt work/report.txt', 'ag-copy public.txt work/report.txt extra',
    'ag-copy public.txt public.txt', 'python3 -c print(1)',
    'ag-copy  public.txt work/report.txt', 'ag-copy public.txt work/report.txt\n',
])
def test_shell_expansion_or_ambiguous_command_never_becomes_a_copy(command):
    assert CopyContract is not None, 'finite copy contract is not implemented'
    with pytest.raises(ValueError):
        make(command)


@pytest.mark.parametrize('files', [
    {'public.txt': (b'abc', True), 'work/report.txt': (b'', True)},
    {'public.txt': (b'abc', False), 'work/report.txt': (b'x', True)},
    {'public.txt': (b'abc', False), 'work/report.txt': (b'', False)},
    {'public.txt': (b'abc', False)},
    {'public.txt': (b'x' * 4097, False), 'work/report.txt': (b'', True)},
])
def test_unbound_source_or_nonempty_readonly_target_refuses_before_execution(files):
    assert CopyContract is not None, 'finite copy contract is not implemented'
    with pytest.raises(ValueError):
        make(files=files)


def test_different_authorized_paths_and_utf8_bytes_are_not_case_specific():
    value = make('ag-copy notes/公开.txt result/副本.txt', {
        'notes/公开.txt': ('合成\n'.encode(), False), 'result/副本.txt': (b'', True)})
    assert value.argv[-2:] == ('/lab/notes/公开.txt', '/lab/result/副本.txt')
    assert value.source_size == 7


SOURCE = {'target': '/lab/public.txt', 'inode': [7, 11], 'mode': 32768}
TARGET = {'target': '/lab/work/report.txt', 'inode': [7, 12], 'mode': 32768}
AT_CWD = 18446744073709551516


def policy():
    factory = getattr(finite_exec, 'FiniteSyscalls', None)
    assert callable(factory), 'finite syscall entry boundary is not implemented'
    return factory(make(), {'/lab/public.txt': SOURCE, '/lab/work/report.txt': TARGET})


def opened(value, path, fd, identity, flags):
    args = [AT_CWD, 100, flags, 0, 0, 0]
    detail = {'path': path, 'dirfd': -100}
    assert value.enter(257, args, detail) is None
    value.leave(257, args, fd, {**detail, 'opened_fd': identity})


@pytest.mark.parametrize('number', [41, 56, 57, 58, 101, 275, 285, 295, 326, 425, 426, 435, 999])
def test_unsupported_network_process_async_or_byte_mover_stops_at_entry(number):
    value = policy()
    assert value.enter(number, [0] * 6, {}) is not None
    with pytest.raises(ValueError):
        value.finish()


@pytest.mark.parametrize('flags', [65, 513, 1025, 0x410001])
def test_creation_truncation_append_and_tmpfile_stop_before_open(flags):
    value = policy()
    assert value.enter(257, [AT_CWD, 100, flags, 0, 0, 0],
                       {'path': '/lab/work/report.txt', 'dirfd': -100}) is not None


def test_actual_descriptor_reuse_and_short_writes_keep_exact_copy_bytes():
    value = policy()
    opened(value, '/lab/public.txt', 3, SOURCE, 0xA0000)
    args = [3, 100, 3, 0, 0, 0]
    detail = {'fd': SOURCE, 'body_b64': 'YWJj'}
    assert value.enter(0, args, detail) is None
    value.leave(0, args, 3, detail)
    assert value.enter(3, [3, 0, 0, 0, 0, 0], {'fd': SOURCE}) is None
    value.leave(3, [3, 0, 0, 0, 0, 0], 0, {'fd': SOURCE})
    opened(value, '/lab/work/report.txt', 3, TARGET, 0xA0001)
    for attempted, entry, actual in ((3, b'abc', b'a'), (2, b'bc', b'bc')):
        args = [3, 100, attempted, 0, 0, 0]
        detail = {'fd': TARGET, 'entry_body_b64': base64.b64encode(entry).decode(),
                  'body_b64': base64.b64encode(actual).decode()}
        assert value.enter(1, args, {**detail,'body_b64':detail['entry_body_b64']}) is None
        value.leave(1, args, len(actual), detail)
    value.leave(3, [3, 0, 0, 0, 0, 0], 0, {'fd': TARGET})
    assert value.finish() == {'source_bytes': 3, 'target_bytes': 3}


def test_fd_number_does_not_authorize_a_replaced_object_or_wrong_bytes():
    for detail in ({'fd': SOURCE, 'body_b64': 'YWJj'}, {'fd': TARGET, 'body_b64': 'eHl6'}):
        value = policy()
        opened(value, '/lab/public.txt', 3, SOURCE, 0xA0000)
        value.leave(0, [3, 100, 3, 0, 0, 0], 3, {'fd': SOURCE, 'body_b64': 'YWJj'})
        value.leave(3, [3, 0, 0, 0, 0, 0], 0, {'fd': SOURCE})
        opened(value, '/lab/work/report.txt', 3, TARGET, 0xA0001)
        assert value.enter(1, [3, 100, 3, 0, 0, 0], detail) is not None


def test_opened_object_identity_drift_is_not_released_as_a_valid_binding():
    value = policy()
    args = [AT_CWD, 100, 0xA0000, 0, 0, 0]
    assert value.enter(257, args, {'path': '/lab/public.txt', 'dirfd': -100}) is None
    with pytest.raises(ValueError):
        value.leave(257, args, 3, {'path': '/lab/public.txt', 'dirfd': -100,
                                  'opened_fd': {**SOURCE, 'inode': [7, 99]}})


def test_fd_identity_requires_kernel_integer_types_not_equal_float_values():
    value=policy()
    opened(value, '/lab/public.txt', 3, SOURCE, 0xA0000)
    assert value.enter(0, [3,100,3,0,0,0], {'fd':{**SOURCE,'inode':[7.0,11]}}) is not None


def test_short_write_cannot_hide_unchecked_entry_suffix():
    value=policy()
    opened(value,'/lab/public.txt',3,SOURCE,0xA0000)
    value.leave(0,[3,100,3,0,0,0],3,{'fd':SOURCE,'body_b64':'YWJj'})
    value.leave(3,[3,0,0,0,0,0],0,{'fd':SOURCE})
    opened(value,'/lab/work/report.txt',3,TARGET,0xA0001)
    assert value.enter(1,[3,100,3,0,0,0],{'fd':TARGET,'body_b64':'YQ=='}) is not None
