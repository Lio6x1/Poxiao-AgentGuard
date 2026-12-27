"""Owned threads, shared-root cancellation and durable file coordination fences."""
from concurrent.futures import CancelledError
from dataclasses import replace
import threading
import time
import pytest

from agentguard.agent.contracts import TaskContext


def context(root='a',task=None,scope='d',owner='owner',sid='chat-test'):
    return TaskContext(owner,sid,'task-'+(task or root)*24,'task-'+root*24,scope*64)


def scheduler(tmp_path,**kwargs):
    from agentguard.agent.scheduler import Scheduler
    return Scheduler(tmp_path,context(),deadline=time.time()+10,**kwargs)


def test_two_owned_child_callbacks_actually_overlap_and_dedup_never_starts_another(tmp_path):
    pool=scheduler(tmp_path);barrier=threading.Barrier(3);release=threading.Event();calls=[]
    def run(stop):calls.append(threading.get_ident());barrier.wait(2);release.wait(2);return {'state':'completed'}
    try:
        first=pool.submit('first',context(task='b'),run);second=pool.submit('second',context(task='c',scope='e'),run)
        assert pool.submit('first',context(task='b'),lambda stop:pytest.fail('Duplicate callback')) is first
        barrier.wait(2);assert len(calls)==2 and len(set(calls))==2
        with pytest.raises(PermissionError):pool.submit('third',context(task='f'),run)
        with pytest.raises(PermissionError):pool.submit('first',context(task='e'),run)
        release.set();assert first.result(2)['state']==second.result(2)['state']=='completed'
        assert {r['state'] for r in pool.status()['children']}=={'complete'}
    finally:release.set();assert pool.close(timeout=2)['cleanup_confirmed']


def test_same_child_cannot_start_again_under_another_key(tmp_path):
    pool=scheduler(tmp_path)
    try:
        future=pool.submit('first',context(task='b'),lambda stop:42);assert future.result(2)==42
        with pytest.raises(PermissionError):pool.submit('different-key',context(task='b'),lambda stop:43)
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


def test_cross_owner_session_root_and_parent_context_are_not_child_launches(tmp_path):
    pool=scheduler(tmp_path)
    try:
        for child in (context(),context(task='b',owner='other'),context(task='b',sid='chat-other'),context(root='c',task='b')):
            with pytest.raises(PermissionError):pool.submit('first',child,lambda stop:pytest.fail('No callback'))
        assert pool.status()['children']==[]
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


def test_parent_stop_reaches_both_children_and_late_results_cannot_be_success(tmp_path):
    stop=threading.Event();pool=scheduler(tmp_path,stop=stop);barrier=threading.Barrier(3)
    def run(child_stop):barrier.wait(2);assert child_stop.wait(2);return {'state':'completed','late':True}
    try:
        futures=[pool.submit('first',context(task='b'),run),pool.submit('second',context(task='c'),run)]
        barrier.wait(2);stop.set()
        for future in futures:
            with pytest.raises(CancelledError):future.result(2)
        assert pool.status()['state']=='cancelled' and {r['state'] for r in pool.status()['children']}=={'cancelled'}
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


def test_original_deadline_stops_the_callback_without_extending_a_child_window(tmp_path):
    from agentguard.agent.scheduler import Scheduler
    pool=Scheduler(tmp_path,context(),deadline=time.time()+.4);entered=threading.Event()
    def run(stop):entered.set();assert stop.wait(2);return 'late'
    try:
        future=pool.submit('first',context(task='b'),run);assert entered.wait(1)
        with pytest.raises(CancelledError):future.result(2)
        with pytest.raises(PermissionError):pool.submit('second',context(task='c'),run)
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


def test_unknown_child_stops_siblings_and_retains_unknown_root_state(tmp_path):
    from agentguard.agent.scheduler import SchedulerUnknown
    pool=scheduler(tmp_path);barrier=threading.Barrier(3)
    def unknown(stop):barrier.wait(2);return {'state':'UNKNOWN','ok':False}
    def sibling(stop):barrier.wait(2);assert stop.wait(2);return {'state':'completed'}
    try:
        first=pool.submit('first',context(task='b'),unknown);second=pool.submit('second',context(task='c'),sibling);barrier.wait(2)
        with pytest.raises(SchedulerUnknown):first.result(2)
        with pytest.raises(CancelledError):second.result(2)
        assert pool.status()['state']=='unknown'
        with pytest.raises(PermissionError):pool.submit('third',context(task='f'),unknown)
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


@pytest.mark.parametrize('failure',['unknown','exception'])
def test_stop_does_not_hide_a_late_unconfirmed_child_effect(tmp_path,failure):
    from agentguard.agent.scheduler import SchedulerUnknown
    pool=scheduler(tmp_path);entered=threading.Event()
    def run(stop):
        entered.set();assert stop.wait(2)
        if failure=='exception':raise RuntimeError('Effect acknowledgement was lost during stop')
        return {'state':'unknown','requires_reconciliation':True}
    try:
        future=pool.submit('first',context(task='b'),run);assert entered.wait(1);pool.cancel()
        with pytest.raises(SchedulerUnknown):future.result(2)
        assert pool.status()['state']=='unknown' and pool.status()['children'][0]['state']=='unknown'
    finally:assert pool.close(timeout=2)['cleanup_confirmed']


def test_close_never_claims_it_killed_an_uncooperative_owned_thread(tmp_path):
    pool=scheduler(tmp_path);entered=threading.Event();release=threading.Event()
    def blocked(stop):entered.set();release.wait(3);return 42
    future=pool.submit('first',context(task='b'),blocked)
    try:
        assert entered.wait(1);receipt=pool.close(timeout=0)
        assert receipt['cleanup_confirmed'] is False and receipt['active_workers']==1
        release.set()
        with pytest.raises(CancelledError):future.result(2)
    finally:release.set();assert pool.close(timeout=2)['cleanup_confirmed']


def test_recorded_scheduler_is_not_reconstructed_or_replayed_on_restart(tmp_path):
    from agentguard.agent.scheduler import Scheduler
    pool=scheduler(tmp_path);pool.submit('first',context(task='b'),lambda stop:42).result(2);assert pool.close(timeout=2)['cleanup_confirmed']
    before=pool.storage.read('scheduler.json')
    with pytest.raises(PermissionError):Scheduler(tmp_path,context(),deadline=pool.deadline)
    assert pool.storage.read('scheduler.json')==before


def test_recording_failure_still_stops_and_joins_all_owned_threads(tmp_path,monkeypatch):
    pool=scheduler(tmp_path);entered=threading.Event()
    def blocked(stop):entered.set();assert stop.wait(2);return 42
    future=pool.submit('first',context(task='b'),blocked);assert entered.wait(1)
    original=pool.storage.write
    def fail(*args):raise OSError('Synthetic record failure')
    monkeypatch.setattr(pool.storage,'write',fail)
    try:
        receipt=pool.close(timeout=2)
        assert receipt['cleanup_confirmed'] is False and receipt['active_workers']==0 and receipt['monitor_stopped']
        assert receipt['state_recorded'] is False and receipt['error_type']=='OSError'
        with pytest.raises((CancelledError,RuntimeError)):future.result(1)
    finally:monkeypatch.setattr(pool.storage,'write',original);assert pool.close(timeout=2)['cleanup_confirmed']


FAMILY='a'*64;OBJECT='b'*64;OTHER_OBJECT='c'*64;BEFORE='d'*64;AFTER='e'*64;MANUAL='f'*64


def coordinator(tmp_path):
    from agentguard.agent.scheduler import FileCoordinator
    return FileCoordinator(tmp_path)


def test_read_operations_really_overlap_and_block_writes_until_all_readers_leave(tmp_path):
    coord=coordinator(tmp_path);barrier=threading.Barrier(3);release=threading.Event();writer_entered=threading.Event();errors=[]
    def read(child):
        try:
            with coord.operation(child,FAMILY,OBJECT,BEFORE):barrier.wait(2);release.wait(2)
        except BaseException as error:errors.append(error)
    def write():
        try:
            with coord.operation(context(),FAMILY,OTHER_OBJECT,None,write=True) as lease:
                writer_entered.set();lease.observe('tool-event:known',AFTER)
        except BaseException as error:errors.append(error)
    readers=[threading.Thread(target=read,args=(context(task=name),)) for name in ('b','c')]
    for thread in readers:thread.start()
    try:
        barrier.wait(2);writer=threading.Thread(target=write);writer.start();assert not writer_entered.wait(.1)
        release.set()
        for thread in readers:thread.join(2)
        writer.join(2);assert writer_entered.is_set() and not writer.is_alive() and errors==[]
    finally:release.set()


def test_a_write_serializes_all_other_reads_and_writes_in_the_same_private_family(tmp_path):
    coord=coordinator(tmp_path);first_entered=threading.Event();release=threading.Event();next_entered=threading.Event();errors=[]
    def first():
        try:
            with coord.operation(context(task='b'),FAMILY,OBJECT,BEFORE,write=True) as lease:
                first_entered.set();release.wait(2);lease.observe('write:first',AFTER)
        except BaseException as error:errors.append(error)
    def second():
        try:
            with coord.operation(context(task='c'),FAMILY,OTHER_OBJECT,None):next_entered.set()
        except BaseException as error:errors.append(error)
    a=threading.Thread(target=first);b=threading.Thread(target=second);a.start()
    try:
        assert first_entered.wait(1);b.start();assert not next_entered.wait(.1);release.set();a.join(2);b.join(2)
        assert next_entered.is_set() and errors==[]
    finally:release.set();a.join(2);b.join(2)


def test_same_root_stale_before_is_refused_without_overwriting_the_known_receipt(tmp_path):
    coord=coordinator(tmp_path)
    with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:lease.observe('write:one',AFTER)
    names=coord.storage.names();before={name:coord.storage.read(name) for name in names}
    with pytest.raises(PermissionError):
        with coord.operation(context(task='b'),FAMILY,OBJECT,MANUAL,write=True):pytest.fail('No stale callback')
    assert {name:coord.storage.read(name) for name in names}==before


def test_new_root_may_accept_independently_observed_manual_changes_after_a_known_write(tmp_path):
    coord=coordinator(tmp_path)
    with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:lease.observe('write:one',AFTER)
    newer=context(root='c',scope='e',sid='chat-new')
    with coord.operation(newer,FAMILY,OBJECT,MANUAL,write=True) as lease:lease.observe('write:new-root',BEFORE)
    value=coord.storage.read(coord._object_name(FAMILY,OBJECT))
    assert value['context']['root_task_id']==newer.task_id and value['before_sha256']==MANUAL and value['after_sha256']==BEFORE


@pytest.mark.parametrize('failure',['missing-observation','explicit-unknown','exception','exception-after-observation'])
def test_unknown_file_effect_blocks_the_entire_family_across_new_roots_without_expiry(tmp_path,failure):
    from agentguard.agent.scheduler import SchedulerUnknown
    coord=coordinator(tmp_path)
    with pytest.raises(RuntimeError):
        with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:
            if failure=='explicit-unknown':lease.observe('unknown',AFTER,confirmed=False)
            if failure=='exception-after-observation':lease.observe('known-before-later-failure',AFTER)
            if failure.startswith('exception'):raise RuntimeError('Synthetic dispatch lost ACK')
    before={name:coord.storage.read(name) for name in coord.storage.names()}
    restored=coordinator(tmp_path)
    for child in (context(task='b'),context(root='c',sid='chat-new')):
        for write in (False,True):
            with pytest.raises(PermissionError):
                with restored.operation(child,FAMILY,OTHER_OBJECT,MANUAL,write=write):pytest.fail('No unknown replay')
    assert {name:coord.storage.read(name) for name in coord.storage.names()}==before


def test_read_exception_does_not_create_a_business_effect_fence(tmp_path):
    coord=coordinator(tmp_path)
    with pytest.raises(RuntimeError):
        with coord.operation(context(),FAMILY,OBJECT,BEFORE):raise RuntimeError('Read cancelled')
    with coord.operation(context(task='b'),FAMILY,OBJECT,BEFORE):pass
    assert not coord.storage.names('object-')


def test_known_no_dispatch_preserves_before_and_is_not_an_unknown_replay(tmp_path):
    coord=coordinator(tmp_path)
    with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:lease.observe('guard:block',BEFORE,no_dispatch=True)
    with coord.operation(context(task='b'),FAMILY,OBJECT,BEFORE,write=True) as lease:lease.observe('write:confirmed',AFTER)
    value=coord.storage.read(coord._object_name(FAMILY,OBJECT));assert value['state']=='observed'


def test_false_no_dispatch_or_old_lease_cannot_record_a_new_effect(tmp_path):
    coord=coordinator(tmp_path)
    with pytest.raises(PermissionError):
        with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:lease.observe('false-block',AFTER,no_dispatch=True)
    with pytest.raises(PermissionError):lease.observe('old-handle',BEFORE)


def test_cross_owner_or_same_root_other_session_cannot_join_the_family(tmp_path):
    coord=coordinator(tmp_path)
    with coord.operation(context(),FAMILY,OBJECT,BEFORE):pass
    for other in (context(owner='other'),context(sid='chat-other')):
        with pytest.raises(PermissionError):
            with coord.operation(other,FAMILY,OBJECT,BEFORE):pytest.fail('No cross-identity operation')


def test_cancelled_lock_wait_never_enters_or_changes_a_pending_write(tmp_path):
    coord=coordinator(tmp_path);entered=threading.Event();release=threading.Event();stop=threading.Event();errors=[]
    def first():
        with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:
            entered.set();release.wait(2);lease.observe('write:first',AFTER)
    def waiting():
        try:
            with coord.operation(context(task='b'),FAMILY,OTHER_OBJECT,None,write=True,stop=stop):pytest.fail('Cancelled lease never entered')
        except BaseException as error:errors.append(error)
    a=threading.Thread(target=first);b=threading.Thread(target=waiting);a.start()
    try:
        assert entered.wait(1);b.start();stop.set();b.join(2);assert len(errors)==1 and isinstance(errors[0],CancelledError)
        release.set();a.join(2);assert not coord.storage.path(coord._object_name(FAMILY,OTHER_OBJECT)).exists()
    finally:release.set();a.join(2);b.join(2)


def test_observation_cannot_be_replayed_or_transferred_to_another_thread(tmp_path):
    coord=coordinator(tmp_path);errors=[]
    with coord.operation(context(),FAMILY,OBJECT,BEFORE,write=True) as lease:
        def foreign():
            try:lease.observe('foreign-thread',AFTER)
            except BaseException as error:errors.append(error)
        thread=threading.Thread(target=foreign);thread.start();thread.join(1)
        assert len(errors)==1 and isinstance(errors[0],PermissionError)
        lease.observe('owned-observation',AFTER)
        with pytest.raises(PermissionError):lease.observe('replayed-observation',AFTER)
    with pytest.raises(PermissionError):lease.unknown()
