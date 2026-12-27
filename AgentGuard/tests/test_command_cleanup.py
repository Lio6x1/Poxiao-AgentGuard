"""Missing daemon evidence retains leases; only owned containers are removed."""
import threading
import pytest
from tests.test_project_ranges import project,context
from tests.test_command_contracts import setup,execute,CommandDocker


def capacity_process(directory,barrier,queue):
    from agentguard.workspaces.execution import ExecutionCapacity
    cap=ExecutionCapacity(directory,available=lambda:5*1024**3)
    barrier.wait(timeout=20)
    try:queue.put(('acquired',cap.acquire(context(),768*1024**2,8).id))
    except (RuntimeError,ValueError,OSError):queue.put(('refused',None))


@pytest.mark.parametrize('error,status',[(TimeoutError('timeout'),'timeout'),(InterruptedError('cancel'),'cancelled')])
def test_timeout_and_cancel_reap_owned_container(project,error,status):
    cli=CommandDocker();cli.wait_error=error;runner,p,_=setup(project,docker=cli)
    receipt=execute(runner,p)
    assert receipt['status']==status and receipt['exit_code'] is None and receipt['cleanup_confirmed']
    assert any(a[1]=='rm' for a in cli.calls) and not cli.exists


def test_foreign_container_not_cleaned_and_capacity_not_released(project):
    cli=CommandDocker();cli.foreign=True;runner,p,_=setup(project,docker=cli)
    with pytest.raises((RuntimeError,PermissionError)):execute(runner,p)
    assert not any(a[1]=='rm' for a in cli.calls)
    assert runner.marker.exists() and runner.capacity_manager.active()


def test_missing_inspection_is_unknown_even_when_ps_could_be_empty(project):
    cli=CommandDocker();cli.inspect_error=True;runner,p,_=setup(project,docker=cli)
    with pytest.raises(RuntimeError):execute(runner,p)
    assert runner.marker.exists() and runner.capacity_manager.active()
    assert not any(a[1]=='rm' for a in cli.calls)


def test_parallel_workers_reserve_capacity_atomically(tmp_path):
    from agentguard.workspaces.execution import ExecutionCapacity
    cap1=ExecutionCapacity(tmp_path/'capacity',available=lambda:5*1024**3)
    cap2=ExecutionCapacity(tmp_path/'capacity',available=lambda:5*1024**3)
    barrier=threading.Barrier(2);leases=[];errors=[]
    def reserve(cap):
        barrier.wait()
        try:leases.append(cap.acquire(context(),768*1024**2,8))
        except (RuntimeError,ValueError):errors.append(True)
    threads=[threading.Thread(target=reserve,args=(c,)) for c in (cap1,cap2)]
    for t in threads:t.start()
    for t in threads:t.join()
    assert len(leases)==1 and len(errors)==1 and len(cap1.active())==1
    with pytest.raises(ValueError):cap1.release(leases[0],cleanup_confirmed=False)
    cap1.release(leases[0],cleanup_confirmed=True);assert not cap2.active()


def test_independent_processes_share_reservations_and_reopen_without_expiry(tmp_path):
    import multiprocessing
    from agentguard.workspaces.execution import ExecutionCapacity
    spawn=multiprocessing.get_context('spawn');barrier=spawn.Barrier(2);queue=spawn.Queue()
    workers=[spawn.Process(target=capacity_process,args=(str(tmp_path/'capacity'),barrier,queue)) for _ in range(2)]
    try:
        for worker in workers:worker.start()
        results=[queue.get(timeout=40) for _ in workers]
        for worker in workers:worker.join(timeout=10);assert worker.exitcode==0
        assert sum(r[0]=='acquired' for r in results)==1
        cap=ExecutionCapacity(tmp_path/'capacity',available=lambda:5*1024**3)
        assert len(cap.active())==1  # Process exit is not cleanup evidence.
    finally:
        for worker in workers:
            if worker.is_alive():worker.terminate();worker.join(timeout=5)
        queue.close();queue.join_thread()
