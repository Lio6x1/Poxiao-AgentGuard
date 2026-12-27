"""Failure evidence contracts with bounded protocol fixtures; no native jobs."""
import json
import threading
from types import SimpleNamespace
import pytest

from agentguard.core.safety import ResourceSafetyError


def test_unobserved_job_retains_handle_and_repeated_close_cannot_upgrade(monkeypatch):
    from agentguard.core import model_process as module
    value=module.OwnedProcess.__new__(module.OwnedProcess)
    value._close_lock=threading.RLock();value._stop=threading.Event()
    value.cleanup_confirmed=False;value._job=123;value.process=None;value._readers=[]
    closed=[];observations=[]
    value._kernel=SimpleNamespace(TerminateJobObject=lambda *args:1,
                                 CloseHandle=lambda handle:closed.append(handle) or 1)
    def active():observations.append(1);return 1
    value.active_count=active
    ticks=iter(range(100))
    monkeypatch.setattr(module.time,'monotonic',lambda:next(ticks)*3)
    for _ in range(2):
        try:value.close()
        except ResourceSafetyError:pass
        assert value._job==123 and not value.cleanup_confirmed and not closed
    value.active_count=lambda:0
    value.close()
    assert value.cleanup_confirmed and closed==[123]


@pytest.mark.parametrize('error_type',[KeyboardInterrupt,SystemExit])
def test_interruption_keeps_cid_and_cleanup_result_before_original_exception(tmp_path,error_type):
    from test_container import ContainerTests,FakeDocker,CID
    # Reuse the existing actual Authority/profile builder, replacing only the
    # transport and its output, without starting Docker or a subprocess.
    fixture=ContainerTests();fixture.setUp()
    class InterruptDocker(FakeDocker):
        def run(self,argv,**options):
            if '/bin/bash' in argv:raise error_type('synthetic interruption after start')
            return super().run(argv,**options)
    try:
        lab=fixture.lab(InterruptDocker())
        with pytest.raises(error_type,match='synthetic interruption'):
            lab.execute('printf task-result',fixture.permit())
        paths=list(lab.control_root.glob('*.result.json'))
        assert len(paths)==1
        record=json.loads(paths[0].read_text(encoding='utf8'))
        assert record['container']['cid']==CID and record['command_started'] is True
        assert record['state']=='unknown' and record['execution_status']=='unknown'
        assert record['postconditions_complete'] is False and record['cleanup_confirmed'] is True
        assert record['interruption']['type']==error_type.__name__
    finally:fixture.doCleanups()
