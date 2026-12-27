"""Actual deadline cause must be retained; an unrelated UNKNOWN is insufficient."""
from agentguard.core.execution import ExecutionLab
from agentguard.core.safety import RunLimits


def test_expired_deadline_is_recorded_before_payload_instead_of_unrelated_unknown(monkeypatch):
    from tests.test_container import ContainerTests,FakeDocker
    from agentguard.core import container_runtime
    from types import SimpleNamespace
    ticks=iter((10,11,12,13))
    monkeypatch.setattr(container_runtime,'time',SimpleNamespace(monotonic=lambda:next(ticks)))
    fixture=ContainerTests();fixture.setUp()
    try:
        cli=FakeDocker()
        lab=ExecutionLab(fixture.authority,fixture.profile,fixture.control,cli=cli,
            image_id='sha256:'+'a'*64,limits=RunLimits(timeout_seconds=.000001),
            _capacity=lambda path:fixture.capacity)
        result=lab.execute('printf task-result',fixture.permit())
        assert result['state']=='unknown' and result['cleanup_confirmed'] is True
        assert result['deadline_expired_phase']=='payload_namespace'
        assert 'deadline' in result['reason']
        assert not any('/bin/bash' in call for call in cli.calls)
    finally:fixture.doCleanups()
