"""Nested Windows Job CPU caps stay within the absolute requested CPU ceiling."""
import ctypes
from types import SimpleNamespace

import pytest

from agentguard.core import model_process as process
from agentguard.core.safety import ResourceSafetyError


def kernel(*,in_job=True,flags=5,rate=833,membership_ok=True,query_ok=True,basic_flags=0,basic_query_ok=True):
    def membership(handle,job,result):
        ctypes.cast(result,ctypes.POINTER(ctypes.c_int)).contents.value=in_job
        return membership_ok
    def query(job,kind,result,size,length):
        assert job is None
        if kind==9:
            data=ctypes.cast(result,ctypes.POINTER(process.ExtendedLimits)).contents
            data.basic.flags=basic_flags
            return basic_query_ok
        assert kind==15
        data=ctypes.cast(result,ctypes.POINTER(process.CpuLimits)).contents
        data.flags=flags;data.rate=rate
        return query_ok
    return SimpleNamespace(GetCurrentProcess=lambda:-1,IsProcessInJob=membership,QueryInformationJobObject=query)


@pytest.mark.parametrize('cores,expected',[(2,10000),(1,4993),(.5,2496)])
def test_parent_hard_cap_uses_relative_rate_without_double_throttle(cores,expected):
    actual,parent=process._nested_cpu_rate(kernel(),cores,24)
    assert actual==expected and parent==833
    assert actual*parent<=int(cores*10000/24)*10000


@pytest.mark.parametrize('options',[dict(in_job=False),dict(flags=0,rate=0)])
def test_no_immediate_parent_cap_keeps_conservative_system_rate(options):
    assert process._nested_cpu_rate(kernel(**options),1,24)==(416,10000)


@pytest.mark.parametrize('options',[
    dict(membership_ok=False),dict(query_ok=False),dict(flags=3,rate=5),
    dict(flags=17,rate=100),dict(flags=5,rate=0),dict(flags=5,rate=10001)])
def test_unknown_or_unsupported_parent_limit_refuses_before_launch(options):
    with pytest.raises(ResourceSafetyError):process._nested_cpu_rate(kernel(**options),1,24)


def test_unrepresentable_tiny_absolute_rate_is_not_rounded_up():
    with pytest.raises(ResourceSafetyError):process._nested_cpu_rate(kernel(in_job=False),.00001,24)


@pytest.mark.parametrize('basic_flags',[0x800,0x1000,0x1800])
def test_parent_breakaway_permission_keeps_uncompensated_absolute_cap(basic_flags):
    assert process._nested_cpu_rate(kernel(basic_flags=basic_flags),1,24)==(416,10000)


def test_unknown_parent_inheritance_refuses_compensation():
    with pytest.raises(ResourceSafetyError):process._nested_cpu_rate(kernel(basic_query_ok=False),1,24)
