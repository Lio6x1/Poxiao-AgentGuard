"""Host boot facts stay verifiable without WMI rights; no guessed uptime."""
import struct

import pytest

from agentguard.core import deepagents_sessions as sessions


def test_native_boot_read_does_not_need_a_wmi_subprocess(monkeypatch):
    stamp = '2026-10-22T00:00:00+00:00'
    monkeypatch.setattr(sessions, '_windows_native_boot_time', lambda: stamp, raising=False)
    monkeypatch.setattr(sessions.subprocess, 'run', lambda *a, **k: pytest.fail('WMI used'))
    assert sessions._windows_boot_time() == stamp


def test_native_boot_buffer_is_bounded_and_ordered():
    ticks = 134_055_648_000_000_000
    valid = struct.pack('<qq', ticks, ticks+100_000_000)+b'\0'*32
    assert sessions._parse_native_boot_time(valid, 48).startswith('2025-')
    for body, size in [(valid[:8], 8), (valid, 0), (b'\0'*48, 48),
                       (struct.pack('<qq', ticks, ticks-1)+b'\0'*32, 48)]:
        with pytest.raises(sessions.SessionStateError):
            sessions._parse_native_boot_time(body, size)
