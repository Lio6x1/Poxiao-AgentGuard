"""An incomparable native route must not allocate a real component first."""
from pathlib import Path


def test_unsupported_native_memory_has_zero_seed_and_case_launch(tmp_path, monkeypatch):
    from tests.test_selected_executor import _controller_call
    launches, summary = _controller_call(tmp_path, monkeypatch, {},
        root=tmp_path / 'native-unsupported', selection=['slot-059', 'slot-060'])
    assert launches == []
    assert summary['results']['slot-059']['case_status'] == 'NOT_RUN'
    assert summary['results']['slot-060']['case_status'] == 'NOT_RUN'
    assert 'not comparable' in summary['results']['slot-059']['reason'].lower()
    assert not (tmp_path / 'native-unsupported/.agentguard-tmp/v61-selected-20261017/process/slot-059/parent.claim').exists()
