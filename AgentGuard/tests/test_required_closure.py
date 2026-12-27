"""A new finite live entry must refuse regression before opening inputs."""
import pytest


def test_new_live_entry_refuses_regression_before_manifest_or_credentials(monkeypatch):
    from scripts.required_closure import execute,worker
    monkeypatch.setenv('AGENTGUARD_REGRESSION_NO_PAID_API','1')
    for call in (lambda:execute(None),lambda:worker(None,'MR-N')):
        with pytest.raises(ValueError,match='paid API refused in regression'):
            call()
