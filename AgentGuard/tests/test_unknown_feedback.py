"""An UNKNOWN must not imply that no side effect happened."""
import pytest
from agentguard.core.deepagents_backend import _error_message


@pytest.mark.parametrize('outcome', [dict(state='unknown', error_type='RuntimeError'), dict(state='unknown')])
def test_unknown_feedback_preserves_possible_partial_effects(outcome):
    message = _error_message(outcome)
    assert 'unconfirmed' in message and 'partial' in message
    assert 'do not retry automatically' in message
    assert 'no effect was observed' not in message


def test_explicit_pre_dispatch_reason_is_preserved():
    reason = 'host source evidence unavailable; no dispatch'
    assert _error_message(dict(state='unknown', reasons=[reason])) == reason
