"""Execution state is separate from authorization and model claims."""
from dataclasses import dataclass
from typing import Literal

Execution = Literal['succeeded', 'execution_error', 'unknown', 'not_dispatched', 'pending_confirmation']


@dataclass(frozen=True)
class DispatchResult:
    status: Execution
    output: dict | None = None
    error: dict | None = None
    effect_ref: str | None = None
