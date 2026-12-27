"""Default-off switches for the tests that may touch a real component.

The switches are read from **this process's own command line** rather than from
a module-level global, and that is deliberate. ``pytest.ini`` puts both ``.``
and ``tests`` on ``sys.path``, so ``component_gate`` and
``agentguard.infrastructure.component_gate`` import as two distinct module objects: a global set
by the conftest would not be the global a test module reads, and the flag would
silently stop working. ``sys.argv`` cannot disagree with itself, and a child
process that was started without the switch correctly reads it as closed.

``--agentguard-components``
    The resources this checkout pinned to disk (the F7 embedding weights, a
    Docker daemon) may be used.
``--agentguard-allow-postgres``
    A real PostgreSQL may be reached.
``--agentguard-probe-isolation``
    This run resolves its database from the isolated-probe source *only*. The
    switch is not a widening of the other two and does not replace them: it
    narrows the DSN to a single validated origin and removes the host-private
    fallback from the reachable set. See ``agentguard/infrastructure/probe_isolation.py``.

All default to closed, and closing them is a property of the mechanism rather
than a promise about behaviour: a closed gate refuses *at the helper that would
read the credential*, before the environment variable and before the
host-private fallback file. An environment variable being set, a credential
file being present or the DSN simply resolving is therefore not enough to reach
a database -- see ``tests/full_test_support.py``.

The isolation switch is the one exception to "read from this process's command
line", and only for inheritance: it also reads ``AGENTGUARD_PROBE_ISOLATION``,
because the child processes a probe starts are not pytest and carry no command
line to read. The variable is a copy of an explicit parent decision, never an
inference -- in particular it is *not* derived from the presence of a DSN, so a
run that has a probe DSN but no switch stays in the ordinary mode, and a run
that names the switch but has no DSN is refused rather than downgraded.

None of these switches is an authorization. They are technical opt-ins; a
session that was started without them must not reach the resource, and the runs
this project records as ``NOT_RUN`` stay not run.
"""
from __future__ import annotations

import os
import sys

POSTGRES_FLAG = '--agentguard-allow-postgres'
COMPONENTS_FLAG = '--agentguard-components'
PROBE_ISOLATION_FLAG = '--agentguard-probe-isolation'
PROBE_ISOLATION_ENV = 'AGENTGUARD_PROBE_ISOLATION'


def _on_command_line(flag: str) -> bool:
    return any(argument == flag or argument.startswith(flag + '=')
               for argument in sys.argv)


def postgres_allowed() -> bool:
    """True only when *this* process was started with the PostgreSQL opt-in."""
    return _on_command_line(POSTGRES_FLAG)


def components_allowed() -> bool:
    """True only when *this* process was started with the components opt-in."""
    return _on_command_line(COMPONENTS_FLAG)


def probe_isolation_enabled() -> bool:
    """True only when this run *explicitly* asked for the isolated probe source.

    Two independent ways in, both explicit and neither inferable from data:

    * this process's command line names ``--agentguard-probe-isolation``;
    * this process's environment carries ``AGENTGUARD_PROBE_ISOLATION=1``,
      which is how a child that is not pytest inherits the parent's decision.

    The presence of ``AGENTGUARD_PROBE_DSN`` is deliberately *not* consulted.
    A DSN sitting in the environment is a fact about the environment, not a
    decision about this run, and treating it as the switch would put the
    fallback file back within reach of any session that happened to export one.
    """
    if _on_command_line(PROBE_ISOLATION_FLAG):
        return True
    return os.environ.get(PROBE_ISOLATION_ENV, '').strip() == '1'


def probe_isolation_refusal() -> str:
    """The sentence a probe entry point refuses with when the switch is absent."""
    return ('the isolated-probe database source is refused: this run was not started '
            'with %s or %s=1, and probe mode is an explicit technical opt-in '
            'rather than something inferred from a DSN being present'
            % (PROBE_ISOLATION_FLAG, PROBE_ISOLATION_ENV))


def refusal(what: str, flag: str) -> str:
    """One sentence naming what was refused and the switch that would allow it."""
    return ('%s is refused: this run was not started with %s, and that switch is a '
            'technical opt-in rather than an authorization' % (what, flag))
