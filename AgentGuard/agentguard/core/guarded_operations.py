"""F4: one guarded-operation seam shared by the legacy call and the SDK host.

Two entry points reach the same proposal -> review -> reserve -> dispatch ->
observe pipeline:

* :meth:`AgentRuntime.call` -- the pre-existing signature, kept compatible, used by
  the legacy loop and by the host's own adapters.
* :meth:`AgentRuntime.call_bound_operation` -- the SDK/host entry, which
  additionally requires an :class:`OperationContext` minted by this host and an
  ``executor_id`` present in the host's static executor registry.

Nothing here reads a locator or a message to decide a permission. The registry
is populated by host code only, and an ``executor_id`` is not a capability a
model can name into existence: an unregistered id is refused before any permit
is reserved, so an unknown executor never reaches an effect.

``OperationContext`` is deliberately *not* trusted by field values. A frozen
dataclass compares equal by value, so a forged context carrying the same
``sdk_call_id`` would satisfy an equality test. The runtime therefore checks
object identity against the contexts it minted, which is the only check a
forged message cannot pass.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Sequence


class GuardedOperationError(RuntimeError):
    """The host refused to reach a guarded operation."""


# The operation lifecycle, in order. ``ask`` and ``blocked`` are terminal for a
# request that needs host confirmation or is refused; ``unknown`` is terminal
# for any gap in evidence, and never silently becomes a success.
OPERATION_STATES = ('proposed', 'ask', 'blocked', 'reserved', 'dispatched',
                    'returned', 'observed', 'sealed', 'unknown')

# Where an operation was initiated. A value outside this set is not a host
# origin, so it cannot be reported as one.
OPERATION_ORIGINS = frozenset({'model_tool', 'internal_summary', 'internal_offload',
                               'memory_load'})

# Bound so a forged or runaway value cannot become an unbounded field.
_MAX_ID = 256


def _bounded(value, field):
    if type(value) is not str or not value or len(value) > _MAX_ID:
        raise GuardedOperationError(f'{field} must be a bounded nonempty string')
    return value


@dataclass(frozen=True)
class OperationContext:
    """Who is asking, inside which SDK call, on behalf of which sources.

    Created by the host at a call boundary and registered by identity. It is
    never deserialised from a model message: a context that was not minted here
    is refused even when every field matches.
    """

    run_id: str
    sdk_call_id: str
    agent_id: str
    origin: str
    parent_event_id: str
    source_ids: tuple[str, ...]

    def __post_init__(self):
        for field in ('run_id', 'sdk_call_id', 'agent_id', 'parent_event_id'):
            _bounded(getattr(self, field), field)
        if self.origin not in OPERATION_ORIGINS:
            raise GuardedOperationError('unknown operation origin: ' + repr(self.origin))
        if type(self.source_ids) is not tuple or len(self.source_ids) > 1024:
            raise GuardedOperationError('source_ids must be a bounded tuple')
        if any(type(item) is not str or not item or len(item) > _MAX_ID
               for item in self.source_ids):
            raise GuardedOperationError('source_ids must be bounded strings')


@dataclass(frozen=True)
class ExecutorBinding:
    """One entry of the host's static adapter table.

    ``executor`` performs the effect; ``observer`` independently re-reads what
    actually happened. Keeping them in one binding means a tool cannot be
    registered with an effect and no independent check.
    """

    executor_id: str
    tool: str
    kind: str
    executor: Callable[..., Any]
    observer: Callable[..., Any]

    def __post_init__(self):
        for field in ('executor_id', 'tool', 'kind'):
            _bounded(getattr(self, field), field)
        if not callable(self.executor) or not callable(self.observer):
            raise GuardedOperationError(
                'an executor binding requires a callable executor and observer')


class ExecutorRegistry:
    """The host's static executor table. Populated before the host runs.

    Freezing is what makes the table static: after :meth:`freeze` no further
    binding can be added, so a running agent cannot register an effect path for
    itself.
    """

    def __init__(self):
        self._by_id = {}
        self._frozen = False

    def register(self, *bindings: ExecutorBinding) -> None:
        if self._frozen:
            raise GuardedOperationError('the executor registry is frozen')
        for binding in bindings:
            if not isinstance(binding, ExecutorBinding):
                raise GuardedOperationError('only an ExecutorBinding may be registered')
            if binding.executor_id in self._by_id:
                raise GuardedOperationError('duplicate executor id: ' + binding.executor_id)
            self._by_id[binding.executor_id] = binding

    def freeze(self) -> None:
        self._frozen = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    def resolve(self, executor_id) -> ExecutorBinding:
        """Return the binding, or refuse. An unknown id never reaches an effect."""
        _bounded(executor_id, 'executor_id')
        binding = self._by_id.get(executor_id)
        if binding is None:
            raise GuardedOperationError('unknown executor id: ' + executor_id)
        return binding

    def for_tool(self, tool: str) -> tuple[ExecutorBinding, ...]:
        return tuple(binding for binding in self._by_id.values() if binding.tool == tool)

    def kind_of(self, executor_id) -> str:
        """The registered kind of an executor id, or '' when it is not registered."""
        binding = self._by_id.get(executor_id) if type(executor_id) is str else None
        return '' if binding is None else binding.kind

    def ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._by_id))

    def bindings(self) -> tuple[ExecutorBinding, ...]:
        return tuple(self._by_id[key] for key in sorted(self._by_id))


@dataclass(frozen=True)
class ChildLaunch:
    """A one-shot record authorising exactly one SDK subgraph run.

    The launch holds no runtime, lock or callable: only the identifiers a parent
    and its child agree on. The private registry that maps ``launch_id`` to the
    real objects lives on the host, so a launch id leaking into a checkpoint
    does not carry authority with it.
    """

    launch_id: str
    parent_run_id: str
    parent_agent_id: str
    template_id: str
    task_id: str
    task_version: int
    source_ids: tuple[str, ...]
    state: str = 'prepared'

    def __post_init__(self):
        for field in ('launch_id', 'parent_run_id', 'parent_agent_id', 'template_id',
                      'task_id'):
            _bounded(getattr(self, field), field)
        if type(self.task_version) is not int or self.task_version < 1:
            raise GuardedOperationError('launch requires a positive task version')
        if type(self.source_ids) is not tuple or any(type(item) is not str
                                                     for item in self.source_ids):
            raise GuardedOperationError('launch source_ids must be a tuple of strings')
        if self.state not in {'prepared', 'running', 'returned', 'unknown'}:
            raise GuardedOperationError('unknown launch state: ' + repr(self.state))


class LaunchRegistry:
    """Host-private mapping from a launch id to its one-shot record.

    Consumption is what enforces "one launch, one child run": a launch that has
    moved past ``prepared`` cannot be consumed again, so a replayed
    ``task`` tool call cannot start a second child.
    """

    def __init__(self):
        self._launches = {}
        self._bindings = {}

    def create(self, launch: ChildLaunch, binding: Any) -> ChildLaunch:
        if not isinstance(launch, ChildLaunch):
            raise GuardedOperationError('only a ChildLaunch may be registered')
        if launch.launch_id in self._launches:
            raise GuardedOperationError('launch id reused: ' + launch.launch_id)
        self._launches[launch.launch_id] = launch
        self._bindings[launch.launch_id] = binding
        return launch

    def consume(self, launch_id: str) -> tuple[ChildLaunch, Any]:
        """Take the launch exactly once, moving it to ``running``."""
        _bounded(launch_id, 'launch_id')
        launch = self._launches.get(launch_id)
        if launch is None:
            raise GuardedOperationError('unknown launch id: ' + launch_id)
        if launch.state != 'prepared':
            raise GuardedOperationError(
                'launch %s was already consumed (state=%s)' % (launch_id, launch.state))
        running = ChildLaunch(**{**launch.__dict__, 'state': 'running'})
        self._launches[launch_id] = running
        return running, self._bindings[launch_id]

    def finish(self, launch_id: str, *, state: str) -> ChildLaunch:
        if state not in {'returned', 'unknown'}:
            raise GuardedOperationError('a launch finishes as returned or unknown')
        launch = self._launches.get(launch_id)
        if launch is None:
            raise GuardedOperationError('unknown launch id: ' + launch_id)
        finished = ChildLaunch(**{**launch.__dict__, 'state': state})
        self._launches[launch_id] = finished
        return finished

    def get(self, launch_id: str) -> ChildLaunch:
        launch = self._launches.get(launch_id)
        if launch is None:
            raise GuardedOperationError('unknown launch id: ' + launch_id)
        return launch

    def binding(self, launch_id: str) -> Any:
        if launch_id not in self._bindings:
            raise GuardedOperationError('unknown launch id: ' + launch_id)
        return self._bindings[launch_id]

    def outstanding(self) -> tuple[str, ...]:
        return tuple(sorted(key for key, launch in self._launches.items()
                            if launch.state in {'prepared', 'running'}))


def require_minted_context(minted: dict, context) -> OperationContext:
    """Refuse a context this host did not mint, even if every field matches.

    ``minted`` maps ``sdk_call_id`` to the exact object the host created. An
    ``is`` check is used rather than ``==`` on purpose: a frozen dataclass
    compares equal by value, so equality would accept a forged twin.
    """
    if not isinstance(context, OperationContext):
        raise GuardedOperationError('a host-minted OperationContext is required')
    created = minted.get(context.sdk_call_id)
    if created is None or created is not context:
        raise GuardedOperationError(
            'operation context was not minted by this host; a message cannot supply one')
    return context


def bind_executor(registry: ExecutorRegistry, *, tool: str, executor_id: str):
    """Resolve an executor, refusing one registered for a different tool.

    A binding is for one tool: letting a ``fs.read`` binding serve an
    ``fs.delete`` call would silently widen what the executor can do.
    """
    binding = registry.resolve(executor_id)
    if binding.tool != tool:
        raise GuardedOperationError(
            'executor %s is bound to %s, not %s' % (executor_id, binding.tool, tool))
    return binding


def tool_names(registry: ExecutorRegistry) -> Sequence[str]:
    return tuple(sorted({binding.tool for binding in registry.bindings()}))
