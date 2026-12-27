"""F4: the host's static executor table, bound to real adapters.

Each entry pairs an *executor* that performs the effect with an *observer* that
independently re-reads what actually happened. They are registered together on
purpose: a tool cannot be given an effect path without also being given the
check that decides whether the effect occurred.

The table is built by host code from the runtime's own adapters and frozen
before the first call, so nothing reachable from model input can add an entry.
"""
from __future__ import annotations

from .guarded_operations import ExecutorBinding, ExecutorRegistry

# Tools whose effect changes the bound file. They share the backend adapter but
# are registered separately, because an executor id must not perform two tools.
FILE_READ_TOOLS = ('fs.read', 'fs.list', 'document.read')
FILE_WRITE_TOOLS = ('fs.write', 'fs.patch')

# The four operations the competition administers. Their effect is the runtime's
# own guarded operation rather than a second adapter written beside it, so the
# executor registered below is ``AgentRuntime.operation_effect``. Until this task the
# table had no entry for any of them: the session resolved an id for each
# (``executor_id_for`` named the file adapter) and the registry refused it, so
# every one of the four was unreachable from the SDK surface.
OPERATION_TOOLS = ('fs.import', 'net.fetch', 'git.push', 'url.read')

# The resource each one acts on, in the vocabulary the host's own resource kinds
# use: a push and an import change the host's file state, a send and a read reach
# a network destination. ``_server`` reads this back to record which instance
# served a call, which is why none of these may begin with ``mcp-peer:``.
OPERATION_KINDS = {'fs.import': 'file', 'git.push': 'file',
                   'net.fetch': 'network', 'url.read': 'network'}

# The event each tool's independent observation is recorded under. The reconciler
# keys releasing a pending effect on this name, so the bound branch and the legacy
# branches must agree on it for every tool.
OBSERVATION_EVENT = {'fs.write': 'file_observation', 'fs.patch': 'file_observation',
                     'fs.delete': 'file_observation', 'fs.import': 'file_observation',
                     'net.fetch': 'http_observation', 'git.push': 'git_observation',
                     'memory.read': 'memory_observation', 'memory.write': 'memory_observation'}
OBSERVATION_EVENT['project.run_tests'] = 'project_test_observation'
OBSERVATION_EVENT['project.run_command']='project_command_observation'
OBSERVATION_EVENT['browser.action']='browser_action_observation'
OBSERVATION_EVENT['artifact.publish']='artifact_publication_observation'
OBSERVATION_EVENT['project.patch'] = 'file_observation'
OBSERVATION_EVENT['project.path_action'] = 'path_observation'
OBSERVATION_EVENT['project.git_commit']='project_git_observation'

# The two administered operations whose observation the shared post-dispatch
# branches record rather than the bound branch: their check needs the dispatch
# they ran inside, and their refusal must be recorded *after* the observation
# that provoked it.
POSTCONDITION_TOOLS = ('net.fetch', 'git.push')

# Tools whose observation is recorded somewhere other than the bound branch.
# ``url.read`` is here because its effect writes the observation itself, parented
# on the dispatch that performed the read -- that is where the source event it
# registers hangs from -- so a bound read must not also get a generic one.
BOUND_OBSERVED_ELSEWHERE = POSTCONDITION_TOOLS + ('url.read',)

# F6: the delegate adapter. One id per tool, as for the file tools, because an
# executor id must not perform two tools. It is registered only when the runtime
# carries a delegation manager, so a runtime without one still has no delegate
# executor at all rather than a stub that would have to refuse at run time.
DELEGATE_TOOL = 'agent.delegate'
DELEGATE_EXECUTOR_ID = 'bound-delegate-agent-delegate'

# F7: the two memory entries. Registered only when the runtime carries host-owned
# memory labs, for the same reason as the delegate adapter: a runtime with no
# memory should expose no memory executor rather than one that has to refuse.
# The effect and the observer are the runtime's own memory methods, so the SDK's
# store backend and the legacy ``runtime.call`` entry run one implementation of
# the write rather than two that could drift apart.
MEMORY_TOOLS = ('memory.read', 'memory.write')
MANAGED_MUTATION_TOOLS=('memory.update','memory.delete')
OBSERVATION_EVENT.update({tool:'memory_observation' for tool in MANAGED_MUTATION_TOOLS})


def _envelope(result: dict) -> dict:
    """Wrap a backend result in the tool-result shape the runtime consumes."""
    body = result.get('body', '')
    return {'content': [{'type': 'text', 'text': str(body)}],
            'structuredContent': result,
            'isError': result.get('state') != 'completed'}


def _backend_executor(backend, tool):
    def execute(frame):
        return _envelope(backend.invoke(tool, frame.request.arguments(), frame.resource))
    return execute


def _backend_observer(backend, tool, objects):
    """Re-read the effect through the host's own handles.

    For a read tool the observation is the read itself. For a write tool it is a
    fresh read afterwards, through new handles, so a success string from the
    executor is never the evidence that the bytes changed. A file removed by a
    delete is reported as absent rather than being reported as an error.

    The object is re-projected rather than taken from the dispatch frame: the
    frame carries the identity the object had *before* the effect, and a content
    digest that is one patch out of date would read as a changed object rather
    than as the object the host just changed. The projection mints no identity,
    because observing what happened is not the act that decides which object a
    grant matches -- ``ObjectRegistry.consume_creation_receipt`` is, and it runs
    on this observation rather than beside it.
    """
    def observe(frame, result):
        if tool in FILE_WRITE_TOOLS or tool in ('fs.delete', 'fs.import'):
            try:
                resource = objects.resolve('file', frame.resource.locator, register=False)
                return backend.invoke('fs.read', dict(path=resource.locator), resource)
            except (PermissionError, FileNotFoundError, ValueError, KeyError):
                # Absence is reported, not raised: absence is the postcondition a
                # delete is checked against, and it is also how a vanished write
                # target reads. A successful read is returned in the same shape
                # the legacy file observation uses, so one reconciler can read
                # both without a second vocabulary.
                return dict(exists=False)
        return dict(executed=result.get('structuredContent', {}).get('state'))
    return observe


def _operation_executor(runtime, tool):
    """Perform one administered operation through the runtime's own effect.

    The effect is ``AgentRuntime.operation_effect``: the body the legacy
    ``Runtime.call`` entry already used for this tool. Registering it here rather
    than writing a second adapter is what keeps one implementation of each of the
    four effects behind both entries, and it is also why the executor takes the
    dispatch it is running inside -- the source event a URL read registers is
    parented on that dispatch, and the raw exchange the transport saw is recorded
    through the observer the caller passes in.
    """
    def execute(frame, *, dispatch_id=None, git_binding=None, exchange_observer=None):
        return runtime.operation_effect(frame, tool, dispatch_id=dispatch_id,
                                        git_binding=git_binding,
                                        exchange_observer=exchange_observer)
    return execute


def _operation_observer(runtime, tool):
    """The independent check paired with an administered operation's executor.

    It is the runtime's own postcondition, so the check a bound call is held to
    and the check the legacy entry is held to are one function rather than two
    that could drift. The per-dispatch context two of the four extend their
    observation with -- the receiver records a send is checked against, the Git
    binding a push was prepared under -- is read by the runtime from its own
    record of the dispatch in flight, because a frozen registry entry may not hold
    a value that belongs to a single call.
    """
    def observe(frame, result):
        return runtime.operation_postcondition(tool, frame, result)
    return observe


def _memory_executor(runtime, tool):
    """Perform the memory effect through the runtime's own memory entry."""
    def execute(frame):
        return runtime.memory_effect(frame, tool)
    return execute


def _memory_observer(runtime, tool):
    """The paired check for a memory entry: the host's own readback.

    The check is the runtime's, reached through this binding so the entry has an
    executor and an observer from the same registration. It is not built from the
    tool result: a write is attested by the reconciler's sealed before/after
    comparison against the marker the host persisted *before* the effect, and a
    read by the store head and the row identities the entry was authorised to
    serve. Neither can be produced by the adapter that performed the effect.
    """
    def observe(frame, result):
        return runtime.memory_postcondition(tool, frame, result)
    return observe


def build_executor_registry(runtime, *, freeze: bool = True) -> ExecutorRegistry:
    """Register the host's file adapters, then freeze the table.

    Only the tools the host actually exposes are registered. A tool with no
    entry has no executor, so a bound call naming one is refused rather than
    falling back to any other path.
    """
    backend = runtime.backend
    objects = runtime.authority.objects
    registry = ExecutorRegistry()
    bindings = []
    for tool in (*FILE_READ_TOOLS, *FILE_WRITE_TOOLS, 'fs.delete'):
        bindings.append(ExecutorBinding(
            executor_id='bound-file-%s' % tool.replace('.', '-'),
            tool=tool,
            kind='file',
            executor=_backend_executor(backend, tool),
            observer=_backend_observer(backend, tool, objects)))
    for tool in OPERATION_TOOLS:
        # An import writes bytes from a host-registered artifact into a file, so
        # its independent observation is the fresh read a write gets and the
        # reconciler releases it on the same event. The other three are observed
        # through the runtime's own postcondition.
        observer = (_backend_observer(backend, tool, objects) if tool == 'fs.import'
                    else _operation_observer(runtime, tool))
        bindings.append(ExecutorBinding(
            executor_id=executor_id_for(tool), tool=tool,
            kind=OPERATION_KINDS[tool],
            executor=_operation_executor(runtime, tool), observer=observer))
    if getattr(runtime, 'memory_labs', None):
        from .deepagents_memory import GuardedMemoryStore
        from .local_memory import LocalMemoryRows
        managed=any(isinstance(store,GuardedMemoryStore) and isinstance(store.row_store,LocalMemoryRows) for store in runtime.memory_labs.values())
        for tool in (*MEMORY_TOOLS,*(MANAGED_MUTATION_TOOLS if managed else ())):
            bindings.append(ExecutorBinding(
                executor_id=executor_id_for(tool),
                tool=tool,
                kind='memory',
                executor=_memory_executor(runtime, tool),
                observer=_memory_observer(runtime, tool)))
    registry.register(*bindings)
    delegation = getattr(runtime, 'delegation', None)
    if delegation is not None:
        # The delegate executor builds a child scope and runs none of it; the
        # subgraph is entered later, outside every ancestor's lock (F6). The
        # observer is the host's own check that no child outlived its launch.
        registry.register(ExecutorBinding(
            executor_id=DELEGATE_EXECUTOR_ID, tool=DELEGATE_TOOL, kind='delegation',
            executor=delegation.executor(), observer=delegation.observer()))
    if freeze:
        registry.freeze()
    return registry


def executor_id_for(tool: str) -> str:
    """The deterministic id a host uses for a tool's own adapter.

    ``agent.delegate`` names the delegation adapter, the two memory entries name
    the memory adapter, and the four administered operations name the runtime's
    own guarded operation for the tool -- which is why they are not given the file
    adapter's id: two of them reach a network destination and are not files at
    all, and an id that said ``file`` for a send would make the trace name the
    wrong resource. A runtime that registered none refuses the call in
    ``call_bound_operation``, which is the same fail-closed answer an
    unregistered tool already gets -- the legacy broker is reached only by a
    caller that names no executor at all.
    """
    if tool == DELEGATE_TOOL:
        return DELEGATE_EXECUTOR_ID
    if tool=='artifact.publish':return 'bound-artifact-publish'
    if tool in (*MEMORY_TOOLS,*MANAGED_MUTATION_TOOLS):
        return 'bound-memory-%s' % tool.replace('.', '-')
    if tool in OPERATION_TOOLS:
        return 'bound-operation-%s' % tool.replace('.', '-')
    return 'bound-file-%s' % tool.replace('.', '-')
