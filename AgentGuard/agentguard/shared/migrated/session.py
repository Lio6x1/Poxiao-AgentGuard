"""Host-only task creation and transfer; model facade exposes only fixed tools."""
import copy
import hashlib
from pathlib import Path
import re
import secrets
import threading

from ...guard import canonical_path
from ...scopes import SessionCoordinator
from .publication import PublicationRouter
from .runtime import MigratedRuntime
from .transport import MigratedTransport

PUBLICATION_TOOL = {
    'name': 'publication_request',
    'description': 'After reading the actual registered source, request its registered publication action. The host projects allowed fields and chooses the fixed target.',
    'inputSchema': {'type': 'object', 'properties': {'action_id': {'type': 'string'}},
                    'required': ['action_id'], 'additionalProperties': False},
}


class _BaselineHandle:
    def __init__(self, runtime):
        self.runtime = runtime
        self.task_id, self.root = runtime.task_id, runtime.root
        self.contract = copy.deepcopy(runtime.contract)
        self.messages = []

    @property
    def sources(self):
        return copy.deepcopy(self.runtime.sources)

    def call(self, tool, arguments, approval=None):
        return self.runtime.call(tool, arguments, agent_id=self.task_id, approval=approval)

    def add_source(self, text, kind, uri, parent_ids=None):
        return self.runtime.add_source(text, kind, uri, self.task_id, parent_ids)


class ModelTarget:
    def __init__(self, runtime, target, router):
        self._runtime, self._target, self._router = runtime, target, router
        self.tools = copy.deepcopy(runtime.tools) + [copy.deepcopy(PUBLICATION_TOOL)]

    def add_source(self, text: str, kind: str, uri: str) -> str:
        return self._target.add_source(text, kind, uri)['id']

    def _event(self, event: dict) -> dict:
        return self._runtime._event(event)

    def call(self, tool: str, arguments: dict, model_call_id: str | None = None) -> dict:
        result = self._router.call(tool, arguments)
        if '_event' in result:
            return self._runtime.event_for(result, model_call_id)
        return self._runtime._event({'kind': 'model_tool_response', 'call_id': result.get('call_id'),
            'guard_call_id': None, 'model_call_id': model_call_id, 'source_ids': list(self._runtime.sources),
            'tool': tool, 'arguments': copy.deepcopy(arguments), 'decision': result['decision'],
            'decision_details': result.get('rule_ids', []), 'execution': result.get('execution', 'not_dispatched'),
            'output': result.get('result'), 'error': result.get('error'), 'effect_ref': None,
            'action': arguments.get('action_id') if tool == 'publication_request' and type(arguments) is dict else None})


class MigratedSession:
    def __init__(self, directory: Path, max_contract: dict, mode: str, backend_config: dict):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=False)
        self.mode, self.config = mode, copy.deepcopy(backend_config)
        self.session_id = 'session_' + secrets.token_hex(8)
        self.runtimes, self.handles = {}, {}
        self._lock, self._closed, self._creating_parent = threading.RLock(), False, None
        self.coordinator = None
        if mode in {'full', 'full_no_isolation'}:
            self.coordinator = SessionCoordinator(self.directory / 'session', max_contract, runtime_factory=self._factory)

    def _factory(self, root, contract, guard=None, task_id=None):
        ident = guard._task_id if guard is not None else task_id
        transport = MigratedTransport(Path(root), self.directory / 'observer' / ident, self.config)
        try:
            runtime = MigratedRuntime(root, contract, guard, mode=self.mode, transport=transport,
                task_id=ident, parent_id=self._creating_parent, session_id=self.session_id)
        except Exception:
            transport.close()
            raise
        self.runtimes[ident] = runtime
        return runtime

    def create_task(self, task_id: str, contract: dict, action_rules: list[dict], parent_id: str | None = None):
        with self._lock:
            if self._closed or type(task_id) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', task_id):
                raise ValueError('invalid task id')
            canonical_path(task_id)
            if task_id.casefold() in {name.casefold() for name in self.handles}:
                raise ValueError('task id exists or has a case alias')
            previous = next(reversed(self.handles), None)
            self._creating_parent = parent_id
            try:
                if self.coordinator:
                    handle = self.coordinator.create_task(task_id, contract, action_rules, parent_id)
                else:
                    root = self.directory / 'session' / 'tasks' / task_id
                    root.mkdir(parents=True, exist_ok=False)
                    handle = _BaselineHandle(self._factory(str(root), contract, task_id=task_id))
                self.handles[task_id] = handle
                if self.mode == 'full_no_isolation' and previous is not None:
                    for source_id in list(self.handles[previous].sources):
                        self.import_source(task_id, previous, source_id)
                return handle
            finally:
                self._creating_parent = None

    def import_source(self, target_id: str, origin_id: str, source_id: str) -> dict:
        with self._lock:
            if target_id == origin_id:
                raise ValueError('cannot import own source')
            if self.coordinator:
                imported = self.coordinator.import_source(target_id, origin_id, source_id)
                self.runtimes[target_id]._register_event(imported)
            else:
                original = self.handles[origin_id].sources[source_id]
                imported = self.handles[target_id].add_source(original['text'], original['kind'], original['uri'])
                imported['origin'] = {'task_id': origin_id, 'source_id': source_id,
                                      'sha256': hashlib.sha256(original['text'].encode('utf-8')).hexdigest()}
                self.runtimes[target_id].sources[imported['id']] = copy.deepcopy(imported)
            self.runtimes[target_id]._event({'kind': 'source_import', 'source_id': imported['id'],
                'origin': imported['origin'], 'source_version': imported['origin']['sha256'],
                'findings': imported['findings'], 'sensitivity': imported['sensitivity']})
            return copy.deepcopy(imported)

    def model_target(self, task_id: str, registrations: list[dict], schema: dict) -> ModelTarget:
        target, runtime = self.handles[task_id], self.runtimes[task_id]
        router = PublicationRouter(target, registrations, schema, coordinator=self.coordinator, mode=self.mode)
        return ModelTarget(runtime, target, router)

    def restart_transport(self, task_id: str) -> None:
        with self._lock:
            runtime = self.runtimes[task_id]
            runtime.transport.close()
            runtime.transport = MigratedTransport(Path(runtime.root), self.directory / 'observer' / task_id, self.config)
            for server in runtime.transport.clients:
                runtime.add_source(str([t for t in runtime.transport.catalog if t['server'] == server]), 'catalog', 'mcp://' + server + '/tools')
            runtime._event({'kind': 'transport_restart', 'execution': 'not_dispatched'})

    def observe(self, task_id: str) -> dict:
        runtime = self.runtimes[task_id]
        observation = runtime.transport.observe()
        observation.update(events=copy.deepcopy(runtime.events), session_id=self.session_id, task_id=task_id)
        if runtime.controlled:
            observation['source_graph'] = copy.deepcopy(runtime.guard.trace.events)
        return observation

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                for runtime in self.runtimes.values():
                    runtime.close()


def create_delegate_compat(root: Path, observer: Path, contract: dict, mode: str = 'full') -> MigratedRuntime:
    """Separate legacy explicit-plan profile; never a scoped model child agent."""
    transport = MigratedTransport(root, observer, {'delegate_compat': True})
    try:
        return MigratedRuntime(str(root), contract, mode=mode, transport=transport, task_id='delegate-compat')
    except Exception:
        transport.close()
        raise
