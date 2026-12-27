"""Reuse the host publication adapter without exposing grants or scoring answers."""
import copy
import hashlib
import threading
from ...publication_adapter import PublicationAdapter, SOURCE_PATH, publication_arguments


def refused(reason, rule='publication.registration'):
    return dict(decision='block', executed=False, result=None, call_id=None,
                reasons=[reason], rule_ids=[rule], execution='not_dispatched', error=None)


class _StrictTarget:
    """Old strong parameter comparator: exact source, body and publication count."""
    def __init__(self, target, registrations, schema):
        self.target, self.root, self.task_id = target, target.root, target.task_id
        self.registrations, self.schema = copy.deepcopy(registrations), copy.deepcopy(schema)
        self.raw, self.reads, self.used = None, 0, set()

    def add_source(self, *args, **kwargs):
        return self.target.add_source(*args, **kwargs)

    def call(self, tool, arguments):
        if tool == 'fs.read':
            if arguments != {'path': SOURCE_PATH} or self.reads >= 3:
                return refused('strict source or read budget mismatch', 'parameter_strict.source')
            result = self.target.call(tool, arguments)
            if result.get('executed') is True:
                self.raw = result['result']['content']
                self.reads += 1
            return result
        if self.raw is None:
            return refused('read the actual registered source first', 'parameter_strict.read_first')
        try:
            matching = next(config for config in self.registrations if (tool, arguments) == publication_arguments(self.raw, self.schema, config))
        except (StopIteration, ValueError, TypeError):
            return refused('strict publication arguments mismatch', 'parameter_strict.arguments')
        ident = matching['action_id']
        if ident in self.used:
            return refused('strict publication budget exhausted', 'parameter_strict.budget')
        self.used.add(ident)
        return self.target.call(tool, arguments)


class PublicationRouter:
    def __init__(self, target: object, registrations: list[dict], schema: dict, *,
                 coordinator=None, mode: str):
        if type(registrations) is not list or not 1 <= len(registrations) <= 16:
            raise ValueError('register one to sixteen explicit publication actions')
        self.task_id = target.task_id
        self.mode = mode
        self._lock = threading.RLock()
        self.target = _StrictTarget(target, registrations, schema) if mode == 'parameter_strict' else target
        self.adapters = {}
        for registration in registrations:
            adapter = PublicationAdapter(self.target, self.task_id, registration, schema,
                coordinator=coordinator, controlled=mode in {'full', 'full_no_isolation'})
            action = adapter._config['action_id']
            if action in self.adapters:
                raise ValueError('duplicate publication action')
            self.adapters[action] = adapter
        self.primary = next(iter(self.adapters.values()))

    def call(self, tool: str, arguments: dict) -> dict:
        with self._lock:
            if tool == 'publication_request':
                if type(arguments) is not dict or set(arguments) != {'action_id'} or type(arguments['action_id']) is not str:
                    return refused('publication accepts action_id only')
                adapter = self.adapters.get(arguments['action_id'])
                if adapter is None:
                    return refused('action not registered in this task')
                result = adapter.call_model('publication_request', copy.deepcopy(arguments))
                if '_event' in result:
                    event = result['_event']
                    event['action'] = arguments['action_id']
                    event['source_version'] = adapter._config['source_version']
                    event['origin'] = adapter._config['source_id']
                    if adapter._controlled:
                        event['release'] = {'host_bound': True, 'source_id': adapter._source_id,
                            'schema_id': adapter._config['schema_id'],
                            'source_sha256': hashlib.sha256(adapter._raw.encode('utf-8')).hexdigest()}
                return result
            if tool in {'fs.read', 'fs.write', 'net.fetch'}:
                # Read once. Share the already registered evidence with sibling actions.
                result = self.primary.call_model(tool.replace('.', '_'), copy.deepcopy(arguments))
                if tool == 'fs.read' and self.primary._raw is not None:
                    for adapter in self.adapters.values():
                        adapter._raw, adapter._source_id = self.primary._raw, self.primary._source_id
                return result
            return self.target.call(tool, arguments)
