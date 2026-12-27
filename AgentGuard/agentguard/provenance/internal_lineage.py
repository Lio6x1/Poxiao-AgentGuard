"""Explicit Host-only audit add-on; never changes sources carried by Authority.

Wrap the existing artifact registration and input observer at the *instance*
level, rather than adding internal-purpose sources to business context or
creating a second model path.  Equal texts are all retained as possible
sources; their generation is not a proof of which instance caused a later
response.

The v6.2 host shapes this module is adapted to:

* ``AgentSession.guarded.runtime``/``AgentSession.artifacts`` (a
  ``HostArtifactStore``)/``AgentSession.models``/``AgentSession.delegation``;
* ``HostArtifactStore.register_internal_text(text, *, context, parents,
  purpose=None, scheme='internal')`` and ``put(data, *, context, parents=(),
  purpose=None, name=None)``;
* ``HostInputObserver.before`` returning ``{event, witness, caller}`` and
  ``after(request, prepared, result, exchange)``;
* ``DelegationManager._build_child(...)`` returning ``ChildHandles`` with
  ``guarded``/``components``/``models`` and the child's own manager reachable
  as ``handles.guarded.delegation``.

Installation is transactional.  Every replaced instance attribute is restored
if any later step fails, so a half-installed observer can never keep sending
model requests.  A child built through ``_build_child`` is installed before it
runs, and a child installation failure closes that half-built child without
closing the run's shared transport or double-releasing the agent slot
(``DelegationManager.prepare`` already owns the slot release).
"""
import hashlib
import threading
from types import SimpleNamespace

from agentguard.local_model import LocalModelClient
from agentguard.core.api_tokens import _leaves
from agentguard.core.deepagents_artifacts import HostArtifactStore
from agentguard.core.deepagents_input import HostInputObserver
from agentguard.core.model_contract import digest_json

PROTOCOL = 'team3-source-audit-v2'


class InternalLineage:
    """Per-session observer.  One verified instance per session, never a class patch."""

    def __init__(self, session, *, recursive=True):
        if type(recursive) is not bool:
            raise ValueError('explicit recursive attachment flag required')
        if getattr(session, '_team3_internal_lineage', None) is not None:
            raise ValueError('internal lineage already installed')
        self.session = session
        guarded = getattr(session, 'guarded', None)
        runtime = getattr(guarded, 'runtime', None)
        if runtime is None:
            raise ValueError('native guarded runtime required')
        store = getattr(session, 'artifacts', None)
        if not isinstance(store, HostArtifactStore):
            raise ValueError('native HostArtifactStore required')
        if getattr(store, 'runtime', None) is not runtime:
            raise ValueError('artifact store serves another runtime')
        if store.ledger is not runtime.authority.ledger:
            raise ValueError('artifact ledger identity differs')
        if type(getattr(store, '_boundaries', None)) is not dict or type(
                getattr(store, '_bytes', None)) is not int:
            raise ValueError('native artifact store shape unavailable')
        if store._boundaries or store._bytes:
            raise ValueError('lineage must attach before internal text or artifact creation')
        if getattr(session, '_closed', False) or getattr(guarded, 'closed', False):
            raise ValueError('lineage must attach to an open session')
        # A session that already ran is late even when the model failed before a
        # receipt was sealed: ``_index`` counts attempted calls, and the state
        # and turn counter are set by invoke/resume.
        if (getattr(session, 'state', None) is not None
                or getattr(session, '_turn_count', 0) not in (0, None)):
            raise ValueError('lineage must attach before the first invocation')

        models = tuple(getattr(session, 'models', ()) or ())
        if not models:
            raise ValueError('native model facades required')
        observers = []
        for model in models:
            facade = getattr(model, 'facade', None)
            if facade is None:
                raise ValueError('native model facades required')
            if getattr(facade, 'call_count', 0):
                raise ValueError('lineage must attach before the first model request')
            observer = getattr(facade, '_input_observer', None)
            if isinstance(observer, _ObservedInput):
                raise ValueError('a session facade already carries an internal observer')
            if not isinstance(observer, HostInputObserver) or observer.runtime is not runtime:
                raise ValueError('native Host input observers required')
            observers.append(observer)

        manager = getattr(session, 'delegation', None)
        if recursive and manager is not None:
            if not callable(getattr(manager, '_build_child', None)):
                raise ValueError('native child construction seam unavailable')
            if getattr(manager._build_child, '_team3_lineage_owner', None) is not None:
                raise ValueError('a child construction seam is already observed')

        self.runtime = runtime
        self.store = store
        self.lock = threading.RLock()
        self.registered = {}
        self.results = {}
        self.inputs, self.saved, self.latest = {}, {}, {}
        self.failed = False
        self.failures = []
        self.recursive = recursive
        self.manager = manager
        self.started = None
        self.installed_event = None

        restore = []
        try:
            self.started = self.runtime._event(
                'team3_lineage_started', protocol=PROTOCOL,
                namespace=list(self.store.namespace), recursive=recursive,
                authority_inputs_mutated=False)

            original_register = store.register_internal_text
            original_put = store.put

            def register(text, **options):
                source_id = original_register(text, **options)
                try:
                    self._observe_internal_source(source_id, options)
                except BaseException as error:
                    self._fail('internal_text_registration', error)
                    raise
                return source_id

            def put(data, **options):
                ref = original_put(data, **options)
                try:
                    self._observe_artifact(ref, data, options)
                except BaseException as error:
                    self._fail('artifact_save', error)
                    raise
                return ref

            store.register_internal_text = register
            restore.append(lambda: setattr(store, 'register_internal_text', original_register))
            store.put = put
            restore.append(lambda: setattr(store, 'put', original_put))

            for model, observer in zip(models, observers):
                model.facade._input_observer = _ObservedInput(self, observer)
                restore.append(lambda facade=model.facade, native=observer:
                               setattr(facade, '_input_observer', native))

            if recursive and manager is not None:
                original_build = manager._build_child

                def observed_child(*args, **kwargs):
                    return self._build_observed_child(original_build, *args, **kwargs)

                observed_child._team3_lineage_owner = self
                manager._build_child = observed_child
                restore.append(lambda: setattr(manager, '_build_child', original_build))

            self.installed_event = self.runtime._event(
                'team3_lineage_installed', parents=(self.started,), protocol=PROTOCOL,
                namespace=list(self.store.namespace), recursive=recursive,
                observed_model_count=len(models),
                child_seam_observed=bool(recursive and manager is not None),
                authority_inputs_mutated=False)
            session._team3_internal_lineage = self
            restore.append(lambda: delattr(session, '_team3_internal_lineage')
                           if getattr(session, '_team3_internal_lineage', None) is self else None)
        except BaseException as error:
            for undo in reversed(restore):
                try:
                    undo()
                except BaseException as restore_error:
                    error.add_note('internal lineage rollback incomplete: '
                                   + type(restore_error).__name__)
            try:
                self.runtime._event(
                    'team3_lineage_install_failed',
                    parents=() if self.started is None else (self.started,),
                    protocol=PROTOCOL, stage='install',
                    error_type=type(error).__name__, before_next_model_send=True)
            except BaseException:
                pass  # The caller sees the original failure; nothing was installed.
            raise

    # -- failure gate --------------------------------------------------------- #

    def _fail(self, stage, error):
        """Remember an observation failure and refuse the next model send.

        The native operation may already have happened (a source registered, an
        artifact version written).  What is lost is the record that makes it
        auditable, so continuing would be a run whose evidence silently omits
        an internal input.  ``before`` checks this flag before every send.
        """
        self.failed = True
        if len(self.failures) < 32:
            self.failures.append(dict(stage=stage, error_type=type(error).__name__))
        try:
            self.runtime._event(
                'team3_lineage_gap',
                parents=() if self.started is None else (self.started,),
                protocol=PROTOCOL, stage=stage,
                error_type=type(error).__name__, before_next_model_send=True)
        except BaseException:
            pass  # Failed health still prevents another model send.

    # -- registration observation --------------------------------------------- #

    def _observe_internal_source(self, source_id, options):
        source = self.store.ledger.get(source_id)
        context = options['context']
        declared = options.get('scheme')
        scheme = source.uri.split('://', 1)[0]
        if declared is not None and declared != scheme:
            raise ValueError('internal source scheme differs from its ledger record')
        if context.agent_id != self.runtime.authority.contract.agent_id:
            raise ValueError('internal source was registered for another agent')
        with self.lock:
            candidates = []
            if scheme == 'summary':
                # The summarizer's own returned text.  Equal summaries are all
                # kept as possible producers; a single call id is recorded only
                # when exactly one candidate exists.
                candidates = [value for value in self.results.values()
                              if value['role'] == 'summarizer'
                              and value['message'].get('content') == source.text]
            parents = [*self.runtime._parents(source.parent_ids),
                       *[self.registered[sid]['event']
                         for sid in source.parent_ids if sid in self.registered],
                       *[candidate['event'] for candidate in candidates]]
            event = self.runtime._event(
                'team3_internal_source', parents=self._parents(parents),
                source_id=source_id, source_digest=digest_json(source.as_dict()),
                scheme=scheme, origin=context.origin,
                operation_id=context.sdk_call_id,
                producer_call_id=(candidates[-1]['call_id']
                                  if len(candidates) == 1 else None),
                producer_candidates=[candidate['call_id'] for candidate in candidates],
                responsibility_scope='unchanged native ledger; internal use is not business authority')
            self.registered[source_id] = dict(event=event, source=source.as_dict())

    def _observe_artifact(self, ref, data, options):
        source = self.store.ledger.get(ref.source_id)
        source_bytes = source.text.encode('utf-8')
        # Only a text artifact whose registered text is byte-identical to the
        # stored data may be called a raw body.  A binary artifact registers a
        # bounded description, and that description must never be presented as
        # the original bytes.
        body_is_source = source_bytes == data
        readback = False
        if body_is_source:
            readback = self.store.get(
                ref, agent_id=self.store.agent_id,
                task_version=self.store.task_version) == data
        context = options['context']
        with self.lock:
            candidates = []
            if body_is_source:
                for observed in self.inputs.values():
                    for field in observed['fields']:
                        if field['sha256'] == ref.sha256 and field['length'] == ref.length:
                            candidates.append(dict(input_event_id=observed['event'],
                                                   path=field['path']))
                if len(candidates) > 64:
                    raise ValueError('artifact input-candidate bound exceeded')
            parents = [*self.runtime._parents(source.parent_ids),
                       *[self.registered[sid]['event']
                         for sid in source.parent_ids if sid in self.registered],
                       *[candidate['input_event_id'] for candidate in candidates]]
            previous = self.latest.get(ref.name) if ref.name else None
            if previous:
                parents.append(self.saved[previous]['event'])
            event = self.runtime._event(
                'team3_artifact_saved', parents=self._parents(parents),
                source_id=source.source_id, source_digest=digest_json(source.as_dict()),
                scheme='artifact', origin=context.origin,
                operation_id=context.sdk_call_id, producer_call_id=None,
                artifact_ref=ref.as_dict(), previous_artifact_id=previous,
                source_text_is_body=body_is_source, body_readback_verified=readback,
                input_candidates=candidates,
                scope='Host archive version and exact byte candidates; version order is not generation causality')
            self.registered[source.source_id] = dict(event=event, source=source.as_dict())
            self.saved[ref.artifact_id] = dict(event=event, ref=ref.as_dict())
            if ref.name:
                self.latest[ref.name] = ref.artifact_id

    # -- child sessions ------------------------------------------------------- #

    def _child_artifacts(self, handles):
        """The child's own HostArtifactStore, found through its real middleware.

        A child graph carries a summarization middleware and, when declared, a
        memory middleware; both hold the *same* store object.  The class name is
        deliberately not the check: the store must be a ``HostArtifactStore``
        serving the child's own runtime and ledger, which is what makes the
        instance identity meaningful.
        """
        runtime = handles.guarded.runtime
        stores = {}
        for middleware in getattr(handles.components, 'middleware', ()) or ():
            store = getattr(middleware, 'store', None)
            if isinstance(store, HostArtifactStore) and store.runtime is runtime:
                stores[id(store)] = store
        if len(stores) != 1:
            raise ValueError('child internal artifact store is not unique')
        store = next(iter(stores.values()))
        if store.ledger is not runtime.authority.ledger:
            raise ValueError('child artifact ledger identity differs')
        return store

    def _build_observed_child(self, build_child, *args, **kwargs):
        handles = build_child(*args, **kwargs)
        try:
            guarded = getattr(handles, 'guarded', None)
            if guarded is None:
                raise ValueError('native child handles required')
            models = tuple(getattr(handles, 'models', ()) or ())
            if not models:
                raise ValueError('child model facades required')
            store = self._child_artifacts(handles)
            observers = [getattr(model.facade, '_input_observer', None)
                         for model in models]
            preexisting = {id(observer.owner): observer.owner for observer in observers
                           if isinstance(observer, _ObservedInput)}
            if preexisting:
                # An already observed child is not wrapped a second time.  Every
                # child facade must carry the same verified observer over this
                # very store; a partial or foreign observer is refused rather
                # than left beside a second one.
                if (len(preexisting) != 1
                        or not all(isinstance(observer, _ObservedInput)
                                   for observer in observers)
                        or next(iter(preexisting.values())).store is not store):
                    raise ValueError('child already carries a conflicting or partial internal observer')
                return handles
            child = SimpleNamespace(guarded=guarded, components=handles.components,
                                    models=models, artifacts=store,
                                    delegation=getattr(guarded, 'delegation', None))
            InternalLineage(child, recursive=True)
            return handles
        except BaseException as error:
            # The child was built but never handed to the launch registry, so
            # nothing else can close it.  Closing the child closes its own
            # runtime/trace; a shared transport stays owned by the parent, and
            # ``DelegationManager.prepare`` remains responsible for the agent
            # slot it took (it sees a failed build and releases it once).
            try:
                handles.guarded.close()
            except BaseException as close_error:
                error.add_note('child cleanup unconfirmed: ' + type(close_error).__name__)
            raise

    # -- helpers -------------------------------------------------------------- #

    def _parents(self, parents):
        parents = list(dict.fromkeys(parents))
        while len(parents) > 32:
            parents = [self.runtime._event('team3_lineage_group',
                                           parents=parents[index:index + 32])
                       for index in range(0, len(parents), 32)]
        return parents


class _ObservedInput:
    """Instance-level composition over the native HostInputObserver.

    The native observer runs first, unchanged, so the API input witness is the
    same object the host would have produced without this add-on.  The extra
    records are audit-only and never join the business source set.
    """

    def __init__(self, owner, native):
        self.owner, self.native = owner, native

    def before(self, request, *, message_ids=None):
        owner = self.owner
        if owner.failed:
            raise ValueError('internal source observer is incomplete; no further model send')
        prepared = self.native.before(request, message_ids=message_ids)
        try:
            self._observe_input(request, prepared)
        except BaseException as error:
            owner._fail('model_input_observation', error)
            raise
        return prepared

    def _observe_input(self, request, prepared):
        owner = self.owner
        # The native observer derived its witness from exactly this projection;
        # using the same function keeps the observed fields the final fields.
        outgoing = dict(prepared['caller'],
                        messages=LocalModelClient._outgoing_messages(prepared['caller']['messages']))
        with owner.lock:
            observed, references = [], []
            leaves = list(_leaves(outgoing))
            fields = [dict(path=list(path),
                           sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                           length=len(text.encode('utf-8')))
                      for path, text in leaves]
            owner.inputs[request.call_id] = dict(event=prepared['event'], fields=fields)
            for path, text in leaves:
                matches = []
                for sid, row in owner.registered.items():
                    source = row['source']
                    if source != owner.store.ledger.get(sid).as_dict():
                        raise ValueError('registered internal responsibility changed')
                    needle = source['text']
                    start = 0
                    while needle and (position := text.find(needle, start)) >= 0:
                        matches.append(dict(
                            source_id=sid, registration_event_id=row['event'],
                            byte_start=len(text[:position].encode('utf-8')),
                            byte_end=len(text[:position + len(needle)].encode('utf-8'))))
                        start = position + len(needle)
                        if len(matches) > 64:
                            raise ValueError('internal lineage match bound exceeded')
                if matches:
                    parents = owner._parents(
                        [prepared['event'], *[match['registration_event_id']
                                              for match in matches]])
                    observed.append(owner.runtime._event(
                        'team3_internal_input', parents=parents,
                        call_id=request.call_id, role=request.role, run_id=request.run_id,
                        input_event_id=prepared['event'],
                        input_witness_event_id=prepared['witness'],
                        path=list(path), matches=matches,
                        scope='observed exact UTF-8 occurrence in the final caller field; equal instances remain possible sources',
                        grants_permission=False))
                refs = []
                for name, artifact_id in owner.latest.items():
                    saved = owner.saved[artifact_id]
                    start = 0
                    while (position := text.find(name, start)) >= 0:
                        refs.append(dict(
                            artifact_id=artifact_id, saved_event_id=saved['event'],
                            byte_start=len(text[:position].encode('utf-8')),
                            byte_end=len(text[:position + len(name)].encode('utf-8'))))
                        start = position + len(name)
                        if len(refs) > 64:
                            raise ValueError('artifact reference bound exceeded')
                if refs:
                    references.append(owner.runtime._event(
                        'team3_artifact_reference',
                        parents=owner._parents(
                            [prepared['event'], *[row['saved_event_id'] for row in refs]]),
                        call_id=request.call_id, run_id=request.run_id, role=request.role,
                        input_event_id=prepared['event'],
                        input_witness_event_id=prepared['witness'],
                        path=list(path), matches=refs, grants_permission=False,
                        scope='exact reference text to the then-current version; original body was not delivered by this observation'))
            prepared['team3_internal_inputs'] = observed
            prepared['team3_artifact_references'] = references

    def after(self, request, prepared, result, exchange):
        self.native.after(request, prepared, result, exchange)
        if prepared is None or result.status != 'ok':
            return
        owner = self.owner
        try:
            with owner.lock:
                parents = owner._parents(
                    [prepared['event'], *prepared.get('team3_internal_inputs', ()),
                     *prepared.get('team3_artifact_references', ())])
                event = owner.runtime._event(
                    'team3_model_result', parents=parents,
                    call_id=request.call_id, run_id=request.run_id, role=request.role,
                    response_sha256=digest_json(result.message),
                    tool_call_ids=[call['id']
                                   for call in result.message.get('tool_calls', [])],
                    scope='actual returned model message; subsequent dependency is conservative')
                owner.results[request.call_id] = dict(
                    event=event, call_id=request.call_id, role=request.role,
                    message=result.message)
        except BaseException as error:
            owner._fail('model_result_observation', error)
            raise


def install_internal_lineage(session, *, recursive=True):
    """Install one verified observer on a freshly built session.

    Call sites: after the real session construction completes and before the
    first ``invoke``/``resume`` and before any internal text or artifact is
    created.  A second call on the same session is refused; a failure restores
    every replaced instance attribute.  The caller should close the session if
    installation fails, because the configured observation is then absent.
    """
    return InternalLineage(session, recursive=recursive)
