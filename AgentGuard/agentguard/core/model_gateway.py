"""The one in-process entry point to a model (plan 2.1 and B1).

Every caller - agent loop, reviewer, summarizer, child sub-agent - reaches a
model through a facade obtained from a :class:`ModelGateway`. The gateway owns
three guarantees a caller cannot opt out of:

1. **No retry.** One facade call is exactly one adapter call. A failed call is
   returned as a value; the transport is never re-driven.
2. **No fallback.** The adapter is chosen by the profile resolved from
   configuration. If it cannot be built, the call fails; no other adapter is
   substituted, because that would change what the receipt refers to.
3. **One receipt per call, written once.** A call id is sealed when its receipt
   is recorded. A duplicate or late outcome for the same call id is refused
   rather than allowed to overwrite the first, so a late response can never
   rewrite history.

Switching adapters is a configuration change only: callers depend on
``ModelRequest`` and on the message dict they get back, never on an adapter id.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from threading import local

from . import full_config, model_providers
from .model_contract import (
    RECEIPT_VERSION, ModelCallResult, ModelContractError, ModelRequest, ModelDecisionRequest,
    build_receipt, canonical_json, digest_json, parse_bounded_json, utc_now, wire_json,
)
from .model_providers import (
    ADAPTER_EXISTING_API, ProviderError, build_adapter, is_capacity_failure,
)

_ROUTED_ROLES = ('planner', 'reviewer', 'summarizer', 'child')


class GatewayError(ModelContractError):
    """The gateway could not be constructed or driven as configured."""


class GatewayCapacityError(GatewayError):
    """A call failed because its input did not fit the declared capacity.

    The subclass exists so a caller that is allowed to re-plan an oversized
    input can recognise this failure without matching on message text. It is
    raised only for a failure the adapter recorded as a recognised capacity
    verdict, and the receipt is written before the exception in every case, so
    the failed call keeps its own identity either way.
    """


@dataclass(frozen=True)
class FacadeIdentity:
    role: str
    agent_id: str
    run_id: str
    serial: int

    def call_id(self, index: int) -> str:
        return '%s/%s/%s/%d/%d' % (self.run_id, self.role, self.agent_id,
                                   self.serial, index)


class ModelChatFacade:
    """The legacy-shaped surface: ``chat(messages, tools=None, schema=None)``.

    It raises on a failed call, because that is what existing callers expect,
    but the failure is always recorded as a receipt first. A facade keeps its
    own receipt list, so two facades running in parallel cannot observe each
    other's calls.

    It also answers the legacy read-back questions -- which raw exchange, which
    response metadata, which reference tokenizer -- from the call this facade
    made, held per calling thread. A facade may share a provider client with
    another role's facade, so a global ``last_*`` field on that client would
    answer with a sibling's call.
    """

    def __init__(self, gateway: 'ModelGateway', identity: FacadeIdentity):
        self._gateway = gateway
        self._identity = identity
        self._receipts: list = []
        self._witness: list = []
        self._index = 0
        self._call = local()
        self._input_observer = None  # Installed only by the trusted SDK composition root.

    @property
    def identity(self) -> FacadeIdentity:
        return self._identity

    @property
    def call_count(self) -> int:
        return self._index

    @property
    def last_api_exchange(self):
        """The raw exchange of the call this thread made, or None.

        Callers of the existing reviewer read this to bind its verdict to the
        request that was actually sent, so it has to be the exchange of the
        reviewer's own call and nothing else.
        """
        return getattr(self._call, 'exchange', None)

    @property
    def last_response_metadata(self) -> dict:
        return dict(getattr(self._call, 'metadata', None) or {})

    @property
    def input_tokenizer(self):
        """The provider client's reference tokenizer, when it has one.

        The tokenizer is a pure function of the deployment, not of a call, so
        reading it from the shared client is safe where reading a call's record
        from it is not. A facade over an adapter that drives no provider client
        has none, which is a declared limitation rather than a silent success.
        """
        client = self._provider_client()
        return None if client is None else getattr(client, 'input_tokenizer', None)

    def observe_input_tokens(self, bindings, ledger, **kwargs):
        """Attribute host text to this facade's own call.

        The exchange is named explicitly rather than left to the client's own
        most-recent reading, which belongs to whichever role called last on a
        client the two facades share.
        """
        client = self._provider_client()
        if client is None:
            return None
        kwargs.setdefault('exchange', self.last_api_exchange)
        return client.observe_input_tokens(bindings, ledger, **kwargs)

    def receipts(self) -> tuple:
        """Only this facade's receipts, in call order."""
        return tuple(self._receipts)

    def witness(self) -> tuple:
        """What each call actually sent, in call order.

        A receipt is what the host can prove about a call after the fact; this
        is the input itself. F2 needs both: the SDK assembles its messages
        through middleware the host did not write, so "the messages the model
        was given" is only checkable at the call site rather than against what
        the host believes it passed in. The values are the canonical JSON the
        request was built from, so a later mutation of a caller's list cannot
        rewrite what the run is said to have sent.
        """
        return tuple(dict(row) for row in self._witness)

    def chat(self, messages, tools=None, response_schema=None, *, controls=None,
             source_bindings=None, _input_message_ids=None) -> dict:
        request = ModelRequest(
            call_id=self._identity.call_id(self._index),
            profile_id=self._gateway.profile_for(self._identity.role).profile_id,
            role=self._identity.role,
            agent_id=self._identity.agent_id,
            run_id=self._identity.run_id,
            # The wire keeps the caller's own key order. Digests sort keys, so
            # the identity of the call is order-independent; the request that
            # reaches the provider is not. Re-serialising a caller's schema in
            # sorted order would hand existing-v5 a different input than the
            # direct path sends and then call the two equivalent.
            messages_json=wire_json(messages),
            tools_json=wire_json(tools),
            response_schema_json=wire_json(response_schema),
            controls_json=wire_json(dict(controls or {})),
            source_bindings_json=wire_json(dict(source_bindings or {})),
        )
        self._index += 1
        self._witness.append({'call_id': request.call_id,
                              'messages_json': request.messages_json,
                              'tools_json': request.tools_json,
                              'response_schema_json': request.response_schema_json,
                              'controls_json': request.controls_json,
                              'source_bindings_json': request.source_bindings_json})
        self._call.exchange = None
        self._call.metadata = {}
        prepared = None
        def before_dispatch():
            nonlocal prepared
            if _input_message_ids is None:
                prepared = self._input_observer.before(request)
            else:
                prepared = self._input_observer.before(request, message_ids=_input_message_ids)
        result = self._gateway.call(request, _before_dispatch=(None if self._input_observer is None else before_dispatch))
        evidence = self._gateway.provider_evidence_for(request.call_id)
        exchange = getattr(evidence, 'exchange', None)
        self._call.exchange = exchange
        self._call.metadata = dict(getattr(evidence, 'metadata', None) or {})
        self._receipts.append(result.receipt)
        if self._input_observer is not None:
            self._input_observer.after(request, prepared, result, exchange)
        if (exchange is None and self._provider_client() is not None
                and result.receipt.get('send_state') == 'sent'):
            # Fail closed rather than report a sent call as evidence-free: a
            # facade whose adapter drives a provider client has to be able to
            # show what it sent, or the reviewer's match check has nothing to
            # compare and would silently keep the parent trace.
            raise GatewayError('a sent call kept no raw provider exchange for '
                               + request.call_id)
        if result.status != 'ok':
            error = result.error_type or result.status
            if is_capacity_failure(result.error_type):
                raise GatewayCapacityError(
                    'model call failed (%s); no retry attempted' % error)
            raise GatewayError('model call failed (%s); no retry attempted' % error)
        return result.message

    def decide(self, *, state, questions, source_bindings=None):
        if self._identity.role != 'reviewer':
            raise GatewayError('typed decisions require the reviewer route')
        request = ModelDecisionRequest(self._identity.call_id(self._index),
            self._gateway.profile_for('reviewer').profile_id, 'reviewer',
            self._identity.agent_id, self._identity.run_id,
            canonical_json(state), canonical_json(questions), '{}',
            canonical_json(dict(source_bindings or {})))
        self._index += 1
        self._witness.append({key: getattr(request, key) for key in (
            'call_id', 'state_json', 'questions_json', 'controls_json', 'source_bindings_json')})
        self._call.exchange = None
        self._call.metadata = {}
        result = self._gateway.call(request)
        self._receipts.append(result.receipt)
        evidence = self._gateway.provider_evidence_for(request.call_id)
        self._call.metadata = dict(getattr(evidence, 'metadata', None) or {})
        if result.status != 'ok':
            raise GatewayError('typed decision failed (%s); no retry attempted' % result.error_type)
        return result.message

    def _provider_client(self):
        """The provider client behind this facade's adapter, if it drives one."""
        adapter = self._gateway.adapter_for(self._identity.role)
        return getattr(adapter, 'exchange_source', None)


class ModelGateway:
    """Resolves profiles, builds adapters once, and records every call."""

    def __init__(self, profiles: dict, adapters: dict, *, receipt_sink=None,
                 capability_probe=None, capacity_profile='legacy-v1'):
        if capacity_profile not in full_config.CAPACITY_PROFILES:
            raise GatewayError('unknown host capacity profile')
        if set(profiles) != set(adapters):
            raise GatewayError('every routed profile must have exactly one adapter')
        unknown = set(profiles) - set(_ROUTED_ROLES)
        if unknown:
            raise GatewayError('unrouted role(s): ' + ','.join(sorted(unknown)))
        self._profiles = profiles
        self._adapters = adapters
        self._sink = receipt_sink
        self._probe = capability_probe
        self._capacity_profile = capacity_profile
        self._records: dict = {}
        self._order: list = []
        self._evidence: dict = {}
        self._facade_serial = 0

    # -- construction ------------------------------------------------------- #

    @classmethod
    def from_config(cls, host_config: dict, *, root: Path, credentials=None,
                    receipt_sink=None, capability_probe=None, profile_ids=None):
        """Build from the resolved host configuration.

        ``profile_ids`` optionally restricts and reorders which profiles are
        built, which is how a test proves that switching adapters needs only a
        profile change.
        """
        routes = full_config.load_model_routes(host_config['model_routes_path'], root=root)
        wanted = set(routes['routes'].values()) if profile_ids is None else set(profile_ids)
        missing = wanted - set(routes['profiles'])
        if missing:
            raise GatewayError('the route table does not define: ' + ','.join(sorted(missing)))
        profiles = {}
        adapters = {}
        capacity = host_config.get('capacity_profile', 'legacy-v1')
        from .api_capacity import capacity_scope
        for role, profile_id in routes['routes'].items():
            if role not in _ROUTED_ROLES:
                raise GatewayError('route table names an unrouted role: ' + role)
            if profile_id not in wanted:
                continue
            profile = _resolve_profile(routes['profiles'][profile_id], profile_id, root=root)
            profiles[role] = profile
            with capacity_scope(capacity):
                adapters[role] = build_adapter(profile, root=root, credentials=credentials)
        if len(profiles) != len(adapters):
            raise GatewayError('profile/adapter resolution diverged')
        return cls(profiles, adapters, receipt_sink=receipt_sink,
                   capability_probe=capability_probe, capacity_profile=capacity)

    # -- accessors ---------------------------------------------------------- #

    def profile_for(self, role: str) -> model_providers.ModelProfile:
        if role not in self._profiles:
            raise GatewayError('no profile is routed for role: ' + str(role))
        return self._profiles[role]

    def adapter_for(self, role: str):
        if role not in self._adapters:
            raise GatewayError('no adapter is routed for role: ' + str(role))
        return self._adapters[role]

    def capabilities(self, role: str) -> dict:
        """Declared capabilities, upgraded to 'probed' only by a real probe."""
        declared = self.adapter_for(role).capabilities()
        if self._probe is None:
            return declared
        observed = self._probe(role, declared)
        if observed is None:
            return declared
        return {**declared, **observed}

    def records(self) -> tuple:
        return tuple(self._records[key] for key in self._order)

    def provider_evidence_for(self, call_id: str):
        """The adapter's own record of the call with this id, or None.

        Keyed by call id rather than kept as a single "last" value, so a facade
        running beside another one reads back its own call even if the other
        finished later.
        """
        return self._evidence.get(call_id)

    def receipt_sink(self) -> tuple:
        return self.records()

    def facade(self, role: str, *, agent_id: str, run_id: str) -> ModelChatFacade:
        """A fresh facade. Two facades never share a call id or a receipt list.

        A facade is the host stating that this role is wired for this run, so an
        unrouted role is refused here rather than at its first call. Otherwise a
        role the route table never authorised would be reported as a wired route
        in the run's model evidence, and would only fail once the run was under
        way.
        """
        self.adapter_for(role)  # raises for a role with no route
        self._facade_serial += 1
        return ModelChatFacade(self, FacadeIdentity(role=role, agent_id=agent_id,
                                                    run_id=run_id,
                                                    serial=self._facade_serial))

    # -- the single call path ----------------------------------------------- #

    def call(self, request: ModelRequest, *, _before_dispatch=None) -> ModelCallResult:
        from .api_capacity import capacity_scope
        from agentguard.agent.model_calls import role_scope
        # Enter on the actual SDK caller thread, not only at construction.
        # The API transport copies this context into its bounded I/O worker.
        with capacity_scope(self._capacity_profile), role_scope(getattr(request,'role',None)):
            return self._call_scoped(request, _before_dispatch=_before_dispatch)

    def _call_scoped(self, request: ModelRequest, *, _before_dispatch=None) -> ModelCallResult:
        if not isinstance(request, (ModelRequest, ModelDecisionRequest)):
            raise GatewayError('a ModelRequest is required')
        if request.call_id in self._records:
            # A late or duplicated outcome must never overwrite a sealed one.
            raise GatewayError('call id already sealed: ' + request.call_id)
        profile = self.profile_for(request.role)
        adapter = self.adapter_for(request.role)
        started = utc_now()
        outcome = None
        failure = None
        adapter_attempted = False
        try:
            if _before_dispatch is not None:
                _before_dispatch()
            adapter_attempted = True
            outcome = adapter.invoke(profile, request)
        except ProviderError as error:
            failure = type(error).__name__
        except ModelContractError as error:
            failure = type(error).__name__
        except Exception as error:  # an adapter may not crash the host
            failure = type(error).__name__

        if outcome is None:
            # No outcome came back, but the adapter may still be able to say
            # whether the request reached the transport. Recording that instead
            # of assuming it did not keeps the receipt from claiming a smaller
            # exposure than the run actually had.
            evidence = self._evidence_after_failure(adapter) if adapter_attempted else None
            sent = bool(getattr(evidence, 'sent', False))
            receipt = build_receipt(
                call_id=request.call_id, profile_id=profile.profile_id, role=request.role,
                agent_id=request.agent_id, run_id=request.run_id,
                adapter_id=adapter.adapter_id,
                config_sha256=self._config_digest(profile, adapter),
                model_identity=adapter.info.identity(),
                # No raw content is stored for a call, so both references stay
                # null; the wire the request was built from is identified by the
                # digest of its exact bytes instead.
                caller_sha256=request.caller_sha256, request_sha256=request.request_sha256,
                request_ref=None, response_ref=None,
                source_bindings_ref=digest_json(request.source_bindings),
                status='error', error_type=failure,
                send_state='sent' if sent else 'not_sent',
                response_origin=None, started_at=started, finished_at=utc_now(),
                transport_closed=True, evidence_scope='not_run',
                token_scope={'evidence': 'none', 'failure': failure})
            return self._seal(request, ModelCallResult('error', None,
                                                       canonical_json(receipt), failure),
                              evidence=evidence)

        message_json = None if outcome.message is None else canonical_json(outcome.message)
        result = ModelCallResult(
            status=outcome.status, message_json=message_json,
            receipt_json=canonical_json(build_receipt(
                call_id=request.call_id, profile_id=profile.profile_id, role=request.role,
                agent_id=request.agent_id, run_id=request.run_id,
                adapter_id=adapter.adapter_id,
                config_sha256=self._config_digest(profile, adapter),
                model_identity=adapter.info.identity(),
                caller_sha256=request.caller_sha256,
                # For a sent call the adapter reports the digest of the exact
                # bytes it handed the transport; the canonical digest of the
                # request is what identifies the call itself. The two are not
                # interchangeable and neither replaces the other.
                request_sha256=outcome.request_sha256 or request.request_sha256,
                response_sha256=outcome.response_sha256,
                request_ref=None, response_ref=None,
                source_bindings_ref=digest_json(request.source_bindings),
                status=outcome.status, error_type=outcome.error_type,
                send_state=outcome.send_state, response_origin=outcome.response_origin,
                started_at=started, finished_at=utc_now(), transport_closed=outcome.transport_closed,
                evidence_scope='provided', token_scope=outcome.token_scope,
                usage=outcome.usage)),
            error_type=outcome.error_type)
        return self._seal(request, result, evidence=outcome.provider_evidence)

    def _evidence_after_failure(self, adapter):
        """What the adapter can still say about a call that raised out of ``invoke``.

        An adapter that drives a provider client exposes it, and that client
        keeps its record per calling thread, keyed to the call it was told to
        begin. So this is the record of the call that just failed. It is None
        for an adapter that drives no client, which is a declared limitation
        rather than a claim that nothing was sent.
        """
        source = getattr(adapter, 'exchange_source', None)
        reader = getattr(source, 'evidence_of_last_call', None)
        return None if reader is None else reader()

    def _seal(self, request: ModelRequest, result: ModelCallResult, *,
              evidence=None) -> ModelCallResult:
        if request.call_id in self._records:
            raise GatewayError('call id already sealed: ' + request.call_id)
        self._records[request.call_id] = result
        self._order.append(request.call_id)
        self._evidence[request.call_id] = evidence
        if self._sink is not None:
            self._sink(dict(result.receipt))
        return result

    def _config_digest(self, profile, adapter) -> str:
        """Identity of the effective adapter configuration.

        The config bytes were digested by the trusted loader; binding that to
        the adapter id means a receipt cannot match a different wire format.
        """
        identity = {'profile_id': profile.profile_id,
                            'adapter': adapter.adapter_id,
                            'deployment': profile.deployment,
                            'alignment_variant': profile.alignment_variant,
                            'config_sha256': profile.config_sha256}
        if self._capacity_profile != 'legacy-v1':
            identity['capacity_profile'] = self._capacity_profile
        return digest_json(identity)


def _stringify(value):
    """Configuration digests must not depend on Path repr or object identity."""
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _stringify(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_stringify(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


_NORMALIZED_PROFILE_FIELDS = frozenset({'profile_id', 'adapter', 'config_path',
                                        'config_sha256', 'deployment', 'alignment_variant'})


def _resolve_profile(raw: dict, profile_id: str, *, root: Path):
    """Consume one already-normalized route target from the trusted loader.

    ``load_model_routes`` has validated the adapter, deployment, alignment
    variant and pushed the config bytes through the canonical digest. Re-checking
    here would be a second, weaker copy of the same rules, so this only refuses
    a shape it does not recognise and reads the referenced config document.
    """
    if type(raw) is not dict or set(raw) != _NORMALIZED_PROFILE_FIELDS:
        raise GatewayError('model routes were not produced by the trusted loader')
    if raw['profile_id'] != profile_id:
        raise GatewayError('profile identity mismatch for ' + profile_id)
    path = full_config.resolve_host_path(root, raw['config_path'], 'config_path')
    if not path.is_file():
        raise GatewayError('profile config is missing: ' + profile_id)
    config = full_config.load_json_document(path)
    if not isinstance(config, dict):
        raise GatewayError('profile %s config must be an object' % profile_id)
    return model_providers.ModelProfile(
        profile_id=profile_id, adapter=raw['adapter'], deployment=raw['deployment'],
        alignment_variant=raw['alignment_variant'], config_path=path,
        config_sha256=raw['config_sha256'], declared_capabilities={}, config=config)


def gateway_for_host(host_config: dict, *, root: Path, credentials=None,
                     receipt_sink=None, capability_probe=None) -> ModelGateway:
    """The construction F2 uses. Refuses a live plan paired with a scripted profile."""
    routes = full_config.load_model_routes(host_config['model_routes_path'], root=root)
    full_config.assert_execution_kind_matches(routes, host_config['execution_kind'])
    gateway = ModelGateway.from_config(host_config, root=root, credentials=credentials,
                                       receipt_sink=receipt_sink,
                                       capability_probe=capability_probe)
    _reject_mixed_deployments(gateway, host_config['execution_kind'])
    return gateway


def _reject_mixed_deployments(gateway: ModelGateway, execution_kind: str) -> None:
    """One run is either live or scripted. A mixed set cannot be interpreted."""
    deployments = {gateway.profile_for(role).deployment for role in _ROUTED_ROLES
                   if role in gateway._profiles}
    if len(deployments) > 1:
        raise GatewayError('a run may not mix deployments: ' + ','.join(sorted(deployments)))
    expected = 'scripted' if execution_kind == 'scripted' else 'remote-api'
    if deployments and deployments != {expected}:
        raise GatewayError('execution kind %s requires %s profiles'
                           % (execution_kind, expected))


def receipt_schema_version() -> str:
    return RECEIPT_VERSION


def assert_receipt_is_bounded(receipt_json: str) -> dict:
    """Parse a receipt and confirm it is the recorded schema, not something else."""
    receipt = parse_bounded_json(receipt_json, label='receipt')
    if receipt.get('schema_version') != RECEIPT_VERSION:
        raise GatewayError('receipt schema version mismatch')
    return receipt
