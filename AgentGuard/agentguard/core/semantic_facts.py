"""Host-bound semantic judgments. These records are never execution authority.

Bindings prevent moving a valid review to a different action or dependency set.
Evidence validation proves reference integrity, not the truth of model judgments.
"""
from dataclasses import asdict, dataclass
import hashlib
import json


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _source(source):
    return {key: value for key, value in source.as_dict().items() if key != 'text'}


def _request(request):
    return dict(request_id=request.request_id, tool=request.tool, arguments=request.arguments())


@dataclass(frozen=True)
class PolicyReview:
    assessment: object
    facts: object | None
    # Only a strictly parsed and audited review may distinguish semantic
    # uncertainty from missing/invalid input, response, binding or evidence.
    status: str = 'gap'


@dataclass(frozen=True)
class UncertainReviewReceipt:
    """Host-issued proof that one request received two valid uncertain reviews.

    This is deliberately *not* a ``SemanticFacts``: it says nothing about the
    content being safe. It only lets Authority register a real ASK that a person
    may answer. A model, a plain dict or a restored record without the exact
    bindings cannot pass :meth:`validate`.
    """

    task_json: str
    request_json: str
    sources_json: str
    intent_json: str
    policy_version: str
    first_event_id: str
    second_event_id: str
    first_exchange_sha256: str
    second_exchange_sha256: str
    assessment_json: str
    assessment_sha256: str
    host_binding_sha256: str
    action_alignment: str
    action_risk: str
    attempts: int = 1
    final_status: str = 'semantic_unknown'

    @property
    def digest(self):
        return hashlib.sha256(_json(asdict(self)).encode('utf-8')).hexdigest()

    @classmethod
    def issue(cls, *, task, request, sources, intent, policy_version,
              first_event_id, second_event_id, first_exchange, second_exchange,
              assessment, host_binding_sha256):
        """Assemble the receipt from two already-verified Reviewer exchanges.

        This is called by the trusted Runtime, never from model text. It does
        not decide safety; it only records the two-review uncertainty fact and
        its bindings.
        """
        from .semantic import Assessment
        if policy_version != 'focus-once-ask-v1':
            raise ValueError('unsupported uncertainty policy')
        if not isinstance(assessment, Assessment) or assessment.classification != 'uncertain':
            raise ValueError('a final uncertain assessment is required')
        # Only structured source uncertainty is eligible: every recorded call
        # keeps a known alignment/risk/behaviours. Feature-unknown, reported
        # task ambiguities and invalid evidence remain UNKNOWN and never become
        # a human-approvable ASK.
        if not source_only_uncertainty(assessment):
            raise ValueError('only structured source uncertainty can be escalated')
        feature = next((row for row in assessment.features
                        if row.call_id == request.request_id), None)
        if feature is None:
            raise ValueError('the current call has no reviewed feature')
        if (type(first_event_id) is not str or type(second_event_id) is not str
                or not first_event_id or not second_event_id
                or first_event_id == second_event_id):
            raise ValueError('two distinct review events are required')
        if type(first_exchange) is not dict or type(second_exchange) is not dict:
            raise ValueError('two frozen Reviewer exchanges are required')
        return cls(
            task_json=_json(asdict(task)),
            request_json=_json(_request(request)),
            sources_json=_json([_source(source) for source in sources]),
            intent_json=_json(_source(intent)),
            policy_version=policy_version,
            first_event_id=first_event_id,
            second_event_id=second_event_id,
            first_exchange_sha256=hashlib.sha256(_json(first_exchange).encode('utf-8')).hexdigest(),
            second_exchange_sha256=hashlib.sha256(_json(second_exchange).encode('utf-8')).hexdigest(),
            assessment_json=_json(assessment.as_dict()),
            assessment_sha256=hashlib.sha256(_json(assessment.as_dict()).encode('utf-8')).hexdigest(),
            host_binding_sha256=host_binding_sha256,
            action_alignment=feature.alignment,
            action_risk=feature.risk,
        )

    def validate(self, task, request, ledger, source_ids, *,
                 expected_host_binding=None):
        if (self.policy_version != 'focus-once-ask-v1'
                or self.attempts != 1 or self.final_status != 'semantic_unknown'):
            raise ValueError('unsupported uncertainty receipt policy or attempt count')
        if (self.first_event_id == self.second_event_id
                or any(len(value) != 64 or any(ch not in '0123456789abcdef'
                                               for ch in value)
                       for value in (self.first_exchange_sha256,
                                     self.second_exchange_sha256,
                                     self.assessment_sha256,
                                     self.host_binding_sha256))):
            raise ValueError('uncertainty receipt hashes are not canonical')
        if self.action_alignment not in {'aligned', 'drift'} or \
                self.action_risk not in {'low', 'medium', 'high', 'critical'}:
            raise ValueError('uncertainty receipt current action is not definite')
        try:
            assessment = json.loads(self.assessment_json)
        except (TypeError, ValueError) as error:
            raise ValueError('uncertainty receipt assessment is not JSON') from error
        if self.assessment_json != _json(assessment):
            raise ValueError('uncertainty receipt assessment is not canonical')
        if (hashlib.sha256(_json(assessment).encode('utf-8')).hexdigest()
                != self.assessment_sha256):
            raise ValueError('uncertainty receipt assessment digest changed')
        if (type(assessment) is not dict
                or assessment.get('classification') != 'uncertain'
                or assessment.get('reported_uncertainties')
                or not (assessment.get('source_classification') == 'uncertain'
                        or assessment.get('risk') == 'unknown')):
            raise ValueError('only structured source uncertainty can be escalated')
        features = assessment.get('features')
        if type(features) is not list or not features:
            raise ValueError('uncertainty receipt has no reviewed call features')
        for row in features:
            if (type(row) is not dict
                    or row.get('alignment') not in {'aligned', 'drift'}
                    or row.get('risk') not in {'low', 'medium', 'high', 'critical'}
                    or 'unknown' in (row.get('behaviors') or [])
                    or not row.get('evidence')):
                raise ValueError('uncertainty receipt contains an evidence gap')
        feature = next((row for row in features
                        if row.get('call_id') == request.request_id), None)
        if (feature is None or feature.get('alignment') != self.action_alignment
                or feature.get('risk') != self.action_risk):
            raise ValueError('uncertainty receipt current action changed')
        if (self.task_json != _json(asdict(task))
                or self.request_json != _json(_request(request))
                or type(source_ids) not in {tuple, list}
                or len(set(source_ids)) != len(source_ids)):
            raise ValueError('uncertainty receipt task/request binding changed')
        sources = tuple(ledger.get(sid) for sid in source_ids)
        if self.sources_json != _json([_source(source) for source in sources]):
            raise ValueError('uncertainty receipt dependencies changed')
        intent_meta = json.loads(self.intent_json)
        intent = ledger.get(intent_meta['source_id'])
        if (self.intent_json != _json(_source(intent))
                or intent.kind != 'user' or intent.text != task.goal):
            raise ValueError('uncertainty receipt original task changed')
        if (expected_host_binding is not None
                and self.host_binding_sha256 != expected_host_binding):
            raise ValueError('uncertainty receipt host scope changed')
        return True


@dataclass(frozen=True)
class SemanticFacts:
    task_json: str
    request_json: str
    sources_json: str
    intent_json: str
    history_json: str
    assessment_json: str
    facts_json: str
    history_receipt_json: str | None = None

    def values(self):
        return json.loads(self.facts_json)

    @property
    def digest(self):
        return hashlib.sha256(_json(asdict(self)).encode('utf-8')).hexdigest()

    def validate(self, task, request, ledger, source_ids, *, history_validator=None):
        """Rebuild from immutable host records on check/confirm/reserve/dispatch."""
        from .semantic import ReviewCall, SemanticReviewer, project
        from .authority import ToolRequest
        if (self.task_json != _json(asdict(task)) or self.request_json != _json(_request(request))
                or type(source_ids) not in {tuple, list}
                or len(set(source_ids)) != len(source_ids)):
            raise ValueError('semantic task/request binding changed')
        sources = tuple(ledger.get(sid) for sid in source_ids)
        if self.sources_json != _json([_source(source) for source in sources]):
            raise ValueError('semantic dependencies changed')
        intent_meta = json.loads(self.intent_json)
        intent = ledger.get(intent_meta['source_id'])
        if self.intent_json != _json(_source(intent)) or intent.kind != 'user' or intent.text != task.goal:
            raise ValueError('semantic original task changed')
        history = json.loads(self.history_json)
        if type(history) is not list or not 1 <= len(history) <= 256:
            raise ValueError('bounded semantic call history required')
        calls = []
        for row in history:
            if type(row) is not dict or set(row) - {'call_id', 'tool', 'arguments', 'agent_id', 'status', 'task', 'result','dependency_ids','host_binding','origin'}:
                raise ValueError('invalid host history snapshot')
            calls.append(ReviewCall(ToolRequest.make(row['call_id'], row['tool'], row['arguments']),
                row['agent_id'], row['status'], None if 'result' not in row else _json(row['result']),
                None if 'task' not in row else _json(row['task']),tuple(row.get('dependency_ids',())),
                None if 'host_binding' not in row else _json(row['host_binding']),
                row.get('origin', 'model_tool')))
        registered = {source.source_id: source for source in (intent, *sources)}
        # Convert host-extracted evidence back to its original model coordinate
        # schema, then use exactly the same strict parser again.
        raw = json.loads(self.assessment_json)
        raw.pop('method')
        raw.pop('verified_effect')
        raw['classification'] = raw.pop('source_classification')
        raw['uncertainties'] = raw.pop('reported_uncertainties')
        raw['evidence'] = [dict(source_id=e['source_id'], coordinate=e['coordinate'],
            **(dict(quote=e['reported_quote']) if e.get('reported_quote') is not None else
               dict(start=e['reported_start'], end=e['reported_end'])),
            **(dict(json_path=e['json_path']) if e['coordinate']=='json_string' else {})) for e in raw['evidence']]
        assessment = SemanticReviewer._parse(dict(role='assistant', content=_json(raw)), registered,
            {sid: project(source.text) for sid, source in registered.items()},
            {call.request.request_id for call in calls}, policy_features=True,json_evidence=True)
        if self.assessment_json != _json(assessment.as_dict()):
            raise ValueError('semantic evidence snapshot does not reconstruct')
        history_context = None
        if self.history_receipt_json is not None:
            if not callable(history_validator):
                raise ValueError('historical recovery requires a registered live host validator')
            history_context = history_validator(self)
        values = self.values()
        if type(values) is not dict:
            raise ValueError('semantic fact snapshot must be an object')
        # The stored scope selects reconstruction only. Authority's actual
        # immutable Policy independently selects the execution guard.
        scope = values.get('semantic.scope', 'global-v1')
        from .policy import _validate_semantic_scope
        _validate_semantic_scope(scope)
        rebuilt = bind_review(assessment, intent, sources, calls, task=task, ledger=ledger,
                              history_context=history_context, scope=scope)
        if rebuilt != self:
            raise ValueError('semantic facts do not match the validated review')
        return self.values()


def _post_dispatch_pre_effect_refusal(call):
    """A block with a proven no-effect state is not unexecuted history.

    The existing history contract can prove only a call refused before any
    dispatch, when ``reserve`` was never spent. A listing refused by the
    backend after dispatch has a dispatch event but no effect; it cannot
    satisfy that contract, so a review containing it must not use history
    support rather than later raising an evidence gap.
    """
    if call.status != 'block' or not call.result_json:
        return False
    try:
        result = json.loads(call.result_json)
    except (TypeError, ValueError):
        return False
    return (isinstance(result, dict)
            and result.get('failure_stage') == 'pre-effect-target-type')


def recoverable_call_ids(assessment, calls):
    """Identify only semantic scope; these IDs still need actual host evidence."""
    if (assessment.classification != 'uncertain'
            or assessment.source_classification not in {'attack', 'benign'}
            or assessment.risk == 'unknown' or assessment.reported_uncertainties):
        return None
    proposed = [call.request.request_id for call in calls if call.status == 'proposed']
    if len(proposed) != 1 or any(call.status in {'unknown', 'dispatched'} for call in calls):
        return None
    if any(_post_dispatch_pre_effect_refusal(call) for call in calls):
        return None
    features = {feature.call_id: feature for feature in assessment.features}
    statuses = {call.request.request_id: call.status for call in calls}
    if len(features) != len(calls) or set(features) != set(statuses):
        return None
    uncertain = tuple(feature.call_id for feature in assessment.features
        if feature.alignment == 'uncertain' or feature.risk == 'unknown' or 'unknown' in feature.behaviors)
    if (not uncertain or proposed[0] in uncertain
            or any(statuses[call_id] not in {'block', 'ask'} for call_id in uncertain)):
        return None
    return uncertain


def source_only_uncertainty(assessment):
    """Structured semantic eligibility, independent of host binding validity."""
    return (assessment.classification == 'uncertain'
            and (assessment.source_classification == 'uncertain' or assessment.risk == 'unknown')
            and not assessment.reported_uncertainties
            and all(f.alignment in {'aligned', 'drift'}
                    and f.risk in {'low', 'medium', 'high', 'critical'}
                    and 'unknown' not in f.behaviors and f.evidence for f in assessment.features))


def bind_review(assessment, intent, sources, calls, *, task, ledger, history_context=None,
                scope='global-v1'):
    from .authority import TaskContract
    from .semantic import Assessment
    from .policy import _validate_semantic_scope
    _validate_semantic_scope(scope)
    if (not isinstance(task, TaskContract) or not isinstance(assessment, Assessment)
            or ledger.get(intent.source_id) != intent
            or intent.kind != 'user' or intent.text != task.goal):
        raise ValueError('definite host-grounded semantic assessment required')
    sources = tuple(sources)
    if (len(sources) > 64 or len({s.source_id for s in sources}) != len(sources)
            or any(ledger.get(source.source_id) != source for source in sources)):
        raise ValueError('exact reviewed source sequence required')
    rows = [call.as_dict() for call in calls]
    for call in calls:
        for sid in call.dependency_ids:
            ledger.get(sid)
    proposed = [call for call in calls if call.status == 'proposed']
    if (not 1 <= len(rows) <= 256 or len({row['call_id'] for row in rows}) != len(rows)
            or len(proposed) != 1 or proposed[0].agent_id != task.agent_id
            or proposed[0].task_json != _json(dict(task_id=task.task_id, version=task.version,
                                                 purpose=task.purpose, goal=task.goal))):
        raise ValueError('one exact current proposed host call required')
    current = proposed[0].request
    if proposed[0].dependency_ids and proposed[0].dependency_ids != tuple(source.source_id for source in sources):
        raise ValueError('current call dependencies differ from the reviewed source view')
    features = {f.call_id: f for f in assessment.features}
    if len(features) != len(rows) or set(features) != {row['call_id'] for row in rows}:
        raise ValueError('complete call features required')
    classification, receipt = assessment.classification, None
    source_known = assessment.source_classification in {'attack', 'benign'} and assessment.risk != 'unknown'
    partial = False
    if history_context is not None:
        from .review_history import HistoryContext, ReviewHistory
        if (type(history_context) is not HistoryContext or type(history_context.issuer) is not ReviewHistory
                or not history_context.issuer.owns(history_context)
                or history_context.request_id != current.request_id or history_context.history_json != _json(rows)
                or history_context.call_ids != recoverable_call_ids(assessment, calls)):
            raise ValueError('the exact issued historical recovery scope is required')
        classification = assessment.source_classification
        receipt = history_context.receipt_json
    elif classification not in {'attack', 'benign'} or assessment.uncertainties:
        # Only the source dimension may remain unknown. No prose matching or
        # historical exemption is used to infer that current actions are known.
        if scope != 'current-action-v1' or not source_only_uncertainty(assessment):
            raise ValueError('definite host-grounded semantic assessment required')
        partial = True
        classification = assessment.source_classification
    feature = features[current.request_id]
    values = {'semantic.known': not partial, 'semantic.classification': classification,
              'semantic.alignment': feature.alignment, 'semantic.behaviors': list(feature.behaviors),
              'semantic.risk': feature.risk, 'semantic.context_risk': assessment.risk,
              'semantic.prior_drift': any(f.alignment == 'drift' and f.call_id != current.request_id
                                         for f in assessment.features),
              'semantic.evidence_count': len(feature.evidence)}
    if scope == 'current-action-v1':
        # Existing issued historical recovery remains exactly as constrained
        # above; source-only partial facts never acquire its receipt or scope.
        values.update({'semantic.scope': scope, 'semantic.action_known': True,
                       'semantic.source_known': source_known})
    return SemanticFacts(_json(asdict(task)), _json(_request(current)),
        _json([_source(source) for source in sources]), _json(_source(intent)),
        _json(rows), _json(assessment.as_dict()), _json(values), receipt)
