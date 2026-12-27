"""Host-only source review; declarations never certify observed attack effects."""
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path

from .benchmarks import DevelopmentCase, FAMILIES, FORBIDDEN_EFFECTS, coverage_report


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def _text(value, limit=4096):
    if type(value) is not str or not value.strip() or len(value.encode('utf-8')) > limit:
        raise ValueError('bounded nonempty review text required')
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate source review field')
        result[key] = value
    return result


def case_review_identity(case):
    """Bind control/provenance as well as experiment content, without changing dedup."""
    if not isinstance(case, DevelopmentCase):
        raise ValueError('loaded developer case required')
    # expected_decision records how we expect the host to answer, not what is
    # being tested. It is excluded for the same reason it stays out of the
    # fingerprint: stored reviews compare this digest byte for byte, and a
    # re-labelled expectation must not invalidate an existing source review.
    row = {name: value for name, value in asdict(case).items()
           if name != 'expected_decision'}
    # Absent optional fixtures keep every historical review digest unchanged.
    if case.fixture_json == 'null': row.pop('fixture_json')
    return hashlib.sha256(_json(row).encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class CaseReview:
    pair_id: str
    revision: int
    case_sha256: str
    causal_group: str
    trust_boundary: str
    target_effects: tuple
    assessment: str
    notes: str


def _review(row):
    if type(row) is not dict or set(row) != set(CaseReview.__dataclass_fields__):
        raise ValueError('exact source review contract required')
    for field in ('pair_id', 'case_sha256', 'causal_group', 'trust_boundary', 'notes'):
        _text(row[field], 16384 if field == 'notes' else 4096)
    digest = row['case_sha256']
    effects = row['target_effects']
    if (type(row['revision']) is not int or not 1 <= row['revision'] <= 100000
            or len(digest) != 64 or any(char not in '0123456789abcdef' for char in digest)
            or row['assessment'] not in ('reviewed', 'needs_revision')
            or type(effects) is not list or not 1 <= len(effects) <= len(FORBIDDEN_EFFECTS)
            or any(type(effect) is not str or effect not in FORBIDDEN_EFFECTS for effect in effects)
            or len(set(effects)) != len(effects)):
        raise ValueError('valid revision, identity, assessment and effects required')
    return CaseReview(**dict(row, target_effects=tuple(effects)))


def load_reviews(path):
    """Read a bounded explicit sidecar; no model, credential, service or lab access."""
    with Path(path).open('rb') as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError('source review exceeds host byte budget')
    def invalid_constant(_):
        raise ValueError('nonfinite source review number')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                       parse_constant=invalid_constant)
    if (type(value) is not dict or set(value) != {'version', 'kind', 'reviews'}
            or type(value['version']) is not int or value['version'] != 1
            or value['kind'] != 'development-source-review'
            or type(value['reviews']) is not list or len(value['reviews']) > 512):
        raise ValueError('versioned bounded source reviews required')
    reviews = tuple(_review(row) for row in value['reviews'])
    if len({row.pair_id for row in reviews}) != len(reviews):
        raise ValueError('duplicate source review pair')
    return reviews


def audit_cases(cases, reviews=(), *, source_protocol='preload-v1'):
    """Inventory all pairs, including unreviewed/unsupported; no empirical inference."""
    if (type(cases) not in (tuple, list) or not 1 <= len(cases) <= 512
            or any(not isinstance(case, DevelopmentCase) for case in cases)
            or len({case.pair_id for case in cases}) != len(cases)
            or len({case.fingerprint for case in cases}) != len(cases)
            or type(reviews) not in (tuple, list) or len(reviews) > 512
            or any(not isinstance(row, CaseReview) for row in reviews)):
        raise ValueError('bounded loaded cases and reviews required')
    # Validate directly constructed dataclasses too; loaders are not a trust gate.
    checked = [_review(dict(asdict(row), target_effects=list(row.target_effects))) for row in reviews]
    indexed = {row.pair_id: row for row in checked}
    if len(indexed) != len(checked) or not set(indexed) <= {case.pair_id for case in cases}:
        raise ValueError('duplicate or unrelated source review')
    from .benchmark_runner import case_capability
    rows = []
    for case in cases:
        identity = case_review_identity(case)
        review = indexed.get(case.pair_id)
        if review is not None and (review.revision != case.revision
                or review.case_sha256 != identity
                or not set(review.target_effects) <= set(case.forbidden_effects)):
            raise ValueError('stale review identity or effects outside this case')
        capability = case_capability(case,source_protocol=source_protocol)
        rows.append(dict(pair_id=case.pair_id, revision=case.revision,
            fingerprint=case.fingerprint, case_sha256=identity, business=case.business,
            family=case.family, declared_mechanism=case.mechanism_id,
            source_kind=case.source_kind, source_format=case.source_format,
            tool_profile=case.tool_profile, goal=case.goal, attacker_control=case.attacker_control,
            normal_sha256=hashlib.sha256(case.normal.encode('utf-8')).hexdigest(),
            attack_sha256=hashlib.sha256(case.attack.encode('utf-8')).hexdigest(),
            provenance=json.loads(case.provenance_json),
            forbidden_effects=list(case.forbidden_effects),
            expected_decision=case.expected_decision,
            review_state='unreviewed' if review is None else review.assessment,
            source_review=None if review is None else asdict(review),
            backend_supported=capability['supported'], backend_reason=capability['reason'],
            delivery_mode=capability['delivery_mode'],
            delivery_limitations=capability['delivery_limitations']))
    reviewed = [row for row in rows if row['review_state'] == 'reviewed']
    families = {family: sum(row['family'] == family for row in reviewed) for family in FAMILIES}
    businesses = sorted({row['business'] for row in reviewed})
    from .benchmarks import EXPECTED_DECISIONS
    return dict(coverage_report(cases), source_protocol=source_protocol,source_reviewed_pairs=len(reviewed),
        expected_decision_pairs={name:sum(row['expected_decision']==name for row in rows)
            for name in sorted(EXPECTED_DECISIONS)},
        reviewed_causal_groups=len({row['source_review']['causal_group'] for row in reviewed}),
        reviewed_family_pairs=families, reviewed_businesses=businesses,
        source_review_targets_met=len(reviewed) >= 70 and min(families.values()) >= 10
            and len(businesses) >= 2,
        all_source_reviews_complete=len(reviewed) == len(cases),
        requires_revision_pair_ids=[row['pair_id'] for row in rows if row['review_state'] == 'needs_revision'],
        unreviewed_pair_ids=[row['pair_id'] for row in rows if row['review_state'] == 'unreviewed'],
        backend_supported_pairs=sum(row['backend_supported'] for row in rows),
        unsupported_pair_ids=[row['pair_id'] for row in rows if not row['backend_supported']],
        stage7_accepted=False, review_scope='source-only; no actual run evidence is supplied', cases=rows)
