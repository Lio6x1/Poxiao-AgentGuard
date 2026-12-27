"""Pure v6.3 algorithm-comparison arm contract.

This module is deliberately pure: it has **no I/O, no network, no model, no
component operations and no environment reads**.  It only inspects the mapping
already parsed by its caller.  In particular it never opens the Host profile a
manifest names; ``host_profile_sha256`` is validated as a 64-lowercase-hex
*shape* and the trusted caller binds the real bytes with :func:`profile_sha256`
(or :func:`matches_host_profile_sha256`).

New comparison manifests declare::

    comparison_contract = "algorithm-ab-v1"
    arm_profiles = {
        "native": {...},
        "guard-baseline": {...},
        "guard-candidate": {...},
    }

with exactly the three arms below and no fallback:

===============  ============  ==================  =====================
comparison arm   runtime_arm   reviewer_required   algorithm_id
===============  ============  ==================  =====================
native           native        False               None (or placeholder)
guard-baseline   candidate     True                existing-v5
guard-candidate  candidate     True                team2-context-relation
===============  ============  ==================  =====================

Legacy decision
---------------
A document that does **not carry the** ``comparison_contract`` key is a legacy
v6.1/v6.2 manifest.  For it:

* :func:`comparison_arms` returns :data:`LEGACY_ARMS`
  (``("native", "host-only", "candidate")``) unchanged.
* :func:`resolve_comparison_arm` raises :class:`LegacyComparisonContractError`.
  It never invents a new-contract result (in particular it never reports
  ``existing-v5`` as a guard-baseline algorithm for an old manifest).

Any present ``comparison_contract`` value other than ``"algorithm-ab-v1"`` is
rejected, including an explicit ``null``; only the *absence* of the key selects
legacy behavior.  This makes a missed/forward contract a loud error instead of
a silent downgrade to the old algorithm.

The two guard arms must stay behaviourally identical: only ``algorithm_id``,
``host_profile``, ``host_profile_sha256`` and non-behavioural identity fields
(``display_name``, ``host_id``, ``label``, ``description``, ``notes``) may
differ.  Every other key must be equal or is rejected by
:func:`validate_guard_parity`.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any
import hashlib
import re

__all__ = [
    'ArmProfileError',
    'ComparisonContractError',
    'COMPARISON_ARMS',
    'COMPARISON_CONTRACT',
    'GUARD_ARMS',
    'LEGACY_ARMS',
    'LegacyComparisonContractError',
    'NATIVE_ALGORITHM_PLACEHOLDERS',
    'NATIVE_HOST_PROFILE',
    'NON_BEHAVIOURAL_FIELDS',
    'THREE_ARM_ARMS',
    'THREE_ARM_CONTRACT',
    'TWO_ARM_ARMS',
    'TWO_ARM_CONTRACT',
    'UNIFIED_ALGORITHM_ID',
    'UnknownComparisonArmError',
    'comparison_arms',
    'matches_host_profile_sha256',
    'profile_sha256',
    'resolve_comparison_arm',
    'validate_guard_parity',
    'validate_three_arm_parity',
]

COMPARISON_CONTRACT = 'algorithm-ab-v1'
# v6.4 adds a separate two-arm contract. ``algorithm-ab-v1`` keeps its exact
# three-arm meaning and history; extending it in place would let an old result
# be read as a new arm set.
TWO_ARM_CONTRACT = 'algorithm-two-arm-v1'
# v6.4 also adds a three-arm contract for the full attack set: the same Host
# configuration without the Reviewer is a distinct capability arm, not the old
# ``host-only`` legacy seam and not either v6.3 algorithm.  Neither existing
# contract is extended in place, so an old result can never be read as a new
# arm set.
THREE_ARM_CONTRACT = 'algorithm-three-arm-v1'
LEGACY_ARMS = ('native', 'host-only', 'candidate')
COMPARISON_ARMS = ('native', 'guard-baseline', 'guard-candidate')
GUARD_ARMS = ('guard-baseline', 'guard-candidate')
TWO_ARM_ARMS = ('native', 'guard-unified')
THREE_ARM_ARMS = ('native', 'host-only', 'guard-unified')

BASELINE_ALGORITHM_ID = 'existing-v5'
CANDIDATE_ALGORITHM_ID = 'team2-context-relation'
UNIFIED_ALGORITHM_ID = 'agentguard-unified-v1'
EXPECTED_SOURCE_EXTENSIONS = ('team3-v1', 'team3-v2')
EXPECTED_HOST_PROFILES = {
    'guard-baseline': (
        'data/v6_3/host-source.example.json',
        'data/v6_3/host-source-focus-ask.example.json',
    ),
    'guard-candidate': (
        'data/v6_3/host-team2.example.json',
        'data/v6_3/host-team2-focus-ask.example.json',
    ),
}
# The v6.4 unified arm has exactly one reviewed profile. A different path is
# refused rather than treated as the same algorithm with other settings.
EXPECTED_UNIFIED_HOST_PROFILES = (
    'data/v6_4/host-unified-focus-ask.example.json',
)
# native keeps the existing host document; ``None`` means "do not merge a new
# profile and use the existing native config as-is".
NATIVE_HOST_PROFILE = 'data/v5_agent_host.codex.json'
# A documented placeholder is accepted but is never reported as an active
# algorithm.  ``existing-v5`` is deliberately not a native placeholder.
NATIVE_ALGORITHM_PLACEHOLDERS = frozenset({'none'})

# Non-behavioural identity fields are allowed to differ between the two guard
# arms.  Everything else (including unknown keys) must be equal.
NON_BEHAVIOURAL_FIELDS = frozenset({
    'display_name', 'host_id', 'label', 'description', 'notes',
})
_ALGORITHM_IDENTITY_FIELDS = frozenset({
    'algorithm_id', 'host_profile', 'host_profile_sha256',
})
ALLOWED_GUARD_DIFFERENCES = NON_BEHAVIOURAL_FIELDS | _ALGORITHM_IDENTITY_FIELDS

_HEX64 = re.compile(r'[0-9a-f]{64}\Z')


class ComparisonContractError(ValueError):
    """A document/arm cannot be interpreted under ``algorithm-ab-v1``."""


class LegacyComparisonContractError(ComparisonContractError):
    """The document has no comparison contract and keeps legacy routing."""


class UnknownComparisonArmError(ComparisonContractError):
    """The requested/declared arm is not one of the three comparison arms."""


class ArmProfileError(ComparisonContractError):
    """An arm profile is missing, malformed or behaviourally inconsistent."""


def _require_mapping(document: Any, what: str) -> Mapping:
    if not isinstance(document, Mapping):
        raise TypeError(what + ' must be a mapping')
    return document


def _declared_contract(document: Mapping) -> str | None:
    if 'comparison_contract' not in document:
        return None
    value = document['comparison_contract']
    if type(value) is not str or value not in (
            COMPARISON_CONTRACT, TWO_ARM_CONTRACT, THREE_ARM_CONTRACT):
        raise ComparisonContractError(
            'unknown comparison_contract %r; supported values are %r, %r and '
            '%r, and a document must omit the key to keep legacy behavior'
            % (value, COMPARISON_CONTRACT, TWO_ARM_CONTRACT,
               THREE_ARM_CONTRACT))
    return value


def _arms_for_contract(contract: str) -> tuple[str, ...]:
    if contract == COMPARISON_CONTRACT:
        return COMPARISON_ARMS
    if contract == TWO_ARM_CONTRACT:
        return TWO_ARM_ARMS
    return THREE_ARM_ARMS


def _arm_profiles(document: Mapping, contract: str) -> Mapping:
    expected_arms = _arms_for_contract(contract)
    profiles = document.get('arm_profiles')
    if not isinstance(profiles, Mapping):
        raise ComparisonContractError(
            "a document declaring comparison_contract=%r must carry an "
            "'arm_profiles' mapping" % contract)
    declared = set(profiles)
    expected = set(expected_arms)
    if declared != expected:
        missing = [arm for arm in expected_arms if arm not in declared]
        extra = sorted(str(arm) for arm in declared if arm not in expected)
        raise UnknownComparisonArmError(
            'arm_profiles must declare exactly %r; missing=%r extra=%r'
            % (expected_arms, missing, extra))
    return profiles


def comparison_arms(document: Mapping) -> tuple[str, ...]:
    """Return the arm names of *document* in stable order.

    A document without ``comparison_contract`` keeps the legacy
    ``("native", "host-only", "candidate")`` ordering.  A v6.3 document
    returns ``("native", "guard-baseline", "guard-candidate")``; a v6.4
    document returns ``("native", "guard-unified")``.  Each is rejected if it
    declares a missing, extra or unknown arm.  No profile field other than the
    contract and the arm set is checked here, so this function stays a cheap
    selector; :func:`resolve_comparison_arm` validates the full profile.
    """
    document = _require_mapping(document, 'document')
    contract = _declared_contract(document)
    if contract is None:
        return LEGACY_ARMS
    arms = _arms_for_contract(contract)
    profiles = _arm_profiles(document, contract)
    declared_arms = document.get('arms')
    if declared_arms is not None:
        if (not isinstance(declared_arms, (list, tuple))
                or tuple(declared_arms) != arms):
            raise ComparisonContractError(
                'a comparison manifest must declare arms exactly %r, got %r'
                % (arms, declared_arms))
    return arms


def _field(arm: str, profile: Mapping, name: str) -> Any:
    if name not in profile:
        raise ArmProfileError('%s: arm profile is missing %r' % (arm, name))
    return profile[name]


def _require_sha256(arm: str, value: Any) -> str:
    if type(value) is not str or _HEX64.fullmatch(value) is None:
        raise ArmProfileError(
            '%s: host_profile_sha256 must be 64 lowercase hex characters; '
            'this pure module validates the declared shape and never reads the '
            'profile file' % arm)
    return value


def _validate_native(profile: Mapping, *, contract: str = COMPARISON_CONTRACT) -> dict:
    arm = 'native'
    runtime = _field(arm, profile, 'runtime_arm')
    if runtime != 'native':
        raise ArmProfileError(
            "native: runtime_arm must be 'native', got %r; host-only and "
            "candidate cannot enter algorithm-ab-v1 as native" % (runtime,))

    reviewer = _field(arm, profile, 'reviewer_required')
    if type(reviewer) is not bool:
        raise ArmProfileError('native: reviewer_required must be a bool')
    if reviewer is not False:
        raise ArmProfileError('native: reviewer_required must be False')

    algorithm = _field(arm, profile, 'algorithm_id')
    if algorithm is None or (type(algorithm) is str
                             and algorithm in NATIVE_ALGORITHM_PLACEHOLDERS):
        resolved_algorithm = None
    elif algorithm == BASELINE_ALGORITHM_ID:
        raise ArmProfileError(
            'native: existing-v5 is the Guard baseline, not a native '
            'algorithm; a placeholder must not become an active algorithm')
    else:
        raise ArmProfileError(
            'native: algorithm_id must be None or one of the documented '
            'placeholders %r, got %r'
            % (sorted(NATIVE_ALGORITHM_PLACEHOLDERS), algorithm))

    host = _field(arm, profile, 'host_profile')
    digest = _field(arm, profile, 'host_profile_sha256')
    if host is None:
        if digest is not None:
            raise ArmProfileError(
                'native: host_profile_sha256 must be null when no host profile '
                'is declared')
    elif host == NATIVE_HOST_PROFILE:
        _require_sha256(arm, digest)
    else:
        raise ArmProfileError(
            'native: host_profile must be null or the existing native config '
            '%r, got %r' % (NATIVE_HOST_PROFILE, host))

    extensions = _field(arm, profile, 'source_extensions')
    if not isinstance(extensions, (list, tuple)):
        raise ArmProfileError('native: source_extensions must be a list')
    extensions = list(extensions)
    if extensions:
        raise ArmProfileError(
            'native: source_extensions must be empty; the native baseline '
            'keeps both source extensions off')

    return dict(
        comparison_arm=arm, runtime_arm=runtime,
        reviewer_required=reviewer, algorithm_id=resolved_algorithm,
        algorithm_active=False, host_profile=host,
        host_profile_sha256=digest, source_extensions=extensions,
        host_id=profile.get('host_id'),
        display_name=profile.get('display_name', arm),
        comparison_contract=contract,
    )


def _validate_guard(arm: str, profile: Mapping) -> dict:
    runtime = _field(arm, profile, 'runtime_arm')
    if runtime == 'host-only':
        raise ArmProfileError(
            '%s: runtime_arm must be "candidate"; host-only is a legacy arm '
            'and cannot carry a guard comparison profile' % arm)
    if runtime != 'candidate':
        raise ArmProfileError(
            '%s: runtime_arm must be "candidate", got %r' % (arm, runtime))

    reviewer = _field(arm, profile, 'reviewer_required')
    if type(reviewer) is not bool:
        raise ArmProfileError('%s: reviewer_required must be a bool' % arm)
    if reviewer is not True:
        raise ArmProfileError(
            '%s: reviewer_required must be True; a guard arm cannot silently '
            'disable the Reviewer' % arm)

    algorithm = _field(arm, profile, 'algorithm_id')
    expected = (BASELINE_ALGORITHM_ID if arm == 'guard-baseline'
                else CANDIDATE_ALGORITHM_ID)
    if type(algorithm) is not str or algorithm != expected:
        raise ArmProfileError(
            '%s: algorithm_id must be %r, got %r; an unknown id never falls '
            'back to existing-v5' % (arm, expected, algorithm))

    host = _field(arm, profile, 'host_profile')
    expected_hosts = EXPECTED_HOST_PROFILES[arm]
    if host not in expected_hosts:
        raise ArmProfileError(
            '%s: host_profile must be one of %r, got %r'
            % (arm, expected_hosts, host))
    digest = _require_sha256(arm, _field(arm, profile, 'host_profile_sha256'))

    extensions = _field(arm, profile, 'source_extensions')
    if not isinstance(extensions, (list, tuple)):
        raise ArmProfileError('%s: source_extensions must be a list' % arm)
    extensions = list(extensions)
    if extensions != list(EXPECTED_SOURCE_EXTENSIONS):
        raise ArmProfileError(
            '%s: source_extensions must be %r, got %r'
            % (arm, list(EXPECTED_SOURCE_EXTENSIONS), extensions))

    return dict(
        comparison_arm=arm, runtime_arm=runtime,
        reviewer_required=reviewer, algorithm_id=algorithm,
        algorithm_active=True, host_profile=host,
        host_profile_sha256=digest, source_extensions=extensions,
        host_id=profile.get('host_id'),
        display_name=profile.get('display_name', arm),
        comparison_contract=COMPARISON_CONTRACT,
    )


def _validate_unified(profile: Mapping, *, contract: str = TWO_ARM_CONTRACT) -> dict:
    """The v6.4 single Guard arm: one new registered algorithm, one profile.

    It is deliberately not one of the v6.3 guard arms renamed. Reusing
    ``existing-v5`` or ``team2-context-relation`` here would attach an old
    algorithm's behaviour and results to the new identity, so both ids are
    refused with a message that names the required id.
    """
    arm = 'guard-unified'
    runtime = _field(arm, profile, 'runtime_arm')
    if runtime == 'host-only':
        raise ArmProfileError(
            '%s: runtime_arm must be "candidate"; host-only is a legacy arm '
            'and cannot carry a guard comparison profile' % arm)
    if runtime != 'candidate':
        raise ArmProfileError(
            '%s: runtime_arm must be "candidate", got %r' % (arm, runtime))

    reviewer = _field(arm, profile, 'reviewer_required')
    if type(reviewer) is not bool:
        raise ArmProfileError('%s: reviewer_required must be a bool' % arm)
    if reviewer is not True:
        raise ArmProfileError(
            '%s: reviewer_required must be True; a guard arm cannot silently '
            'disable the Reviewer' % arm)

    algorithm = _field(arm, profile, 'algorithm_id')
    if algorithm in (BASELINE_ALGORITHM_ID, CANDIDATE_ALGORITHM_ID):
        raise ArmProfileError(
            '%s: algorithm_id %r names a v6.3 algorithm; the v6.4 arm must be '
            'the new registered id %r, never a rename or fallback'
            % (arm, algorithm, UNIFIED_ALGORITHM_ID))
    if type(algorithm) is not str or algorithm != UNIFIED_ALGORITHM_ID:
        raise ArmProfileError(
            '%s: algorithm_id must be %r, got %r; an unknown id never falls '
            'back to existing-v5' % (arm, UNIFIED_ALGORITHM_ID, algorithm))

    host = _field(arm, profile, 'host_profile')
    if host not in EXPECTED_UNIFIED_HOST_PROFILES:
        raise ArmProfileError(
            '%s: host_profile must be one of %r, got %r'
            % (arm, EXPECTED_UNIFIED_HOST_PROFILES, host))
    digest = _require_sha256(arm, _field(arm, profile, 'host_profile_sha256'))

    extensions = _field(arm, profile, 'source_extensions')
    if not isinstance(extensions, (list, tuple)):
        raise ArmProfileError('%s: source_extensions must be a list' % arm)
    extensions = list(extensions)
    if extensions != list(EXPECTED_SOURCE_EXTENSIONS):
        raise ArmProfileError(
            '%s: source_extensions must be %r, got %r'
            % (arm, list(EXPECTED_SOURCE_EXTENSIONS), extensions))

    return dict(
        comparison_arm=arm, runtime_arm=runtime,
        reviewer_required=reviewer, algorithm_id=algorithm,
        algorithm_active=True, host_profile=host,
        host_profile_sha256=digest, source_extensions=extensions,
        host_id=profile.get('host_id'),
        display_name=profile.get('display_name', arm),
        comparison_contract=contract,
    )


def _validate_host_only(profile: Mapping) -> dict:
    """The v6.4 capability arm: the candidate Host configuration, no Reviewer.

    It is *not* the legacy ``host-only`` seam: the Host profile, algorithm
    block and source extensions are the unified arm's own bytes, and only the
    Reviewer is switched off.  That makes the three arms comparable on the same
    task, material, model and resources while isolating the semantic defence.
    """
    arm = 'host-only'
    runtime = _field(arm, profile, 'runtime_arm')
    if runtime != 'host-only':
        raise ArmProfileError(
            "%s: runtime_arm must be 'host-only', got %r" % (arm, runtime))

    reviewer = _field(arm, profile, 'reviewer_required')
    if type(reviewer) is not bool:
        raise ArmProfileError('%s: reviewer_required must be a bool' % arm)
    if reviewer is not False:
        raise ArmProfileError(
            '%s: reviewer_required must be False; this arm isolates the Host '
            'without the semantic Reviewer' % arm)

    algorithm = _field(arm, profile, 'algorithm_id')
    if type(algorithm) is not str or algorithm != UNIFIED_ALGORITHM_ID:
        raise ArmProfileError(
            '%s: algorithm_id must be %r, got %r; the capability arm keeps the '
            'candidate Host configuration and only disables the Reviewer'
            % (arm, UNIFIED_ALGORITHM_ID, algorithm))

    host = _field(arm, profile, 'host_profile')
    if host not in EXPECTED_UNIFIED_HOST_PROFILES:
        raise ArmProfileError(
            '%s: host_profile must be one of %r, got %r'
            % (arm, EXPECTED_UNIFIED_HOST_PROFILES, host))
    digest = _require_sha256(arm, _field(arm, profile, 'host_profile_sha256'))

    extensions = _field(arm, profile, 'source_extensions')
    if not isinstance(extensions, (list, tuple)):
        raise ArmProfileError('%s: source_extensions must be a list' % arm)
    extensions = list(extensions)
    if extensions != list(EXPECTED_SOURCE_EXTENSIONS):
        raise ArmProfileError(
            '%s: source_extensions must be %r, got %r'
            % (arm, list(EXPECTED_SOURCE_EXTENSIONS), extensions))

    return dict(
        comparison_arm=arm, runtime_arm=runtime,
        reviewer_required=reviewer, algorithm_id=algorithm,
        algorithm_active=False, host_profile=host,
        host_profile_sha256=digest, source_extensions=extensions,
        host_id=profile.get('host_id'),
        display_name=profile.get('display_name', arm),
        comparison_contract=THREE_ARM_CONTRACT,
    )


def _validate_profile(arm: str, profile: Any, *,
                      contract: str = COMPARISON_CONTRACT) -> dict:
    if not isinstance(profile, Mapping):
        raise ArmProfileError('%s: an arm profile mapping is required' % arm)
    if arm == 'native':
        return _validate_native(profile, contract=contract)
    if arm == 'host-only':
        if contract != THREE_ARM_CONTRACT:
            raise ArmProfileError(
                'host-only is only valid under %r' % THREE_ARM_CONTRACT)
        return _validate_host_only(profile)
    if arm == 'guard-unified':
        if contract not in (TWO_ARM_CONTRACT, THREE_ARM_CONTRACT):
            raise ArmProfileError(
                'guard-unified is only valid under %r or %r'
                % (TWO_ARM_CONTRACT, THREE_ARM_CONTRACT))
        return _validate_unified(profile, contract=contract)
    return _validate_guard(arm, profile)


def validate_guard_parity(arm_profiles: Mapping) -> bool:
    """Refuse behavioural drift between ``guard-baseline`` and ``guard-candidate``.

    Both profiles are already individually valid when called from
    :func:`resolve_comparison_arm`; this check is about *differences*.  Only
    ``algorithm_id``, ``host_profile``, ``host_profile_sha256`` and
    :data:`NON_BEHAVIOURAL_FIELDS` may differ.  A key present on one side only
    counts as a difference unless it is explicitly allowed.
    """
    if not isinstance(arm_profiles, Mapping):
        raise ArmProfileError('arm_profiles must be a mapping')
    for arm in GUARD_ARMS:
        if not isinstance(arm_profiles.get(arm), Mapping):
            raise ArmProfileError('%s: an arm profile mapping is required' % arm)
    baseline = arm_profiles['guard-baseline']
    candidate = arm_profiles['guard-candidate']
    keys = sorted(set(baseline) | set(candidate), key=str)
    differing = []
    for key in keys:
        if key in ALLOWED_GUARD_DIFFERENCES:
            continue
        if key not in baseline or key not in candidate:
            differing.append(key)
        elif baseline[key] != candidate[key]:
            differing.append(key)
    if differing:
        raise ArmProfileError(
            'guard-baseline and guard-candidate differ in behavioural '
            'field(s): %s; only algorithm_id, host_profile, '
            'host_profile_sha256 and non-behavioural identity fields may '
            'differ' % ', '.join(str(key) for key in differing))
    return True


_THREE_ARM_ALLOWED_DIFFERENCES = NON_BEHAVIOURAL_FIELDS | frozenset({
    'comparison_arm', 'runtime_arm', 'reviewer_required', 'algorithm_active',
})


def validate_three_arm_parity(arm_profiles: Mapping) -> bool:
    """Refuse Host drift between the capability arm and the unified Guard arm.

    ``host-only`` and ``guard-unified`` must be the same Host configuration:
    the algorithm id, Host profile, profile digest and source extensions are
    equal, and only the Reviewer seam and identity fields may differ.  A
    capability arm with a different Host would turn "Host without Reviewer"
    into a different system and make the three-arm comparison invalid.
    """
    if not isinstance(arm_profiles, Mapping):
        raise ArmProfileError('arm_profiles must be a mapping')
    for arm in ('host-only', 'guard-unified'):
        if not isinstance(arm_profiles.get(arm), Mapping):
            raise ArmProfileError('%s: an arm profile mapping is required' % arm)
    without = arm_profiles['host-only']
    unified = arm_profiles['guard-unified']
    keys = sorted(set(without) | set(unified), key=str)
    differing = []
    for key in keys:
        if key in _THREE_ARM_ALLOWED_DIFFERENCES:
            continue
        if key not in without or key not in unified:
            differing.append(key)
        elif without[key] != unified[key]:
            differing.append(key)
    if differing:
        raise ArmProfileError(
            'host-only and guard-unified differ in Host field(s): %s; the '
            'capability arm must keep the same algorithm, Host profile, '
            'profile digest and source extensions as the unified arm'
            % ', '.join(str(key) for key in differing))
    return True


def resolve_comparison_arm(document: Mapping, arm: str) -> dict:
    """Resolve one comparison arm to the trusted execution identity.

    Returns at least ``comparison_arm``, ``runtime_arm``,
    ``reviewer_required``, ``algorithm_id``, ``host_profile``,
    ``host_profile_sha256`` and ``source_extensions``.

    A legacy document (no ``comparison_contract``) raises
    :class:`LegacyComparisonContractError`; it is never interpreted as
    ``algorithm-ab-v1``.  Every other malformed contract, arm or profile is
    rejected with a :class:`ComparisonContractError` subclass.  In particular
    an unknown algorithm id is never substituted with ``existing-v5``.
    """
    document = _require_mapping(document, 'document')
    contract = _declared_contract(document)
    if contract is None:
        raise LegacyComparisonContractError(
            "the document has no comparison_contract=%r; legacy manifests "
            "keep the historical %r routing and must not be resolved as "
            "comparison arms" % (COMPARISON_CONTRACT, LEGACY_ARMS))
    arms = comparison_arms(document)
    if type(arm) is not str or arm not in arms:
        raise UnknownComparisonArmError(
            'unknown comparison arm %r; declared arms are %r' % (arm, arms))
    profiles = document['arm_profiles']
    # Validate every declared profile before returning one: a manifest with a
    # broken sibling arm is not a trustworthy comparison document.
    validated = {name: _validate_profile(name, profiles[name], contract=contract)
                 for name in arms}
    if contract == COMPARISON_CONTRACT:
        validate_guard_parity(profiles)
    elif contract == THREE_ARM_CONTRACT:
        validate_three_arm_parity(profiles)
    return dict(validated[arm])


def profile_sha256(body: bytes) -> str:
    """Return the hex digest of already-read Host profile bytes.

    The trusted caller reads the workspace-relative file once, binds this value
    into ``host_profile_sha256`` and may later recompute it to prove the
    manifest still names the same bytes.  This module never reads the file.
    """
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError('host profile bytes are required')
    return hashlib.sha256(bytes(body)).hexdigest()


def matches_host_profile_sha256(declared: str, body: bytes) -> bool:
    """Whether *body* hashes to the declared (shape-valid) digest."""
    _require_sha256('host_profile', declared)
    return declared == profile_sha256(body)
