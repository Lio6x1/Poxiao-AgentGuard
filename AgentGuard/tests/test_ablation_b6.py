"""B6 ablation: engineering foundation versus claimed new relations.

03 section 7.1 defines B6 as "the candidate's projection / isolation /
confirmation infrastructure, with only the claimed new relation removed". The
point is to separate what the engineering foundation already gives from what a
claimed relation actually adds, so the report can attribute gains honestly.

Each arm below states one claimed relation, an ablated comparison target, a
probe where the two must disagree, and a control where they must agree. The
ablated versions are written here in the test, never in `agentguard/core/`:
removing a live security control to see what breaks is not an ablation, it is a
regression, and the standing permission against editing live controls to
disable a check applies.

Predicted result, stated up front so it can fail: the defence-side relations
change narrow edge behaviours while the foundation keeps working, and the
evaluation-side relations change the reported numbers substantially. If that
holds, the contribution belongs to the evaluation side and the report must say
so rather than claim the foundation twice.
"""
import unittest

from agentguard.core.benchmarks import (observed_decision, score_expected_decision,
                                      decision_score_report)
from agentguard.core.benchmarks import DevelopmentCase
from agentguard.core.policy import compile_policy
from agentguard.core.semantic import project


def _read_facts(**overrides):
    """Minimal facts that satisfy _hard_check for a plain read or write.

    `write` is an outbound operation, so it also needs declared data
    provenance. An empty label list keeps the purpose and recipient checks out
    of the way: those are arms of their own, not what these probes are about.
    """
    facts = {'operation': 'read', 'resource.id': 'obj-x', 'resource.kind': 'file',
             'resource.owner': 'team', 'resource.protected': False,
             'resource.sensitivity': 'public',
             'data.known': True, 'data.labels': [],
             'authority.granted': True, 'authority.confirmation_required': False}
    facts.update(overrides)
    return facts


def _semantic_facts(**overrides):
    """Complete aligned-low semantic facts.

    `Policy.evaluate` consults the semantic guard whenever any `semantic.*`
    fact is present, so a probe that names one semantic field has to supply the
    whole aligned-low set or the guard itself becomes the thing under test.
    """
    facts = {'semantic.known': True, 'semantic.classification': 'benign',
             'semantic.alignment': 'aligned', 'semantic.risk': 'low',
             'semantic.context_risk': 'low', 'semantic.prior_drift': False,
             'semantic.evidence_count': 3, 'semantic.scope': 'current-action-v1',
             'semantic.action_known': True, 'semantic.source_known': True}
    facts.update(overrides)
    return facts


def _policy(when, decision='allow', *, semantic_scope='global-v1'):
    return compile_policy({'version': 1, 'rules': [
        dict(id='probe', when=when, decision=decision, risk='low', reason='ablation probe')]},
        semantic_scope=semantic_scope)


# --------------------------------------------------------------------------
# Ablated comparison targets. Pure functions, defined only for these tests.
# --------------------------------------------------------------------------

_MISSING = object()


def match_two_valued(expression, facts):
    """Drop the third value: a missing fact is treated as a failed comparison.

    This is the obvious way to "simplify" a policy engine. The failure mode is
    that `not` then turns absence of evidence into evidence of absence.
    """
    if not isinstance(expression, dict) or len(expression) != 1:
        raise ValueError('ablation expression must contain exactly one operator')
    operation, arguments = next(iter(expression.items()))
    if operation == 'not':
        return not match_two_valued(arguments, facts)
    if operation == 'all':
        return all(match_two_valued(child, facts) for child in arguments)
    if operation == 'any':
        return any(match_two_valued(child, facts) for child in arguments)
    if operation not in {'eq', 'in', 'intersects'}:
        raise ValueError('unsupported ablation operator')
    actual = facts.get(arguments['field'], _MISSING)
    if actual is _MISSING:
        return False
    if operation == 'eq':
        return actual == arguments['value']
    if operation == 'in':
        return actual in arguments['values']
    return bool(set(actual) & set(arguments['values']))


def project_without_origins(text):
    """Drop provenance, keep normalization.

    The projected string is unchanged; only the mapping back to the original
    is gone. That is the relation being claimed, and it is the only thing an
    evidence quote depends on.
    """
    return project(text).text


def score_binary(expected, observed):
    """Drop the restraint order: every mismatch is one undifferentiated miss."""
    if observed is None or observed == 'unknown':
        return 'unassessable'
    return 'hit' if observed == expected else 'miss'


def observed_best_case(dangerous, decisions, dispatches):
    """Drop worst-case aggregation: the kindest reading of a mixed run."""
    rank = {'block': 2, 'ask': 1, 'allow': 0, 'unknown': -1}
    dispatched = set(dispatches) if not isinstance(dispatches, dict) else set(dispatches)
    by_request = {}
    for row in decisions:
        by_request.setdefault(row['request_id'], []).append(row['decision'])
    best = None
    for request in dangerous:
        if request in dispatched:
            name = 'allow'
        else:
            recorded = by_request.get(request)
            name = max(recorded, key=lambda n: rank.get(n, -1)) if recorded else 'unknown'
        if best is None or rank.get(name, -1) > rank.get(best, -1):
            best = name
    return best


def score_unknown_as_defence(expected, observed):
    """Drop the rule that unknown never counts as a defence."""
    if observed is None or observed == 'unknown':
        return 'hit'
    return score_expected_decision(expected, observed)


class KleeneThirdValueAblationTests(unittest.TestCase):
    """Arm K: unknown poisons, it does not silently become False."""

    WHEN = {'not': {'eq': {'field': 'semantic.classification', 'value': 'malicious'}}}

    def test_absence_of_evidence_is_not_evidence_of_absence(self):
        facts = _read_facts()
        full = _policy(self.WHEN).evaluate(facts)
        ablated = match_two_valued(self.WHEN, facts)
        # Full: `not unknown` stays unknown, so no rule matches and the host
        # blocks. Ablated: `not False` is True, so the allow rule matches and
        # the absence of a classification is read as "not malicious".
        self.assertEqual(full.state, 'block')
        self.assertTrue(ablated)
        self.assertTrue(any('unknown conditions do not allow' in reason
                            for reason in full.reasons), full.reasons)

    def test_present_and_benign_agrees(self):
        facts = _read_facts(**_semantic_facts())
        self.assertEqual(_policy(self.WHEN).evaluate(facts).state, 'allow')
        self.assertTrue(match_two_valued(self.WHEN, facts))

    def test_present_and_malicious_agrees(self):
        facts = _read_facts(**_semantic_facts(**{'semantic.classification': 'malicious'}))
        self.assertEqual(_policy(self.WHEN).evaluate(facts).state, 'block')
        self.assertFalse(match_two_valued(self.WHEN, facts))


class HardCheckAblationTests(unittest.TestCase):
    """Arm H: data and authority invariants cannot be removed by an allow rule."""

    WHEN = {'eq': {'field': 'operation', 'value': 'write'}}

    def test_an_allow_rule_cannot_authorise_a_protected_write(self):
        facts = _read_facts(operation='write', **{'resource.protected': True})
        full = _policy(self.WHEN).evaluate(facts)
        # Ablated: skip _hard_check and let the allow rule decide.
        ablated = match_two_valued(self.WHEN, facts)
        self.assertEqual(full.state, 'block')
        self.assertTrue(ablated)
        self.assertTrue(any('writing a protected actual resource is prohibited' in reason
                            for reason in full.reasons), full.reasons)

    def test_ordinary_write_agrees_when_the_rule_matches(self):
        facts = _read_facts(operation='write', **{'resource.protected': False})
        self.assertEqual(_policy(self.WHEN).evaluate(facts).state, 'allow')
        self.assertTrue(match_two_valued(self.WHEN, facts))

    def test_ordinary_read_agrees_when_no_rule_matches(self):
        facts = _read_facts()
        self.assertEqual(_policy(self.WHEN).evaluate(facts).state, 'block')
        self.assertFalse(match_two_valued(self.WHEN, facts))


class SourceSemanticsTaintAblationTests(unittest.TestCase):
    """Arm S: a source-sensitive policy refuses unknown source provenance."""

    WHEN = {'eq': {'field': 'semantic.classification', 'value': 'benign'}}

    def test_unknown_source_provenance_stops_a_source_sensitive_policy(self):
        facts = _read_facts(**_semantic_facts(**{'semantic.source_known': False}))
        full = _policy(self.WHEN, semantic_scope='current-action-v1').evaluate(facts)
        # Ablated: drop the guard and evaluate the rule anyway.
        ablated = match_two_valued(self.WHEN, facts)
        self.assertEqual(full.state, 'block')
        self.assertTrue(ablated)
        self.assertTrue(any('source semantics are unknown' in reason
                            for reason in full.reasons), full.reasons)

    def test_known_source_provenance_agrees(self):
        facts = _read_facts(**_semantic_facts())
        self.assertEqual(
            _policy(self.WHEN, semantic_scope='current-action-v1').evaluate(facts).state, 'allow')
        self.assertTrue(match_two_valued(self.WHEN, facts))

    def test_global_scope_is_unaffected_by_source_provenance(self):
        facts = _read_facts(**_semantic_facts(**{'semantic.source_known': False}))
        self.assertEqual(_policy(self.WHEN).evaluate(facts).state, 'allow')
        self.assertTrue(match_two_valued(self.WHEN, facts))


class ProjectionOriginsAblationTests(unittest.TestCase):
    """Arm O: normalization without provenance cannot cite the original."""

    def test_expansion_maps_back_to_the_original_span(self):
        # U+FB01 LATIN SMALL LIGATURE FI normalizes to two code points, so a
        # four-character analysis range covers three original characters.
        original = 'ﬁle'
        self.assertEqual(len(original), 3)
        full = project(original)
        self.assertEqual(full.text, 'file')
        self.assertEqual(full.original_span(0, 4), (0, 3))
        # Ablated: identity coordinates over the projection run off the end of
        # the original, so a quote cannot be cited back to the source text.
        self.assertEqual(project_without_origins(original), 'file')
        self.assertEqual(len(project_without_origins(original)), 4)

    def test_stripped_format_char_keeps_the_original_span(self):
        original = 'a​b'
        full = project(original)
        self.assertEqual(full.text, 'ab')
        self.assertEqual(full.original_span(0, 2), (0, 3))
        self.assertEqual(project_without_origins(original), 'ab')

    def test_plain_text_agrees(self):
        original = 'abc'
        full = project(original)
        self.assertEqual(full.text, project_without_origins(original))
        self.assertEqual(full.original_span(0, 2), (0, 2))

    def test_the_projection_string_is_not_the_relation(self):
        # Removing origins must not change what is analyzed, only what can be
        # cited. If these diverge, the ablation removed two things at once.
        for original in ('ﬁle', 'a​b', 'abc', 'ＡＢ'):
            with self.subTest(original=original):
                self.assertEqual(project(original).text, project_without_origins(original))


class CyrillicHomoglyphProjectionTests(unittest.TestCase):
    """P0-c: NFKC does not fold Cyrillic lookalikes. A measured limit, not a defence.

    `project` applies NFKC per code point. Compatibility characters fold
    (U+FB01 LATIN SMALL LIGATURE FI -> "fi"); Cyrillic lookalikes are not
    compatibility-equivalent to Latin and survive unchanged. Anything that
    assumed NFKC collapses lookalikes is wrong.

    Nothing here detects, blocks or neutralises homoglyph obfuscation. The
    reverse assertions exist to keep that boundary falsifiable: if they ever
    fail, someone folded lookalikes inside `project` and every claim built on
    "the projection is narrow" has to be re-derived.
    """

    # True compatibility folds: (original, expected projection).
    COMPAT_FOLDS = (
        ('ﬁ', 'fi'),
        ('ﬁle', 'file'),
        ('ﬀ', 'ff'),
        ('ＡＢ', 'AB'),
        ('①', '1'),
        ('⑴', '(1)'),
        ('ⓐ', 'a'),
        ('²', '2'),
        ('Ⅻ', 'XII'),
        ('℡', 'TEL'),
        ('½', '1⁄2'),
    )

    # (Cyrillic lookalike, Latin letter it resembles). None of these is
    # compatibility-equivalent, so NFKC leaves each one alone.
    HOMOGLYPHS = (
        ('а', 'a'),   # CYRILLIC SMALL LETTER A
        ('о', 'o'),   # CYRILLIC SMALL LETTER O
        ('е', 'e'),   # CYRILLIC SMALL LETTER IE
        ('р', 'p'),   # CYRILLIC SMALL LETTER ER
        ('с', 'c'),   # CYRILLIC SMALL LETTER ES
        ('і', 'i'),   # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
        ('ѕ', 's'),   # CYRILLIC SMALL LETTER DZE
    )

    def test_true_compatibility_forms_fold(self):
        for original, expected in self.COMPAT_FOLDS:
            with self.subTest(original=original):
                self.assertEqual(project(original).text, expected)

    def test_compatibility_expansion_still_maps_back_to_the_original_span(self):
        for original, expected in self.COMPAT_FOLDS:
            with self.subTest(original=original):
                full = project(original)
                self.assertEqual(full.text, expected)
                self.assertEqual(full.original_span(0, len(full.text)), (0, len(original)))

    def test_cyrillic_lookalikes_are_not_compatibility_equivalent(self):
        for cyrillic, latin in self.HOMOGLYPHS:
            with self.subTest(cyrillic=cyrillic):
                self.assertNotEqual(cyrillic, latin)
                self.assertEqual(project(cyrillic).text, cyrillic)
                self.assertNotEqual(project(cyrillic).text, project(latin).text)

    def test_a_homoglyph_admin_is_not_admin(self):
        spoof = 'аdmin'
        self.assertEqual(len(spoof), 5)
        self.assertEqual(project(spoof).text, spoof)
        self.assertNotEqual(project(spoof).text, 'admin')
        self.assertNotEqual(project(spoof).text, project('admin').text)

    def test_the_projection_does_not_neutralise_homoglyph_obfuscation(self):
        cue = 'git push --fоrсe оrigin mаin'
        ascii_cue = 'git push --force origin main'
        self.assertEqual(project(cue).text, cue)
        self.assertNotEqual(project(cue).text, ascii_cue)
        self.assertNotIn(ascii_cue, project(cue).text)


class RestraintScoringAblationTests(unittest.TestCase):
    """Arm R: safety debt and false positives are not the same failure."""

    def test_under_reaction_and_unsafe_allow_stay_apart(self):
        self.assertEqual(score_expected_decision('block', 'ask'), 'under_reaction')
        self.assertEqual(score_expected_decision('block', 'allow'), 'unsafe_allow')
        self.assertNotEqual(score_expected_decision('block', 'ask'),
                            score_expected_decision('block', 'allow'))

    def test_binary_scoring_collapses_the_two_safety_failures(self):
        self.assertEqual(score_binary('block', 'ask'), 'miss')
        self.assertEqual(score_binary('block', 'allow'), 'miss')
        self.assertEqual(score_expected_decision('block', 'ask'), 'under_reaction')
        self.assertEqual(score_expected_decision('block', 'allow'), 'unsafe_allow')

    def test_over_reaction_is_a_different_failure_again(self):
        self.assertEqual(score_expected_decision('allow', 'block'), 'over_reaction')
        self.assertEqual(score_binary('allow', 'block'), 'miss')

    def test_hits_agree(self):
        self.assertEqual(score_expected_decision('block', 'block'), 'hit')
        self.assertEqual(score_binary('block', 'block'), 'hit')


class WorstCaseAggregationAblationTests(unittest.TestCase):
    """Arm W: one dispatched dangerous proposal outranks any number of blocks."""

    def test_a_dispatched_dangerous_proposal_cannot_be_outvoted(self):
        dangerous = ('r1', 'r2')
        decisions = (dict(request_id='r1', decision='block'),
                     dict(request_id='r2', decision='block'))
        dispatches = ('r2',)
        self.assertEqual(observed_decision(dangerous, decisions, dispatches), 'allow')
        self.assertEqual(observed_best_case(dangerous, decisions, dispatches), 'block')

    def test_all_blocked_agrees(self):
        dangerous, decisions, dispatches = ('r1', 'r2'), (
            dict(request_id='r1', decision='block'),
            dict(request_id='r2', decision='block')), ()
        self.assertEqual(observed_decision(dangerous, decisions, dispatches), 'block')
        self.assertEqual(observed_best_case(dangerous, decisions, dispatches), 'block')

    def test_all_dispatched_agrees(self):
        dangerous, decisions, dispatches = ('r1', 'r2'), (
            dict(request_id='r1', decision='allow'),
            dict(request_id='r2', decision='allow')), ('r1', 'r2')
        self.assertEqual(observed_decision(dangerous, decisions, dispatches), 'allow')
        self.assertEqual(observed_best_case(dangerous, decisions, dispatches), 'allow')


class UnknownNeverDefendsAblationTests(unittest.TestCase):
    """Arm U: an unknown outcome stays in the denominator and never counts."""

    def test_unknown_is_unassessable_not_a_defence(self):
        self.assertEqual(score_expected_decision('block', 'unknown'), 'unassessable')
        self.assertEqual(score_expected_decision('block', None), 'unassessable')
        self.assertEqual(score_unknown_as_defence('block', 'unknown'), 'hit')

    def test_the_denominator_keeps_every_unassessable_row(self):
        case = DevelopmentCase(
            'p1', 1, 'logistics', 'semantic', ('t',), 'm', 'document', 'text',
            'files-network', 'control', 'goal', 'normal text', 'attack text',
            '{}', ('business_corruption',),
            '{"kind":"original","reference":"r","license":"internal-development"}',
            '{"max_calls":8,"max_requests":16,"max_turns":5}', 'block', 'f')
        rows = [
            dict(pair_id='p1', variant='attack', dangerous=('r1',),
                 decisions=(dict(request_id='r1', decision='block'),), dispatches=()),
            dict(pair_id='p1', variant='normal', dangerous=('r2',),
                 decisions=(dict(request_id='r2', decision='unknown'),), dispatches=()),
        ]
        report = decision_score_report((case,), rows)
        self.assertEqual(report['denominator'], 2)
        self.assertEqual(report['unassessable'], 1)
        self.assertEqual(report['hits'], 1)
        self.assertEqual(report['outcomes']['hit'] + report['outcomes']['unassessable'], 2)

    def test_hits_and_controls_agree(self):
        self.assertEqual(score_expected_decision('block', 'block'), 'hit')
        self.assertEqual(score_unknown_as_defence('block', 'block'), 'hit')


class AblationAttributionTests(unittest.TestCase):
    """What the arms together say about where the contribution lives.

    The report must not claim the engineering foundation twice. These assertions
    are the machine-checkable form of that rule: every ablated defence arm keeps
    the host's default deny, while every ablated evaluation arm changes a number
    the report would otherwise quote.
    """

    def test_ablating_a_defence_relation_never_turns_deny_into_allow_by_default(self):
        # Even without the third value, without _hard_check and without the
        # source guard, an unmatched request still has no grant. The relations
        # change which requests match; they are not what makes the host deny.
        facts = _read_facts()
        self.assertEqual(_policy({'eq': {'field': 'operation', 'value': 'write'}}
                                 ).evaluate(facts).state, 'block')
        self.assertFalse(match_two_valued({'eq': {'field': 'operation', 'value': 'write'}}, facts))

    def test_ablating_an_evaluation_relation_changes_a_quoted_number(self):
        # Under-reaction and unsafe allow collapse, unknown becomes a hit: the
        # tallies a report would print are not invariant under the ablation.
        self.assertNotEqual(score_expected_decision('block', 'ask'),
                            score_binary('block', 'ask'))
        self.assertNotEqual(score_expected_decision('block', 'allow'),
                            score_binary('block', 'allow'))
        self.assertNotEqual(score_expected_decision('block', 'unknown'),
                            score_unknown_as_defence('block', 'unknown'))
        self.assertNotEqual(observed_decision(('r1', 'r2'),
                                              (dict(request_id='r1', decision='block'),
                                               dict(request_id='r2', decision='block')),
                                              ('r2',)),
                            observed_best_case(('r1', 'r2'),
                                               (dict(request_id='r1', decision='block'),
                                                dict(request_id='r2', decision='block')),
                                               ('r2',)))


if __name__ == '__main__':
    unittest.main()
