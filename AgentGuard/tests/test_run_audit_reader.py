"""The run-audit reader checks itself before it is trusted to check a run (Step A3).

``ag_run_audit.py`` is the tool every later claim about a frozen run goes
through: "the suite passed" is only meaningful if the reader that recomputed it
can be shown to refuse evidence that does not add up. It had no tests. The two
defects these tests pin were both live in it:

  * a duplicated ``<testcase>`` collapsed into a dict, so a node that passed and
    failed at once was readable as whichever element came last, and the node
    count silently shrank;
  * a missing or unparseable ``junit.xml`` raised out of ``audit()``, which for a
    caller looping over run directories means no answer at all rather than an
    answer of "unreadable".

Both are the same failure mode the protocol names: missing or contradictory
evidence being defaulted into a pass. The tests below drive the reader through
synthetic run directories built for the purpose, so they exercise the reader
without depending on any stored run.

These nodes are new after the Task 6 freeze, so they are not covered by it.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import importlib.util
import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.agent_full

ROOT = Path(__file__).resolve().parents[1]
READER = (resource_path(ROOT, 'docs', 'v5', 'evidence', 'claude-phase1-20261015', 'tools', 'ag_run_audit.py'))


def load_reader():
    from scripts.validation import run_audit_reader
    return run_audit_reader


def junit_xml(*cases) -> str:
    """A JUnit document from ``(classname, name, kind)`` triples.

    ``kind`` is one of ``passed``, ``failure``, ``error``, ``skip``, ``xfail``,
    ``xpass``. The two pytest-specific kinds are written the way pytest writes
    them -- ``<skipped type="pytest.xfail">`` -- because that encoding is the
    thing under test.
    """
    children = {
        'passed': '',
        'skip': '<skipped message="not applicable here"/>',
        'xfail': '<skipped type="pytest.xfail" message="expected failure"/>',
        'xpass': '<skipped type="pytest.xpass" message="unexpected pass"/>',
    }
    body = ''.join(
        '<testcase classname="%s" name="%s">%s</testcase>'
        % (classname, name, children.get(kind, '<%s message="boom"/>' % kind))
        for classname, name, kind in cases)
    return ('<?xml version="1.0" encoding="utf-8"?>\n<testsuites><testsuite name="pytest">'
            '%s</testsuite></testsuites>' % body)


def make_group(tmp_path, *, cases=(), summary='', exit_code=0, status='PASS',
               console=True, junit=True, run_json=True, identical=True,
               console_exit=None, snapshot=True, junit_text=None):
    """Write a run directory. Every part can be withheld or contradicted."""
    group = tmp_path / 'ag-00000000'
    group.mkdir(parents=True)
    if junit:
        (group / 'junit.xml').write_text(
            junit_xml(*cases) if junit_text is None else junit_text, encoding='utf-8')
    (group / 'stdout.log').write_text(summary, encoding='utf-8')
    (group / 'stderr.log').write_text('', encoding='utf-8')
    if run_json:
        record = {'group': 'synthetic', 'exit_code': exit_code, 'status': status,
                  'timeout_seconds': 60.0, 'manifest_version': 'allowlist-v2'}
        if snapshot:
            record['snapshot'] = {'identical': identical, 'added': [], 'removed': [],
                                  'changed': []}
        (group / 'run.json').write_text(json.dumps(record), encoding='utf-8')
    if console:
        code = exit_code if console_exit is None else console_exit
        (group / 'console.txt').write_text(
            'group      : synthetic\n'
            'status     : %s   exit_code=%s   elapsed=1.0s\n' % (status, code),
            encoding='utf-8')
    return group


def run_main(reader, group, *extra):
    """``main`` writes its result to a real file; keep it out of the group."""
    out = group.parent / 'audit-out.json'
    return reader.main(['--group', str(group), '--out', str(out), *extra]), out


def test_a_clean_pass_run_is_recomputed_and_agrees(tmp_path):
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'passed'), ('tests.test_x', 'test_two', 'passed')],
        summary='2 passed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['checks'] == {'allowlist_identical': True, 'allowlist_pair_available': True,
                                'exit_code_agrees': True, 'run_is_pass': True,
                                'summary_totals_agree': True}, result['checks']
    assert result['recomputed']['junit_outcomes'] == {'passed': 2}
    assert result['evidence_errors'] == []
    assert run_main(reader, group)[0] == 0


def test_a_failing_run_is_consistent_but_is_not_a_pass(tmp_path):
    """Agreement and success are different questions.

    Every artefact here agrees with every other one -- and the answer is still
    that the run failed. A reader whose exit status says "clean" would let a
    consistent failure through a gate that only checked the status.
    """
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'passed'), ('tests.test_x', 'test_two', 'failure')],
        summary='1 failed, 1 passed in 0.20s\n', exit_code=1, status='FAIL')
    result = reader.audit(group, None)
    assert result['checks']['exit_code_agrees'] is True
    assert result['checks']['run_is_pass'] is False, result['checks']
    assert run_main(reader, group)[0] == 1


def test_a_console_that_contradicts_the_record_is_not_agreement(tmp_path):
    reader = load_reader()
    group = make_group(
        tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
        summary='1 passed in 0.10s\n', exit_code=0, status='PASS', console_exit=1)
    result = reader.audit(group, None)
    assert result['checks']['exit_code_agrees'] is False, result['checks']
    assert run_main(reader, group)[0] == 1


def test_an_ordinary_skip_is_a_skip_and_never_a_pass(tmp_path):
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'passed'), ('tests.test_x', 'test_two', 'skip')],
        summary='1 passed, 1 skipped in 0.10s\n')
    result = reader.audit(group, None)
    assert result['recomputed']['junit_outcomes'] == {'passed': 1, 'skipped': 1}
    assert result['checks']['summary_totals_agree'] is True
    assert result['skips'] == {'tests.test_x::test_two': 'not applicable here'}
    assert result['xfails'] == {}


def test_an_expected_failure_is_not_folded_into_the_skips(tmp_path):
    """The defect that produced a false 'the accounts disagree' verdict.

    JUnit has no element for an expected failure, so pytest writes it as
    ``<skipped type="pytest.xfail">``. Counting that as a skip made the element
    tally say 61 while pytest's own line said "60 skipped, 1 xfailed", and the
    reader reported a contradiction that did not exist.
    """
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'passed'), ('tests.test_x', 'test_two', 'xfail')],
        summary='1 passed, 1 xfailed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['recomputed']['junit_outcomes'] == {'passed': 1, 'xfailed': 1}
    assert result['checks']['summary_totals_agree'] is True, result['recomputed']
    assert result['skips'] == {}, 'an expected failure was counted as a skip'
    assert result['xfails'] == {'tests.test_x::test_two': 'expected failure'}


def test_an_unexpected_pass_keeps_its_own_outcome(tmp_path):
    """A non-strict xfail that passes is neither a pass nor a skip."""
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'xpass')],
        summary='1 xpassed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['recomputed']['junit_outcomes'] == {'xpassed': 1}
    assert result['checks']['summary_totals_agree'] is True
    assert result['skips'] == {}, 'an unexpected pass was counted as a skip'


def test_an_unaccounted_unexpected_pass_is_refused(tmp_path):
    """If the two accounts disagree about xpassed, that has to be visible."""
    reader = load_reader()
    group = make_group(
        tmp_path, cases=[('tests.test_x', 'test_one', 'xpass')],
        summary='1 passed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['checks']['summary_totals_agree'] is False, result['recomputed']


@pytest.mark.parametrize('junit_text', ['', 'not xml at all <<<', '<testsuites>'])
def test_an_empty_or_corrupt_junit_is_unmeasured_not_agreement(tmp_path, junit_text):
    reader = load_reader()
    group = make_group(tmp_path, summary='4 passed in 0.10s\n', junit_text=junit_text)
    result = reader.audit(group, None)
    assert result['evidence_errors'], 'a corrupt junit.xml was accepted silently'
    assert result['checks']['exit_code_agrees'] is True
    assert result['checks']['summary_totals_agree'] is None, 'an unreadable file became a verdict'
    assert result['recomputed']['junit_outcomes'] == {}
    assert run_main(reader, group)[0] == 2


def test_a_missing_junit_is_unmeasured_not_agreement(tmp_path):
    reader = load_reader()
    group = make_group(tmp_path, summary='4 passed in 0.10s\n', junit=False)
    result = reader.audit(group, None)
    assert any('junit.xml' in problem for problem in result['evidence_errors'])
    assert result['checks']['summary_totals_agree'] is None
    assert run_main(reader, group)[0] == 2


def test_a_missing_run_record_is_reported_rather_than_assumed(tmp_path):
    reader = load_reader()
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
                       summary='1 passed in 0.10s\n', run_json=False)
    result = reader.audit(group, None)
    assert any('run.json' in problem for problem in result['evidence_errors'])
    assert result['checks']['run_is_pass'] is None
    assert result['checks']['allowlist_identical'] is None, 'a missing record read as identical'
    assert run_main(reader, group)[0] == 2


def test_a_summary_that_disagrees_with_the_elements_is_refused(tmp_path):
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_%d' % n, 'passed') for n in range(4)],
        summary='5 passed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['recomputed']['junit_outcomes'] == {'passed': 4}
    assert result['checks']['summary_totals_agree'] is False, result['recomputed']
    assert run_main(reader, group)[0] == 1


def test_a_duplicated_node_is_reported_and_never_reconciled(tmp_path):
    """One node id, two elements, two different outcomes.

    The dict the reader used to build kept the last element, so this run read as
    "1 passed" and the summary line looked like a contradiction. Neither is
    right: the file cannot say what that node did, and the reader has to say so
    instead of picking one.
    """
    reader = load_reader()
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_one', 'passed'), ('tests.test_x', 'test_one', 'failure')],
        summary='1 failed, 1 passed in 0.10s\n', exit_code=1, status='FAIL')
    result = reader.audit(group, None)
    assert result['recomputed']['duplicate_nodeids'] == ['tests.test_x::test_one']
    assert result['recomputed']['junit_nodes'] == 1
    assert result['recomputed']['junit_elements'] == 2
    assert any('duplicate' in problem for problem in result['evidence_errors'])
    assert result['checks']['summary_totals_agree'] is None, 'a self-inconsistent file was scored'
    assert run_main(reader, group)[0] == 2


def test_an_absent_console_stays_unmeasured_rather_than_agreeing(tmp_path):
    reader = load_reader()
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
                       summary='1 passed in 0.10s\n', console=False)
    result = reader.audit(group, None)
    assert result['checks']['exit_code_agrees'] is None
    assert result['recomputed']['console_source'] is None
    assert run_main(reader, group)[0] == 3


def test_a_legacy_record_with_no_snapshot_pair_is_not_reported_as_identical(tmp_path):
    """v1 carried one post-run digest and no pair. 'Not answerable' is not 'True'."""
    reader = load_reader()
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
                       summary='1 passed in 0.10s\n', snapshot=False)
    result = reader.audit(group, None)
    assert result['checks']['allowlist_identical'] is None
    assert result['checks']['allowlist_pair_available'] is False
    assert run_main(reader, group)[0] == 3


def test_the_console_inside_the_group_is_found_without_being_told(tmp_path):
    """A run directory that can answer for itself, versus one that needs a path."""
    reader = load_reader()
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
                       summary='1 passed in 0.10s\n')
    result = reader.audit(group, None)
    assert result['recomputed']['console_source'] == str(group / 'console.txt')
    assert result['checks']['exit_code_agrees'] is True


def test_a_baseline_comparison_names_the_nodes_that_moved(tmp_path):
    reader = load_reader()
    baseline = tmp_path / 'baseline.xml'
    baseline.write_text(junit_xml(('tests.test_x', 'test_kept', 'passed'),
                                  ('tests.test_x', 'test_gone', 'passed')), encoding='utf-8')
    group = make_group(
        tmp_path,
        cases=[('tests.test_x', 'test_kept', 'passed'), ('tests.test_x', 'test_new', 'passed')],
        summary='2 passed in 0.10s\n')
    block = reader.audit(group, baseline)['baseline']
    assert block['nodes'] == 2
    assert block['missing'] == ['tests.test_x::test_gone']
    assert block['added'] == ['tests.test_x::test_new']
    assert block['outcome_changed'] == []


def test_a_baseline_node_that_used_to_pass_and_no_longer_does_is_named(tmp_path):
    reader = load_reader()
    baseline = tmp_path / 'baseline.xml'
    baseline.write_text(junit_xml(('tests.test_x', 'test_one', 'passed')), encoding='utf-8')
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'failure')],
                       summary='1 failed in 0.10s\n', exit_code=1, status='FAIL')
    block = reader.audit(group, baseline)['baseline']
    assert block['outcome_changed'] == ['tests.test_x::test_one']


def test_the_reader_never_opens_the_sealed_holdout(tmp_path, monkeypatch):
    """The reader takes one run directory and one baseline file, and nothing else.

    Asserted by construction rather than by inspection: any read outside the two
    paths it was handed fails the test.
    """
    reader = load_reader()
    group = make_group(tmp_path, cases=[('tests.test_x', 'test_one', 'passed')],
                       summary='1 passed in 0.10s\n')
    allowed = {group / 'run.json', group / 'junit.xml', group / 'stdout.log',
               group / 'stderr.log', group / 'console.txt'}
    real_read_text = Path.read_text
    real_read_bytes = Path.read_bytes

    def guarded(self, *args, **kwargs):
        if self not in allowed:
            raise AssertionError('the reader opened %s, which it was not given' % self)
        return real_read_text(self, *args, **kwargs)

    def guarded_bytes(self, *args, **kwargs):
        if self not in allowed:
            raise AssertionError('the reader opened %s, which it was not given' % self)
        return real_read_bytes(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', guarded)
    monkeypatch.setattr(Path, 'read_bytes', guarded_bytes)
    result = reader.audit(group, None)
    assert result['checks']['summary_totals_agree'] is True, result['evidence_errors']
