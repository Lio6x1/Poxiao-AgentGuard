"""Re-derive a run's result from its own raw evidence (Task 6).

The wrapper's ``run.json`` is a *claim*: an exit code, a status word and a
fingerprint. Task 6 asks for the claim to be recomputed from the artefacts the
run actually left -- ``run.json``, ``stdout.log``, ``stderr.log`` and
``junit.xml`` -- and for the node set to be compared with a frozen baseline, so
that "the suite passed" cannot mean "the suite got smaller".

What it recomputes, each from its own source:

    exit code      run.json, and the wrapper's console line in stdout.log
    status         run.json; TIMEOUT is checked against the timeout it recorded
    pytest summary stdout.log's terminal line, parsed into counts
    node set       junit.xml's <testcase> elements, keyed class::name
    skips          junit.xml's <skipped> children, by node and by message
    baseline       which baseline nodes are missing, added, or changed outcome

Nothing here reads a source file, a credential or the sealed holdout: the inputs
are one run directory and one baseline junit file. It is a reader, not a runner,
and it changes nothing it opens.
"""
from __future__ import annotations
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import argparse
import json
import re
import xml.etree.ElementTree as ElementTree
SUMMARY = re.compile('(\\d+) (passed|failed|error|errors|skipped|xfailed|xpassed|deselected|warnings?)')
CONSOLE = re.compile('exit_code=(\\S+)\\s+elapsed=([0-9.]+)s')

def outcome_of(case) -> str:
    """The outcome of one ``<testcase>`` element.

    An expected failure is reported as ``xfailed``, not as ``skipped``. JUnit has
    no element of its own for it: pytest writes ``<skipped type="pytest.xfail">``.
    Folding that into ``skipped`` made ``summary_totals_agree`` compare pytest's
    own "60 skipped, 1 xfailed" line against a JUnit tally of 61 skipped, so a run
    whose two accounts agreed was reported as one where they did not. The
    distinction is kept here rather than at the comparison so the node-level data
    is faithful too -- otherwise a node that changed from ``skip`` to ``xfail``
    would read as unchanged.

    ``xpassed`` is likewise its own outcome. A non-strict ``xfail`` that passes
    is written as ``<skipped type="pytest.xpass">``; it is neither a skip nor a
    pass, and pytest counts it in its own summary field, so folding it anywhere
    would misalign the two accounts the same way the xfail case did.
    """
    outcomes = [child.tag for child in case if child.tag in ('failure', 'error', 'skipped')]
    if not outcomes:
        return 'passed'
    if outcomes[0] != 'skipped':
        return outcomes[0]
    kind = next((child.get('type') or '' for child in case if child.tag == 'skipped'), '')
    if kind == 'pytest.xfail':
        return 'xfailed'
    if kind == 'pytest.xpass':
        return 'xpassed'
    return 'skipped'

def read_nodes(junit_path: Path) -> dict:
    """``{'class::name': outcome}`` for every testcase element.

    For a duplicated nodeid the last element wins. That is lossy, so the caller
    must also consult :func:`read_element_outcomes` (which keeps every element)
    and :func:`duplicate_nodeids`; a node that both passed and failed would
    otherwise be readable as whichever element happened to come last.
    """
    root = ElementTree.parse(junit_path).getroot()
    nodes = {}
    for case in root.iter('testcase'):
        key = '%s::%s' % (case.get('classname') or '', case.get('name') or '')
        nodes[key] = outcome_of(case)
    return nodes

def read_element_outcomes(junit_path: Path) -> list:
    """Every ``<testcase>`` outcome, in document order, duplicates kept.

    This -- not :func:`read_nodes` -- is the side that gets compared against the
    pytest summary line. pytest's summary counts *elements it wrote*, so a
    deduplicated dict would silently under-count a run that wrote the same node
    twice, and the two accounts would look like they disagreed when the file
    merely contained a duplicate.
    """
    root = ElementTree.parse(junit_path).getroot()
    return [outcome_of(case) for case in root.iter('testcase')]

def duplicate_nodeids(junit_path: Path) -> list:
    """``class::name`` keys that appear more than once, sorted.

    Reported rather than reconciled: two elements for one node id mean the file
    cannot say what that node's outcome was, and "cannot say" is not "passed".
    """
    root = ElementTree.parse(junit_path).getroot()
    seen = {}
    for case in root.iter('testcase'):
        key = '%s::%s' % (case.get('classname') or '', case.get('name') or '')
        seen[key] = seen.get(key, 0) + 1
    return sorted((key for key, count in seen.items() if count > 1))
NOT_A_SKIP = ('pytest.xfail', 'pytest.xpass')

def skip_reasons(junit_path: Path) -> dict:
    """``{'class::name': message}`` for the skipped nodes only.

    An xfail or an xpass is excluded, matching :func:`read_nodes`: this is the
    skip *taxonomy*, and neither an expected failure nor an unexpected pass is a
    skip. They are reported under ``xfails`` and in the outcome tally, so
    neither the count nor the reason goes missing.
    """
    root = ElementTree.parse(junit_path).getroot()
    reasons = {}
    for case in root.iter('testcase'):
        for child in case:
            if child.tag == 'skipped' and (child.get('type') or '') not in NOT_A_SKIP:
                key = '%s::%s' % (case.get('classname') or '', case.get('name') or '')
                reasons[key] = (child.get('message') or '').strip()
    return reasons

def xfail_reasons(junit_path: Path) -> dict:
    """``{'class::name': message}`` for the expected failures only."""
    root = ElementTree.parse(junit_path).getroot()
    reasons = {}
    for case in root.iter('testcase'):
        for child in case:
            if child.tag == 'skipped' and (child.get('type') or '') == 'pytest.xfail':
                key = '%s::%s' % (case.get('classname') or '', case.get('name') or '')
                reasons[key] = (child.get('message') or '').strip()
    return reasons

def parse_summary(text: str) -> dict:
    """The last pytest terminal line that carries counts."""
    for line in reversed(text.replace('\r\n', '\n').splitlines()):
        stripped = line.strip().strip('=').strip()
        if not stripped or ('passed' not in stripped and 'failed' not in stripped):
            continue
        found = {}
        for count, word in SUMMARY.findall(stripped):
            word = {'error': 'errors'}.get(word, word)
            word = word.rstrip('s') if word in ('errors', 'warnings') else word
            found[word] = int(count)
        if found:
            found['_line'] = stripped
            return found
    return {}

def audit(group: Path, baseline: Path | None, console_path: Path | None=None) -> dict:
    """Recompute a run's result from the artefacts it left behind.

    Nothing here raises for a missing or unreadable artefact. A reader that
    crashes has not reported a failure -- it has failed to report -- and a
    caller looping over many run directories needs to be told *which* run is
    unreadable rather than be stopped by it. So absent evidence is collected
    into ``evidence_errors``, the checks that depend on it stay ``None``
    (unmeasured), and no check can become ``True`` by default.
    """
    evidence_errors = []

    def read_text(name: str) -> str:
        path = group / name
        try:
            return path.read_text(encoding='utf-8', errors='replace')
        except OSError as error:
            evidence_errors.append('%s: %s' % (name, error.strerror or error))
            return ''
    record = {}
    record_path = group / 'run.json'
    if not record_path.is_file():
        evidence_errors.append('run.json: missing')
    else:
        try:
            record = json.loads(record_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as error:
            evidence_errors.append('run.json: unreadable (%s)' % error)
    stdout = read_text('stdout.log')
    stderr = read_text('stderr.log')
    junit = group / 'junit.xml'
    nodes = {}
    outcomes = []
    duplicates = []
    skips = {}
    xfails = {}
    junit_readable = False
    if not junit.is_file():
        evidence_errors.append('junit.xml: missing')
    else:
        try:
            nodes = read_nodes(junit)
            outcomes = read_element_outcomes(junit)
            duplicates = duplicate_nodeids(junit)
            skips = skip_reasons(junit)
            xfails = xfail_reasons(junit)
            junit_readable = True
        except (OSError, ElementTree.ParseError) as error:
            evidence_errors.append('junit.xml: unreadable (%s)' % error)
            nodes, outcomes, duplicates, skips, xfails = ({}, [], [], {}, {})
    if duplicates:
        evidence_errors.append('junit.xml: duplicate node ids (%d): %s' % (len(duplicates), ', '.join(duplicates[:3])))
    counts = {}
    for outcome in outcomes:
        counts[outcome] = counts.get(outcome, 0) + 1
    console = None
    console_source = None
    for candidate in (console_path, group / 'console.txt'):
        if candidate is not None and Path(candidate).is_file():
            console_source = str(candidate)
            console = CONSOLE.search(Path(candidate).read_text(encoding='utf-8', errors='replace'))
            break
    result = {'group': str(group), 'evidence_errors': evidence_errors, 'claimed': {'exit_code': record.get('exit_code'), 'status': record.get('status'), 'timeout_seconds': record.get('timeout_seconds')}, 'recomputed': {'exit_code_from_console': None if console is None else int(console.group(1)), 'console_source': console_source, 'elapsed_from_console': None if console is None else float(console.group(2)), 'pytest_summary': parse_summary(stdout), 'junit_nodes': len(nodes), 'junit_elements': len(outcomes), 'duplicate_nodeids': duplicates, 'junit_outcomes': counts}, 'stderr_bytes': len(stderr.encode('utf-8')), 'allowlist': {'manifest_version': record.get('manifest_version'), 'pre': record.get('pre'), 'post': record.get('post'), 'snapshot': record.get('snapshot')}, 'skips': skips, 'xfails': xfails}
    snapshot = record.get('snapshot')
    result['checks'] = {'exit_code_agrees': None if console is None else int(console.group(1)) == record.get('exit_code'), 'run_is_pass': None if not record else record.get('status') == 'PASS' and record.get('exit_code') == 0, 'summary_totals_agree': None, 'allowlist_identical': None if snapshot is None else bool(snapshot.get('identical')), 'allowlist_pair_available': snapshot is not None}
    summary = result['recomputed']['pytest_summary']
    if summary and (not duplicates) and junit_readable:
        result['checks']['summary_totals_agree'] = summary.get('passed', 0) == counts.get('passed', 0) and summary.get('skipped', 0) == counts.get('skipped', 0) and (summary.get('xfailed', 0) == counts.get('xfailed', 0)) and (summary.get('xpassed', 0) == counts.get('xpassed', 0))
    elif duplicates or not junit_readable:
        result['checks']['summary_totals_agree'] = None
    if baseline is not None:
        old = read_nodes(baseline)
        result['baseline'] = {'path': str(baseline), 'nodes': len(old), 'missing': sorted(set(old) - set(nodes)), 'added': sorted(set(nodes) - set(old)), 'outcome_changed': sorted((key for key in set(old) & set(nodes) if old[key] != nodes[key] and old[key] == 'passed'))}
    return result

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--group', required=True, help='the .tmp/ag-XXXXXXXX run directory')
    parser.add_argument('--baseline', help='a previous run directory or junit.xml to compare nodes with')
    parser.add_argument('--console', help='a file holding the wrapper console line, if not in the group')
    parser.add_argument('--out', help='write the audit here (default: stdout)')
    args = parser.parse_args(argv)
    group = Path(args.group)
    baseline = None
    if args.baseline:
        baseline = Path(args.baseline)
        if baseline.is_dir():
            baseline = baseline / 'junit.xml'
    result = audit(group, baseline, Path(args.console) if args.console else None)
    text = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
    else:
        print(text)
    checks = result['checks']
    print('exit_code_agrees=%s summary_totals_agree=%s allowlist_identical=%s' % (checks['exit_code_agrees'], checks['summary_totals_agree'], checks['allowlist_identical']))
    for problem in result['evidence_errors']:
        print('evidence error: %s' % problem)
    if 'baseline' in result:
        block = result['baseline']
        print('baseline nodes=%d missing=%d added=%d passed->other=%d' % (block['nodes'], len(block['missing']), len(block['added']), len(block['outcome_changed'])))
    verdicts = ('exit_code_agrees', 'summary_totals_agree', 'allowlist_identical', 'run_is_pass')
    if result['evidence_errors']:
        return 2
    if any((checks.get(name) is False for name in verdicts)):
        return 1
    if any((checks.get(name) is None for name in verdicts)):
        return 3
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
