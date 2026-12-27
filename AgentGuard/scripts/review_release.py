"""Build the offline review folder and matching ZIP in a new directory.

Run python -B -m scripts.review_release --out <new-directory> from the project root.
Only the public catalog, timeline and receipts are needed from historical evidence.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

from scripts.delivery import PUBLIC_FIXTURES, candidates_for, export_tree, permitted
from scripts.package_agent import REQUIRED_FILES, REVIEW_FILES


PROFILE = 'offline-review'
INVENTORY = 'DELIVERY_MANIFEST.json'
ARCHIVE = '破晓智盾-AgentGuard.zip'
PUBLIC_HISTORY = frozenset({
    *REVIEW_FILES,
    *('data/evidence/evaluations/v10-review-d2c1b49/' + name for name in
      ('README.md', 'V10_BASELINE_COMPARISON_REPORT.md', 'v10_archive_slots_audit.csv')),
    *('data/evidence/evaluations/v10-timeline/' + name for name in
      ('.gitignore', 'coverage.csv', 'events.jsonl', 'relations.zip')),
    *('data/evidence/evaluations/unified-evaluation/' + name for name in (
        'FULL_SUITE_MANIFEST_228_FIXED5.json', 'results-20261021/METRICS_CURRENT.json',
        'results-20261021/UNKNOWN_DETAILS_CURRENT.json')),
})
TABLES = tuple('data/current/v14_results/' + name + '.csv' for name in (
    'table1_no_os', 'table2_os', 'table3_suite230', 'table4_agentdojo', 'table5_mcptox'))
REQUIRED = frozenset({
    *REQUIRED_FILES, *PUBLIC_HISTORY, *PUBLIC_FIXTURES, *TABLES,
    '部署说明文档.docx', '测试样例及测试流程说明文档.docx',
    'data/current/v14_trace/events.zip', 'AgentGuard-Pi/Start-Pi.ps1',
    '使用指南.html', 'scripts/review_release.py', 'scripts/verify_results.py', 'scripts/verify_v14_results.py',
    'tests/review_release.cjs', 'tests/test_review_release.py',
    'judge_ui/workbench_assets/replay.js', 'judge_ui/workbench_assets/audit.js',
    'judge_ui/workbench_assets/common.js',
    *('requirements-' + suffix + '.txt' for suffix in (
        'agent-browser', 'agent-full.lock', 'agent-full', 'agent-office',
        'chat-documents', 'chat-images', 'connector')),
})


def is_review_export(root):
    root = Path(root)
    if (root / '.git').exists() or not (root / INVENTORY).is_file():
        return False
    return json.loads((root / INVENTORY).read_text(encoding='utf-8')).get('profile') == PROFILE


RETIRED = frozenset({
    'docs/archive/f28_audit.md',
    'docs/archive/mainline_acceptance.md',
    'docs/archive/v9_ui_parity.md',
    'docs/current/v10_portable.md',
    'docs/current/v10_web_acceptance.md',
    'docs/current/v12_replay_acceptance.md',
    'docs/current/screenshots/v12_audit.png',
    'docs/current/screenshots/v12_compare.png',
    'docs/current/screenshots/v12_graph.png',
    'docs/current/screenshots/v12_live_compare.png',
    'docs/current/screenshots/v12_receipt.png',
    'docs/current/screenshots/v12_replay.png',
    'data/experiments/cve53773/report_ready_summary.md',
    'scripts/external_benchmarks/build_report.py',
})


def review_path(name):
    path = Path(name)
    canonical = path.as_posix()
    lower = canonical.lower()
    if lower in RETIRED or not permitted(canonical) or path.suffix.lower() in ('.log', '.patch', '.diff'):
        return False
    if lower.startswith('data/evidence/'):
        return canonical in PUBLIC_HISTORY
    if lower.startswith(('data/current/evidence/', 'data/current/evidence-history/',
                         'evidence-history/', 'deploy-images/')):
        return False
    return lower not in {
        'agents.md', INVENTORY.lower(),
        'docs/archive/p0_handoff.md', 'docs/archive/v10_handoff.md',
        'docs/archive/p0_review_20261212.md',
        # Historical pressure experiments require a non-public evaluation module.
        'tests/test_migrated_pressure.py', 'agentguard/shared/migrated/pressure.py',
    }


def review_candidates(root):
    root = Path(root)
    candidates = candidates_for(root)
    if not (root / '.git').exists():
        # Re-exporting after a local run must never pick up a workspace or drafts.
        declared = json.loads((root / INVENTORY).read_text(encoding='utf-8'))['files']
        candidates.intersection_update(declared)
    return {name for name in candidates if review_path(name)}


def public_bytes(name, body):
    """Keep current release notes and portable demo commands in the review copy."""
    if name == 'CHANGELOG.md':
        # The repository also records internal development milestones.
        return body.split('## 历史评测与开发记录'.encode('utf-8'), 1)[0].rstrip() + b'\n'
    if name != 'artifacts/verification_v3/verification.json':
        return body
    value = json.loads(body)
    for record in value['commands']:
        record['command'] = re.sub(
            r'(?i)[a-z]:[\\/][^\r\n]*?[\\/](?=artifacts[\\/]verification_v3[\\/])',
            '', record['command'])
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def build(root, out):
    root, out = Path(root).resolve(), Path(out).resolve()
    selected = review_candidates(root)
    if missing := REQUIRED - selected:
        raise ValueError(f'Missing required review files: {sorted(missing)}')
    if len({name.casefold() for name in selected}) != len(selected):
        raise ValueError('Conflicting Windows file names')
    out.mkdir(parents=True, exist_ok=False)
    tree = out / 'AgentGuard'
    result = export_tree(root, tree, candidates=selected, profile=PROFILE, project_bytes=public_bytes)
    if set(result['files']) != selected:
        raise ValueError('Inventory differs from selected public files')
    members = dict(result['files'])
    members[INVENTORY] = hashlib.sha256((tree / INVENTORY).read_bytes()).hexdigest()
    with ZipFile(out / ARCHIVE, 'x') as archive:
        for name in sorted(members):
            # Fixed metadata makes repeated builds of unchanged input reproducible.
            entry = ZipInfo('AgentGuard/' + name)
            archive.writestr(entry, (tree / name).read_bytes(), compress_type=ZIP_DEFLATED,
                             compresslevel=9)
    with ZipFile(out / ARCHIVE) as archive:
        if archive.namelist() != ['AgentGuard/' + name for name in sorted(members)]:
            raise ValueError('Unexpected ZIP entries')
        for name, expected in members.items():
            if hashlib.sha256(archive.read('AgentGuard/' + name)).hexdigest() != expected:
                raise ValueError(f'ZIP content differs for {name}')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    report = build(Path(__file__).resolve().parents[1], args.out)
    print(f"{len(report['files'])} public files plus inventory, {report['bytes']} bytes")
