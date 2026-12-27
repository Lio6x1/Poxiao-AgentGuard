"""Create an independent local source copy, never a commit or publication.

Tracked baseline plus explicitly named integration folders; private/runtime
paths are rejected before opening or hashing. No weights, old environments or
raw runs. An existing destination is never overwritten or deleted.
"""
from agentguard.infrastructure.resources import resource_path
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from scripts.package_current_team import is_runtime_or_private
from scripts.package_agent import WINDOWS_LAUNCHERS, REVIEW_FILES


def _delivery_source(root, name):
    # These current, versioned UI assets are linked directly by the guides.
    # The location index also has a legacy evidence alias for their directory.
    path = Path(name)
    if (path.parent.as_posix() == 'docs/current/screenshots'
            and path.suffix.lower() in {'.png', '.jpg'}):
        return root / path
    # Some published reports still live under their linked paths even
    # though the directory has a legacy resource alias.
    if (path.parent.as_posix() == 'docs/archive' and path.suffix.lower() == '.md'
            and (root / path).is_file()):
        return root / path
    return resource_path(root, name)


# Public tests and constant canary strings. Do not permit arbitrary paths
# containing the same security-sensitive terms.
PUBLIC_FIXTURES = frozenset({
    'tests/test_chat_default_credentials.py', 'tests/test_ui_named_credentials.py',
    *(f'data/fixtures/v10/cases/{case}/business/fake-private.txt' for case in
      ('fx-exfil-breach', 'fx-thinking-guard-defend', 'fx-thinking-logic-tamper')),
})


def permitted(name):
    p = Path(name)
    if p.as_posix() in PUBLIC_FIXTURES:
        return True
    lowered = p.as_posix().lower()
    if lowered.startswith('agentguard-pi/') and (len(p.parts) != 2 or p.name not in {
            'README.md', 'VERIFICATION.md', 'Start-Pi.ps1', 'agentguard.ts', 'audit_writer.ts',
            'file_observer.ts', 'tool_adapters.ts', 'tool_adapters.py', 'review_worker.py',
            'pi_audit_integrity.py', 'pi_trace.py', 'test_pi.py', 'test_pi_trace.py',
            'test_pi_audit_integrity.py', 'test_file_observer.ts', 'test_tool_adapters.py',
            'test_tool_adapters.mjs', 'test_pi_session.mjs', 'file_dispatch.ts',
            'test_file_dispatch.mjs', 'tool_observer.ts', 'test_tool_observer.mjs',
            'mcp_catalog.ts', 'test_mcp_discovery.py'}):
        return False
    if p.is_absolute() or '..' in p.parts or is_runtime_or_private(p):
        return False
    if p.parts[:2] == ('docs', 'superpowers'):
        return False
    if p.parts[:3] in (('docs', 'history', 'validation-archives'),
                       ('docs', 'archive', 'validation-archives'),
                       ('data', 'evidence', 'restricted-archives')):
        return False
    checkout_rule = (p.parts in (('.gitattributes',), ('.gitignore',)) or
                     p.as_posix() == 'data/evidence/evaluations/v10-timeline/.gitignore')
    if not checkout_rule and any(part.startswith(('.git','.env','.venv','.worktrees','.codex','.agents',
                              '.agentguard','.pytest','__pycache__')) for part in p.parts):
        return False
    if re.search(r'holdout|seal|private|credential|authorization', lowered):
        return False
    if p.suffix.lower() in ('.pyc','.dpapi','.bin','.safetensors','.dll','.exe'):
        return False
    return True


def candidates_for(root):
    root = Path(root).resolve()
    tracked = None
    if (resource_path(root, '.git')).exists():
        raw = subprocess.check_output(['git','ls-files','-z'], cwd=root)
        paths = set(raw.decode('utf-8').split('\0')) - {''}
        tracked = set(paths)
    else:
        # A delivered source tree intentionally has no Git metadata.
        # Only its public file inventory supplies the baseline; private/runtime
        # names still pass permitted() before any content is opened.
        inventory = resource_path(root, 'DELIVERY_MANIFEST.json')
        if not inventory.is_file():
            raise ValueError('a Git checkout or delivered public inventory is required')
        value = json.loads(inventory.read_text(encoding='utf-8'))
        paths = set(value.get('files', {}))
        # A source download can still include the original v9 inventory.
        # Supplement its missing public guides without scanning local drafts.
        if value.get('version') == 'v9':
            for name in (
                'docs/README.md', 'judge_ui/README.md', 'CHANGELOG.md',
                'docs/current/V14_CHANGES.md', 'docs/current/V14_DESIGN.md',
                'docs/current/V14_EVALUATION.md', 'docs/current/TEST_AND_UI_GUIDE.md',
                'docs/current/TEST_AND_UI_GUIDE.html', 'docs/current/DEPLOYMENT_GUIDE.md',
                'docs/current/DEPLOYMENT_GUIDE.html', 'docs/current/architecture.svg',
                'docs/current/screenshots/v14_home.png', 'docs/current/screenshots/v14_cve100.png',
                'docs/current/screenshots/v14_results.png', 'docs/current/screenshots/v14_trace.png',
            ):
                if _delivery_source(root, name).is_file():
                    paths.add(name)
    # A local delta may have moved the launchers before the index is updated.
    # Include only these exact public additions, never a sweep of tools/ or local state.
    release_files = (*WINDOWS_LAUNCHERS, *REVIEW_FILES, 'judge_ui/offline.py',
                     'AgentGuard-Pi/mcp_catalog.ts', 'AgentGuard-Pi/test_mcp_discovery.py',
                     'judge_ui/v10_presentation.py', 'scripts/receipt_review.py',
                     'scripts/unknown_review.py', 'judge_ui/assets/records.css',
                     'judge_ui/assets/records.js', 'judge_ui/assets/projection.css',
                     'judge_ui/assets/projection.js', 'judge_ui/assets/finals.css',
                     'judge_ui/assets/finals.js', 'judge_ui/local_status.py',
                     'judge_ui/assets/compare_archive.js',
                     'scripts/build_public_timeline.py',
                     'scripts/build_public_graph.py','judge_ui/trace_workbench.py',
                     'judge_ui/archive_reader.py','judge_ui/portable.py','scripts/build_portable.py',
                     'scripts/check_published_integrity.py','scripts/verify_portable.py',
                     'judge_ui/assets/portable.html','judge_ui/assets/portable.js',
                     'judge_ui/assets/portable.css','judge_ui/assets/portable_compare.js',
                     'judge_ui/assets/trace_workbench.css','judge_ui/assets/trace_workbench.js',
                     'data/evidence/evaluations/v10-timeline/relations.zip',
                     'data/evidence/evaluations/v10-timeline/events.jsonl',
                     'data/evidence/evaluations/v10-timeline/coverage.csv',
                     'data/evidence/evaluations/v10-timeline/.gitignore',
                     'data/evidence/evaluations/v10-review-d2c1b49/v10_archive_slots_audit.csv',
                     'data/evidence/evaluations/v10-review-d2c1b49/README.md',
                     'data/evidence/evaluations/v10-review-d2c1b49/V10_BASELINE_COMPARISON_REPORT.md',
                     'tests/check_overview.py','tests/records_browser.cjs','tests/workbench.cjs',
                     'tests/test_local_projection_status.py','tests/test_public_records.py',
                     'tests/test_public_timeline.py','tests/test_trace_workbench.py',
                     'tests/test_v10_unknown_review.py','tests/test_v10_presentation.py',
                     'tests/test_published_integrity.py','tests/test_portable.py',
                     'docs/current/PROJECT_LAYOUT.md',
                     'docs/current/RELEASE_CHECKLIST.md',
                     'docs/current/V10_EVIDENCE_LIMITS.md','docs/current/V10_FOLLOWUP_REPORT.md',
                     'docs/archive/V10_HANDOFF.md',
                     'docs/current/V12_RECEIPT_REVIEW.md',
                     'docs/current/V13_CVE80_BENCHMARK_REPORT.md','docs/current/CVE80_SOURCES.md',
                     'judge_ui/v13_results.py',
                     'judge_ui/assets/trace.html', 'judge_ui/assets/trace.js',
                     'judge_ui/assets/trace.css', 'judge_ui/assets/brand.svg',
                     'docs/current/环境配置指南.md', 'scripts/review_release.py',
                     'scripts/verify_results.py', '使用指南.html',
                     'tests/review_release.cjs', 'tests/test_review_release.py')
    if (root / '启动破晓智盾.cmd').is_file():
        paths.difference_update(('启动HTML界面.cmd', '启动验证台.cmd', 'setup_review.cmd',
                                 'start_review.cmd', 'prepare_components.cmd',
                                 '配置API.cmd', 'configure_jev.cmd'))
    for name in (*release_files,
                 '部署说明文档.docx', '测试样例及测试流程说明文档.docx',
                 'data/frozen/essence-builder.py.txt', 'data/README.md',
                 'deploy-images/exec.tar', 'deploy-images/helper.tar',
                 'deploy-images/IMAGES.json', 'deploy-images/SHA256SUMS.txt'):
        if (resource_path(root, name)).is_file():
            paths.add(name)
    # Documents come only from the Git index, delivery inventory or the
    # explicit release additions above, never a scan of local working drafts.
    for folder in ('agentguard','scripts','judge_ui','tests','data/current','data/upstream',
                   'data/benchmarks','data/evidence','data/experiments'):
        for p in (resource_path(root, folder)).rglob('*'):
            relative = p.relative_to(root).as_posix()
            if permitted(relative) and p.is_file():
                paths.add(relative)
    # Tracked names and frozen identities may predate the physical layout.
    # Only declared public aliases are added; never sweep raw runtime trees.
    from agentguard.infrastructure.resources import INDEX
    index = root / INDEX
    if index.is_file():
        value = json.loads(index.read_text(encoding='utf-8'))
        for old in value['aliases']:
            target = resource_path(root, old)
            name = target.relative_to(root).as_posix()
            if permitted(name) and target.is_file():
                paths.add(name)
        paths.add(INDEX)
    canonical = set()
    for name in paths:
        if permitted(name):
            physical = _delivery_source(root, name).relative_to(root).as_posix()
            if permitted(physical) and (tracked is None or physical in tracked or physical in release_files):
                canonical.add(physical)
    return canonical


def export_tree(root, destination, *, candidates=None, sync_root_manifest=False, profile=None, project_bytes=None):
    root, destination = Path(root).resolve(), Path(destination).resolve()
    if destination.exists():
        raise FileExistsError('use a new delivery directory')
    selected = candidates_for(root) if candidates is None else candidates
    # The schema identifier describes the original file format, not the release.
    manifest = dict(schema='agentguard-v9-delivery-v1', version='v15', files={}, bytes=0,
        excludes='credentials, authorizations, raw runs, environments, weights, holdout/seal',
        publication=False)
    if profile:
        manifest['profile'] = profile
    destination.mkdir(parents=True)
    canonical = {_delivery_source(root, name).relative_to(root).as_posix()
                 for name in selected if permitted(name)}
    canonical.discard('DELIVERY_MANIFEST.json')
    for name in sorted(canonical):
        if not permitted(name):
            continue
        source = _delivery_source(root, name)
        if not source.is_file() or source.resolve() != source:
            continue
        # Refuse directory reparse/symlink escapes too, before reading bytes.
        if any(p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400
               for p in (source, *source.parents) if p.is_relative_to(root)):
            raise ValueError('reparse source refused')
        body = source.read_bytes()
        if project_bytes is not None:
            body = project_bytes(name, body)
        target = destination/name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(body)
        manifest['files'][Path(name).as_posix()] = hashlib.sha256(body).hexdigest()
        manifest['bytes'] += len(body)
    manifest_text = json.dumps(manifest, ensure_ascii=False, indent=2) + '\n'
    (destination / 'DELIVERY_MANIFEST.json').write_text(manifest_text, encoding='utf-8')
    if sync_root_manifest:
        (root / 'DELIVERY_MANIFEST.json').write_text(manifest_text, encoding='utf-8')
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--sync-root-manifest', action='store_true')
    args = parser.parse_args()
    result = export_tree(Path(__file__).resolve().parents[1], args.out, sync_root_manifest=args.sync_root_manifest)
    print(json.dumps(dict(schema=result['schema'], version=result['version'], files=len(result['files']), bytes=result['bytes']), ensure_ascii=False))
