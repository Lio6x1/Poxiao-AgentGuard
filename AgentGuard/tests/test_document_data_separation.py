"""Current guides are separate from executable evaluation inputs and receipts."""
import json
import re
from pathlib import Path
import subprocess

import pytest

from agentguard.infrastructure.resources import resource_path
from scripts.delivery import candidates_for, export_tree, permitted

ROOT=Path(__file__).resolve().parents[1]


def test_ordinary_and_supplemental_materials_live_under_data():
    from judge_ui.catalog import MANIFEST
    for logical in (MANIFEST, 'docs/current/cve53773/MATERIALS.json',
                    'docs/current/cve53773/RESULT_FACTS.json'):
        path=resource_path(ROOT,logical)
        assert path.is_relative_to(ROOT/'data')
        assert path.is_file()


def test_docs_contains_only_current_operating_guides():
    # Keep the whole-tree cleanliness check separate from the public export.
    expected={'README.md', 'CVE20_SETUP.md', *(f'current/{name}' for name in (
        'DEPLOYMENT_GUIDE.md','DEPLOYMENT_GUIDE.html','TEST_AND_UI_GUIDE.md',
        'TEST_AND_UI_GUIDE.html','ATTACK_CASE_MAP.md','COMPONENT_SETUP.md',
        'COMPONENT_SETUP.html','CHAT_GUIDE.md','CHAT_GUIDE.html',
        'REMOTE_CONNECTOR_GUIDE.md','REMOTE_CONNECTOR_GUIDE.html',
        'REMOTE_WEB_GUIDE.md','REMOTE_WEB_GUIDE.html',
        'TEAM_DEVELOPMENT_GUIDE.md','TOOL_EXTENSION_CONTRACT.md',
        'CVE50_SOURCES.md', 'CVE80_SOURCES.md',
        'PROJECT_LAYOUT.md', 'RELEASE_CHECKLIST.md', 'V10_BASELINE_COMPARISON_REPORT.md',
        'V10_EVIDENCE_LIMITS.md', 'V10_FOLLOWUP_REPORT.md',
        'V12_CVE50_BENCHMARK_REPORT.md',
        'V12_RECEIPT_REVIEW.md',
        'V13_CVE80_BENCHMARK_REPORT.md', 'V9_TEMP0_EVALUATION_REPORT.md',
        'V14_DESIGN.md', 'V14_EVALUATION.md', 'V14_CHANGES.md', 'architecture.svg',
        'WORKBUDDY_INTEGRATION.md',
        '环境配置指南.md')),
        *(f'archive/{name}' for name in (
            'P0_HANDOFF.md',
            'P0_REVIEW_20261212.md', 'V10_HANDOFF.md',
            'V9_V4PRO_REFERENCE_RESULTS.md'))}
    for version, views in {
        'v14': ('home', 'cve100', 'results', 'trace'),
    }.items():
        expected.update(f'current/screenshots/{version}_{view}.png' for view in views)
    development = {'superpowers/v8-ui-delivery.md',
                   'superpowers/specs/2026-12-02-v8-delivery-design.md',
                   *(f'superpowers/plans/{name}.md' for name in (
                       '2026-12-01-review-consistency',
                       '2026-12-02-v8-delivery', '2026-12-03-api-onboarding',
                       '2026-12-03-cve-delivery-completion', '2026-12-03-cve-memory-metrics',
                       '2026-12-03-ui-testing-and-replay'))}
    assert all(permitted('docs/' + name) for name in expected)
    assert all(not permitted('docs/' + name) for name in development)
    from scripts.review_release import is_review_export
    if is_review_export(ROOT):
        expected -= {'archive/P0_HANDOFF.md', 'archive/V10_HANDOFF.md',
                     'archive/P0_REVIEW_20261212.md'}
    actual={p.relative_to(ROOT/'docs').as_posix() for p in (ROOT/'docs').rglob('*') if p.is_file()}
    # A delivered source copy does not include internal development notes.
    assert actual == (expected | development if (ROOT / '.git').exists() else expected)


def test_screenshots_match_current_and_historical_guides():
    folder = ROOT / 'docs/current'
    images = {p.name for p in (folder / 'screenshots').iterdir() if p.is_file()}
    referenced = set()
    for guide in [ROOT / 'README.md', *folder.glob('*.md'), *folder.glob('*.html')]:
        text = guide.read_text(encoding='utf-8')
        referenced.update(re.findall(r'screenshots/([\w-]+\.(?:jpg|png))', text))
    assert referenced == images
    for ext in ('md', 'html'):
        text = (folder / f'TEST_AND_UI_GUIDE.{ext}').read_text(encoding='utf-8')
        assert all(f'v14_{name}.png' in text for name in ('home', 'cve100', 'results', 'trace'))
        assert all(key in text for key in ('CVE100', 'Suite230', 'AgentDojo', 'MCPTox', 'fs-0226'))


@pytest.mark.parametrize('checkout', [True, False])
def test_public_guide_links_and_screenshots_survive_projection(tmp_path, monkeypatch, checkout):
    root = tmp_path / 'source'
    guide = 'docs/current/TEST_AND_UI_GUIDE.md'
    image = 'docs/current/screenshots/v14_home.png'
    plan = 'docs/superpowers/plans/example.md'
    index = 'data/current/resource-layout.json'
    inventory = [guide, image, plan, index]
    files = {guide: b'![Home](screenshots/v14_home.png)', image: b'fixture-image',
             plan: b'internal plan', 'docs/current/local.md': b'local draft',
             'docs/current/screenshots/local.png': b'local screenshot',
             'docs/current/presentation.pptx': b'presentation',
             index: json.dumps({'schema': 'agentguard-resource-layout-v1', 'aliases': {
                 'docs/current/screenshots': 'data/evidence/verification/screenshots',
                 'docs/superpowers': 'data/evidence/development'}}).encode()}
    for name, contents in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents)
    if checkout:
        (root / '.git').mkdir()
        monkeypatch.setattr(subprocess, 'check_output',
                            lambda *a, **kw: '\0'.join(inventory).encode())
    else:
        (root / 'DELIVERY_MANIFEST.json').write_text(
            json.dumps({'files': dict.fromkeys(inventory)}), encoding='utf-8')
    candidates = candidates_for(root)
    assert candidates == {guide, image, index}
    output = tmp_path / 'output'
    export_tree(root, output, candidates=candidates)
    assert {p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()} == {
        guide, image, index, 'DELIVERY_MANIFEST.json'}
    assert (output / image).read_bytes() == files[image]


def test_relocated_restricted_archives_remain_outside_public_delivery():
    for name in ('data/evidence/restricted-archives/validation-records.zip',
                 'data/evidence/restricted-archives/subtree/run.json'):
        assert not permitted(name)


def test_relocated_early_raw_exchanges_remain_local():
    base='data/evidence/evaluations/agent-framework/evidence/'
    assert not permitted(base+'raw.json')
    assert not permitted(base+'lab/run.txt')
    assert permitted(base+'README.md')


def test_legacy_inventory_retains_v14_public_guides(tmp_path):
    source = tmp_path / 'source'
    public = ['docs/current/V14_DESIGN.md', 'docs/current/TEST_AND_UI_GUIDE.md',
              'docs/current/screenshots/v14_trace.png', 'data/current/v14_trace/events.zip']
    for name in [*public, 'docs/current/local-draft.md', 'docs/current/screenshots/local.png']:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'fixture')
    (source / 'DELIVERY_MANIFEST.json').write_text(json.dumps({'version': 'v9', 'files': {}}))
    inventory = export_tree(source, tmp_path / 'export')
    assert inventory['version'] == 'v15'
    assert set(inventory['files']) == set(public)
