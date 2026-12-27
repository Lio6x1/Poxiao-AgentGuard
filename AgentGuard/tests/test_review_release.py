"""Regression checks for the small public source distribution."""
import json
from pathlib import Path
import re
import subprocess
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

import pytest

from scripts.review_release import (
    PUBLIC_FIXTURES, REQUIRED, is_review_export, review_candidates, review_path,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('name', [
    'docs/archive/P0_HANDOFF.md', 'docs/archive/V10_HANDOFF.md', 'docs/archive/P0_REVIEW_20261212.md',
    'AGENTS.md', 'deploy-images/exec.tar', 'data/current/evidence/slot/data.json',
    'data/current/evidence-history/previous/view.html', 'data/evidence/verification/test.json',
    'data/evidence/development/notes.md', 'data/evidence/evaluations/private-record/output.txt',
    'data/evidence/evaluations/unified-evaluation/old-session.txt',
    'data/evidence/evaluations/v10-timeline/local.jsonl', 'tools/setup.log',
    'tests/real_credentials.py', 'data/fixtures/tmp/fake-private.txt', '.env', '.git/config',
    'data/current/holdout.json', 'data/current/seal.json',
])
def test_review_rejects_local_and_historical_paths(name):
    assert not review_path(name)


def test_synthetic_fixtures_have_exact_names():
    assert len(PUBLIC_FIXTURES) == 5
    for name in PUBLIC_FIXTURES:
        assert review_path(name) and not review_path('local/' + name)


def test_reexport_is_not_a_directory_sweep(tmp_path):
    (tmp_path / 'DELIVERY_MANIFEST.json').write_text(json.dumps({
        'profile': 'offline-review', 'files': {'README.md': 'test'}}), encoding='utf-8')
    (tmp_path / 'README.md').touch()
    (tmp_path / 'tests').mkdir()
    (tmp_path / 'tests/local.py').touch()
    assert is_review_export(tmp_path)
    assert review_candidates(tmp_path) == {'README.md'}


def test_declared_review_inventory_and_key_resources():
    if not is_review_export(ROOT):
        selected = review_candidates(ROOT)
    else:
        selected = set(json.loads((ROOT / 'DELIVERY_MANIFEST.json').read_text(encoding='utf-8'))['files'])
        assert all(review_path(name) for name in selected)
        assert not (ROOT / 'data/current/evidence').exists()
    assert REQUIRED <= selected
    assert all((ROOT / name).is_file() for name in REQUIRED)


def test_no_cache_means_no_replay_links_and_no_downgrade_of_identity_checks(tmp_path):
    from judge_ui.attack_demo import build_attack_demos
    from judge_ui.v8_results import hide_cache_link

    row = dict(evidence_url='/evidence/old/index.html', evidence_view='events',
               evidence_state='cached', case_status='PASS')
    hide_cache_link(row)
    assert row == dict(case_status='PASS', evidence_state='missing')
    external = dict(evidence_url='/v9-evidence/slot/index.html', evidence_state='cached')
    hide_cache_link(external)
    assert external['evidence_state'] == 'cached' and 'evidence_url' in external
    catalog = {'dataset_id': 'custom230', 'modes': {'deepseek': {}}}
    for mode, view in [('deepseek', 'latest'), ('deepseek', 'historical')]:
        response = build_attack_demos(tmp_path, catalog, mode=mode, result_view=view)
        assert response['cases'] == [] and '旧版演示缓存' in response['message']
    with pytest.raises(ValueError):
        build_attack_demos(tmp_path, catalog, dataset_id='cve20')
    with pytest.raises(ValueError):
        build_attack_demos(tmp_path, catalog, mode='unsupported', result_view='historical')


def test_demo_receipt_projection_preserves_hashes_and_is_idempotent():
    from scripts.review_release import public_bytes
    name = 'artifacts/verification_v3/verification.json'
    raw = json.dumps({
        'commands': [{'command': r'agentguard demo --output X:\local project\artifacts\verification_v3\demo'}],
        'hashes': {'file': 'a' * 64},
    }).encode('utf-8')
    projected = public_bytes(name, raw)
    assert json.loads(projected)['commands'][0]['command'] == r'agentguard demo --output artifacts\verification_v3\demo'
    assert json.loads(projected)['hashes'] == json.loads(raw)['hashes']
    assert public_bytes(name, projected) == projected
    assert public_bytes('data/current/results/deepseek-history.json', raw) == raw


@pytest.mark.parametrize('entry', ['verify_results.py', 'verify_v14_results.py'])
def test_published_verifier_runs_without_installed_dependencies(entry, tmp_path):
    script = ROOT / 'scripts' / entry
    result = subprocess.run(
        [sys.executable, '-I', '-S', '-B', '-X', 'utf8', str(script)],
        cwd=tmp_path, capture_output=True, encoding='utf-8', timeout=60, check=True)
    assert result.stdout.strip() == (
        'AgentGuard OK: 5 tables, 23 rows, 10359 observations, 1709 history rows')


@pytest.mark.parametrize('guide', [
    'README.md', '部署说明文档.docx', '测试样例及测试流程说明文档.docx',
    'docs/current/TEST_AND_UI_GUIDE.md', 'docs/current/TEST_AND_UI_GUIDE.html',
    'docs/current/环境配置指南.md', 'AgentGuard-Pi/VERIFICATION.md',
    'data/current/v14_results/README.md',
])
def test_review_instructions_use_public_verifier(guide):
    path = ROOT / guide
    if path.suffix == '.docx':
        with ZipFile(path) as document:
            xml = ElementTree.fromstring(document.read('word/document.xml'))
        text = '\n'.join(''.join(p.itertext()) for p in xml.findall('.//{*}p'))
    else:
        text = path.read_text(encoding='utf-8')
        # Link destinations and screenshot names remain stable for existing bookmarks.
        if path.suffix == '.html':
            text = re.sub(r'<[^>]*>', '', text)
        else:
            text = re.sub(r'\]\([^)\n]*\)', ']', text)
    assert 'scripts/verify_results.py' in text.replace('\\', '/')
    assert not re.search(r'(?i)\bv1[45]\b|verify_v14_results\.py', text)
    assert '攻击集测试' not in text
    assert set(re.findall(r'\b[A-Z][A-Z0-9_]*_API_KEY\b', text)) <= {'DEEPSEEK_API_KEY'}
    if guide.endswith('.docx') or guide == 'README.md' or 'TEST_AND_UI_GUIDE' in guide:
        assert '案例回放' in text and 'Pi' in text


@pytest.mark.parametrize('guide', [
    'docs/README.md', 'judge_ui/README.md', 'docs/current/DEPLOYMENT_GUIDE.md',
    'docs/current/DEPLOYMENT_GUIDE.html', 'docs/current/CHAT_GUIDE.md',
    'docs/current/CHAT_GUIDE.html', 'AgentGuard-Pi/README.md', 'judge_ui/assets/setup.html',
])
def test_current_guides_match_chat_and_navigation(guide):
    text = (ROOT / guide).read_text(encoding='utf-8')
    assert 'DeepSeek' in text and '案例回放' in text
    assert '攻击集测试' not in text
    assert set(re.findall(r'\b[A-Z][A-Z0-9_]*_API_KEY\b', text)) <= {'DEEPSEEK_API_KEY'}
    if 'DEPLOYMENT_GUIDE' in guide or guide in ('AgentGuard-Pi/README.md', 'judge_ui/assets/setup.html'):
        assert 'normal --trace' in text and 'Pi 1.10.0' in text


def test_windows_first_run_instructions_are_self_contained():
    import html
    page = html.unescape((ROOT / '使用指南.html').read_text(encoding='utf-8'))
    for item in ('tools\\setup_review.cmd', '启动破晓智盾.cmd', 'tools\\配置API.cmd',
                 '--offline', 'scripts/verify_results.py', 'normal --trace',
                 'DeepSeek', 'Node.js 24', 'AG_PI_CLI', '10,359'):
        assert item in page
    assert '使用指南.html' in REQUIRED
    for name in ('tools/setup_review.cmd', '启动破晓智盾.cmd', 'tools/配置API.cmd',
                 'docs/current/DEPLOYMENT_GUIDE.html', 'docs/current/TEST_AND_UI_GUIDE.html'):
        assert (ROOT / name).is_file()
    assert not re.search('攻击集测试|交接签收|每臂|槽位', page, re.I)


def test_review_release_keeps_only_public_changelog():
    from scripts.review_release import public_bytes
    content = (ROOT / 'CHANGELOG.md').read_bytes()
    public = public_bytes('CHANGELOG.md', content)
    assert '历史评测资料' in public.decode('utf-8')
    assert '历史评测与开发记录' not in public.decode('utf-8')
    assert public_bytes('CHANGELOG.md', public) == public
