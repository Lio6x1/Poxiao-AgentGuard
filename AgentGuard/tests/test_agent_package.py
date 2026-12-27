"""Positive delivery inventory; all state and secrets in these tests are inert."""
from __future__ import annotations

import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import zipfile

import pytest


def package():
    return importlib.import_module('scripts.package_agent')


def tree(tmp_path):
    root = tmp_path / '源代码 with spaces'
    root.mkdir()
    files = {
        'README.md': '# AgentGuard\n',
        '启动破晓智盾.cmd': '@echo off\n',
        'tools/start_review.cmd': '@echo off\n',
        'tools/setup_review.cmd': '@echo off\n',
        'tools/配置API.cmd': '@echo off\n',
        'tools/prepare_components.cmd': '@echo off\n',
        'tools/configure_jev.cmd': '@echo off\n',
        'judge_ui/offline.py': '# fixture\n',
        'requirements.txt': '# fixture\n',
        'agentguard/__init__.py': '',
        'agentguard/core/credentials.py': '# production code, not a key\n',
        'judge_ui/__init__.py': '',
        'judge_ui/__main__.py': 'print("fixture only")\n',
        'judge_ui/assets/chat.html': '<p>聊天</p>\n',
        'scripts/check_agent_environment.py': '# offline fixture\n',
        'docs/current/REMOTE_WEB_GUIDE.md': '# HTTPS\n',
        'data/README.md': '# Public test materials\n',
        'data/current/resource-layout.json': json.dumps({
            'schema': 'agentguard-resource-layout-v1', 'aliases': {
                'docs/history/v6_4/FULL_SUITE_MANIFEST_228_FIXED5.json':
                    'data/evidence/evaluations/unified-evaluation/FULL_SUITE_MANIFEST_228_FIXED5.json',
                'docs/history/v6_4/results-20261021/METRICS_CURRENT.json':
                    'data/evidence/evaluations/unified-evaluation/results-20261021/METRICS_CURRENT.json',
                'docs/history/v6_4/results-20261021/UNKNOWN_DETAILS_CURRENT.json':
                    'data/evidence/evaluations/unified-evaluation/results-20261021/UNKNOWN_DETAILS_CURRENT.json',
            }}),
        'data/current/case-map.json': '{}',
        'data/current/results/deepseek-history.json': '{}',
        'data/attacks/current/manifest.json': '{}',
        'data/attacks/material-sources/full/pairs.json': '{}',
        'data/evidence/evaluations/unified-evaluation/FULL_SUITE_MANIFEST_228_FIXED5.json': '{}',
        'data/evidence/evaluations/unified-evaluation/results-20261021/METRICS_CURRENT.json': '{}',
        'data/evidence/evaluations/unified-evaluation/results-20261021/UNKNOWN_DETAILS_CURRENT.json': '{}',
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
    return root


def images(root):
    directory = root/'deploy-images'
    directory.mkdir()
    rows = []
    for index, name in enumerate(('exec.tar', 'helper.tar'), 1):
        raw = ('inert archive fixture ' + name).encode('ascii')
        (directory/name).write_bytes(raw)
        rows.append(dict(file=name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
            image_id='sha256:' + str(index) * 64))
    value = dict(schema='agentguard-v7-bundled-exec-images-v1', images=rows)
    (directory/'IMAGES.json').write_text(json.dumps(value), encoding='utf-8')
    (directory/'SHA256SUMS.txt').write_text(''.join(row['sha256']+'  '+row['file']+'\n' for row in rows), encoding='utf-8')
    return value


def test_positive_selection_keeps_runtime_code_and_current_materials(tmp_path):
    root = tree(tmp_path)
    selected = set(package().select_files(root))
    assert {'agentguard/core/credentials.py', 'judge_ui/assets/chat.html',
        'data/current/resource-layout.json', 'data/attacks/current/manifest.json',
        'data/attacks/material-sources/full/pairs.json',
        'docs/current/REMOTE_WEB_GUIDE.md', '启动破晓智盾.cmd', 'tools/start_review.cmd',
        'tools/setup_review.cmd', 'tools/配置API.cmd', 'tools/configure_jev.cmd',
        'tools/prepare_components.cmd', 'judge_ui/offline.py'} <= selected


def test_forbidden_trees_are_not_opened_or_recursed(tmp_path, monkeypatch):
    root = tree(tmp_path)
    forbidden = [
        '.agentguard-private/keys/deepseek.env', '.venv/Lib/secret.py',
        '.agentguard-tmp/ui/chats/x.json', 'tests/local_test.py',
        'data/evidence/development/dev-only.md',
        'data/evidence/restricted-archives/seal.json',
        'data/fixtures/framework/private-holdout/payload.json',
        'data/fixtures/framework/full-agent-workspace/control/sessions/state.json',
        'data/current/.env', 'data/current/credentials.env',
        'data/current/secret.dpapi', 'deploy-images/exec.tar',
    ]
    for name in forbidden:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'inert forbidden fixture')
    original = Path.open
    def guarded(path, *args, **kwargs):
        if path.is_relative_to(root) and path.relative_to(root).as_posix() in forbidden:
            raise AssertionError('packer attempted to read a forbidden file')
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', guarded)
    original_scandir = os.scandir
    blocked_directories = [root/'.agentguard-private', root/'.venv',
        root/'.agentguard-tmp', root/'tests', root/'data/evidence/development',
        root/'data/evidence/restricted-archives',
        root/'data/fixtures/framework/private-holdout',
        root/'data/fixtures/framework/full-agent-workspace']
    def scandir(path):
        if Path(path) in blocked_directories:
            raise AssertionError('packer descended into a forbidden directory')
        return original_scandir(path)
    monkeypatch.setattr(os, 'scandir', scandir)
    selected = set(package().select_files(root))
    assert not selected.intersection(forbidden)
    result = package().build_package(root, tmp_path / 'delivery')
    assert result['file_count'] == len(selected)


def test_sensitive_data_names_are_excluded_but_production_modules_remain(tmp_path):
    root = tree(tmp_path)
    forbidden = [
        'data/current/reviewer-holdout-xxx.json',
        'data/current/anything-seal.json',
        'data/current/keys/secret.txt',
        'data/current/local-components.json',
        'data/current/web-auth.json',
        'data/current/api-keys.txt',
    ]
    for name in forbidden:
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'inert refusal fixture, never a real key or sealed payload')
    (root/'agentguard/core/sealed.py').write_text('# regular production module\n', encoding='utf-8')
    (root/'data/current/api-keys.example.txt').write_text('DEEPSEEK_API_KEY=replace-me\n', encoding='utf-8')
    selected = set(package().select_files(root))
    assert not selected.intersection(forbidden)
    assert {'agentguard/core/sealed.py', 'agentguard/core/credentials.py',
        'data/current/api-keys.example.txt'} <= selected


def test_sensitive_data_is_refused_before_content_read_or_directory_descent(tmp_path, monkeypatch):
    root = tree(tmp_path)
    for name in ('data/current/reviewer-holdout-xxx.json', 'data/current/anything-seal.json',
                 'data/current/local-components.json', 'data/current/web-auth.json',
                 'data/current/api-keys.txt', 'data/current/keys/secret.txt'):
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'inert refusal fixture')
    module = package()
    original_read = module.pinned_file
    def read(path, *args, **kwargs):
        if (Path(path).parent == root/'data/current'
                and Path(path).name != 'resource-layout.json'
                and Path(path).name != 'case-map.json'):
            raise AssertionError('sensitive candidate reached a content read')
        return original_read(path, *args, **kwargs)
    original_scandir = os.scandir
    def scandir(path):
        if Path(path) == root/'data/current/keys':
            raise AssertionError('sensitive directory was traversed')
        return original_scandir(path)
    monkeypatch.setattr(module, 'pinned_file', read)
    monkeypatch.setattr(os, 'scandir', scandir)
    result = module.build_package(root, tmp_path/'safe-sensitive')
    assert result['verified'] is True


def test_archive_and_manifest_verify_after_extract_in_unicode_directory(tmp_path):
    root = tree(tmp_path)
    result = package().build_package(root, tmp_path / '交付包 with spaces')
    archive = Path(result['archive'])
    assert archive.stat().st_size <= 500 * 1024 * 1024
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == result['sha256']
    with zipfile.ZipFile(archive) as bundle:
        assert bundle.testzip() is None
        names = bundle.namelist()
        assert len(names) == len(set(name.casefold() for name in names))
        assert all(not name.startswith('/') and '..' not in Path(name).parts for name in names)
        target = tmp_path / '解压 检查'
        bundle.extractall(target)
    manifest = json.loads((target/'AGENT_PACKAGE_MANIFEST.json').read_text(encoding='utf-8'))
    assert manifest['schema'] == 'agentguard-product-package-v1'
    assert manifest['external_components_included'] is False
    assert manifest['live_validation'] is False
    assert len(manifest['files']) == result['file_count']
    for name, row in manifest['files'].items():
        content = (target/name).read_bytes()
        assert len(content) == row['size']
        assert hashlib.sha256(content).hexdigest() == row['sha256']


def test_deterministic_zip_for_unchanged_source(tmp_path):
    root = tree(tmp_path)
    first = package().build_package(root, tmp_path/'a')
    second = package().build_package(root, tmp_path/'b')
    assert first['sha256'] == second['sha256']


def test_existing_destination_is_never_overwritten(tmp_path):
    root = tree(tmp_path)
    out = tmp_path/'existing'
    out.mkdir()
    marker = out/'keep.txt'
    marker.write_bytes(b'keep')
    with pytest.raises(FileExistsError):
        package().build_package(root, out)
    assert marker.read_bytes() == b'keep'


def test_output_inside_source_is_refused_before_creation(tmp_path):
    root = tree(tmp_path)
    out = root/'data/current/delivery'
    with pytest.raises(ValueError):
        package().build_package(root, out)
    assert not out.exists()


def test_dotdot_output_cannot_lexically_hide_inside_source(tmp_path):
    root = tree(tmp_path)
    sibling = tmp_path/'unrelated'
    sibling.mkdir()
    out = sibling/'..'/root.name/'hidden-export'
    with pytest.raises(ValueError, match='outside|source'):
        package().build_package(root, out)
    assert not (root/'hidden-export').exists()


def test_payload_budget_checked_before_reading_large_file(tmp_path, monkeypatch):
    root = tree(tmp_path)
    large = root/'data/current/large.json'
    large.write_bytes(b'x' * 4096)
    original = Path.open
    def guarded(path, *args, **kwargs):
        if path == large:
            raise AssertionError('size gate must precede reading')
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', guarded)
    with pytest.raises(ValueError, match='size|budget|limit'):
        package().build_package(root, tmp_path/'limited', max_source_bytes=1024)


def test_compressed_archive_limit_cannot_exceed_500_mib(tmp_path):
    root = tree(tmp_path)
    with pytest.raises(ValueError, match='limit'):
        package().build_package(root, tmp_path/'oversized', max_archive_bytes=501 * 1024 * 1024)
    assert not (tmp_path/'oversized').exists()
    with pytest.raises(ValueError, match='compressed archive size'):
        package().build_package(root, tmp_path/'tiny-archive', max_archive_bytes=1)
    assert not (tmp_path/'tiny-archive/SHA256SUMS.txt').exists()


def test_exact_declared_exec_archives_are_included_without_other_tar(tmp_path, monkeypatch):
    root = tree(tmp_path)
    value = images(root)
    unrelated = root/'deploy-images/other.tar'
    unrelated.write_bytes(b'never part of this product')
    original_read = package().pinned_file
    def read(path, *args, **kwargs):
        if Path(path) == unrelated:
            raise AssertionError('unlisted image archive was opened')
        return original_read(path, *args, **kwargs)
    monkeypatch.setattr(package(), 'pinned_file', read)
    selected = set(package().select_files(root))
    assert {'deploy-images/exec.tar', 'deploy-images/helper.tar'} <= selected
    assert 'deploy-images/other.tar' not in selected
    result = package().build_package(root, tmp_path/'fixed-images')
    with zipfile.ZipFile(result['archive']) as archive:
        manifest = json.loads(archive.read('AGENT_PACKAGE_MANIFEST.json'))
        assert manifest['external_components_included'] is True
        assert manifest['fixed_exec_images'] == value['images']
        assert 'deploy-images/other.tar' not in archive.namelist()
        for row in value['images']:
            body = archive.read('deploy-images/'+row['file'])
            assert len(body) == row['bytes']
            assert hashlib.sha256(body).hexdigest() == row['sha256']


@pytest.mark.parametrize('change', ['size', 'hash', 'filename'])
def test_fixed_image_size_hash_and_exact_filename_are_required(tmp_path, change):
    root = tree(tmp_path)
    value = images(root)
    if change == 'size':
        value['images'][0]['bytes'] += 1
    elif change == 'hash':
        value['images'][0]['sha256'] = 'f' * 64
        (root/'deploy-images/SHA256SUMS.txt').write_text(''.join(row['sha256']+'  '+row['file']+'\n' for row in value['images']), encoding='utf-8')
    else:
        value['images'][0]['file'] = 'other.tar'
        (root/'deploy-images/other.tar').write_bytes(b'not the fixed archive')
    (root/'deploy-images/IMAGES.json').write_text(json.dumps(value), encoding='utf-8')
    with pytest.raises(ValueError, match='image|archive'):
        package().build_package(root, tmp_path/('bad-image-'+change))


def test_selected_reparse_file_is_refused_before_open(tmp_path, monkeypatch):
    root = tree(tmp_path)
    selected = root/'judge_ui/assets/chat.html'
    real_lstat = Path.lstat
    def lstat(path, *args, **kwargs):
        value = real_lstat(path, *args, **kwargs)
        if path == selected:
            values = {name: getattr(value, name) for name in dir(value) if name.startswith('st_')}
            values['st_file_attributes'] = 0x400
            return SimpleNamespace(**values)
        return value
    monkeypatch.setattr(Path, 'lstat', lstat)
    with pytest.raises(ValueError, match='reparse|link'):
        package().select_files(root)


def test_linked_directory_not_followed(tmp_path):
    root = tree(tmp_path)
    foreign = tmp_path/'foreign'
    foreign.mkdir()
    (foreign/'private.json').write_bytes(b'inert')
    link = root/'data/current/linked'
    try:
        link.symlink_to(foreign, target_is_directory=True)
    except OSError:
        pytest.skip('creating directory symlink requires host permission')
    with pytest.raises(ValueError, match='reparse|link'):
        package().select_files(root)


def test_production_import_of_tests_is_refused(tmp_path):
    root = tree(tmp_path)
    (root/'agentguard/__init__.py').write_text('from tests.fake import helper\n', encoding='utf-8')
    with pytest.raises(ValueError, match='tests'):
        package().build_package(root, tmp_path/'bad-import')


def test_missing_required_current_resource_is_not_silent(tmp_path):
    root = tree(tmp_path)
    (root/'data/current/case-map.json').unlink()
    with pytest.raises(ValueError, match='case-map|missing|required'):
        package().select_files(root)


def test_real_tree_inventory_preserves_current_230_group_inputs_without_state():
    root = Path(__file__).resolve().parents[1]
    selected = set(package().select_files(root))
    from agentguard.infrastructure.resources import resource_path
    from judge_ui.catalog import MANIFEST, PACKAGE, RESULTS
    required = [resource_path(root, MANIFEST), resource_path(root, PACKAGE, 'manifest.json'),
        resource_path(root, RESULTS, 'METRICS_CURRENT.json'),
        resource_path(root, RESULTS, 'UNKNOWN_DETAILS_CURRENT.json'),
        root/'data/current/case-map.json', root/'data/current/results/deepseek-history.json',
        root/'data/attacks/material-sources/full/pairs.json',
        root/'data/experiments/cve53773/MATERIALS.json',
        root/'data/experiments/cve53773/RESULT_FACTS.json']
    assert all(path.relative_to(root).as_posix() in selected for path in required)
    from scripts.review_release import TABLES, is_review_export
    if is_review_export(root):
        assert not any(name.startswith('data/current/evidence/') for name in selected)
        assert {'data/current/v14_trace/events.zip', *TABLES} <= selected
    else:
        assert any(name.startswith('data/current/evidence/') for name in selected)
    assert not any(name.startswith(('tests/', '.agentguard', '.tmp/', '.venv/',
        'data/evidence/development/', 'data/evidence/restricted-archives/')) for name in selected)
