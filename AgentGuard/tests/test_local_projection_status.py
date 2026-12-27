from pathlib import Path
import shutil

import pytest

from judge_ui import local_status as status


def test_diagnostics_distinguish_formal_and_historical_indexes():
    root = Path(__file__).resolve().parents[1]
    assert [(label, state) for label, state, _ in status.index_status(root)] == [
        ('正式溯源索引','ok'), ('历史主链图谱','ok'), ('历史事件时间线','ok')]


@pytest.mark.parametrize('name', [status.INDEX, status.BUNDLE, status._EVENT_FILE])
def test_missing_then_partial_copy(tmp_path, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    rows = list(status.index_status(tmp_path))
    assert len(rows) == 3
    assert all(state == 'attention' and '缺少' in detail for _,state,detail in rows)
    target.write_bytes(b'incomplete')
    failed = [detail for _,state,detail in status.index_status(tmp_path)
              if state == 'attention' and '无法核验' in detail]
    assert len(failed) == 1 and target.name in failed[0]


def test_bad_index_does_not_hide_healthy_index(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    monkeypatch.setattr(status, 'resource_path',
                        lambda _,name: root/name if name == status.BUNDLE else tmp_path/name)
    results = list(status.index_status(root))
    assert [state for _,state,_ in results] == ['attention','ok','attention']


def test_formal_results_checked_independently_of_history(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    folder = 'data/current/v14_results'
    (tmp_path / folder).mkdir(parents=True)
    names = {name for name, _, _ in status.TABLES.values()}
    for name in names | {'counts.csv', 'rerun_history.csv', 'summary.csv'}:
        shutil.copyfile(root / folder / name, tmp_path / folder / name)
    shutil.copyfile(root / 'DELIVERY_MANIFEST.json', tmp_path / 'DELIVERY_MANIFEST.json')
    assert '10,359' in status._formal_results(tmp_path)
    monkeypatch.setattr(status, 'published_records', lambda _: {'rows': [None] * 3310})
    for name in ('counts.csv', 'table5_mcptox.csv'):
        target = tmp_path / folder / name
        target.write_bytes(b'incomplete')
        items = status.local_status(tmp_path, True, False)['items']
        states = {row['label']: row['state'] for row in items}
        assert states['实验结果'] == 'attention'
        assert states['历史归档'] == 'ok'
        shutil.copyfile(root / folder / name, target)
    (tmp_path / 'DELIVERY_MANIFEST.json').unlink()
    items = status.local_status(tmp_path, True, False)['items']
    assert next(row for row in items if row['label'] == '实验结果')['state'] == 'attention'


@pytest.mark.parametrize('live_exec', [False, True])
def test_comparison_fees_only_when_execution_enabled(tmp_path, monkeypatch, live_exec):
    monkeypatch.setattr(status, 'published_records', lambda _: {'rows': []})
    items = status.local_status(tmp_path, True, False, True, live_exec=live_exec)['items']
    details = {row['label']: row['detail'] for row in items}
    assert '费用' in details['普通对话']
    assert ('费用' in details['防护对比']) is live_exec
    assert ('仅可预览' in details['防护对比']) is not live_exec
