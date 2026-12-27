"""Exercise the standalone read-only viewer with generated data only."""
from hashlib import sha256
from http.client import HTTPConnection
import json
from pathlib import Path
from threading import Thread

import pytest
from judge_ui import portable, v12_results
from scripts import build_portable


def example(root):
    names = ['published.json','overview.json',portable.reader._EVENT_FILE,portable.viewer.BUNDLE,
             'runtime/python.exe','runtime/python311._pth','judge_ui/portable.py',
             'judge_ui/v12_results.py',*v12_results.FILES]
    names.extend('judge_ui/assets/'+name for name in portable.FILES)
    for name in names:
        path = root/name
        path.parent.mkdir(exist_ok=True,parents=True)
        path.write_bytes(b'demo')
    info = {name:sha256(b'demo').hexdigest() for name in names}
    (root/'inventory.json').write_text(json.dumps(info))
    return info


def test_files_checked_before_start(tmp_path):
    info = example(tmp_path)
    assert portable.verify_files(tmp_path)==len(info)
    (tmp_path/'published.json').write_bytes(b'changed')
    with pytest.raises(ValueError):
        portable.make_server(tmp_path)


@pytest.mark.parametrize('name', v12_results.FILES)
def test_cve50_files_mandatory(tmp_path, name):
    info = example(tmp_path)
    (tmp_path/name).write_bytes(b'changed')
    with pytest.raises(ValueError):
        portable.verify_files(tmp_path)
    del info[name]
    (tmp_path/'inventory.json').write_text(json.dumps(info))
    with pytest.raises(ValueError):
        portable.verify_files(tmp_path)


@pytest.mark.parametrize('receipts', [[], [{'case_id': 'demo', 'arm': 'example'}]])
def test_cve50_offline_endpoint(tmp_path, monkeypatch, receipts):
    info = example(tmp_path)
    summary = [{'group': 'demo', 'arm': 'example'}]
    slots = [{'case_id': 'demo', 'verdict': 'UNKNOWN', 'delivery_reason': '未确认'}]
    inputs = [('published.json', {'rows': [{'trace_verified': True}]}),
              (v12_results.SUMMARY, summary), (v12_results.SLOTS, slots)]
    if receipts:
        inputs.append((v12_results.RECEIPTS, receipts))
    for name, obj in inputs:
        body = build_portable.encode(obj)
        (tmp_path/name).write_bytes(body)
        info[name] = sha256(body).hexdigest()
    (tmp_path/'inventory.json').write_text(json.dumps(info))
    monkeypatch.setattr(portable.reader, 'event_timeline', lambda *args: True)
    monkeypatch.setattr(portable.viewer, 'graph_record', lambda *args: True)
    with portable.make_server(tmp_path) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        try:
            conn.request('GET', '/api/v12/cve50')
            response = conn.getresponse()
            assert response.status == 200
            result = json.loads(response.read())
            assert result['available'] is True
            assert result['summary'] == summary
            assert result['slots'] == slots
            assert result['receipts'] == receipts
        finally:
            conn.close()
            server.shutdown()
            thread.join(timeout=5)


@pytest.mark.parametrize('bad',[None,'../x','/x',r'c:\x',r'..\x'])
def test_manifest_invalid(tmp_path,bad):
    info = example(tmp_path)
    if bad is None:
        info.clear()
    else:
        info[bad] = 'x'
    (tmp_path/'inventory.json').write_text(json.dumps(info))
    with pytest.raises(ValueError):
        portable.verify_files(tmp_path)


def test_no_overwrite(tmp_path):
    path = tmp_path/'existing.zip'
    path.write_bytes(b'original')
    with pytest.raises(FileExistsError):
        build_portable.build(path,tmp_path)
    assert path.read_bytes()==b'original'


def test_offline_resources():
    root = Path(__file__).resolve().parents[1]
    assert 'live_compare.js' not in portable.FILES
    assert all((root/'judge_ui/assets'/name).is_file() for name in portable.FILES)
    assert 'POXIAO_PYTHON' not in build_portable.LAUNCHER
    assert '-I -S -B' in build_portable.LAUNCHER
    assert build_portable.ENTRY == '启动破晓智盾.cmd'
