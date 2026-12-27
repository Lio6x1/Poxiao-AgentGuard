import hashlib
import json
from pathlib import Path
import pytest


def fixture(folder, record_sha='a'*64):
    from agentguard.provenance.source_view import _workbench_model, digest_json
    folder.mkdir(exist_ok=True)
    model=dict(record_sha256=record_sha, events=[], sources=[], contexts=[], calls=[],
        source_format='v62-run-record', schema='team3-source-view-v1')
    workbench=_workbench_model(model)
    (folder/'data.json').write_text(json.dumps(model),encoding='utf-8')
    (folder/'workbench-data.json').write_text(json.dumps(workbench),encoding='utf-8')
    page=(folder/'index.html').read_bytes() if (folder/'index.html').is_file() else b'<html><body>SYNTHETIC</body></html>'
    (folder/'index.html').write_bytes(page)
    metadata=dict(record_sha256=record_sha,view_data_sha256=digest_json(model),
        workbench_pages={'index.html':{'sha256':hashlib.sha256(page).hexdigest()}})
    for name in ('graph.html','graph-observed.html'):
        if (folder/name).is_file(): metadata['workbench_pages'][name]={'sha256':hashlib.sha256((folder/name).read_bytes()).hexdigest()}
    metadata.update(schema='team3-source-view-v1',events=50,sources=11,model_calls=5)
    (folder/'result.json').write_text(json.dumps(metadata))
    return {'slot_id':'one','run_sha256':'a'*64}


def test_exact_record_and_exported_bytes_are_required(tmp_path):
    from judge_ui.evidence import verify_cache_binding
    row=fixture(tmp_path/'ok')
    verify_cache_binding(tmp_path/'ok',row)
    other=fixture(tmp_path/'other','b'*64)
    with pytest.raises(ValueError): verify_cache_binding(tmp_path/'other',other)
    (tmp_path/'ok/index.html').write_text('replaced page')
    with pytest.raises(ValueError): verify_cache_binding(tmp_path/'ok',row)


def test_missing_anchor_and_changed_model_cannot_borrow_a_case_summary(tmp_path):
    from judge_ui.evidence import verify_cache_binding
    row=fixture(tmp_path/'cache')
    with pytest.raises(ValueError): verify_cache_binding(tmp_path/'cache',{'slot_id':'one'})
    path=tmp_path/'cache/workbench-data.json';model=json.loads(path.read_text())
    model['events']=[{'event_id':'foreign'}];path.write_text(json.dumps(model))
    with pytest.raises(ValueError): verify_cache_binding(tmp_path/'cache',row)
