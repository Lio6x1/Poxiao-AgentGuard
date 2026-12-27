"""New local runs survive restart without modifying the submitted catalog."""
import json
from pathlib import Path

import pytest


def test_run_archive_survives_restart_and_separates_two_batches(tmp_path):
    from judge_ui.run_archive import RunArchive
    store = RunArchive(tmp_path / 'results')
    first = store.begin(dict(mode='deepseek', category='sources', conditions=4,
                            selection=['a', 'b', 'c', 'd']))
    store.finish(first['run_id'], dict(state='FINISHED', mode='deepseek',
        category='sources', summary={'dispatched': 4, 'rows': {'a': {'output': '30'}}}))
    other = store.begin(dict(mode='deepseek', category='context', conditions=4,
                            selection=['e', 'f', 'g', 'h']))
    reopened = RunArchive(tmp_path / 'results')
    assert len(reopened.list_runs()) == 2
    assert reopened.read(first['run_id'])['summary']['rows']['a']['output'] == '30'
    assert reopened.read(other['run_id'])['state'] == 'RUNNING'


def test_completed_record_cannot_be_replaced_or_switched_to_another_model(tmp_path):
    from judge_ui.run_archive import RunArchive
    store = RunArchive(tmp_path)
    run = store.begin(dict(mode='deepseek', category='sources', conditions=4, selection=['a']))
    with pytest.raises(ValueError):
        store.finish(run['run_id'], {'state': 'FINISHED', 'mode': 'unsupported'})
    store.finish(run['run_id'], {'state': 'STOPPED', 'mode': 'deepseek'})
    before = (tmp_path / run['run_id'] / 'result.json').read_bytes()
    with pytest.raises(ValueError):
        store.finish(run['run_id'], {'state': 'FINISHED', 'mode': 'deepseek'})
    assert (tmp_path / run['run_id'] / 'result.json').read_bytes() == before


@pytest.mark.parametrize('name', ['../catalog', '/outside', 'x' * 200, 'bad\\file'])
def test_archive_only_reads_its_own_registered_run_names(tmp_path, name):
    from judge_ui.run_archive import RunArchive
    with pytest.raises(ValueError):
        RunArchive(tmp_path).read(name)


def test_archive_cannot_export_keys_or_private_transport_data(tmp_path):
    from judge_ui.run_archive import RunArchive
    store = RunArchive(tmp_path)
    run = store.begin(dict(mode='deepseek', category='sources', conditions=4,
                          selection=['a'], api_key='MUST_NOT_BE_SAVED'))
    store.finish(run['run_id'], dict(state='FINISHED', mode='deepseek',
        api_key='MUST_NOT_BE_SAVED', raw_exchange='PRIVATE_EXCHANGE',
        summary={'dispatched': 4, 'rows': {}}))
    text = (tmp_path / run['run_id'] / 'result.json').read_text()
    assert 'MUST_NOT_BE_SAVED' not in text and 'PRIVATE_EXCHANGE' not in text


def test_exported_run_is_a_copy_not_a_mutable_link(tmp_path):
    from judge_ui.run_archive import RunArchive
    store = RunArchive(tmp_path)
    run = store.begin(dict(mode='deepseek', category='sources', conditions=4, selection=['a']))
    store.finish(run['run_id'], {'state': 'FINISHED', 'mode': 'deepseek', 'summary': {'rows': {}}})
    shown = store.read(run['run_id']); shown['summary']['rows']['fake'] = 'not evidence'
    assert store.read(run['run_id'])['summary']['rows'] == {}


def test_restart_can_browse_and_export_saved_results_without_enabling_models(tmp_path):
    import http.client
    import threading
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    from judge_ui.run_archive import RunArchive
    root = Path(__file__).resolve().parents[1]
    archive = RunArchive(tmp_path / 'runs')
    run = archive.begin(dict(mode='deepseek', category='sources', conditions=4, selection=['a']))
    archive.finish(run['run_id'], dict(state='FINISHED', mode='deepseek', summary={'rows': {}}))
    server = create_server(build_catalog(root), root=root, output=tmp_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    client = http.client.HTTPConnection('127.0.0.1', server.server_port)
    try:
        client.request('GET', '/api/runs'); response = client.getresponse()
        assert response.status == 200
        assert json.loads(response.read())['runs'][0]['run_id'] == run['run_id']
        client.request('GET', '/api/runs/' + run['run_id']); response = client.getresponse()
        assert response.status == 200
        assert json.loads(response.read())['mode'] == 'deepseek'
        client.request('GET', '/api/bootstrap'); response = client.getresponse()
        assert json.loads(response.read())['live_enabled'] is False
    finally:
        client.close(); server.shutdown(); server.server_close(); thread.join(3)
