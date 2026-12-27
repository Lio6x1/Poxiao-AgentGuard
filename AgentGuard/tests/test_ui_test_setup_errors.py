"""Setup failures expose actionable fixed messages, never exception contents."""
import http.client
import json
from pathlib import Path
import threading

import pytest

from judge_ui.catalog import build_catalog
from judge_ui.server import create_server


ROOT = Path(__file__).resolve().parents[1]
PRIVATE_DETAIL = 'synthetic-key-value D:\\private-fixture\\credentials.env'


@pytest.fixture(scope='module')
def public_catalog():
    return build_catalog(ROOT)


def run_failed_test(catalog, output, mode, failure):
    """Exercise the real HTTP controller and durable archive with no executor."""
    def runner(plan, stop):
        raise failure from RuntimeError(PRIVATE_DETAIL)

    server = create_server(catalog, root=ROOT, output=output, port=0,
                           runner=runner, reports=output / 'unused-reports')
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=15)
    try:
        connection.request('GET', '/api/bootstrap')
        response = connection.getresponse()
        bootstrap = json.loads(response.read())
        assert response.status == 200
        headers = {'Content-Type': 'application/json',
                   'Origin': f'http://127.0.0.1:{server.server_port}',
                   'X-Judge-Token': bootstrap['token']}
        case = catalog['modes'][mode]['cases'][0]
        connection.request('POST', '/api/plan', json.dumps(dict(
            mode=mode, category=case['category'], scope='case', case_id=case['id'])), headers)
        response = connection.getresponse()
        plan = json.loads(response.read())
        assert response.status == 200 and plan['conditions'] == 4
        connection.request('POST', '/api/run', json.dumps({'plan_id': plan['plan_id']}), headers)
        response = connection.getresponse()
        response.read()
        assert response.status == 202
        server.job_thread.join(5)
        assert not server.job_thread.is_alive()
        connection.request('GET', '/api/job')
        response = connection.getresponse()
        job = json.loads(response.read())
        assert response.status == 200
        connection.request('GET', '/api/runs/' + job['run_id'])
        response = connection.getresponse()
        saved = json.loads(response.read())
        assert response.status == 200
        receipt = json.loads((output / 'runs' / job['run_id'] / 'result.json').read_text(encoding='utf-8'))
        return job, saved, receipt
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_named_credential_failure_is_explained_and_archived_without_private_detail(
        tmp_path, public_catalog):
    from judge_ui.local_runner import TestCredentialError

    job, saved, receipt = run_failed_test(
        public_catalog, tmp_path, 'deepseek', TestCredentialError())
    for value in (job, saved, receipt):
        assert value['state'] == 'STOPPED'
        assert value['executed'] is False and value['finished'] == 0
        assert value['error_code'] == 'MODEL_CREDENTIALS_UNAVAILABLE'
        assert value['provider'] == 'deepseek'
        assert 'DeepSeek' in value['message'] and 'tools/配置API.cmd' in value['message']
        assert '凭据' in value['message'] or 'API Key' in value['message']
        assert '原执行器证据' not in value['message']
        serialized = json.dumps(value, ensure_ascii=False)
        assert PRIVATE_DETAIL not in serialized
        assert 'synthetic-key-value' not in serialized
        assert 'credentials.env' not in serialized
    assert saved['message'] == job['message'] == receipt['message']


@pytest.mark.parametrize('failure_kind', ['ordinary', 'provider', 'lookalike'])
def test_other_failures_keep_generic_message_and_ignore_credential_lookalikes(
        tmp_path, public_catalog, failure_kind):
    from agentguard.core.api_model import ApiModelError

    class LookalikeError(ValueError):
        code = 'MODEL_CREDENTIALS_UNAVAILABLE'
        provider = 'deepseek'
        public_message = PRIVATE_DETAIL

    failure = {'ordinary': RuntimeError, 'provider': ApiModelError,
               'lookalike': LookalikeError}[failure_kind](PRIVATE_DETAIL)
    job, saved, receipt = run_failed_test(public_catalog, tmp_path, 'deepseek', failure)
    for value in (job, saved, receipt):
        assert value['state'] == 'STOPPED'
        assert value['message'] == '执行已停止，保留原执行器证据；不自动重试。'
        assert 'error_code' not in value and 'provider' not in value
        serialized = json.dumps(value, ensure_ascii=False)
        assert 'synthetic-key-value' not in serialized
        assert 'credentials.env' not in serialized
