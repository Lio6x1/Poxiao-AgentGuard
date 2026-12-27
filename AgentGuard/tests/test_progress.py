"""Live progress observes owned receipts; it never dispatches a model request."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding='utf-8')


def test_progress_counts_closed_receipts_and_lists_only_registered_active_slots(tmp_path):
    from judge_ui.progress import read_progress
    members = [dict(slot_id=f'slot-{n}', scene_id='synthetic', arm='native', condition='attack') for n in range(3)]
    control = tmp_path/'process'
    save(control/'slot-0/controller-receipt.json', {'slot_id':'slot-0'})
    save(control/'slot-0/controller-record.json', {'slot_id':'slot-0', 'case_status':'UNKNOWN', 'reason':'PRIVATE_DO_NOT_EXPOSE'})
    save(control/'slot-1/parent.claim', {})
    save(control/'unselected/parent.claim', {})
    report = read_progress(tmp_path, members)
    assert report['completed'] == 1 and report['total'] == 3
    assert [r['slot_id'] for r in report['active']] == ['slot-1']
    assert report['outcomes'] == {'UNKNOWN':1}
    assert 'PRIVATE_DO_NOT_EXPOSE' not in json.dumps(report)


def test_progress_refuses_malformed_receipts_and_never_claims_final_completion(tmp_path):
    from judge_ui.progress import read_progress
    members = [dict(slot_id='slot-0')]
    save(tmp_path/'process/slot-0/controller-receipt.json', {'slot_id':'wrong'})
    assert read_progress(tmp_path, members)['completed'] == 0
    save(tmp_path/'process/slot-0/controller-receipt.json', {'slot_id':'slot-0'})
    report = read_progress(tmp_path, members)
    assert report['completed'] == 1 and report['phase'] == 'finalizing'
    assert 'state' not in report


def test_progress_uses_cve_worker_records_without_mixing_old_runs(tmp_path):
    from judge_ui.progress import read_progress
    members = [dict(slot_id='native-normal'), dict(slot_id='guard-attack')]
    save(tmp_path/'native-normal/record.json', {'slot_id':'native-normal', 'case_status':'FAIL'})
    (tmp_path/'guard-attack').mkdir()
    report = read_progress(tmp_path, members, experiment='cve')
    assert report['completed'] == 1 and report['outcomes'] == {'FAIL':1}
    assert report['active'][0]['slot_id'] == 'guard-attack'
    assert read_progress(tmp_path/'fresh', members)['completed'] == 0


def test_partial_or_linked_receipts_do_not_crash_progress(tmp_path):
    from judge_ui.progress import read_progress
    members = [dict(slot_id='slot-0')]
    folder=tmp_path/'process/slot-0'; folder.mkdir(parents=True)
    (folder/'controller-receipt.json').write_text('{')
    assert read_progress(tmp_path,members)['completed'] == 0
    assert read_progress(tmp_path,[dict(slot_id='../outside')])['total'] == 0


def test_binding_progress_is_scoped_and_local_runner_reset_clears_prior_run(tmp_path):
    from judge_ui.execution import ExecutionBinding
    from judge_ui.local_runner import LocalTestRunner
    from types import SimpleNamespace
    root = Path(__file__).resolve().parents[1]
    binding = ExecutionBinding(root, tmp_path/'unused.json', resource_path(root, '.agentguard-tmp/synthetic-progress'))
    assert binding.progress()['total'] == 0
    runner = LocalTestRunner(root)
    runner._progress_binding = SimpleNamespace(progress=lambda:dict(completed=9))
    assert runner.progress()['completed'] == 9
    runner.reset_progress()
    assert runner.progress()['completed'] == 0 and runner.progress()['active'] == []


def test_http_poll_reports_live_counts_before_executor_returns(tmp_path):
    import http.client
    import threading
    from judge_ui.catalog import build_catalog
    from judge_ui.server import create_server
    root = Path(__file__).resolve().parents[1]
    release, entered = threading.Event(), threading.Event()
    class Runner:
        def __call__(self, plan, stop):
            self.plan = plan; entered.set()
            assert release.wait(10)
            return dict(dispatched=1,results={},stopped_reason=['synthetic partial'])
        def progress(self):
            return dict(completed=1,total=self.plan['conditions'],phase='executing',
                active=[dict(slot_id=self.plan['selection'][1])],outcomes={'UNKNOWN':1})
    server = create_server(build_catalog(root),root=root,output=tmp_path,port=0,runner=Runner())
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    connection=http.client.HTTPConnection('127.0.0.1',server.server_port)
    try:
        connection.request('GET','/api/bootstrap')
        token=json.loads(connection.getresponse().read())['token']
        headers={'Origin':f'http://127.0.0.1:{server.server_port}', 'X-Judge-Token':token,'Content-Type':'application/json'}
        connection.request('POST','/api/plan',json.dumps(dict(mode='deepseek',category='sources')),headers)
        plan=json.loads(connection.getresponse().read())
        connection.request('POST','/api/run',json.dumps(dict(plan_id=plan['plan_id'])),headers)
        assert connection.getresponse().status == 202
        connection.close()
        assert entered.wait(5)
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port)
        connection.request('GET','/api/job')
        value=json.loads(connection.getresponse().read())
        assert value['state'] == 'RUNNING' and value['finished'] == 1
        assert value['progress']['active'][0]['slot_id'] == plan['selection'][1]
        assert 'summary' not in value
        release.set();server.job_thread.join(5)
        connection.request('GET','/api/job')
        final=json.loads(connection.getresponse().read())
        assert final['state'] == 'PARTIAL' and final['finished'] == 1
    finally:
        release.set();connection.close();server.shutdown();server.server_close();thread.join(3)
