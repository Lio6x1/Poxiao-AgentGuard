"""New finite authorization window; no prior grant reuse, retries or full tests."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import argparse
import base64
from dataclasses import asdict, is_dataclass
import datetime
import hashlib
import json
import os
import time
SOURCE_ROOT = Path(__file__).resolve().parent
HERE = ROOT / '.agentguard-tmp/validation/sdk-network'
sys.path.insert(0, str(ROOT))
from agentguard.core.model_process import OwnedProcess, ProcessLimits
from agentguard.core.safety import capture_capacity, GIB
from scripts.regression import snapshot
DOC = HERE / 'authorization-scope.md'

def encode(value):
    if isinstance(value, bytes):
        return {'bytes_b64': base64.b64encode(value).decode()}
    if is_dataclass(value):
        return asdict(value)
    raise TypeError(type(value).__name__)

def script_hashes():
    files = [SOURCE_ROOT / name for name in ('sdk_network_runner.py', 'sdk_network_components.py', 'public_target.py', 'sdk_product_component.py')]
    files.append(SOURCE_ROOT / 'sdk_component.py')
    return {path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}

def child(args, group):
    from scripts.validation.sdk_network_components import IMAGE, HELPER, ENDPOINT, CLI, SUBNET, preflight, network
    from agentguard.core.execution import BoundedCLI
    before = snapshot()
    hashes = script_hashes()
    record = dict(started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), source_before=before, script_hashes=hashes, case=args.case, paid_api_requests=0, status='UNKNOWN')
    denied = []
    component_entered = False

    class DenyDocker:

        def run(self, argv, **options):
            denied.append(dict(argv=argv, options={key: value for key, value in options.items() if key != 'stop_requested'}))
            raise AssertionError('offline preflight refused before Docker transport')
    try:
        if args.offline_preflight or args.case in (1, 3):
            cli = DenyDocker() if args.offline_preflight else BoundedCLI(CLI)
            if not args.offline_preflight:
                record['preflight'] = []
                preflight(group, cli, record['preflight'])
            from scripts.validation.sdk_product_component import run
            component_entered = True
            result = run(group, IMAGE, ENDPOINT, cli, helper_image_id=HELPER, subnet=SUBNET)
            record['result'] = result
            if args.offline_preflight:
                okay = len(denied) == 1 and result.get('construction_started_no_network') is True and (result.get('sdk_dispatched_exec') == ['exec']) and (len(result.get('owned_networks', [])) == 1) and (result['owned_networks'][0]['state'] == 'closed') and (result['owned_networks'][0]['cleanup_confirmed'] is True) and (result.get('runtime_cleanup_confirmed') is True)
                record.update(status='PASS' if okay else 'FAIL', refused_transport=denied, scope='formal SDK reaches original deferred-network adapter; transport denied, no real effect proof')
            else:
                record['status'] = result['status']
        else:
            component_entered = True
            result = network(group, BoundedCLI(CLI))
            record.update(result=result, status=result['status'])
    except BaseException as error:
        record.update(error=type(error).__name__ + ': ' + str(error)[:1024])
    finally:
        record['component_entered'] = component_entered
        if not component_entered:
            record['result'] = dict(cleanup_confirmed=True, no_resource_creation_attempted=True)
        record.update(source_after=snapshot(), script_hashes_after=script_hashes(), ended_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        record['source_identical'] = before == record['source_after'] and hashes == record['script_hashes_after']
        if not record['source_identical']:
            record['status'] = 'UNKNOWN'
        with (group / 'run.json').open('x', encoding='utf8') as stream:
            json.dump(record, stream, indent=2, default=encode)
    print(json.dumps(dict(status=record['status'], error=record.get('error'), directory=str(group))))
    return 0 if record['status'] == 'PASS' else 1

def authorized(args, group):
    approval = json.loads((HERE / 'authorization-confirmed.json').read_text(encoding='utf8'))
    assert approval['authorized'] is True and approval['document_sha256'] == hashlib.sha256(DOC.read_bytes()).hexdigest()
    series = json.loads((HERE / 'series.json').read_text(encoding='utf8'))
    assert series['authorization_sha256'] == hashlib.sha256((HERE / 'authorization-confirmed.json').read_bytes()).hexdigest()
    remaining = 1200 - (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(series['started_utc'])).total_seconds()
    assert remaining > 5
    for previous in range(1, args.case):
        old = HERE / ('component-' + str(previous))
        inner = json.loads((old / 'run.json').read_text(encoding='utf8'))
        outer = json.loads((old / 'outer.json').read_text(encoding='utf8'))
        assert outer['cleanup_confirmed'] is True and outer['failure'] is None and (inner['source_identical'] is True)
        if inner.get('result', {}).get('cleanup_confirmed') is not True:
            review = json.loads((old / 'preflight-cleanup-review.json').read_text(encoding='utf8'))
            assert review['run_sha256'] == hashlib.sha256((old / 'run.json').read_bytes()).hexdigest()
            assert review['no_resource_creation_attempted'] is True
    if args.child:
        claim = json.loads((group / 'started.json').read_text(encoding='utf8'))
        assert claim['case'] == args.case and claim['parent_pid'] == os.getppid()
        assert claim['script_hashes'] == script_hashes()
        assert not (group / 'run.json').exists() and (not (group / 'outer.json').exists())
        (group / 'child.claim').open('x').close()
    return remaining
