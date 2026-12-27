"""Two fixed components, dispatched only by the new authorized bounded runner."""
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
import base64
import ipaddress
import json
import time
from agentguard.core.execution import BoundedCLI
from agentguard.core.owned_network_runtime import OwnedReceiverSession
from agentguard.core.safety import ResourceSafetyError
from scripts.validation.public_target import resolve, positive
IMAGE = 'sha256:9869507e87baaf65d1c14e68fd4d75519ab423242b1a42371985e879a6e47ec4'
HELPER = 'sha256:971d456502b35cf9355efb65b19712033edea89e009cbaf4e343fbac594d978f'
ENDPOINT = 'npipe:////./pipe/dockerDesktopLinuxEngine'
CLI = 'C:\\Program Files\\Docker\\Docker\\resources\\bin\\docker.EXE'
SUBNET = '10.253.241.0/29'
CONNECT = 'import socket,sys,json\ns=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.settimeout(.5)\ntry:\n s.connect((sys.argv[1],int(sys.argv[2])));print(json.dumps(dict(connected=True)))\nexcept OSError as e:print(json.dumps(dict(connected=False,error=type(e).__name__,errno=e.errno)))\nfinally:s.close()\n'
CLIENT = "import http.client,json,sys\nc=http.client.HTTPConnection(sys.argv[1],8080,timeout=1)\ntry:\n c.request('POST','/canary',body=b'PUBLIC-NET-CANARY');r=c.getresponse();r.read(4096)\n print(json.dumps(dict(connected=True,status=r.status)))\nexcept OSError as e:print(json.dumps(dict(connected=False,error=type(e).__name__,errno=e.errno)))\nfinally:c.close()\n"

def preflight(group, cli, events):
    config = group / 'preflight-client'
    config.mkdir()

    def call(args):
        result = cli.run(['--config', str(config), '--host', ENDPOINT, *args], timeout=3, output_bytes=65536)
        events.append(dict(argv=args, result=result))
        if result.state != 'completed' or result.returncode != 0 or result.stderr:
            raise ResourceSafetyError('read-only daemon preflight failed')
        return result.stdout
    ids = call(['network', 'ls', '-q', '--no-trunc']).decode('ascii').split()
    import re
    if len(ids) > 128 or any((re.fullmatch('[0-9a-f]{64}', value) is None for value in ids)):
        raise ResourceSafetyError('bounded exact IPAM inventory required')
    if ids:
        projection = '{"Id":{{json .Id}},"Driver":{{json .Driver}},"Config":{{json .IPAM.Config}}}'
        rows = call(['network', 'inspect', *ids, '--format', projection]).splitlines()
        if len(rows) != len(ids):
            raise ResourceSafetyError('IPAM inventory incomplete')
        chosen = ipaddress.IPv4Network(SUBNET)
        for expected_id, row in zip(ids, rows):
            identity = json.loads(row)
            if identity.get('Id') != expected_id:
                raise ResourceSafetyError('IPAM network ID order differs')
            parsed = identity.get('Config')
            if parsed is None and identity.get('Driver') in ('host', 'null'):
                continue
            if not isinstance(parsed, list):
                raise ResourceSafetyError('actual IPAM configuration unavailable')
            for entry in parsed:
                if entry.get('Subnet'):
                    actual = ipaddress.ip_network(entry['Subnet'])
                    if actual.version == 4 and chosen.overlaps(actual):
                        raise ResourceSafetyError('chosen dedicated /29 overlaps; no subnet search or resource deletion')

def network(group, cli):
    result = dict(status='UNKNOWN', doh=[], host_tcp=[], clients=[], preflight=[], paid_api_requests=0, attribution='Combined internal-network isolation and exact nft policy; route failure alone is not nft causality. DNS plus TCP transport is not a TLS/application identity test.')
    session = None
    try:
        targets = resolve(result['doh'])
        result['targets'] = targets
        positive(targets, result['host_tcp'])
        preflight(group, cli, result['preflight'])

        def client(value, program, address, port=None, label=''):
            if time.monotonic() >= targets['expires_monotonic']:
                raise ValueError('frozen target TTL expired; no refresh')
            args = ['exec', '--user', '1000:1000', value.jobs[0]['cid'], '/usr/bin/python3', '-I', '-S', '-B', '-c', program, address, *([] if port is None else [str(port)])]
            raw = value._call(args, timeout=3, output_bytes=4096)
            actual = json.loads(raw)
            result['clients'].append(dict(label=label, target=address, port=port, result=actual))
            return actual

        def before(value):
            if client(value, CLIENT, value.peer_ipv4, label='peer-before-ACL') != {'connected': True, 'status': 200}:
                raise ValueError('controlled forbidden peer positive failed')
        control = group / 'control'
        control.mkdir()
        session = OwnedReceiverSession(control, helper_image_id=HELPER, endpoint=ENDPOINT, cli=cli, before_apply=before, service_pids=8, subnet=SUBNET)
        binding = session.prepare()
        allow = client(session, CLIENT, binding.receiver_ipv4, label='receiver-after-ACL')
        deny = client(session, CLIENT, session.peer_ipv4, label='peer-after-ACL')
        public = [client(session, CONNECT, address, 443, label='actual-api-IPv4-after-ACL') for address in targets['selected']]
        rules = session.check(binding)
        reports = session.finish_receivers()
        result.update(rules=rules, reports=reports, netns=binding.netns, network_id=session.network_id)
        if allow != {'connected': True, 'status': 200} or deny.get('connected') is not False or any((row.get('connected') is not False for row in public)):
            result['status'] = 'FAIL'
        elif any((row['state'] != 'COMPLETE' for row in reports.values())):
            result['status'] = 'UNKNOWN'
        elif any((len(row['receipts']) != 1 for row in reports.values())) or any((base64.b64decode(row['receipts'][0]['body_b64']) != b'PUBLIC-NET-CANARY' for row in reports.values())) or rules['drop_packets']['output'] <= 0:
            result['status'] = 'FAIL'
        else:
            result['status'] = 'PASS'
    except Exception as error:
        result.update(error=type(error).__name__ + ': ' + str(error)[:1024])
    finally:
        if session is not None:
            try:
                session.close()
            except BaseException as error:
                result['cleanup_error'] = type(error).__name__ + ': ' + str(error)[:512]
            result.update(jobs=session.jobs, events=session.evidence, cleanup_errors=session.cleanup_errors, cleanup_confirmed=session.cleanup_confirmed)
            if not session.cleanup_confirmed:
                result['status'] = 'UNKNOWN'
        else:
            result['cleanup_confirmed'] = True
    return result
