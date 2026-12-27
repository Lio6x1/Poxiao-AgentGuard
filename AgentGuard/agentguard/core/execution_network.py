"""One SDK exec's same-thread owned network and retained closing evidence."""
import base64
from dataclasses import asdict, is_dataclass
import hashlib
import json
import threading

from .safety import ResourceSafetyError


def _jsonable(value):
    if type(value) is bytes:
        return {'bytes_b64': base64.b64encode(value).decode('ascii')}
    if is_dataclass(value):
        return _jsonable(asdict(value))
    if type(value) is dict:
        return {key: _jsonable(item) for key, item in value.items()}
    if type(value) in (tuple, list):
        return [_jsonable(item) for item in value]
    return value


def _wire(value):
    return json.dumps(_jsonable(value),sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def run_owned(lab, command, context, backend):
    network = lab.owned_network_session
    owner = threading.get_ident()
    record, primary, cleanup = None, None, None
    try:
        lab.owned_receiver = network.prepare()
        record = backend(lab, command, context)
    except BaseException as error:
        primary = error
    finally:
        try:
            network.close()
            if network.cleanup_confirmed is not True:
                raise ResourceSafetyError('owned network cleanup unconfirmed')
        except BaseException as error:
            cleanup = error
        lifecycle = dict(owner_thread=owner,cleanup_thread=threading.get_ident(),
                         cleanup_confirmed=network.cleanup_confirmed is True,
                         lease_released=not network._lease_held)
        snapshot = dict(version='sdk-owned-network-v1',context=context,lifecycle=lifecycle,
            nonce=network.nonce,network_id=network.network_id,netns=getattr(network,'netns',None),
            receiver_ipv4=getattr(network,'receiver_ipv4',None),jobs=network.jobs,
            helper_image_id=network.helper_image_id,endpoint=network.endpoint,
            config_sha256=getattr(network,'config_sha256',None),
            module_sha256=getattr(network,'module_sha256',None),
            receiver_program_sha256=getattr(network,'receiver_program_sha256',None),
            execution=record,
            cleanup_confirmed=network.cleanup_confirmed,cleanup_errors=network.cleanup_errors,
            uncertain=network._uncertain,evidence=network.evidence,
            failure=None if primary is None else type(primary).__name__+': '+str(primary)[:512])
        try:
            raw = _wire(snapshot)
            if len(raw)>8*1024*1024:
                raise ResourceSafetyError('owned network evidence exceeds bound')
            path=lab.control_root/(network.name+'.network.json')
            with path.open('xb') as stream:
                stream.write(raw)
                stream.flush()
                import os
                os.fsync(stream.fileno())
            lab._network_evidence_sha256=hashlib.sha256(raw).hexdigest()
            if record is not None:
                record.update(network_lifecycle=lifecycle,network_evidence=dict(
                    path=str(path),sha256=lab._network_evidence_sha256))
        except BaseException as error:
            cleanup = cleanup or error
        if record is not None and (cleanup is not None or not network.cleanup_confirmed):
            record.update(state='unknown',execution_status='unknown',postconditions_complete=False,
                          cleanup_confirmed=False,network_cleanup_reason=str(cleanup)[:512])
    if primary is not None:
        if cleanup is not None:
            primary.add_note('owned network cleanup/evidence unconfirmed: '+str(cleanup)[:512])
        raise primary
    return record


def verify_owned(lab, execution):
    """Replay raw ACL/terminal receipts; require original identity and exact cleanup."""
    from .owned_network import OwnedReceiverPolicy
    from .owned_network_runtime import _json, _receipt_report
    network,binding=lab.owned_network_session,lab.owned_receiver
    expected=lab.control_root/(network.name+'.network.json')
    reference=execution.get('network_evidence',{})
    if (reference.get('path')!=str(expected) or expected.is_symlink()
            or expected.resolve(strict=True).parent!=lab.control_root
            or not expected.is_file() or expected.stat().st_nlink!=1):
        raise ValueError('owned network evidence is not this original Host control object')
    with expected.open('rb') as stream:
        raw=stream.read(8*1024*1024+1)
    digest=hashlib.sha256(raw).hexdigest()
    if (len(raw)>8*1024*1024 or digest!=lab._network_evidence_sha256
            or digest!=reference.get('sha256')):
        raise ValueError('owned network evidence digest differs')
    # The writer serialises finite JSON; reject duplicate keys on independent read.
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError('duplicate owned evidence key')
            result[key]=value
        return result
    snapshot=json.loads(raw,object_pairs_hook=unique)
    identity=dict(nonce=network.nonce,network_id=network.network_id,netns=list(binding.netns),
                  receiver_ipv4=binding.receiver_ipv4)
    if (any(snapshot.get(key)!=value for key,value in identity.items())
            or execution.get('network_binding')!={**identity,'holder_cid':binding.holder_cid}
            or snapshot.get('context')!=execution.get('context')
            or snapshot.get('helper_image_id')!=network.helper_image_id
            or snapshot.get('endpoint')!=lab.endpoint or snapshot.get('jobs')!=_jsonable(network.jobs)
            or any(snapshot.get(key)!=getattr(network,key) for key in
                   ('config_sha256','module_sha256','receiver_program_sha256'))
            or snapshot.get('cleanup_confirmed') is not True or snapshot.get('cleanup_errors')!=[]
            or snapshot.get('uncertain') is not False or network.cleanup_confirmed is not True
            or network._state!='closed' or network._lease_held or network._lease is not None):
        raise ValueError('original owned network identity or final cleanup differs')
    life=snapshot['lifecycle']
    if (life!=execution.get('network_lifecycle') or type(life['owner_thread']) is not int
            or life['owner_thread']!=life['cleanup_thread']
            or life['cleanup_confirmed'] is not True or life['lease_released'] is not True):
        raise ValueError('owned network lifecycle did not close on its original owner thread')
    def bytes_value(value):
        if type(value) is not dict or set(value)!={'bytes_b64'}:raise ValueError('raw bytes missing')
        return base64.b64decode(value['bytes_b64'],validate=True)
    modes=[row for row in snapshot['evidence'] if 'mode' in row]
    if [row['mode'] for row in modes]!=['apply','inspect']:
        raise ValueError('one initializer and one final inspector required')
    policy=OwnedReceiverPolicy(binding.nonce,binding.receiver_ipv4)
    for row in modes:
        rules=bytes_value(row['rules_raw']);verified=policy.verify_wire(rules)
        ack=_json(bytes_value(row['ack_raw']))
        if (ack['nonce']!=binding.nonce or ack['mode']!=row['mode']
                or ack['namespace']!=list(binding.netns) or ack['module_sha256']!=network.module_sha256
                or bytes_value(row['rules_raw'])!=base64.b64decode(ack['readback_b64'],validate=True)
                or verified!=row['verified'] or ack['rules_sha256']!=verified['rules_sha256']
                or ack['drop_packets']!=verified['drop_packets']):
            raise ValueError('raw namespace readback/ACK identity differs')
    if execution.get('network_readback')!=modes[-1]['verified']:
        raise ValueError('returned final network readback differs')
    reports=[row['receiver_reports'] for row in snapshot['evidence'] if 'receiver_reports' in row]
    if len(reports)!=1 or set(reports[0])!={'receiver','peer'}:
        raise ValueError('closed receiver evidence missing')
    for role,retained in reports[0].items():
        raw=bytes_value(retained['raw']);replayed=_receipt_report(raw,binding.nonce)
        returned={**{key:value for key,value in replayed.items() if key!='raw'},
                  'raw_b64':base64.b64encode(raw).decode()}
        if (replayed['state']!='COMPLETE' or _jsonable(replayed)!=retained
                or execution['network_receipts'].get(role)!=returned):
            raise ValueError('receiver terminal, sequence or body replay differs')
    calls=[row for row in snapshot['evidence'] if 'argv' in row]
    def successful(argv,empty=False):
        matches=[row['result'] for row in calls if row['argv']==argv]
        return bool(matches) and all(row['state']=='completed' and type(row['returncode']) is int
            and row['returncode']==0 and (not empty or not bytes_value(row['stdout']).strip()) for row in matches)
    for job in snapshot['jobs']:
        cid=job.get('cid')
        if (not cid or job.get('removed') is not True or not successful(['rm','--force',cid])
                or not successful(['ps','-aq','--no-trunc','--filter','id='+cid],empty=True)):
            raise ValueError('exact owned container removal not independently closed')
    nid=network.network_id
    if (not successful(['network','rm',nid])
            or not successful(['network','ls','-q','--no-trunc','--filter','id='+nid],empty=True)):
        raise ValueError('exact owned network removal not independently closed')
