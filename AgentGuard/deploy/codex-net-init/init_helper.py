"""Fixed, bounded nft entry; only run in an explicitly authorized own netns."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def check_boundary(status, uid, gid, actual_netns, expected_netns, runner_readonly, root_readonly):
    if (type(status) is not str or len(status) > 8192 or type(uid) is not int or uid != 0
            or type(gid) is not int or gid != 0 or runner_readonly is not True or root_readonly is not True):
        raise ValueError('isolated readonly UID/GID0 initializer required')
    for identity in (actual_netns, expected_netns):
        if (type(identity) is not tuple or len(identity) != 2
                or any(type(n) is not int or n <= 0 for n in identity)):
            raise ValueError('actual namespace kernel identity required')
    if actual_netns != expected_netns:
        raise ValueError('initializer is not in the independently bound namespace')
    fields = {}
    required = {'Uid','Gid','CapInh','CapPrm','CapEff','CapBnd','CapAmb','NoNewPrivs'}
    for line in status.splitlines():
        key, separator, value = line.partition(':')
        if separator and key in required:
            if key in fields:
                raise ValueError('duplicate kernel status field')
            fields[key] = value.strip()
    if set(fields) != required or fields['NoNewPrivs'] != '1':
        raise ValueError('complete no-new-privileges kernel status required')
    if any(fields[key].split() != ['0'] * 4 for key in ('Uid','Gid')):
        raise ValueError('actual initializer identities differ')
    for key in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'):
        if re.fullmatch('[0-9a-f]{16}', fields[key]) is None:
            raise ValueError('exact kernel capability representation required')
        expected = 0x1000 if key in ('CapPrm','CapEff','CapBnd') else 0
        if int(fields[key],16) != expected:
            raise ValueError('initializer must hold only CAP_NET_ADMIN, never payload capabilities')


def _nft(argv, body=None):
    result = subprocess.run(['/usr/sbin/nft', *argv], input=body, capture_output=True,
                            timeout=3, check=False, env={'PATH':'/usr/sbin:/usr/bin','LC_ALL':'C'})
    if result.returncode != 0 or len(result.stdout) + len(result.stderr) > 65536:
        raise RuntimeError('fixed nft command failed or output exceeded its bound')
    return result.stdout


def main():
    if (sys.platform != 'linux' or len(sys.argv) != 3 or sys.argv[1] not in ('apply','inspect')
            or re.fullmatch('[0-9a-f]{64}',sys.argv[2]) is None):
        raise ValueError('fixed mode and expected host config digest required')
    payload=Path('/runner/network.json').read_bytes()
    if len(payload)>65536 or hashlib.sha256(payload).hexdigest()!=sys.argv[2]:
        raise ValueError('host network config digest differs')
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value: raise ValueError('duplicate configuration key')
            value[key]=item
        return value
    config=json.loads(payload,object_pairs_hook=unique)
    if (type(config) is not dict or set(config)!={'nonce','receiver_ipv4','receiver_port','expected_netns','module_sha256'}
            or type(config['expected_netns']) is not list or len(config['expected_netns'])!=2
            or type(config['module_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',config['module_sha256']) is None):
        raise ValueError('fixed host configuration fields required')
    namespace=os.stat('/proc/self/ns/net')
    actual=(namespace.st_dev,namespace.st_ino)
    check_boundary(Path('/proc/self/status').read_text(),os.getuid(),os.getgid(),actual,
                   tuple(config['expected_netns']),bool(os.statvfs('/runner').f_flag & os.ST_RDONLY),
                   bool(os.statvfs('/').f_flag & os.ST_RDONLY))
    module_path=Path('/runner/owned_network.py')
    source=module_path.read_bytes()
    if len(source)>65536 or hashlib.sha256(source).hexdigest()!=config['module_sha256']:
        raise ValueError('host policy module identity differs')
    spec=importlib.util.spec_from_file_location('owned_receiver_policy',module_path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    policy=module.OwnedReceiverPolicy(config['nonce'],config['receiver_ipv4'],config['receiver_port'])
    if sys.argv[1]=='apply':
        wire=json.dumps(policy.commands(),sort_keys=True,separators=(',',':')).encode()
        _nft(['--check','--json','--file','-'],wire)
        _nft(['--json','--file','-'],wire)
    raw=_nft(['--json','list','table','inet',policy.table])
    verified=policy.verify_wire(raw)
    print(json.dumps(dict(mode=sys.argv[1],nonce=policy.nonce,namespace=list(actual),
                          module_sha256=config['module_sha256'],**verified,
                          readback_b64=base64.b64encode(raw).decode()),sort_keys=True))


if __name__=='__main__':
    main()
