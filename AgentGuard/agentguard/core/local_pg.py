"""Versioned local PG resource identities; no resource or credential side effects."""
import ipaddress
import re

VERSION = 'agentguard-local-pg-v1'


def new_contract(cid, nonce, *, port, network_id, network_ipam):
    from scripts.codex_startup import resource_contract
    base = resource_contract(cid, nonce)
    prefix = 'agv7-' + nonce[:16]
    base.update(schema_version=VERSION, container_name=prefix+'-pg',
        volume=prefix+'-data', network=prefix+'-net', initial_network=prefix+'-net',
        port=port, network_id=network_id, network_ipam=network_ipam)
    return manifest_contract(base)


def manifest_contract(value):
    from scripts.codex_startup import resource_contract
    if type(value) is not dict:
        raise ValueError('owned PG registration must be an object')
    expected = resource_contract(value.get('container_id',''), value.get('owner_nonce',''))
    version = value.get('schema_version')
    if version in (None, 'agentguard-owned-test-resources-v1'):
        if any(value.get(k) != v for k,v in expected.items()):
            raise ValueError('legacy PG registration differs from its frozen contract')
        return expected
    if version != VERSION:
        raise ValueError('unsupported local PG registration version')
    nonce = expected['owner_nonce']; prefix = 'agv7-' + nonce[:16]
    port = value.get('port')
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('a loopback PG port between 1024 and 65535 is required')
    network_id, ipam = value.get('network_id'), value.get('network_ipam')
    if type(network_id) is not str or not re.fullmatch('[0-9a-f]{64}',network_id):
        raise ValueError('complete owned network identity is required')
    try:
        if type(ipam) is not list or len(ipam) != 1 or set(ipam[0]) != {'Subnet','Gateway'}:
            raise ValueError
        subnet = ipaddress.IPv4Network(ipam[0]['Subnet'],strict=True)
        gateway = ipaddress.IPv4Address(ipam[0]['Gateway'])
        if not subnet.is_private or not 16 <= subnet.prefixlen <= 30 or gateway not in subnet:
            raise ValueError
    except (ValueError, TypeError, KeyError):
        raise ValueError('owned Docker bridge must have one private IPv4 subnet') from None
    expected.update(schema_version=VERSION, container_name=prefix+'-pg',
        volume=prefix+'-data', network=prefix+'-net',initial_network=prefix+'-net',
        port=port, network_id=network_id, network_ipam=ipam)
    if value != expected:
        raise ValueError('local PG registration differs from its owned contract')
    return expected


def validate_local_network(manifest, proof):
    m = manifest_contract(manifest)
    labels = {'agentguard.core.round':m['round'], 'agentguard.core.owner_nonce':m['owner_nonce']}
    if (proof.get('Id') != m['network_id'] or proof.get('Name') != m['network'] or
            proof.get('Driver') != 'bridge' or proof.get('Internal') is not False or
            any((proof.get('Labels') or {}).get(k) != v for k,v in labels.items()) or
            proof.get('IPAM') != m['network_ipam'] or
            (proof.get('Options') or {}).get('com.docker.network.bridge.host_binding_ipv4') != '127.0.0.1'):
        raise ValueError('local PG network identity or isolation differs')


def validate_local_volume(manifest, proof):
    m = manifest_contract(manifest)
    if (proof.get('Name') != m['volume'] or proof.get('Driver') != 'local' or
            any((proof.get('Labels') or {}).get(k) != v for k,v in {
                'agentguard.core.round':m['round'], 'agentguard.core.owner_nonce':m['owner_nonce']}.items())):
        raise ValueError('local PG volume identity differs')
