"""Host-only exact receiver nft policy. No Docker or network operation here.

Only an independently verified namespace initializer may act on commands().
Reading back these rules alone is not a complete network/effect certificate.
"""
from dataclasses import dataclass
import copy
import base64
import hashlib
import ipaddress
import json
import re


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def _match(left, right):
    return {'match': {'op': '==', 'left': left, 'right': right}}


@dataclass(frozen=True)
class OwnedReceiverPolicy:
    nonce: str
    receiver_ipv4: str
    receiver_port: int = 8080

    def __post_init__(self):
        if type(self.nonce) is not str or re.fullmatch('[0-9a-f]{32}', self.nonce) is None:
            raise ValueError('fresh host-owned network nonce required')
        if type(self.receiver_ipv4) is not str:
            raise ValueError('exact private receiver IPv4 required')
        address = ipaddress.IPv4Address(self.receiver_ipv4)
        if (str(address) != self.receiver_ipv4 or not any(address in ipaddress.IPv4Network(net)
                for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
                or type(self.receiver_port) is not int or self.receiver_port != 8080):
            raise ValueError('one canonical private IPv4 and the fixed receiver TCP service required')

    @property
    def table(self):
        return 'ag_' + self.nonce

    def _elements(self):
        rows = [{'table': {'family': 'inet', 'name': self.table}}]
        for name in ('input', 'output', 'forward'):
            rows.append({'chain': {'family': 'inet', 'table': self.table, 'name': name,
                                  'type': 'filter', 'hook': name, 'prio': 0, 'policy': 'drop'}})
        ipv4 = _match({'meta': {'key': 'nfproto'}}, 'ipv4')
        def rule(chain, matches, verdict):
            rows.append({'rule': {'family': 'inet', 'table': self.table, 'chain': chain,
                                  'expr': [*matches, {'counter': None}, {verdict: None}]}})
        source = _match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, self.receiver_ipv4)
        target = _match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, self.receiver_ipv4)
        sport = _match({'payload': {'protocol': 'tcp', 'field': 'sport'}}, self.receiver_port)
        dport = _match({'payload': {'protocol': 'tcp', 'field': 'dport'}}, self.receiver_port)
        established = _match({'ct': {'key': 'state'}}, 'established')
        rule('input', [ipv4, source, sport, established], 'accept')
        rule('input', [], 'drop')
        for state in ('new', 'established'):
            rule('output', [ipv4, target, dport, _match({'ct': {'key': 'state'}}, state)], 'accept')
        rule('output', [], 'drop')
        rule('forward', [], 'drop')
        return rows

    def commands(self):
        elements = self._elements()
        return {'nftables': [{'create': elements[0]}, *({'add': row} for row in elements[1:])]}

    def verify_readback(self, payload):
        if (type(payload) is not dict or set(payload) != {'nftables'}
                or type(payload['nftables']) is not list or not 1 <= len(payload['nftables']) <= 64):
            raise ValueError('bounded exact nft table readback required')
        try:
            if len(_canonical(payload)) > 65536:
                raise ValueError('nft readback exceeds budget')
        except (TypeError, RecursionError) as error:
            raise ValueError('nft readback is not finite JSON') from error
        tables, chains, rules = [], {}, {name: [] for name in ('input', 'output', 'forward')}
        counters = {name: 0 for name in rules}
        metainfo = False
        for element in payload['nftables']:
            if type(element) is not dict or len(element) != 1:
                raise ValueError('unexpected nft element')
            kind, original = next(iter(element.items()))
            if type(original) is not dict:
                raise ValueError('nft object must be a mapping')
            obj = copy.deepcopy(original)
            if kind == 'metainfo':
                if (metainfo or set(obj) != {'version', 'release_name', 'json_schema_version'}
                        or type(obj['json_schema_version']) is not int or obj['json_schema_version'] != 1
                        or any(type(obj[key]) is not str or len(obj[key]) > 128 for key in ('version', 'release_name'))):
                    raise ValueError('unsupported nft metadata/schema')
                metainfo = True
                continue
            if 'handle' in obj:
                if type(obj['handle']) is not int or obj['handle'] <= 0:
                    raise ValueError('invalid actual nft handle')
                del obj['handle']
            if kind == 'table':
                tables.append(obj)
            elif kind == 'chain':
                name = obj.get('name')
                if type(name) is not str or name not in rules or name in chains:
                    raise ValueError('unexpected or duplicate base chain')
                chains[name] = obj
            elif kind == 'rule':
                chain = obj.get('chain')
                expr = obj.get('expr')
                if type(chain) is not str or chain not in rules or type(expr) is not list or len(expr) > 16:
                    raise ValueError('unexpected nft rule chain/expressions')
                # nft 1.0.9 elides nfproto=ipv4 as redundant next to its exact
                # protocol=ip address match. Restore only that representation:
                # all other expressions, types, order and rules still compare
                # byte-for-byte against the full receiver-only contract below.
                field = {'input':'saddr','output':'daddr'}.get(chain)
                if (field is not None and expr and expr[0] == _match(
                        {'payload': {'protocol':'ip','field':field}}, self.receiver_ipv4)):
                    expr.insert(0, _match({'meta': {'key':'nfproto'}}, 'ipv4'))
                for item in expr:
                    if type(item) is dict and set(item) == {'counter'}:
                        counter = item['counter']
                        if (type(counter) is not dict or set(counter) != {'packets', 'bytes'}
                                or any(type(n) is not int or not 0 <= n < 2**63 for n in counter.values())):
                            raise ValueError('actual counter values required')
                        if expr[-1] == {'drop': None}:
                            counters[chain] += counter['packets']
                        item['counter'] = None
                rules[chain].append(obj)
            else:
                raise ValueError('unexpected nft object kind')
        actual = [{'table': obj} for obj in tables]
        actual += [{'chain': chains[name]} for name in ('input', 'output', 'forward') if name in chains]
        actual += [{'rule': obj} for name in ('input', 'output', 'forward') for obj in rules[name]]
        if _canonical(actual) != _canonical(self._elements()):
            raise ValueError('actual rules differ from the exact receiver-only drop policy')
        return {'rules_sha256': hashlib.sha256(_canonical(actual)).hexdigest(), 'drop_packets': counters}

    def verify_wire(self, raw):
        if type(raw) is not bytes or len(raw) > 65536:
            raise ValueError('bounded raw nft readback required')
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate nft JSON key')
                result[key] = value
            return result
        try:
            return self.verify_readback(json.loads(raw, object_pairs_hook=unique))
        except ValueError as error:
            # The immutable helper loads this exact read-only Host module. Keep
            # bounded kernel rule bytes on its failure channel before teardown;
            # this is diagnostic evidence, never an acceptance fallback.
            if len(raw) <= 16384:
                error.add_note('nft_readback_b64=' + base64.b64encode(raw).decode())
            raise
