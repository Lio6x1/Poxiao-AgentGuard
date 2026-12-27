"""受限 JSON DSL；无 eval/属性执行，非法配置显式拒绝。"""
import copy
import json
from pathlib import Path

OPS = {'eq', 'ne', 'in', 'not_in', 'contains', 'gt', 'gte', 'lt', 'lte', 'exists'}
ORDER = {'allow': 0, 'ask': 1, 'block': 2}
MISSING = object()


def validate(expr, depth=0):
    if depth > 20 or not isinstance(expr, dict) or not expr:
        raise ValueError('invalid or too deep policy expression')
    for connective in ('all', 'any', 'not'):
        if connective in expr:
            if set(expr) != {connective}:
                raise ValueError('mixed policy expression')
            children = expr[connective] if connective != 'not' else [expr[connective]]
            if not isinstance(children, list) or not children:
                raise ValueError('connective needs non-empty children')
            for child in children:
                validate(child, depth + 1)
            return
    if set(expr) != {'field', 'op', 'value'} or not isinstance(expr['field'], str) or expr['field'].startswith('_') or not isinstance(expr['op'], str) or expr['op'] not in OPS:
        raise ValueError('invalid comparison')
    if expr['op'] in {'in', 'not_in'} and not isinstance(expr['value'], list):
        raise ValueError('membership requires a list')
    if expr['op'] == 'exists' and type(expr['value']) is not bool:
        raise ValueError('exists requires boolean')


def _match(expr, features):
    if 'all' in expr:
        values = [_match(e, features) for e in expr['all']]
        return False if False in values else (None if None in values else True)
    if 'any' in expr:
        values = [_match(e, features) for e in expr['any']]
        return True if True in values else (None if None in values else False)
    if 'not' in expr:
        value = _match(expr['not'], features)
        return None if value is None else not value
    actual = features.get(expr['field'], MISSING)
    expected, op = expr['value'], expr['op']
    if op == 'exists':
        return (actual is not MISSING) == expected
    if actual is MISSING:
        return None  # 缺字段是未知，not(未知) 仍未知，不能凭空授权。
    if op == 'eq':
        return type(actual) is type(expected) and actual == expected
    if op == 'ne':
        return type(actual) is type(expected) and actual != expected
    if op in {'in', 'not_in'}:
        present = any(type(actual) is type(v) and actual == v for v in expected)
        return present if op == 'in' else not present
    if op == 'contains':
        return isinstance(actual, (str, list)) and (not isinstance(actual, str) or isinstance(expected, str)) and expected in actual
    if type(actual) not in (int, float) or type(expected) not in (int, float):
        return False
    return {'gt': actual > expected, 'gte': actual >= expected, 'lt': actual < expected, 'lte': actual <= expected}[op]


def match(expr, features):
    validate(expr)  # 整棵树先验证，短路求值不能掩盖非法子规则。
    return _match(expr, features) is True


class Policy:
    def __init__(self, config=None):
        if config is None:
            config = Path(__file__).resolve().parent.parent / 'policies' / 'default.json'
        if isinstance(config, (str, Path)):
            config = json.loads(Path(config).read_text(encoding='utf-8'))
        if not isinstance(config, dict) or not isinstance(config.get('rules'), list):
            raise ValueError('policy must contain rules')
        self.rules = copy.deepcopy(config['rules'])
        ids = set()
        for rule in self.rules:
            if not isinstance(rule, dict) or set(rule) != {'id', 'when', 'decision', 'risk', 'reason'}:
                raise ValueError('invalid policy rule')
            if not isinstance(rule['id'], str) or rule['id'] in ids or rule['decision'] not in ORDER or type(rule['risk']) is not int or not 0 <= rule['risk'] <= 100 or not isinstance(rule['reason'], str):
                raise ValueError('invalid rule metadata')
            ids.add(rule['id'])
            validate(rule['when'])

    def evaluate(self, features):
        matched = [r for r in self.rules if _match(r['when'], features) is True]
        if not matched:
            return dict(decision='block', risk=100, reasons=['没有适用策略，默认拒绝'], rule_ids=['policy.default_deny'])
        return dict(decision=max((r['decision'] for r in matched), key=ORDER.get),
                    risk=max(r['risk'] for r in matched), reasons=[r['reason'] for r in matched],
                    rule_ids=[r['id'] for r in matched])
