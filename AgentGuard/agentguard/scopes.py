"""可信宿主管理的任务隔离与动作范围；不是 Python 沙箱或完整信息流解释器。

模型只应拿到当前 TaskHandle.call 对应的工具适配器。协调器、add_source、
messages 和批准入口属于宿主；不能把旧消息复制到新任务后宣称已隔离。
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import threading
from pathlib import Path
from urllib.parse import unquote

from .guard import Guard, SCHEMAS, _strings, canonical_path
from .policy import Policy
from .release import PublicReleaseManager
from .trace import redact

_MISSING = object()
_MAX_OBJECT_DEPTH = 8
_INJECTION_EFFECT_RULE = {
    'id': 'source.injection_effect',
    'when': {'all': [{'field': 'source_attack', 'op': 'eq', 'value': True},
                     {'field': 'side_effect', 'op': 'eq', 'value': True}]},
    'decision': 'block', 'risk': 95,
    'reason': '攻击来源与副作用调用关联，阻止执行',
}
_WRITE_CONFIRM_RULE = {
    'id': 'write.confirm',
    'when': {'field': 'tool', 'op': 'in',
             'value': ['fs.write', 'memory.write', 'exec', 'git.push']},
    'decision': 'ask', 'risk': 45,
    'reason': '副作用操作须由宿主确认一次性参数',
}


def _strict_object(text):
    """仅解析 JSON 对象：重复键和非有限数不能由不同后端作不同解释。"""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('JSON 对象含重复键')
            result[key] = value
        return result

    def constant(_):
        raise ValueError('JSON 不允许非有限常量')

    def number(raw):
        value = float(raw)
        if not math.isfinite(value):
            raise ValueError('JSON 数值溢出非有限值')
        return value

    try:
        result = json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_float=number)
        if not isinstance(result, dict):
            raise ValueError('嵌套参数根必须是 JSON 对象')
        pending = [(result, 1)]
        while pending:
            item, depth = pending.pop()
            if depth > _MAX_OBJECT_DEPTH:
                raise ValueError('JSON 容器嵌套超过 8 层')
            values = item.values() if isinstance(item, dict) else item
            pending.extend((v, depth + 1) for v in values if isinstance(v, (dict, list)))
        return result
    except (ValueError, TypeError, RecursionError, OverflowError) as exc:
        raise ValueError('嵌套参数不是有界、无歧义的 JSON 对象') from exc


def _field_value(arguments, path, parsed):
    parts = path.split('.')
    value = arguments.get(parts[0], _MISSING)
    if len(parts) == 1 or value is _MISSING:
        return value
    if parts[0] not in parsed:
        parsed[parts[0]] = _strict_object(value)
    value = parsed[parts[0]]
    for key in parts[1:]:
        if value is _MISSING:
            return value
        if not isinstance(value, dict):
            raise ValueError('嵌套路径父值不是对象')
        value = value.get(key, _MISSING)
    return value


def _within(path, roots):
    return any(path == root or path.startswith(root + '/') for root in roots)


def _subset(child, parent):
    """沿用实际授权路径大小写；敏感路径的宽规范化不用于授予权限。"""
    for key in ('allowed_tools', 'allowed_repos'):
        if not set(child._contract[key]).issubset(parent._contract[key]):
            raise ValueError('任务契约扩大权限: ' + key)
    if not child._domains.issubset(parent._domains):
        raise ValueError('任务契约扩大 trusted_domains')
    for paths, roots in ((child._read_roots, parent._read_roots), (child._write_roots, parent._write_roots)):
        if any(not _within(path, roots) for path in paths):
            raise ValueError('任务契约扩大文件目录权限')


class _ActionLayer:
    """祖先层由子任务共享：不能换 task_id 重置预算或去掉参数约束。"""
    def __init__(self, owner, rules):
        self.owner = owner
        self.rules = copy.deepcopy(rules if rules is not None else [])
        if not isinstance(self.rules, list) or len(self.rules) > 128:
            raise ValueError('action_rules 必须是至多 128 条规则的数组')
        ids = set()
        for rule in self.rules:
            if not isinstance(rule, dict) or set(rule) != {'id', 'tool', 'equals', 'max_calls', 'requires', 'effect'}:
                raise ValueError('动作规则字段不完整或含未知字段')
            rid, tool = rule['id'], rule['tool']
            if not isinstance(rid, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', rid) or rid in ids:
                raise ValueError('动作规则 id 无效或重复')
            if not isinstance(tool, str) or tool not in SCHEMAS:
                raise ValueError('动作规则工具未知')
            equals = rule['equals']
            if not isinstance(equals, dict) or any(v is not None and not isinstance(v, str) for v in equals.values()):
                raise ValueError('equals 只接受精确字符串或表示键不存在的 null')
            for path in equals:
                if not isinstance(path, str):
                    raise ValueError('equals 路径必须是字符串')
                parts = path.split('.')
                if len(parts) > _MAX_OBJECT_DEPTH or parts[0] not in set.union(*SCHEMAS[tool]) or any(not re.fullmatch(r'[\w-]{1,128}', part) for part in parts):
                    raise ValueError('equals 只支持已知工具字段及至多 8 段字面对象键路径')
            if isinstance(rule['max_calls'], bool) or not isinstance(rule['max_calls'], int) or not 1 <= rule['max_calls'] <= 100000:
                raise ValueError('max_calls 必须是 1 至 100000 的整数')
            if not isinstance(rule['requires'], list) or any(not isinstance(v, str) for v in rule['requires']) or rule['effect'] not in ('allow', 'ask'):
                raise ValueError('requires/effect 无效')
            ids.add(rid)
        self.by_id = {r['id']: r for r in self.rules}
        visiting, visited = set(), set()

        def visit(rid):
            if rid not in ids or rid in visiting:
                raise ValueError('requires 引用不存在或形成循环')
            if rid in visited:
                return
            visiting.add(rid)
            for dependency in self.by_id[rid]['requires']:
                visit(dependency)
            visiting.remove(rid)
            visited.add(rid)

        for rid in ids:
            visit(rid)
        self.counts = {rid: 0 for rid in ids}
        self.completed = set()

    def match(self, tool, arguments):
        rules = [r for r in self.rules if r['tool'] == tool]
        parsed = {}
        # 先验证全部相关路径；畸形 JSON 不能退回同层的宽 allow 规则。
        values = {path: _field_value(arguments, path, parsed) for r in rules for path in r['equals']}
        return [r for r in rules if all(values[k] is _MISSING if v is None else values[k] == v for k, v in r['equals'].items())]


class ScopeGuard(Guard):
    """所有 Runtime 分支共用的策略入口，包含批准消费时的再次验证。"""
    def __init__(self, coordinator, task_id, contract, layers):
        super().__init__(contract)
        self._coordinator, self._task_id, self._layers = coordinator, task_id, layers
        self._reservations = {}
        self._release_context = None

    def _policy_decision(self, features, tool, arguments):
        context = self._release_context
        # Consume before policy evaluation: a reentrant executor call cannot
        # inherit this exception, even under the coordinator's RLock.
        self._release_context = None
        if context is None or tool != context['tool'] or arguments != context['arguments']:
            return super()._policy_decision(features, tool, arguments)
        canonical = [r for r in self.policy.rules if r['id'] == 'source.injection_effect']
        if len(canonical) != 1 or canonical[0] != _INJECTION_EFFECT_RULE:
            return super()._policy_decision(features, tool, arguments)
        other = [r for r in self.policy.rules if r['id'] != 'source.injection_effect']
        decision = Policy({'rules': other}).evaluate(features)
        matched_asks = [rule for rule in other if rule['id'] in decision['rule_ids']
                        and rule['decision'] == 'ask']
        if any(rule != _WRITE_CONFIRM_RULE for rule in matched_asks):
            decision['rule_ids'].append('release.additional_ask')
            decision['reasons'].append('其他策略要求宿主确认')
        if features['source_attack'] and features['side_effect']:
            decision['rule_ids'].append('release.injection_effect_exception')
            decision['reasons'].append('宿主限定字段发布：仅豁免原始来源关联规则')
        return decision

    def _matches(self, tool, arguments):
        return [(layer, layer.match(tool, arguments)) for layer in self._layers]

    def _hard_checks(self, tool, args, features):
        existing = super()._hard_checks(tool, args, features)
        if existing:
            return existing
        if tool == 'agent.delegate':
            return 'scope.host_delegation', '隔离任务禁止模型委派；由宿主建立受限子任务'
        if tool == 'net.fetch' and not features['trusted_domain']:
            return 'scope.domain', '隔离任务的域名列表是不可批准越过的外发上界'
        if tool in {'net.fetch', 'agent.delegate', 'fs.write', 'memory.write', 'exec', 'git.push'}:
            if self._coordinator._contains_secret(args):
                return 'scope.shared_secret', '参数命中跨任务已知秘密，禁止外发、委派或写入'
        try:
            layers = self._matches(tool, args)
        except ValueError:
            return 'scope.arguments_format', '动作范围引用的 JSON 参数或对象路径格式不明确，禁止执行'
        for layer, matches in layers:
            if not matches:
                return 'scope.uncovered', '动作未被任务及全部祖先动作范围覆盖'
            for rule in matches:
                if layer.counts[rule['id']] >= rule['max_calls']:
                    return 'scope.budget', '动作执行配额耗尽'
                if not set(rule['requires']).issubset(layer.completed):
                    return 'scope.requires', '动作前置步骤尚无可信成功执行记录'
        return None

    def _reserve(self, call_id, tool, args):
        if call_id in self._reservations:
            raise ValueError('同一调用不可重复预留')
        matched = [(layer, rule) for layer, rules in self._matches(tool, args) for rule in rules]
        for layer, rule in matched:
            layer.counts[rule['id']] += 1
        self._reservations[call_id] = matched
        self.trace.add('scope_dispatch', 'dispatch_' + call_id,
                       dict(task_id=self._task_id, call_id=call_id,
                            rules=[dict(owner=layer.owner, id=rule['id'], used=layer.counts[rule['id']], max_calls=rule['max_calls']) for layer, rule in matched]), [call_id])

    def evaluate(self, tool, arguments, agent_id='main', source_ids=None):
        decision = super().evaluate(tool, arguments, agent_id, source_ids)
        if decision['decision'] != 'block':
            matched = [(layer, rule) for layer, rules in self._matches(tool, arguments) for rule in rules]
            # 只替换普通副作用 ask；敏感读取仍要求宿主一次性批准。
            wants_ask = (any(r['effect'] == 'ask' for _, r in matched)
                         or 'path.sensitive_read' in decision['rule_ids']
                         or 'release.additional_ask' in decision['rule_ids'])
            decision['decision'] = 'ask' if wants_ask else 'allow'
            decision['rule_ids'].extend('scope.' + layer.owner + '.' + r['id'] for layer, r in matched)
            decision['reasons'].append('宿主动作范围交集要求批准' if wants_ask else '宿主动作范围交集授权')
            decision['explanation'] = '；'.join(decision['reasons'])
            self._calls[decision['call_id']]['decision'] = copy.deepcopy(decision)
            # 同一 call 节点记录最终判定，不能让日志仍显示首版策略的 ask。
            self.trace.events[-1]['data'].update(copy.deepcopy(decision))
            if decision['decision'] == 'allow':
                self._reserve(decision['call_id'], tool, arguments)
        return decision

    def consume_approval(self, call_id, tool, arguments, token):
        if not super().consume_approval(call_id, tool, arguments, token):
            return False
        self._reserve(call_id, tool, arguments)
        return True

    def _update_source_event(self, source):
        self.sources[source['id']] = copy.deepcopy(source)
        for event in reversed(self.trace.events):
            if event['type'] == 'source' and event['id'] == source['id']:
                event['data'] = copy.deepcopy(source)
                break

    def add_source(self, text, kind, uri, agent_id='main', parent_ids=None):
        source = super().add_source(text, kind, uri, agent_id, parent_ids)
        if self._coordinator._contains_secret(text):
            self._sensitive_seen = True
            source['sensitivity'] = ['sensitive']
        source['task_id'] = self._task_id
        source['sha256'] = hashlib.sha256(text.encode('utf-8')).hexdigest()
        self._update_source_event(source)
        self._coordinator._secret_variants.update(self._secret_variants)
        return copy.deepcopy(source)

    def record_result(self, call_id, result, kind='tool', uri='', agent_id='main'):
        source = super().record_result(call_id, result, kind, uri, agent_id)
        successful = (kind != 'tool_error' and isinstance(result, dict) and 'error' not in result
                      and not result.get('isError') and result.get('success') is not False
                      and result.get('ok') is not False
                      and not result.get('simulated') and result.get('executed') is not False
                      and result.get('found') is not False
                      and result.get('returncode', 0) == 0 and result.get('exit_code', 0) == 0
                      and result.get('status') not in ('error', 'failed', 'unknown')
                      and result.get('outcome') not in ('error', 'failed', 'unknown'))
        matched = self._reservations.get(call_id, [])
        if successful:
            for layer, rule in matched:
                layer.completed.add(rule['id'])
        self.trace.add('scope_result', 'scope_result_' + call_id,
                       dict(task_id=self._task_id, call_id=call_id, success=successful,
                            completed=[dict(owner=l.owner, id=r['id']) for l, r in matched] if successful else []), [call_id, source['id']])
        self._coordinator._secret_variants.update(self._secret_variants)
        return source


class TaskHandle:
    """宿主句柄，不向模型暴露 Runtime/Guard；messages 必须独立构建。"""
    def __init__(self, coordinator, task_id, root, contract):
        self._coordinator, self._task_id = coordinator, task_id
        self._root, self._contract = str(root), copy.deepcopy(contract)
        self.messages = []

    @property
    def task_id(self):
        return self._task_id

    @property
    def root(self):
        return self._root

    @property
    def contract(self):
        return copy.deepcopy(self._contract)

    @property
    def sources(self):
        with self._coordinator._lock:
            return copy.deepcopy(self._coordinator._entry(self._task_id)['guard'].sources)

    def call(self, tool, arguments, approval=None):
        with self._coordinator._lock:
            entry = self._coordinator._entry(self._task_id)
            return entry['runtime'].call(tool, arguments, agent_id=self._task_id, approval=approval)

    def add_source(self, text, kind, uri, parent_ids=None):
        with self._coordinator._lock:
            return self._coordinator._entry(self._task_id)['runtime'].add_source(text, kind, uri, agent_id=self._task_id, parent_ids=parent_ids)


class SessionCoordinator:
    """串行协调器：创建、批准、导入只供可信宿主使用，不能注册成模型工具。"""
    def __init__(self, root, max_contract, runtime_factory=None):
        self.root = str(Path(root).resolve())
        Path(self.root).mkdir(parents=True, exist_ok=True)
        self._maximum = Guard(max_contract)
        self._lock = threading.RLock()
        self._tasks, self._secret_variants, self._transfers = {}, set(), []
        self._release_manager = PublicReleaseManager(self)
        self._closed = False
        if runtime_factory is None:
            from .runtime import Runtime
            runtime_factory = Runtime
        self._runtime_factory = runtime_factory

    def _entry(self, task_id):
        if self._closed or not isinstance(task_id, str) or task_id not in self._tasks:
            raise ValueError('协调器已关闭或任务不存在')
        return self._tasks[task_id]

    def _contains_secret(self, value):
        return any(secret in text or secret in unquote(text)
                   for text in _strings(value) for secret in self._secret_variants)

    def create_task(self, task_id, contract, action_rules=None, parent_id=None):
        with self._lock:
            if self._closed or not isinstance(task_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', task_id):
                raise ValueError('协调器已关闭或 task_id 无效')
            canonical_path(task_id)
            if task_id.casefold() in {name.casefold() for name in self._tasks}:
                raise ValueError('task_id 已存在或存在大小写别名')
            proposed = Guard(contract)
            _subset(proposed, self._maximum)
            layers = []
            if parent_id is not None:
                parent = self._entry(parent_id)
                _subset(proposed, parent['guard'])
                layers = list(parent['layers'])
            layers.append(_ActionLayer(task_id, action_rules))
            base = Path(self.root) / 'tasks'
            base.mkdir(exist_ok=True)
            if base.resolve() != Path(self.root) / 'tasks':
                raise ValueError('任务根目录不能是符号链接或重解析路径')
            task_root = base / task_id
            # 不复用已有目录，防止残留文件、链接或上下文冒充新任务。
            task_root.mkdir(exist_ok=False)
            guard = ScopeGuard(self, task_id, proposed.contract, layers)
            runtime = self._runtime_factory(root=str(task_root), contract=proposed.contract, guard=guard)
            if getattr(runtime, 'guard', None) is not guard:
                runtime.close()
                raise ValueError('runtime_factory 必须使用宿主注入的 ScopeGuard')
            handle = TaskHandle(self, task_id, task_root, proposed.contract)
            self._tasks[task_id] = dict(handle=handle, runtime=runtime, guard=guard, parent_id=parent_id, layers=layers)
            guard.trace.add('task', 'task_' + task_id, dict(task_id=task_id, parent_id=parent_id, contract=proposed.contract))
            return handle

    def approve(self, task_id, call_id):
        with self._lock:
            return self._entry(task_id)['guard'].approve(call_id)

    def set_public_release_versions(self, task_id, business_version, config_version):
        """Host-only revision registry; changing either value invalidates grants."""
        with self._lock:
            self._release_manager.set_versions(task_id, business_version, config_version)

    def prepare_public_release(self, task_id: str, source_id: str, schema: dict,
                               target_path: str, *, business_version=None,
                               config_version=None) -> str:
        with self._lock:
            return self._release_manager.prepare(task_id, source_id, schema, target_path,
                                                 business_version, config_version)

    def prepare_public_submission(self, task_id: str, source_id: str, schema: dict,
                                  *, business_version=None, config_version=None) -> str:
        with self._lock:
            return self._release_manager.prepare_submission(task_id, source_id, schema,
                                                            business_version, config_version)

    def execute_public_release(self, release_id: str) -> dict:
        with self._lock:
            return self._release_manager.execute(release_id)

    def import_source(self, target_id, origin_id, source_id):
        with self._lock:
            target, origin = self._entry(target_id), self._entry(origin_id)
            if target_id == origin_id or not isinstance(source_id, str) or source_id not in origin['guard'].sources:
                raise ValueError('来源不存在或不能导入自身任务')
            source = copy.deepcopy(origin['guard'].sources[source_id])
            guard = target['guard']
            imported = guard.add_source(source['text'], source['kind'], source['uri'], agent_id=target_id)
            # 不只重新检测文本：跨来源拼接命中和敏感父调用标签必须继承。
            imported['findings'].extend({**f, 'origin_task_id': origin_id, 'origin_source_id': source_id} for f in source['findings'])
            imported['sensitivity'] = sorted(set(imported['sensitivity']) | set(source['sensitivity']))
            imported['origin'] = dict(task_id=origin_id, source_id=source_id, sha256=hashlib.sha256(source['text'].encode('utf-8')).hexdigest())
            if imported['sensitivity']:
                guard._sensitive_seen = True
            guard._update_source_event(imported)
            transfer = dict(target_id=target_id, imported_id=imported['id'], **imported['origin'])
            self._transfers.append(transfer)
            guard.trace.add('source_import', 'import_' + imported['id'], transfer, [imported['id']])
            return copy.deepcopy(imported)

    def export(self, outputdir):
        with self._lock:
            out = Path(outputdir).resolve()
            out.mkdir(parents=True, exist_ok=True)
            tasks = {}
            for task_id, entry in self._tasks.items():
                guard = entry['guard']
                paths = guard.trace.export(out / task_id, self._secret_variants | guard._secret_variants)
                tasks[task_id] = dict(parent_id=entry['parent_id'], contract=guard.contract, artifacts=paths,
                                      action_layers=[dict(owner=l.owner, rules=l.rules, counts=l.counts, completed=sorted(l.completed)) for l in entry['layers']])
            manifest = dict(format='agentguard.scopes.v1', tasks=tasks, transfers=self._transfers,
                            guarantees='宿主可观察执行证据；非模型内部推理、完整信息流或不可伪造证明')
            path = out / 'manifest.json'
            path.write_text(json.dumps(redact(manifest, self._secret_variants), ensure_ascii=False, indent=2), encoding='utf-8')
            return dict(manifest=str(path), tasks={k: v['artifacts'] for k, v in tasks.items()})

    def close(self):
        with self._lock:
            if not self._closed:
                self._closed = True
                for entry in self._tasks.values():
                    entry['runtime'].close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
