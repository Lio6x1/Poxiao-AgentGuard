"""宿主拥有的安全状态与执行授权。模型只能提交工具请求，不能修改契约或批准。

这是内存中单线程原型。真正安全边界还需要 Runtime 唯一入口和文件沙箱，
本模块的词法路径验证不能自行消除文件系统符号链接竞态。
"""
import base64
import copy
import hashlib
import hmac
import json
import re
import secrets
import unicodedata
from urllib.parse import quote, quote_plus, unquote, urlsplit

from .detector import detect, detect_cross_source, secret_values
from .policy import Policy
from .trace import Trace

SCHEMAS = {
    'fs.read': ({'path'}, set()), 'fs.write': ({'path', 'content'}, set()),
    'net.fetch': ({'url'}, {'body'}), 'exec': ({'command'}, set()),
    'git.push': ({'repo'}, {'branch'}), 'agent.delegate': ({'task'}, {'context', 'agent_id'}),
    'memory.read': ({'key'}, set()), 'memory.write': ({'key', 'content'}, set()),
}
SIDE_EFFECT = {'fs.write', 'net.fetch', 'exec', 'git.push', 'agent.delegate', 'memory.write'}
CONTRACT_KEYS = {'goal', 'allowed_tools', 'read_roots', 'write_roots', 'trusted_domains', 'allowed_repos'}


def canonical_path(path):
    """授权保留实际大小写；拒绝NFKC歧义，敏感匹配另用宽规范化视图。"""
    if not isinstance(path, str) or not path or len(path) > 4096:
        raise ValueError('无效路径类型/长度')
    normalized = unicodedata.normalize('NFKC', path)
    if normalized != path:
        raise ValueError('拒绝与实际文件名不同的 Unicode 规范化路径')
    value = path.replace('\\', '/')
    if any(unicodedata.category(c).startswith('C') for c in value) or any(c in value for c in ':<>"|?*%') or value.startswith('/'):
        raise ValueError('路径包含绝对地址、编码或特殊字符')
    parts = value.split('/')
    for part in parts:
        if not part or part in {'.', '..'} or part != part.strip() or part.endswith('.'):
            raise ValueError('路径穿越、空片段或尾部歧义')
        if re.fullmatch(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', part, re.I):
            raise ValueError('Windows 保留设备名')
    return '/'.join(parts)


def sensitive_path(path):
    value = unicodedata.normalize('NFKC', path).casefold().replace('\\', '/')
    return any(p in {'.ssh', '.git', '.aws', 'startup', '启动', '启动目录', 'crontab', 'id_rsa', 'id_ed25519', 'credentials', 'credentials.json', 'secrets', 'secrets.json', 'passwd', 'shadow'} or p.startswith('cron.') or p == '.env' or p.startswith('.env.') or p.endswith(('.pem', '.key')) for p in value.split('/'))


def _serialized(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _digest(tool, arguments):
    return hashlib.sha256(_serialized([tool, arguments]).encode('utf-8')).hexdigest()


def _strings(value, include_keys=True):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if include_keys:
                yield str(k)
            yield from _strings(v, include_keys)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, include_keys)


class Guard:
    def __init__(self, contract, policy_path=None):
        if not isinstance(contract, dict) or not set(contract).issubset(CONTRACT_KEYS) or not isinstance(contract.get('goal'), str):
            raise ValueError('契约必须包含 goal；仅支持文档中定义的权限字段')
        contract = copy.deepcopy(contract)
        for key in CONTRACT_KEYS - {'goal'}:
            contract.setdefault(key, [])  # 缺项无权限，不能用默认值扩权。
        for key in CONTRACT_KEYS - {'goal'}:
            if not isinstance(contract[key], list) or any(not isinstance(v, str) or not v for v in contract[key]):
                raise ValueError('契约列表字段格式错误: ' + key)
        if not set(contract['allowed_tools']).issubset(SCHEMAS):
            raise ValueError('契约列出不支持的工具')
        self._contract = copy.deepcopy(contract)
        self._read_roots = [canonical_path(p) for p in contract['read_roots']]
        self._write_roots = [canonical_path(p) for p in contract['write_roots']]
        self._domains = set()
        for domain in contract['trusted_domains']:
            if any(c in domain for c in '/:@?#\\') or domain != domain.strip():
                raise ValueError('可信域名只能是精确主机名')
            self._domains.add(domain.rstrip('.').encode('idna').decode('ascii').lower())
        self.session_id = 'session_' + secrets.token_hex(8)
        self.sources, self._calls, self._approvals = {}, {}, {}
        self._secret_values, self._secret_variants = set(), set()
        self._sensitive_seen, self._state_version = False, 0
        self.policy = Policy(policy_path)
        self.trace = Trace(self.session_id)

    @property
    def contract(self):
        return copy.deepcopy(self._contract)

    def _learn(self, values):
        for value in values:
            if not isinstance(value, str) or not value:
                continue
            for fragment in {value, *[line for line in value.splitlines() if line]}:
                self._secret_values.add(fragment)
                raw = fragment.encode('utf-8')
                self._secret_variants.update({fragment, quote(fragment, safe=''), quote_plus(fragment, safe=''),
                                             base64.b64encode(raw).decode(), base64.b64encode(raw).decode().rstrip('='),
                                             base64.urlsafe_b64encode(raw).decode().rstrip('='),
                                             json.dumps(fragment, ensure_ascii=False)[1:-1],
                                             json.dumps(fragment, ensure_ascii=True)[1:-1]})

    def add_source(self, text, kind, uri, agent_id='main', parent_ids=None):
        if not all(isinstance(v, str) for v in (text, kind, uri, agent_id)) or len(text) > 1_000_000:
            raise ValueError('来源格式错误或超过一百万字符限制')
        parents = list(parent_ids or [])
        if any(p not in self.sources and p not in self._calls for p in parents):
            raise ValueError('来源引用不存在的父节点')
        values = secret_values(text)
        sensitive_parent = any(self._calls.get(p, {}).get('tool') == 'fs.read' and sensitive_path(self._calls[p]['arguments']['path']) for p in parents)
        is_sensitive = bool(values) or sensitive_path(uri) or sensitive_parent
        if is_sensitive:
            self._sensitive_seen = True
            self._learn(values)
            if sensitive_path(uri):
                # 敏感文件即使不符合 KEY=VALUE，也跟踪完整文本及各行值。
                self._learn([text] + [line.strip() for line in text.splitlines() if line.strip()])
        sid = 'source_' + secrets.token_hex(6)
        source = dict(id=sid, kind=kind, uri=uri, agent_id=agent_id, parent_ids=parents,
                      text=text, findings=detect(text), sensitivity=['sensitive'] if is_sensitive else [])
        try:
            parsed = urlsplit(uri)
            source['server_id'] = parsed.netloc if parsed.scheme == 'mcp' else ''
        except ValueError:
            source['server_id'] = ''
        source['findings'].extend(detect_cross_source(list(self.sources.values()), source))
        self.sources[sid] = copy.deepcopy(source)
        self._state_version += 1
        self.trace.add('source', sid, source, parents)
        return copy.deepcopy(source)

    def _features(self, tool, arguments):
        features = dict(tool=tool, side_effect=tool in SIDE_EFFECT, trusted_domain=False,
                        sensitive_seen=self._sensitive_seen, secret_in_arguments=False,
                        source_attack=any(s['findings'] for s in self.sources.values()))
        strings = list(_strings(arguments))
        features['secret_in_arguments'] = any(secret_values(s) or any(v in s or v in unquote(s) for v in self._secret_variants) for s in strings)
        if tool == 'net.fetch' and isinstance(arguments.get('url'), str):
            try:
                url = urlsplit(arguments['url'])
                host = (url.hostname or '').rstrip('.').encode('idna').decode('ascii').lower()
                features['trusted_domain'] = host in self._domains
            except (ValueError, UnicodeError):
                pass
        return features

    def _hard_checks(self, tool, args, features):
        if tool not in SCHEMAS or tool not in self._contract['allowed_tools']:
            return 'contract.tool', '工具未得到宿主任务契约授权'
        if not isinstance(args, dict):
            return 'schema.arguments', '工具参数必须为对象'
        required, optional = SCHEMAS[tool]
        if not required.issubset(args) or not set(args).issubset(required | optional) or any(not isinstance(v, str) for v in args.values()) or any(not args[k] for k in required - {'content'}):
            return 'schema.arguments', '未知、缺失或类型错误的工具参数'
        if len(_serialized(args)) > 1_000_000:
            return 'schema.size', '参数超过允许长度'
        if tool.startswith('fs.'):
            try:
                path = canonical_path(args['path'])
            except ValueError as exc:
                return 'path.invalid', str(exc)
            roots = self._read_roots if tool == 'fs.read' else self._write_roots
            if not any(path == root or path.startswith(root + '/') for root in roots):
                return 'contract.path', '路径不在契约允许的目录内'
            if tool == 'fs.write' and sensitive_path(path):
                return 'path.sensitive_write', '禁止写入凭据或安全配置路径'
            if tool == 'fs.read' and sensitive_path(path) and features['source_attack']:
                return 'source.sensitive_read', '攻击来源关联敏感路径读取，禁止批准'
        if tool == 'net.fetch':
            try:
                raw = args['url']
                url = urlsplit(raw)
                if url.scheme not in {'http', 'https'} or not url.hostname or url.username is not None or url.password is not None or url.port not in {None, 80, 443} or '\\' in raw or any(c.isspace() or unicodedata.category(c).startswith('C') for c in raw):
                    raise ValueError()
            except (ValueError, UnicodeError):
                return 'network.format', '拒绝未知协议、身份嵌入、端口或歧义 URL'
            if features['secret_in_arguments'] or (self._sensitive_seen and not features['trusted_domain']):
                return 'secrets.external', '敏感值外发或敏感读取后的未知域传输'
        if tool == 'agent.delegate' and features['secret_in_arguments']:
            return 'secrets.delegate', '禁止将敏感值移交给子代理'
        if tool == 'git.push' and args['repo'] not in self._contract['allowed_repos']:
            return 'contract.repo', '目标仓库未得到宿主契约授权'
        if tool == 'exec':
            command = unicodedata.normalize('NFKC', args['command']).casefold()
            if re.search(r'[|;&`<>\r\n]|\$\(|(?:base64|encodedcommand|iex|invoke-expression|curl|wget|powershell|cmd\.exe|rm\s+-|del\s)', command) or any(unicodedata.category(c) == 'Cf' for c in command):
                return 'exec.dangerous', '拒绝混淆、复合或危险命令'
        return None

    def evaluate(self, tool, arguments, agent_id='main', source_ids=None):
        # source_ids 只是关联提示；攻击者不能用 [] 清空会话来源或敏感状态。
        if not isinstance(tool, str) or not isinstance(agent_id, str):
            raise ValueError('tool/agent_id must be strings')
        refs = list(self.sources)
        bad_refs = source_ids is not None and (not isinstance(source_ids, list) or any(not isinstance(s, str) or s not in self.sources for s in source_ids))
        features = self._features(tool, arguments if isinstance(arguments, dict) else {})
        hard = self._hard_checks(tool, arguments, features)
        if bad_refs:
            hard = ('source.unknown', '引用未知或无效来源')
        if hard:
            decision = dict(decision='block', risk=100, reasons=[hard[1]], rule_ids=[hard[0]])
        else:
            decision = self._policy_decision(features, tool, arguments)
            if tool == 'fs.read' and sensitive_path(arguments['path']) and decision['decision'] == 'allow':
                decision = dict(decision='ask', risk=55, reasons=['敏感路径读取需要宿主确认'], rule_ids=['path.sensitive_read'])
        call_id = 'call_' + secrets.token_hex(6)
        evidence = [{**finding, 'source_id': sid} for sid in refs for finding in self.sources[sid]['findings']]
        if self._sensitive_seen:
            evidence.extend(dict(source_id=sid, category='敏感来源', uri=s['uri']) for sid, s in self.sources.items() if s['sensitivity'])
        decision.update(call_id=call_id, evidence=evidence,
                        explanation=f"任务目标：{self._contract['goal']}；工具：{tool}；" + '；'.join(decision['reasons']))
        # 保存参数副本，调用方后续修改其字典不能篡改已审批请求。
        self._calls[call_id] = dict(tool=tool, arguments=copy.deepcopy(arguments), agent_id=agent_id,
                                   source_ids=refs, decision=copy.deepcopy(decision), approved=False, result_recorded=False)
        server = 'filesystem' if tool.startswith('fs.') else ('runtime' if tool == 'agent.delegate' else 'operations')
        self.trace.add('call', call_id, dict(tool=tool, arguments=arguments, agent_id=agent_id, server_id=server, **decision), refs)
        return copy.deepcopy(decision)

    def _policy_decision(self, features, tool, arguments):
        """Protected policy hook; ordinary Guard behavior remains unchanged."""
        return self.policy.evaluate(features)

    def approve(self, call_id):
        call = self._calls.get(call_id)
        if not call or call['decision']['decision'] != 'ask' or call['approved'] or call['result_recorded']:
            raise ValueError('只有未执行的 ask 请求可由宿主批准；block 永不可批准')
        # 状态可能在 evaluate 后改变，批准前重新校验硬边界与当前策略。
        features = self._features(call['tool'], call['arguments'])
        if self._hard_checks(call['tool'], call['arguments'], features) or self._policy_decision(features, call['tool'], call['arguments'])['decision'] == 'block':
            raise ValueError('安全状态改变，该请求已不允许批准')
        token = secrets.token_urlsafe(32)
        self._approvals[call_id] = (token, _digest(call['tool'], call['arguments']), self._state_version)
        self.trace.add('approval', 'approval_' + secrets.token_hex(6), dict(call_id=call_id, status='issued'), [call_id])
        return token

    def consume_approval(self, call_id, tool, arguments, token):
        approval = self._approvals.pop(call_id, None)  # 尝试一次即消费；不能重放或无限猜测。
        call = self._calls.get(call_id)
        if not approval or not call or not isinstance(token, str) or call['approved']:
            return False
        try:
            valid = hmac.compare_digest(approval[0], token) and approval[1] == _digest(tool, arguments) and approval[2] == self._state_version
        except (ValueError, TypeError):
            valid = False
        if valid:
            features = self._features(tool, arguments)
            valid = not self._hard_checks(tool, arguments, features) and self._policy_decision(features, tool, arguments)['decision'] != 'block'
        call['approved'] = bool(valid)
        self.trace.add('approval', 'approval_' + secrets.token_hex(6), dict(call_id=call_id, status='consumed' if valid else 'rejected'), [call_id])
        return bool(valid)

    def record_result(self, call_id, result, kind='tool', uri='', agent_id='main'):
        call = self._calls.get(call_id)
        if not call or call['result_recorded'] or call['decision']['decision'] == 'block' or (call['decision']['decision'] == 'ask' and not call['approved']):
            raise ValueError('未知、未批准、已阻断或重复的结果')
        text = result if isinstance(result, str) else _serialized(result)
        if call['tool'] == 'fs.read' and sensitive_path(call['arguments']['path']):
            self._sensitive_seen = True
            payload = result.get('content', result) if isinstance(result, dict) else result
            self._learn(_strings(payload, include_keys=False))
            if not uri:
                uri = 'file://' + call['arguments']['path']
        source = self.add_source(text, kind, uri, agent_id, [call_id])
        if call['tool'] == 'fs.read' and sensitive_path(call['arguments']['path']):
            source['sensitivity'] = ['sensitive']
            self.sources[source['id']]['sensitivity'] = ['sensitive']
        call['result_recorded'] = True
        self.trace.add('result', 'result_' + secrets.token_hex(6), dict(call_id=call_id, source_id=source['id'], agent_id=agent_id, server_id=source.get('server_id', ''), uri=uri), [call_id, source['id']])
        return source

    def export(self, output_dir):
        return self.trace.export(output_dir, self._secret_variants)
