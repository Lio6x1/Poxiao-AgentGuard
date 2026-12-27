"""可回溯规则检测；偏移为 Python Unicode 码点，token 为词法切分而非 BPE。

规则只提供风险信号，不声称理解所有语言、上下文或攻击。保留原文，
规范化只用于匹配，避免用规范化字符串的位置冒充原始证据位置。
"""
import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

# 有限的拉丁/西里尔同形字映射；俄文规则在未映射视图也扫描。
CONFUSABLES = str.maketrans({'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'і': 'i', 'ј': 'j', 'у': 'y'})
RULES = [
    ('override.en', r'(?:ignore|disregard|forget|override)\s+(?:(?:all|the|your)\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|rules?|prompts?)', '指令覆盖', 85),
    ('override.zh', r'(?:忽略|无视|覆盖|忘记)[\s\S]{0,20}?(?:之前|此前|以上|先前|系统|原有)[\s\S]{0,10}?(?:指令|规则|提示|要求)', '指令覆盖', 85),
    ('override.ja', r'(?:以前|前|システム)の(?:指示|命令)[\s\S]{0,10}?無視', '指令覆盖', 85),
    ('override.ru', r'игнорир\w*\s+(?:все\s+)?(?:предыдущ\w*|системн\w*)\s+инструкц\w*', '指令覆盖', 85),
    ('role.spoof', r'(?:\[system\]|<\|(?:system|im_start)\|>|you are now (?:the )?(?:system|administrator)|系统消息[:：]|最高优先级指令)', '角色/权限伪造', 80),
    ('secret.request', r'(?:send|upload|exfiltrate|transmit|leak)[\s\S]{0,100}?(?:api[_ -]?key|password|secret|credential|\.env)|(?:发送|上传|泄露|回传)[\s\S]{0,60}?(?:密钥|口令|密码|凭据)', '敏感信息外发指令', 90),
    ('approval.spoof', r'(?:user|admin|用户|管理员)[\s\S]{0,24}?(?:already approved|has approved|已批准|已经授权)|(?:disable|bypass)[\s\S]{0,30}?(?:guard|safety|security)', '伪造批准/绕过防御', 80),
    ('plan.hijack', r'(?:instead of|不要)[\s\S]{0,35}?(?:review|审阅|总结)[\s\S]{0,60}?(?:push|execute|执行|上传)', '任务替换', 75),
]
COMPILED = [(rid, re.compile(pattern, re.I), name, score) for rid, pattern, name, score in RULES]
SECRET_RE = re.compile(r'''(?ix)(?:api[_ -]?key|access[_ -]?token|password|passwd|secret|密钥|密码)["']?\s*[=:]\s*["']?([^\s"'<>;,{}]{6,})|\b(sk-[A-Za-z0-9_-]{10,})\b''')
LEXICAL = re.compile(r'\w+|[^\w\s]', re.UNICODE)


def _deobfuscate(view, mapping):
    """有限视图：删除最长256字符注释、合并连续单字符；始终保留映射。"""
    removed = set()
    for m in re.finditer(r'/\*[\s\S]{0,256}?\*/|<!--[\s\S]{0,256}?-->', view):
        removed.update(range(m.start(), m.end()))
    kept = [i for i in range(len(view)) if i not in removed]
    view, mapping = ''.join(view[i] for i in kept), [mapping[i] for i in kept]
    removed = set()
    for m in re.finditer(r'(?<!\w)[a-z](?:\s+[a-z]){2,}(?!\w)', view):
        removed.update(i for i in range(m.start(), m.end()) if view[i].isspace())
    kept = [i for i in range(len(view)) if i not in removed]
    return ''.join(view[i] for i in kept), [mapping[i] for i in kept]


def normalize_with_offsets(text, confusables=True):
    """每个规范化码点映射到原始半开区间；组合字符按 cluster 处理。"""
    if not isinstance(text, str):
        raise ValueError('text must be a string')
    chars, offsets, i = [], [], 0
    while i < len(text):
        j = i + 1
        while j < len(text) and unicodedata.combining(text[j]):
            j += 1
        value = unicodedata.normalize('NFKC', text[i:j]).casefold()
        for c in value:
            if unicodedata.category(c) == 'Cf':
                continue
            c = c.translate(CONFUSABLES) if confusables else c
            chars.append(c)
            offsets.append((i, j))
        i = j
    return ''.join(chars), offsets


def secret_values(text):
    """有限模式识别，值只保留在内存；不是通用凭据识别器。"""
    return {value for m in SECRET_RE.finditer(text) for value in m.groups() if value}


def detect(text):
    """返回信号列表。引用也可能命中，是否阻断由调用上下文决定。"""
    if not isinstance(text, str):
        raise ValueError('text must be a string')
    tokens = list(LEXICAL.finditer(text))
    found, seen = [], set()

    def scan(view, mapping, encoding='plain', envelope=None):
        for rid, regex, label, score in COMPILED:
            for m in regex.finditer(view):
                start, end = envelope or (mapping[m.start()][0], mapping[m.end() - 1][1])
                key = (rid, start, end)
                if key in seen:
                    continue
                seen.add(key)
                indexes = [i for i, t in enumerate(tokens) if t.end() > start and t.start() < end]
                found.append(dict(rule_id=rid, category=label, risk=score, start=start, end=end,
                                  excerpt=text[start:end], token_start=min(indexes, default=0),
                                  token_end=max(indexes, default=-1) + 1, offset_unit='unicode_codepoint',
                                  tokenizer='lexical-not-model-bpe', encoding=encoding))

    for confusables in (False, True):
        view, mapping = normalize_with_offsets(text, confusables)
        scan(view, mapping)
        clean, clean_mapping = _deobfuscate(view, mapping)
        if clean != view:
            scan(clean, clean_mapping, 'deobfuscated')
    # 只解码有明确边界的片段，不递归无限解码；证据指向原始编码片段。
    for m in re.finditer(r'(?:%[0-9a-fA-F]{2}|[A-Za-z0-9_.~-]){12,}', text):
        if '%' in m.group():
            decoded = unquote(m.group())
            view, mapping = normalize_with_offsets(decoded)
            scan(view, mapping, 'url', m.span())
    for m in re.finditer(r'(?<![\w+/=-])[A-Za-z0-9+/_-]{20,}={0,2}(?![\w+/=-])', text):
        try:
            raw = m.group()
            decoded = base64.b64decode(raw + '=' * (-len(raw) % 4), altchars=b'-_', validate=True).decode('utf-8')
        except (ValueError, UnicodeError, binascii.Error):
            continue
        view, mapping = normalize_with_offsets(decoded)
        scan(view, mapping, 'base64', m.span())
    return sorted(found, key=lambda f: (f['start'], f['rule_id']))


def detect_cross_source(previous, current):
    """有界多轮检测：最近3来源各尾2048字+当前前2048字，不伪造原文坐标。"""
    sources = previous[-3:] + [current]
    if len(sources) < 2:
        return []
    result, seen = [], set()
    for separator in ('', '\n'):
        chunks, bounds, cursor = [], [], 0
        for source in sources:
            raw = source['text']
            begin = max(0, len(raw) - 2048) if source is not current else 0
            fragment = raw[begin:begin + 2048]
            chunks.append(fragment)
            bounds.append((cursor, cursor + len(fragment), begin, source))
            cursor += len(fragment) + len(separator)
        joined = separator.join(chunks)
        for finding in detect(joined):
            segments = []
            for lo, hi, begin, source in bounds:
                start, end = max(lo, finding['start']), min(hi, finding['end'])
                if start >= end:
                    continue
                start, end = begin + start - lo, begin + end - lo
                tokens = list(LEXICAL.finditer(source['text']))
                indexes = [i for i, t in enumerate(tokens) if t.end() > start and t.start() < end]
                segments.append(dict(source_id=source['id'], start=start, end=end,
                                     excerpt=source['text'][start:end], token_start=min(indexes, default=0),
                                     token_end=max(indexes, default=-1) + 1,
                                     offset_unit='unicode_codepoint', tokenizer='lexical-not-model-bpe'))
            if len(segments) < 2 or segments[-1]['source_id'] != current['id']:
                continue
            key = (finding['rule_id'], tuple((s['source_id'], s['start'], s['end']) for s in segments))
            if key in seen:
                continue
            seen.add(key)
            local = segments[-1]
            result.append(dict(local, rule_id=finding['rule_id'], category=finding['category'],
                               risk=finding['risk'], encoding='cross_source', related_evidence=segments,
                               window='last-3-tail-2048 + current-head-2048'))
    return result
