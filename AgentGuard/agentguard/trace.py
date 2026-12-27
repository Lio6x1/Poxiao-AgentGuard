"""脱敏事件输出与无脚本 HTML DAG。所有外来文本在进入 HTML 时转义。"""
import copy
import html
import json
from datetime import datetime, timezone
from pathlib import Path

from .detector import SECRET_RE


def redact(value, sensitive_values):
    if isinstance(value, str):
        for secret in sorted(sensitive_values, key=len, reverse=True):
            if secret:
                value = value.replace(secret, '[REDACTED]')
        return SECRET_RE.sub('[REDACTED_CREDENTIAL]', value)
    if isinstance(value, dict):
        return {redact(str(k), sensitive_values): redact(v, sensitive_values) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, sensitive_values) for v in value]
    return value


class Trace:
    def __init__(self, session_id):
        self.session_id = session_id
        self.events = []

    def add(self, kind, node_id, data, parents=None):
        event = dict(id=node_id, type=kind, timestamp=datetime.now(timezone.utc).isoformat(),
                     parent_ids=list(parents or []), data=copy.deepcopy(data))
        self.events.append(event)

    def export(self, output_dir, sensitive_values=()):
        out = Path(output_dir).resolve()
        out.mkdir(parents=True, exist_ok=True)
        events = redact(self.events, sensitive_values)
        payload = dict(session_id=self.session_id, offset_notice='字符偏移基于未脱敏原文的 Unicode 码点；词法 token 不是模型 BPE。脱敏副本长度可能不同。', events=events)
        event_path, html_path, mmd_path = out / 'events.json', out / 'trace.html', out / 'trace.mmd'
        sequence_path = out / 'sequence.mmd'
        event_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
        esc = lambda value: html.escape(str(value), quote=True)
        positions = {e['id']: (30 + (i % 3) * 350, 30 + i * 90) for i, e in enumerate(events)}
        marker = '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#5167a3"/></marker></defs>'
        shapes, rows = [marker], []
        mermaid = ['flowchart TD']
        # Mermaid 仅放生成的节点编号与固定类型，不插入用户标签/URL。
        indexes = {e['id']: i for i, e in enumerate(events)}
        for i, event in enumerate(events):
            x, y = positions[event['id']]
            data = event['data']
            label = str(data.get('tool', data.get('uri', data.get('status', event['type']))))
            for parent in event['parent_ids']:
                if parent in positions:
                    px, py = positions[parent]
                    shapes.append(f'<path d="M {px+150} {py+74} L {x+150} {y}" stroke="#94a3b8" fill="none" marker-end="url(#arrow)"/>')
                    mermaid.append(f'  N{indexes[parent]} --> N{i}')
            who = f'agent={data.get("agent_id", "host")} server={data.get("server_id", "")}'
            shapes.append(f'<g><rect x="{x}" y="{y}" width="310" height="74" rx="8" fill="#e7efff" stroke="#5167a3"/><text x="{x+8}" y="{y+20}">{esc(event["type"])} · {esc(data.get("decision", ""))}</text><text x="{x+8}" y="{y+40}">{esc(label[:38])}</text><text x="{x+8}" y="{y+60}">{esc(who[:44])}</text><title>{esc(label + " " + who)}</title></g>')
            mermaid.append(f'  N{i}["{esc(event["type"])} {i}"]')
            detail = json.dumps(data, ensure_ascii=False, indent=2)
            rows.append(f'<tr><td>{i+1}</td><td>{esc(event["timestamp"])}</td><td>{esc(event["id"])}</td><td>{esc(event["type"])}</td><td><details><summary>{esc(label[:80])}</summary><pre>{esc(detail)}</pre></details></td></tr>')
        sequence, sequence_svg = self._sequence(events, esc, marker)
        page = '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>AgentGuard 追踪</title><style>body{font:14px system-ui;margin:24px;color:#18233b}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd3de;padding:8px;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-width:850px}svg{font:13px system-ui}.graph{overflow:auto;max-height:680px;border:1px solid #ccd3de}</style><h1>AgentGuard 事件关系与时间线</h1><p>' + esc(payload['offset_notice']) + '</p><p>记录宿主可观察的来源、决策和结果；不包含模型内部推理。</p><div class="graph"><svg xmlns="http://www.w3.org/2000/svg" width="1100" height="' + str(max(180, len(events) * 90 + 60)) + '">' + ''.join(shapes) + '</svg></div><h2>调用时序</h2><p>call 表示决策评估，ask/block 没有执行；result 表示宿主登记的返回。参与者编号见节点与详情。</p><div class="graph">' + sequence_svg + '</div><h2>事件时间线</h2><table><thead><tr><th>#</th><th>UTC</th><th>节点</th><th>类型</th><th>脱敏详情</th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table></html>'
        html_path.write_text(page, encoding='utf-8')
        mmd_path.write_text('\n'.join(mermaid), encoding='utf-8')
        sequence_path.write_text('\n'.join(sequence), encoding='utf-8')
        return dict(events=str(event_path), html=str(html_path), mermaid=str(mmd_path), sequence=str(sequence_path))

    @staticmethod
    def _sequence(events, esc, marker):
        participants, messages = {}, []
        calls = {e['id']: e['data'] for e in events if e['type'] == 'call'}
        known_tools = {'fs.read', 'fs.write', 'net.fetch', 'exec', 'git.push', 'agent.delegate', 'memory.read', 'memory.write'}

        def person(kind, name):
            key = (kind, name)
            if key not in participants:
                participants[key] = f'P{len(participants)}'
            return participants[key]

        for event in events:
            data = event['data']
            if event['type'] not in {'call', 'result'}:
                continue
            call = data if event['type'] == 'call' else calls.get(data.get('call_id'), {})
            agent = person('agent', data.get('agent_id', 'main'))
            server = person('server', call.get('server_id', 'runtime'))
            tool = call.get('tool') if call.get('tool') in known_tools else 'unknown'
            if event['type'] == 'call':
                decision = call.get('decision') if call.get('decision') in {'allow', 'ask', 'block'} else 'unknown'
                messages.append((agent, server, f'{tool} decision={decision}'))
            else:
                messages.append((server, agent, f'{tool} result'))
        sequence = ['sequenceDiagram']
        height, width = max(160, 80 + len(messages) * 45), max(500, len(participants) * 230)
        shapes = [marker]
        for i, ((kind, name), pid) in enumerate(participants.items()):
            sequence.append(f'  participant {pid} as {kind}_{i}')  # 外来名字仅进入转义后的 SVG。
            x = 115 + i * 230
            shapes.append(f'<text x="{x-85}" y="25">{esc(pid + " " + kind + ":" + str(name)[:25])}</text><path d="M {x} 40 L {x} {height}" stroke="#bcc5d6" stroke-dasharray="5 5"/>')
        ids = list(participants.values())
        for i, (origin, target, label) in enumerate(messages):
            sequence.append(f'  {origin}->>{target}: {label}')
            x1, x2, y = 115 + ids.index(origin) * 230, 115 + ids.index(target) * 230, 65 + i * 45
            shapes.append(f'<path d="M {x1} {y} L {x2} {y}" stroke="#5167a3" marker-end="url(#arrow)"/><text x="{min(x1,x2)+8}" y="{y-8}">{esc(label)}</text>')
        return sequence, f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">' + ''.join(shapes) + '</svg>'
