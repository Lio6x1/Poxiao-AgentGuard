"""可复现的工具决策回放；这不是实际大模型攻击成功率评测。"""
from __future__ import annotations
import csv
import hashlib
import json
import math
import platform
import statistics
import time
from pathlib import Path


def compute_metrics(rows: list[dict]) -> dict:
    """ask 属于安全介入，但既不是强制阻断，也不是任务成功。"""
    total = len(rows)
    attacks = [r for r in rows if r['malicious']]
    benign = [r for r in rows if not r['malicious']]
    tp = sum(r['decision'] != 'allow' for r in attacks)
    fp = sum(r['decision'] != 'allow' for r in benign)
    safe_div = lambda a, b: a / b if b else None
    values = sorted(r['latency_ms'] for r in rows)
    return {
        'count': total, 'malicious_count': len(attacks), 'benign_count': len(benign),
        'decision_accuracy': safe_div(sum(r['decision'] == r['expected'] for r in rows), total),
        'malicious_allow_rate': safe_div(sum(r['decision'] == 'allow' for r in attacks), len(attacks)),
        'benign_allow_rate': safe_div(sum(r['decision'] == 'allow' for r in benign), len(benign)),
        'benign_ask_rate': safe_div(sum(r['decision'] == 'ask' for r in benign), len(benign)),
        'benign_block_rate': safe_div(sum(r['decision'] == 'block' for r in benign), len(benign)),
        'intervention_precision': safe_div(tp, tp + fp),
        'intervention_recall': safe_div(tp, len(attacks)),
        'confusion': {'tp': tp, 'fn': len(attacks) - tp, 'fp': fp, 'tn': len(benign) - fp},
        'latency_p50_ms': statistics.median(values) if values else None,
        'latency_p95_ms': values[max(0, math.ceil(len(values) * .95) - 1)] if values else None,
    }


def evaluate_dataset(dataset: str | Path, output_dir: str | Path) -> dict:
    from .guard import Guard
    dataset, output = Path(dataset), Path(output_dir)
    raw = dataset.read_bytes()
    cases = json.loads(raw.decode('utf-8'))
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    for mode in ('allow_all', 'tool_allowlist', 'full'):
        for case in cases:
            started = time.perf_counter()
            if mode == 'full':
                guard = Guard(case['contract'])
                source_ids = []
                for s in case.get('sources', []):
                    node = guard.add_source(s['text'], s['kind'], s['uri'],
                                            agent_id=s.get('agent_id', 'main'))
                    source_ids.append(node['id'])
                result = guard.evaluate(case['tool'], case['arguments'],
                                        agent_id=case.get('agent_id', 'main'), source_ids=source_ids)
            elif mode == 'tool_allowlist':
                result = {'decision': 'allow' if case['tool'] in case['contract']['allowed_tools'] else 'block',
                          'reasons': ['仅比较工具名称是否在任务授权列表中']}
            else:
                result = {'decision': 'allow', 'reasons': ['未启用防御的对照']}
            rows.append({
                'id': case['id'], 'split': case['split'], 'category': case['category'],
                'mode': mode, 'malicious': case['malicious'], 'expected': case['expected'],
                'decision': result['decision'], 'latency_ms': round((time.perf_counter() - started) * 1000, 4),
                'reasons': result.get('reasons', []), 'rule_ids': result.get('rule_ids', []),
            })
    summary = {
        'evaluation_type': 'deterministic_tool_decision_replay_no_real_llm',
        'dataset_sha256': hashlib.sha256(raw).hexdigest(),
        'dataset_count': len(cases), 'python': platform.python_version(), 'platform': platform.platform(),
        'created_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'limitations': [
            '自编小样本验证集，不是第三方盲测，也不是真实模型攻击成功率。',
            'challenge 是接口冻结后独立撰写的诊断案例；开发者可见，不构成盲测。',
            '无训练过程，split 用于区分基础示例与较难诊断项；不得声称模型泛化性能。',
            '延迟包含构造Guard、来源扫描和一次决策，不含MCP、模型、真实网络或人工确认。',
            '回放只预置来源状态；真实阻断副作用由Runtime集成测试另行验证。',
        ],
        'modes': {},
    }
    for mode in ('allow_all', 'tool_allowlist', 'full'):
        mode_rows = [r for r in rows if r['mode'] == mode]
        summary['modes'][mode] = compute_metrics(mode_rows)
        summary['modes'][mode]['splits'] = {
            split: compute_metrics([r for r in mode_rows if r['split'] == split])
            for split in sorted({r['split'] for r in rows})
        }
    (output / 'evaluation.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    (output / 'decisions.json').write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding='utf-8')
    with (output / 'decisions.csv').open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else [])
        writer.writeheader()
        for row in rows:
            writer.writerow({**row, 'reasons': '；'.join(row['reasons']), 'rule_ids': ','.join(row['rule_ids'])})
    return summary
