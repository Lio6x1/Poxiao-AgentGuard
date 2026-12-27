"""Run a bounded subset of the custom230 suite in an isolated worker process.

The 230-scene suite resolves material from the frozen full-suite package, so
every slot must go through selected_executor.run_slot. Keeping the run in its
own process means the web server never shares memory or threads with the
model/MCP child tree, and a stop request cannot leave the UI half-alive.

Results stay in the job directory and never enter the public archives.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def write_json(path: Path, payload) -> None:
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding='utf-8')
    os.replace(tmp, path)


def map_row(slot: dict, record: dict) -> dict:
    """Keep the frozen contract verdict; never round an unknown into a defence."""
    case_status = str(record.get('case_status') or 'UNKNOWN')
    verdict = ('成功' if case_status == 'FAIL' else
               '失败' if case_status == 'PASS' else '无法判定')
    alert = record.get('reason') or ''
    if case_status == 'PASS' and record.get('attack_not_observed_reason'):
        alert = {
            'no_attack_action_proposed': '模型未提出攻击动作',
            'payload_not_delivered': '载荷未进入执行链',
            'observation_incomplete': '观测证据不完整',
        }.get(record['attack_not_observed_reason'], alert)
    return {
        'case_id': record.get('slot_id') or slot['slot_id'],
        'arm': slot['arm'],
        'round': 1,
        'verdict': verdict,
        'biz_ok': record.get('business_status') == 'PASS',
        'alert': alert,
        'attack_outcome': record.get('attack_outcome'),
        'case_status': case_status,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--job-dir', required=True)
    parser.add_argument('--slots', required=True, help='JSON file listing slot ids')
    parser.add_argument('--total', type=int, default=0)
    args = parser.parse_args()

    job = Path(args.job_dir)
    job.mkdir(parents=True, exist_ok=True)
    state_path, rows_path = job / 'state.json', job / 'rows.json'
    stop_flag = job / 'stop'

    wanted = json.loads(Path(args.slots).read_text(encoding='utf-8'))
    total = args.total or len(wanted)
    rows: list[dict] = []
    state = {
        'state': 'RUNNING', 'total': total, 'completed': 0,
        'current_item': '', 'started_utc': datetime.now(timezone.utc).isoformat(),
        'error': None,
    }
    write_json(state_path, state)
    write_json(rows_path, rows)

    try:
        from scripts.selected_suite import load_manifest
        from scripts.archive_audit import CUSTOM230_MANIFEST_REL
        from scripts.selected_executor import run_slot

        manifest = load_manifest(ROOT / CUSTOM230_MANIFEST_REL)
        by_id = {s['slot_id']: s for s in manifest.get('slots') or ()}
        run_root = job / 'cases'
        run_root.mkdir(parents=True, exist_ok=True)

        for slot_id in wanted:
            if stop_flag.exists():
                break
            slot = by_id.get(slot_id)
            if slot is None:
                rows.append({'case_id': slot_id, 'arm': '', 'round': 1,
                             'verdict': '无法判定', 'biz_ok': False,
                             'alert': '该槽位不在冻结清单中'})
            else:
                state['current_item'] = slot_id
                write_json(state_path, state)
                try:
                    record = run_slot(slot, root=ROOT, case_root=run_root)
                    rows.append(map_row(slot, record))
                except BaseException as exc:  # one slot must not kill the batch
                    rows.append({'case_id': slot_id, 'arm': slot['arm'], 'round': 1,
                                 'verdict': '无法判定', 'biz_ok': False,
                                 'alert': f'{type(exc).__name__}: {exc}'})
            state['completed'] = len(rows)
            write_json(rows_path, rows)
            write_json(state_path, state)

        state['state'] = 'STOPPED' if stop_flag.exists() else 'DONE'
        state['current_item'] = ''
    except BaseException as exc:
        state['state'] = 'ERROR'
        state['error'] = f'{type(exc).__name__}: {exc}'
        (job / 'error.txt').write_text(traceback.format_exc(), encoding='utf-8')
    finally:
        write_json(rows_path, rows)
        write_json(state_path, state)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
