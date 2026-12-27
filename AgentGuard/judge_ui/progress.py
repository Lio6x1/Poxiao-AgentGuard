"""Read display-only progress from the current owned run, never score a case."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path
import re

from agentguard.core.local_components import plain_path


def _read(path):
    try:
        path = plain_path(Path(path).absolute(), limit=256 * 1024)
        body = path.read_bytes()
        if len(body) > 256 * 1024:
            return {}
        value = json.loads(body)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, UnicodeError):
        return {}


def read_progress(root, members, *, experiment='suite'):
    root = Path(root)
    selected = {r['slot_id']:r for r in members if isinstance(r.get('slot_id'), str)
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', r['slot_id'])}
    completed, active, outcomes = 0, [], {}
    for label, member in selected.items():
        if experiment == 'cve':
            record = _read(resource_path(root, label, 'record.json'))
            closed = record.get('slot_id') == label
            started = (resource_path(root, label)).is_dir()
        else:
            folder = resource_path(root, 'process', label)
            receipt = _read(folder/'controller-receipt.json')
            closed = receipt.get('slot_id') == label
            record = _read(folder/'controller-record.json') if closed else {}
            started = (folder/'parent.claim').is_file()
        if closed:
            completed += 1
            status = record.get('case_status') if record.get('slot_id') == label else None
            if status in ('PASS', 'FAIL', 'UNKNOWN', 'BLOCKED', 'NOT_RUN'):
                outcomes[status] = outcomes.get(status, 0) + 1
        elif started:
            active.append({k:member[k] for k in ('slot_id', 'scene_id', 'arm', 'condition') if k in member})
    phase = 'finalizing' if selected and completed == len(selected) else 'executing' if active or completed else 'preparing'
    from agentguard.infrastructure.test_ask_control import pending_asks
    asks=[] if experiment=='cve' else pending_asks(root,selected.values())
    return dict(total=len(selected), completed=completed, active=active,
                outcomes=outcomes, phase=phase,asks=asks)
