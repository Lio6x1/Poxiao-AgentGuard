"""Read only the redacted event index bound to the published result rows."""
import hashlib
import io
import json
import zipfile
from pathlib import Path

from .v14_results import public_results


INDEX = 'data/current/v14_trace/events.zip'
INDEX_SHA256 = '7738d1a378a6eaef5ae3f6bb7f865c56fbd568a0b3bcd63427e789fe95bb7934'


def entry_key(row):
    # Single-record rows and rerun records must never be interchanged.
    data = json.dumps(row, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(data).hexdigest()


def lookup(root, group, case, method, step):
    root = Path(root).resolve()
    path = root / INDEX
    if not path.is_file() or path.resolve() != path:
        raise FileNotFoundError
    row = next((r for r in public_results(root, group)
                if r['case_id'] == case and r['arm'] == method), None)
    if not row:
        raise KeyError
    run = next((r for r in row.get('history') or [row] if r['step'] == step), None)
    if not run:
        raise KeyError
    with path.open('rb') as stream:
        encoded = stream.read(3_000_000)
    if hashlib.sha256(encoded).hexdigest() != INDEX_SHA256:
        raise ValueError('Published trace index mismatch')
    with zipfile.ZipFile(io.BytesIO(encoded)) as store:
        member = store.getinfo(entry_key(run))
        if member.file_size > 2_000_000:
            raise ValueError
        return json.loads(store.read(member))
