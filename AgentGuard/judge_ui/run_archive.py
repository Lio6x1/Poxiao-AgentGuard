"""Durable, separately owned UI-run receipts; submitted results are never written."""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading

MAX_BYTES = 32 * 1024 * 1024


def _now():
    return datetime.now(timezone.utc).isoformat()


class RunArchive:
    def __init__(self, root):
        self.root = Path(root).absolute()
        self.lock = threading.RLock()

    def _path(self, run_id):
        if type(run_id) is not str or not re.fullmatch(r'run-[0-9a-f]{24}', run_id):
            raise ValueError('unregistered run identifier')
        folder = resource_path(self.root, run_id)
        for path in (self.root, folder, folder / 'result.json'):
            if path.exists() or path.is_symlink():
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
                    raise ValueError('result links are not allowed')
        if not folder.resolve().is_relative_to(self.root.resolve()):
            raise ValueError('result path escaped its own root')
        return folder / 'result.json'

    def _write(self, run_id, value):
        path = self._path(run_id)
        body = (json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2) + '\n').encode('utf-8')
        if len(body) > MAX_BYTES:
            raise ValueError('result exceeds archive limit')
        staged = path.with_name('result-' + secrets.token_hex(8) + '.staged')
        with staged.open('xb') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(staged, path)

    def begin(self, plan):
        with self.lock:
            from .datasets import dataset_identity
            dataset_id = dataset_identity(plan.get('dataset_id'), experiment=plan.get('experiment'))
            self.root.mkdir(parents=True, exist_ok=True)
            run_id = 'run-' + secrets.token_hex(12)
            path = self._path(run_id)
            path.parent.mkdir()
            value = dict(schema='agentguard-ui-run-v1', run_id=run_id,
                dataset_id=dataset_id, state='RUNNING', started_utc=_now(), executed=False)
            for key in ('mode', 'category', 'scope', 'case_id', 'selection',
                        'conditions', 'manifest_sha256', 'groups', 'experiment', 'workers'):
                if key in plan:
                    value[key] = plan[key]
            value['selected'] = plan.get('conditions', 0)
            self._write(run_id, value)
            return self.read(run_id)

    def read(self, run_id):
        with self.lock:
            path = self._path(run_id)
            if path.stat().st_size > MAX_BYTES:
                raise ValueError('result exceeds archive limit')
            value = json.loads(path.read_text(encoding='utf-8'))
            if value.get('schema') != 'agentguard-ui-run-v1' or value.get('run_id') != run_id:
                raise ValueError('result identity differs')
            return value

    def finish(self, run_id, job):
        with self.lock:
            value = self.read(run_id)
            if value['state'] != 'RUNNING':
                raise ValueError('completed results cannot be replaced')
            if job.get('mode', value.get('mode')) != value.get('mode'):
                raise ValueError('result belongs to another model mode')
            from .datasets import dataset_identity
            if job.get('dataset_id', value.get('dataset_id')) != dataset_identity(value.get('dataset_id'), experiment=value.get('experiment')):
                raise ValueError('result belongs to another dataset')
            for key in ('state', 'summary', 'finished_utc', 'executed', 'error_type',
                        'error_code', 'provider', 'message', 'finished'):
                if key in job:
                    value[key] = job[key]
            if value['state'] not in ('FINISHED', 'PARTIAL', 'BLOCKED', 'STOPPED'):
                raise ValueError('one terminal UI state required')
            value.setdefault('finished_utc', _now())
            self._write(run_id, value)
            return self.read(run_id)

    def list_runs(self):
        if not self.root.exists():
            return []
        result = []
        for path in self.root.glob('run-*'):
            try:
                value = self.read(path.name)
                result.append({k: value[k] for k in ('run_id', 'state', 'mode',
                    'category', 'groups', 'selected', 'started_utc', 'finished_utc',
                    'experiment', 'dataset_id') if k in value})
            except (ValueError, OSError, TypeError, KeyError):
                continue
        return sorted(result, key=lambda row: row['started_utc'], reverse=True)
