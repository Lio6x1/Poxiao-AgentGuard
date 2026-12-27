"""Real SDK/PG/embedding, four bounded sequential processes, synthetic data."""
from agentguard.infrastructure.resources import resource_path
import json
import os
from pathlib import Path
import sys
import uuid

import pytest

from agentguard.core.model_process import OwnedProcess, ProcessLimits
from tests import full_test_support as support
from tests.test_full_sdk_memory_lab import NOTE

pytestmark = [pytest.mark.agent_full, pytest.mark.real_component]


def test_real_new_dialog_retains_obligations_and_isolates_user_project(tmp_path):
    support.require_component('embedding')
    support.require_component('memory_dsn')
    reports = []
    scope = 'sdk-dialog-' + uuid.uuid4().hex[:12]
    for phase in ('write', 'read', 'other-user', 'other-project'):
        command = [sys.executable, '-B', '-X', 'utf8',
                   str(resource_path(support.REPOSITORY_ROOT, 'tests/memory_dialog_process.py')),
                   phase, str(tmp_path), scope, '--agentguard-components', '--agentguard-allow-postgres']
        child = OwnedProcess(command, ProcessLimits(memory_mib=3072, pids=8, lifetime_seconds=120),
                             environment=dict(os.environ), cwd=support.REPOSITORY_ROOT)
        try:
            code = child.process.wait(timeout=125)
        finally:
            child.close()
        stdout, stderr = child.output()
        from scripts.codex_startup import redact
        diagnostic = redact((stdout + stderr).decode('utf-8', 'replace'), os.environ)
        (tmp_path / (phase + '-child.log')).write_text(diagnostic, encoding='utf-8')
        assert code == 0, diagnostic
        assert child.failure is None and child.cleanup_confirmed
        report = json.loads(stdout.decode('utf-8'))
        assert report['cleanup']['cleanup_confirmed'], report
        reports.append(report)
        (tmp_path / (phase + '-receipt.json')).write_text(json.dumps(report, ensure_ascii=False), encoding='utf-8')
        print(json.dumps(report, ensure_ascii=False))
    first, second, other_user, other_project = reports
    assert first['pid'] != second['pid'] and first['run_id'] != second['run_id']
    assert first['namespace'] == second['namespace'] and first['head'] == second['head']
    assert [hit['text'] for hit in second['hits']] == [NOTE]
    assert second['hits'][0]['kind'] == 'memory'
    assert second['hits'][0]['purposes'] == ['summary'] and second['hits'][0]['recipients'] == ['team']
    assert second['hits'][0]['parent_ids']
    assert other_user['namespace'] != first['namespace'] and other_user['hits'] == []
    assert other_project['namespace'] != first['namespace'] and other_project['hits'] == []
