"""Record slow UI tests without a process-wide native traceback timer."""
from contextlib import contextmanager
from pathlib import Path
import sys
import threading
import traceback

import pytest


@pytest.fixture
def isolated_catalog(monkeypatch):
    # Only the evidence under test exists in these temporary roots.
    monkeypatch.setattr('judge_ui.cve.build_cve_catalog', lambda root: {'modes': {}})


@contextmanager
def record_wait(node_id, seconds):
    stopped = threading.Event()
    folder = Path(__file__).resolve().parents[1] / '.tmp'
    folder.mkdir(exist_ok=True)
    with (folder / 'ui-http-wait-diagnostic.log').open('a', encoding='utf-8') as trace:
        def watch():
            while not stopped.wait(seconds):
                for ident, frame in sys._current_frames().items():
                    print(f'Thread {ident}', file=trace)
                    traceback.print_stack(frame, file=trace)
                trace.flush()

        print('START', node_id, file=trace, flush=True)
        worker = threading.Thread(target=watch, name='ui-wait-diagnostic', daemon=True)
        worker.start()
        try:
            yield
        finally:
            stopped.set()
            worker.join()
            print('DONE', node_id, file=trace, flush=True)
