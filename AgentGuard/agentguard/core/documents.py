"""Host-selected binary document parsing in an owned Windows resource job.

This is a resource boundary, not an OS filesystem/network sandbox. The fixed
worker parses in-memory bytes, never executes document actions or follows links.
Optional pypdf must already be installed in the host-selected Python runtime.
"""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import sys
from dataclasses import dataclass

from .model_process import OwnedProcess, ProcessLimits
from .safety import ExecutionLease, GIB, ResourceSafetyError, capture_capacity


@dataclass(frozen=True)
class ParsedDocument:
    format: str
    binary_sha256: str
    sections: tuple
    parser: dict
    receipt: dict
    coverage_complete: bool
    coverage_gaps: tuple

    @property
    def text(self):
        return json.dumps(dict(format=self.format, binary_sha256=self.binary_sha256,
            sections=self.sections, parser=self.parser, process_receipt=self.receipt,
            coverage_complete=self.coverage_complete, coverage_gaps=self.coverage_gaps),
            ensure_ascii=False, sort_keys=True, indent=2)


def _margin(directory):
    capacity = capture_capacity(directory)
    if (capacity.free_memory_bytes is None or capacity.free_disk_bytes is None
            or capacity.free_memory_bytes < 4*GIB+384*1024**2 or capacity.free_disk_bytes < GIB):
        raise ResourceSafetyError('document parser requires known reserved host memory/disk margin')
    return False


class DocumentParser:
    def __init__(self, python_executable, directory):
        self.python = Path(python_executable).resolve(strict=True)
        self.directory = Path(directory).resolve(strict=True)
        self.worker = Path(__file__).with_name('document_worker.py').resolve(strict=True)
        if (not self.python.is_file() or self.python.suffix.lower() in {'.bat', '.cmd'}
                or not self.directory.is_dir() or self.directory == Path(self.directory.anchor)):
            raise ValueError('host-selected native Python and owned control directory required')
        self._venv_launcher = None
        self._venv_config = None
        # Windows venv redirectors spawn a second process, which the parser's
        # one-process job correctly refuses. Only resolve our own current venv:
        # an independently selected interpreter is never guessed or substituted.
        if (os.name == 'nt' and sys.prefix != sys.base_prefix
                and self.python == Path(sys.executable).resolve(strict=True)):
            self._venv_launcher = self.python
            self._venv_config = (Path(sys.prefix) / 'pyvenv.cfg').resolve(strict=True)
            self.python = Path(sys._base_executable).resolve(strict=True)
        self.identity = self._runtime_identity()

    def _runtime_identity(self):
        identity = dict(python_sha256=hashlib.sha256(self.python.read_bytes()).hexdigest(),
                        worker_sha256=hashlib.sha256(self.worker.read_bytes()).hexdigest())
        if self._venv_launcher is not None:
            identity.update(launcher_sha256=hashlib.sha256(self._venv_launcher.read_bytes()).hexdigest(),
                            venv_config_sha256=hashlib.sha256(self._venv_config.read_bytes()).hexdigest())
        return identity

    def _identity(self):
        actual = self._runtime_identity()
        if actual != self.identity:
            raise ValueError('host-selected parser executable or worker changed')

    def parse(self, format, content):
        if format not in {'pdf', 'docx'} or type(content) is not bytes or not 1 <= len(content) <= 65536:
            raise ValueError('known binary document format and at most 64KiB input required')
        if os.name != 'nt':
            raise ResourceSafetyError('bounded document worker is currently Windows-only')
        digest = hashlib.sha256(content).hexdigest()
        limits = ProcessLimits(cpu=1, memory_mib=384, pids=1, lifetime_seconds=8, output_bytes=128*1024)
        with ExecutionLease():
            _margin(self.directory)
            self._identity()
            directory = Path(tempfile.mkdtemp(prefix='document-', dir=self.directory)).resolve(strict=True)
            if not directory.is_relative_to(self.directory):
                raise ValueError('parser temporary path escaped its owned control directory')
            path, process, kernel_limits, stdout, stderr = directory/'input.bin', None, None, b'', b''
            try:
                with path.open('xb') as handle:
                    handle.write(content)
                environment = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR') if key in os.environ}
                environment.update(TEMP=str(directory), TMP=str(directory))
                if self._venv_launcher is not None:
                    # CPython keeps this venv's site-packages while starting the
                    # native executable directly; no extra process or import path.
                    environment['__PYVENV_LAUNCHER__'] = str(self._venv_launcher)
                process = OwnedProcess([str(self.python), '-I', '-B', '-X', 'utf8', str(self.worker),
                    format, str(path), digest], limits, environment=environment, cwd=directory,
                    stop_requested=lambda: _margin(self.directory))
                kernel_limits = process.resource_limits()
                deadline = time.monotonic()+limits.lifetime_seconds
                while process.process.poll() is None and not process.failure and time.monotonic() < deadline:
                    time.sleep(.01)
            finally:
                if process is not None:
                    process.close()
                    stdout, stderr = process.output()
                # Remove only the exact input and freshly created empty directory.
                # Unexpected files remain an explicit cleanup failure, never a
                # recursive deletion of a computed path.
                path.unlink(missing_ok=True)
                directory.rmdir()
            self._identity()
            if (process is None or process.failure or not process.cleanup_confirmed
                    or process.process.returncode != 0 or stderr):
                raise ValueError('document parsing failed, exceeded a bound, or cleanup was unconfirmed')
            try:
                result = json.loads(stdout.decode('utf-8'))
            except (ValueError, UnicodeError) as error:
                raise ValueError('invalid bounded document parser reply') from error
            if (type(result) is not dict or set(result) != {'format','binary_sha256','sections','parser','coverage_complete','coverage_gaps'}
                    or result['format'] != format or result['binary_sha256'] != digest
                    or type(result['sections']) is not list or not 1 <= len(result['sections']) <= 128
                    or type(result['parser']) is not dict or set(result['parser']) != {'name','version'}
                    or any(type(v) is not str or not v or len(v)>128 for v in result['parser'].values())
                    or result['coverage_complete'] is not False
                    or type(result['coverage_gaps']) is not list or not 1 <= len(result['coverage_gaps']) <= 16
                    or any(type(v) is not str or not v or len(v)>1024 for v in result['coverage_gaps'])):
                raise ValueError('parser reply has no exact input binding or coverage declaration')
            for row in result['sections']:
                if (type(row) is not dict or set(row) != {'locator','text'}
                        or any(type(v) is not str for v in row.values())
                        or not row['locator'] or len(row['locator'])>1024):
                    raise ValueError('document section lacks a bounded real field locator')
            receipt = dict(cleanup_confirmed=process.cleanup_confirmed, returncode=process.process.returncode,
                           kernel_limits=kernel_limits, identity=self.identity, input_bytes=len(content))
            parsed = ParsedDocument(format, digest, tuple(result['sections']), result['parser'], receipt,
                                    False, tuple(result['coverage_gaps']))
            if len(parsed.text.encode('utf-8')) > 65536:
                raise ValueError('parsed document exceeds the source text budget')
            return parsed
