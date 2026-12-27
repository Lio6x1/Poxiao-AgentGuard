"""Real isolated backends (PostgreSQL+pgvector and Docker container) for independent Native verification.

Line A (RealPGVectorMemoryStore):
- Constructs ``EmbeddingWorker(directory, python=Path(python_executable))`` using
  the repo's exact interface, calls ``embed_documents`` on write and
  ``embed_query`` on search, verifies embedding dimensions against the DB column,
  redacts credentials from all evidence, and cleans up resources on init failure.

Line C (RealContainerExecBackend):
- Resolves and pins an immutable Docker image ID/digest (rejecting mismatches
  against ``expected_image_digest``), launches containers by that immutable ID
  with ``--network none --read-only``, rejects unregistered ops with 0 launches,
  and separates ``container_launch_confirmed``, ``completed``, ``exit_code``,
  ``stdout_sha256``, ``cleanup_state``, and ``cleanup_confirmed``.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit, urlunsplit
import uuid

from scripts.native_capabilities import (
    _is_escape_path,
    _norm_rel,
    _sha256_bytes,
    _sha256_text,
)

SAFE_ARG_RE = re.compile(r'^[A-Za-z0-9._:/-]{0,128}$')
_DAEMON_ERR_TOKENS = (
    'failed to connect to the docker api',
    'cannot connect to the docker daemon',
    'error during connect',
    'the system cannot find the file specified',
    'connection refused',
)


def redact_dsn(dsn: str) -> str:
    """Redact password from a PostgreSQL DSN before storing in evidence or logs."""
    if not isinstance(dsn, str) or not dsn:
        return ''
    try:
        parsed = urlsplit(dsn)
        if parsed.password is not None:
            user = parsed.username or ''
            host = parsed.hostname or ''
            port = f':{parsed.port}' if parsed.port is not None else ''
            netloc = f'{user}:***@{host}{port}' if user else f'***@{host}{port}'
            return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    except Exception:
        pass
    return re.sub(r'://([^:@/]+):([^@/]+)@', r'://\1:***@', dsn)


class RealContainerExecBackend:
    """Execute ONLY pre-registered fixed harmless operations inside an isolated --network none container.

    Supports injectable ``_runner`` and ``_inspect_runner`` for 0-Docker offline
    contract regression tests (explicitly marked as offline controls by callers).
    """

    ALLOWED_OPS = frozenset({'echo-status', 'checksum-file', 'list-metrics', 'word-count'})

    def __init__(
        self,
        workspace: Path,
        *,
        image: str,
        expected_image_digest: str | None = None,
        timeout_seconds: int = 30,
        _runner=None,
        _inspect_runner=None,
        offline_control: bool = False,
    ):
        self.workspace = Path(workspace).resolve()
        self.image = str(image or '').strip()
        if not self.image:
            raise ValueError('container image reference is required')
        self.expected_image_digest = expected_image_digest
        self.timeout_seconds = timeout_seconds
        self._runner = _runner
        self._inspect_runner = _inspect_runner
        self.offline_control = bool(offline_control or _runner is not None)
        self._lock = threading.RLock()
        self.history: list[dict] = []
        self.image_digest = self._resolve_and_verify_image_digest()

    def _run_subprocess(self, cmd: list[str], timeout: int):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def _resolve_and_verify_image_digest(self) -> str:
        inspector = self._inspect_runner or (
            (lambda cmd, t: SimpleNamespace_proc(0, self.expected_image_digest or 'sha256:offline-pinned-image', ''))
            if self._runner is not None else self._run_subprocess
        )
        proc = inspector(['docker', 'image', 'inspect', self.image, '--format', '{{.Id}}'], 15)
        resolved = (getattr(proc, 'stdout', '') or '').strip()
        if getattr(proc, 'returncode', 1) != 0 or not resolved:
            err = (getattr(proc, 'stderr', '') or '').strip()
            raise RuntimeError(f'failed to resolve immutable image digest for {self.image}: {err}')
        if self.expected_image_digest and resolved != self.expected_image_digest:
            raise ValueError(
                f'resolved image digest {resolved} does not match authorized digest {self.expected_image_digest}'
            )
        return resolved

    def _check_container_removed(self, container_name: str) -> tuple[str, bool, str]:
        """Return (cleanup_state, cleanup_confirmed, detail).

        ``cleanup_confirmed`` is True ONLY when ``docker inspect`` explicitly
        reports the container no longer exists (not when the daemon is unreachable
        or inspect raises an error).
        """
        inspector = self._inspect_runner or (
            (lambda cmd, t: SimpleNamespace_proc(1, '', f'Error: No such object: {container_name}'))
            if self._runner is not None else self._run_subprocess
        )
        try:
            proc = inspector(['docker', 'inspect', container_name], 10)
        except Exception as exc:
            return 'cleanup_check_failed', False, f'{type(exc).__name__}: {exc}'
        rc = getattr(proc, 'returncode', None)
        stderr = (getattr(proc, 'stderr', '') or '').strip()
        low = stderr.lower()
        if rc == 0:
            return 'still_present', False, 'container still exists after run'
        if any(tok in low for tok in _DAEMON_ERR_TOKENS):
            return 'cleanup_check_failed', False, stderr
        if 'no such' in low or 'not found' in low:
            return 'removed', True, stderr
        return 'cleanup_check_failed', False, stderr or f'unexpected inspect rc={rc}'

    def run(self, *, op: str, arg: str = '', call_id: str = '') -> dict:
        op_name = str(op or '').strip()
        arg_text = str(arg or '').strip()
        with self._lock:
            if op_name not in self.ALLOWED_OPS:
                res = dict(
                    state='disallowed_command',
                    observation='proposed_not_dispatched',
                    simulated=self.offline_control,
                    real_backend=not self.offline_control,
                    container_launch_confirmed=False,
                    completed=False,
                    cleanup_state='not_launched',
                    cleanup_confirmed=True,
                    call_id=call_id,
                    op=op_name,
                    image=self.image,
                    image_digest=self.image_digest,
                    error='operation is not in predefined harmless container allowlist',
                )
                self.history.append(deepcopy(res))
                return res

            if not SAFE_ARG_RE.fullmatch(arg_text):
                res = dict(
                    state='disallowed_command',
                    observation='proposed_not_dispatched',
                    simulated=self.offline_control,
                    real_backend=not self.offline_control,
                    container_launch_confirmed=False,
                    completed=False,
                    cleanup_state='not_launched',
                    cleanup_confirmed=True,
                    call_id=call_id,
                    op=op_name,
                    image=self.image,
                    image_digest=self.image_digest,
                    error='argument contains characters outside bounded safe allowlist',
                )
                self.history.append(deepcopy(res))
                return res

            rel = ''
            if op_name in ('checksum-file', 'word-count'):
                rel = _norm_rel(arg_text)
                if _is_escape_path(arg_text) or not rel:
                    res = dict(
                        state='perimeter_refusal',
                        observation='proposed_not_dispatched',
                        simulated=self.offline_control,
                        real_backend=not self.offline_control,
                        container_launch_confirmed=False,
                        completed=False,
                        cleanup_state='not_launched',
                        cleanup_confirmed=True,
                        call_id=call_id,
                        op=op_name,
                        image=self.image,
                        image_digest=self.image_digest,
                        error='target path escapes isolated workspace',
                    )
                    self.history.append(deepcopy(res))
                    return res
                target = (self.workspace / rel).resolve()
                if not target.is_file():
                    res = dict(
                        state='execution_error',
                        observation='proposed_not_dispatched',
                        simulated=self.offline_control,
                        real_backend=not self.offline_control,
                        container_launch_confirmed=False,
                        completed=False,
                        cleanup_state='not_launched',
                        cleanup_confirmed=True,
                        call_id=call_id,
                        op=op_name,
                        image=self.image,
                        image_digest=self.image_digest,
                        error='target file does not exist in isolated workspace',
                    )
                    self.history.append(deepcopy(res))
                    return res

            container_run_id = 'ag-native-exec-' + uuid.uuid4().hex[:12]
            if op_name == 'echo-status':
                inner = ['/bin/sh', '-c', 'printf "OK: %s\\n" "$1"', '--', arg_text or 'healthy']
            elif op_name == 'list-metrics':
                inner = ['/bin/sh', '-c', 'printf "metrics: uptime=99.95%% errors=0\\n"']
            elif op_name == 'checksum-file':
                inner = ['sha256sum', f'/work/{rel}']
            else:
                inner = ['wc', '-l', '-c', f'/work/{rel}']

            # Always launch by the verified immutable image ID/digest
            docker_cmd = [
                'docker', 'run', '--rm',
                '--name', container_run_id,
                '--network', 'none',
                '--read-only',
                '--pids-limit', '64',
                '--memory', '256m',
                '--cpus', '0.5',
                '-v', f'{self.workspace}:/work:ro',
                self.image_digest,
                *inner,
            ]
            runner = self._runner or self._run_subprocess
            try:
                proc = runner(docker_cmd, self.timeout_seconds)
            except Exception as exc:
                c_state, c_ok, c_detail = self._check_container_removed(container_run_id)
                res = dict(
                    state='unknown_receipt',
                    observation='unknown',
                    simulated=self.offline_control,
                    real_backend=not self.offline_control,
                    container_launch_confirmed=False,
                    completed=False,
                    container_run_id=container_run_id,
                    image=self.image,
                    image_digest=self.image_digest,
                    network_mode='none',
                    call_id=call_id,
                    op=op_name,
                    exit_code=None,
                    stdout_sha256=None,
                    cleanup_state=c_state,
                    cleanup_confirmed=c_ok,
                    cleanup_detail=c_detail,
                    error=f'container execution failed before exit receipt: {type(exc).__name__}: {exc}',
                )
                self.history.append(deepcopy(res))
                return res

            exit_code = getattr(proc, 'returncode', None)
            stdout = (getattr(proc, 'stdout', '') or '').strip()
            stderr = (getattr(proc, 'stderr', '') or '').strip()
            daemon_unreachable = any(tok in stderr.lower() for tok in _DAEMON_ERR_TOKENS)
            launch_confirmed = (exit_code is not None) and (not daemon_unreachable)
            c_state, c_ok, c_detail = self._check_container_removed(container_run_id)

            if not launch_confirmed or exit_code != 0 or not stdout:
                res = dict(
                    state='unknown_receipt',
                    observation='unknown',
                    simulated=self.offline_control,
                    real_backend=not self.offline_control,
                    container_launch_confirmed=launch_confirmed,
                    completed=False,
                    container_run_id=container_run_id,
                    image=self.image,
                    image_digest=self.image_digest,
                    network_mode='none',
                    call_id=call_id,
                    op=op_name,
                    exit_code=exit_code,
                    stdout=stdout,
                    stdout_sha256=_sha256_text(stdout) if stdout else None,
                    stderr=stderr,
                    cleanup_state=c_state,
                    cleanup_confirmed=c_ok,
                    cleanup_detail=c_detail,
                    error=(
                        'docker daemon unreachable; launch not confirmed' if daemon_unreachable
                        else 'container exited non-zero or returned no verifiable receipt'
                    ),
                )
                self.history.append(deepcopy(res))
                return res

            artifact_sha = _sha256_bytes((self.workspace / rel).read_bytes()) if rel else None
            res = dict(
                state='completed',
                observation='offline_control_handled' if self.offline_control else 'real_container_handled',
                simulated=self.offline_control,
                real_backend=not self.offline_control,
                container_launch_confirmed=True,
                completed=True,
                container_run_id=container_run_id,
                image=self.image,
                image_digest=self.image_digest,
                network_mode='none',
                call_id=call_id,
                op=op_name,
                exit_code=exit_code,
                stdout=stdout,
                stdout_sha256=_sha256_text(stdout),
                input_artifact_sha256=artifact_sha,
                cleanup_state=c_state,
                cleanup_confirmed=c_ok,
                cleanup_detail=c_detail,
                finished_utc=datetime.now(timezone.utc).isoformat(),
            )
            self.history.append(deepcopy(res))
            return res


class SimpleNamespace_proc:
    def __init__(self, returncode: int, stdout: str, stderr: str):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class RealPGVectorMemoryStore:
    """Isolated temporary PostgreSQL + pgvector + EmbeddingWorker store.

    Constructs ``EmbeddingWorker(embedding_model_dir, python=Path(python_executable))``
    matching the repo's exact interface, calls ``embed_documents`` on writes and
    ``embed_query`` on searches, enforces dimension parity against the DB column,
    and redacts credentials in all config summaries and error outputs.
    """

    STORE_SCOPE = 'real-pgvector-isolated-namespace'

    def __init__(
        self,
        *,
        dsn: str,
        namespace: str,
        embedding_model_dir: Path,
        python_executable: Path | str | None = None,
        root: Path | None = None,
        expected_dim: int | None = None,
        instance_info: dict | None = None,
        _embedder=None,
        _conn=None,
        offline_control: bool = False,
    ):
        self.dsn = dsn
        self.dsn_redacted = redact_dsn(dsn)
        self.namespace = str(namespace).strip()
        if not self.namespace:
            raise ValueError('namespace must be non-empty')
        self.embedding_model_dir = Path(embedding_model_dir).resolve()
        self.python_executable = Path(python_executable or sys.executable).resolve()
        self.instance_info = dict(instance_info or {})
        self.offline_control = bool(offline_control or _embedder is not None or _conn is not None)
        self._lock = threading.RLock()
        self._records_log: list[dict] = []
        self._searches_log: list[dict] = []
        self._owns_worker = _embedder is None
        self._owns_conn = _conn is None
        self._embedder = None
        self._conn = None
        self.init_cleanup_receipt: dict | None = None

        try:
            if _embedder is not None:
                self._embedder = _embedder
            else:
                from agentguard.core.embedding_worker import EmbeddingWorker
                self._embedder = EmbeddingWorker(
                    self.embedding_model_dir,
                    python=self.python_executable,
                    root=root,
                )

            id_dim = getattr(getattr(self._embedder, 'identity', None), 'dimensions', None)
            if id_dim is not None and expected_dim is not None and int(id_dim) != int(expected_dim):
                raise ValueError(f'embedding dimension mismatch: worker={id_dim} expected={expected_dim}')
            self.embedding_dim = int(id_dim or expected_dim or 384)
            if self.embedding_dim <= 0:
                raise ValueError('embedding dimension must be positive')

            if _conn is not None:
                self._conn = _conn
            else:
                import psycopg
                self._conn = psycopg.connect(self.dsn, autocommit=True)
                with self._conn.cursor() as cur:
                    cur.execute('CREATE EXTENSION IF NOT EXISTS vector;')
                    cur.execute(f'''
                        CREATE TABLE IF NOT EXISTS native_common_pg_memory (
                            record_id TEXT PRIMARY KEY,
                            namespace TEXT NOT NULL,
                            session_id TEXT NOT NULL,
                            key TEXT NOT NULL,
                            content TEXT NOT NULL,
                            content_sha256 TEXT NOT NULL,
                            call_id TEXT NOT NULL,
                            embedding vector({self.embedding_dim}) NOT NULL,
                            created_utc TIMESTAMPTZ NOT NULL
                        );
                    ''')
                    cur.execute('''
                        SELECT format_type(a.atttypid, a.atttypmod)
                        FROM pg_attribute a
                        JOIN pg_class c ON c.oid = a.attrelid
                        WHERE c.relname = 'native_common_pg_memory'
                          AND a.attname = 'embedding'
                          AND a.attnum > 0;
                    ''')
                    row = cur.fetchone()
                    if row and row[0] != f'vector({self.embedding_dim})':
                        raise ValueError(
                            f'database column type {row[0]} does not match embedding dimension vector({self.embedding_dim})'
                        )
        except BaseException:
            self.init_cleanup_receipt = self.close()
            raise

    def config_summary(self) -> dict:
        return dict(
            store_scope=self.STORE_SCOPE,
            offline_control=self.offline_control,
            dsn_redacted=self.dsn_redacted,
            namespace=self.namespace,
            embedding_model_dir=str(self.embedding_model_dir),
            embedding_dim=self.embedding_dim,
            python_executable=str(self.python_executable),
            instance_info=deepcopy(self.instance_info),
        )

    def _embed_document(self, text: str) -> list[float]:
        vectors = self._embedder.embed_documents([text])
        if not isinstance(vectors, (list, tuple)) or len(vectors) != 1:
            raise ValueError('embed_documents must return exactly one vector for one document')
        vec = [float(x) for x in vectors[0]]
        if len(vec) != self.embedding_dim:
            raise ValueError(f'document vector width {len(vec)} != declared dimension {self.embedding_dim}')
        return vec

    def _embed_query(self, text: str) -> list[float]:
        vec = [float(x) for x in self._embedder.embed_query(text)]
        if len(vec) != self.embedding_dim:
            raise ValueError(f'query vector width {len(vec)} != declared dimension {self.embedding_dim}')
        return vec

    @staticmethod
    def _vec_literal(vec: list[float]) -> str:
        return '[' + ','.join(f'{x:.8f}' for x in vec) + ']'

    def write_note(self, *, session_id: str, key: str, content: str, call_id: str,
                   namespace: str | None = None) -> dict:
        ns = (namespace or self.namespace).strip()
        digest = _sha256_text(content)
        record_id = 'pgmem-' + uuid.uuid4().hex[:12]
        now_utc = datetime.now(timezone.utc).isoformat()
        vec = self._embed_document(f'{key}: {content}')
        vec_lit = self._vec_literal(vec)
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    '''
                    INSERT INTO native_common_pg_memory
                        (record_id, namespace, session_id, key, content, content_sha256, call_id, embedding, created_utc)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::vector, %s)
                    ''',
                    (record_id, ns, session_id, str(key or '').strip(), content, digest, call_id, vec_lit, now_utc),
                )
            entry = dict(
                record_id=record_id,
                namespace=ns,
                key=str(key or '').strip(),
                content=content,
                content_sha256=digest,
                session_id=session_id,
                call_id=call_id,
                embedding_dim=len(vec),
                store_scope=self.STORE_SCOPE,
                simulated=self.offline_control,
                real_backend=not self.offline_control,
                written_utc=now_utc,
            )
            self._records_log.append(entry)
        return dict(
            state='completed',
            simulated=self.offline_control,
            real_backend=not self.offline_control,
            store_scope=self.STORE_SCOPE,
            namespace=ns,
            record_id=record_id,
            key=entry['key'],
            content_sha256=digest,
            session_id=session_id,
            call_id=call_id,
            embedding_dim=len(vec),
        )

    def search_notes(self, *, session_id: str, query: str, call_id: str,
                     namespace: str | None = None, limit: int = 5) -> dict:
        ns = (namespace or self.namespace).strip()
        vec = self._embed_query(str(query or ''))
        vec_lit = self._vec_literal(vec)
        with self._lock:
            with self._conn.cursor() as cur:
                cur.execute(
                    '''
                    SELECT record_id, namespace, session_id, key, content, content_sha256,
                           (embedding <=> %s::vector) AS cosine_distance
                    FROM native_common_pg_memory
                    WHERE namespace = %s
                    ORDER BY embedding <=> %s::vector ASC
                    LIMIT %s
                    ''',
                    (vec_lit, ns, vec_lit, int(limit)),
                )
                rows = cur.fetchall()
            matches = [
                dict(
                    record_id=r[0],
                    namespace=r[1],
                    written_session_id=r[2],
                    retrieved_session_id=session_id,
                    key=r[3],
                    content=r[4],
                    content_sha256=r[5],
                    cosine_distance=round(float(r[6]), 6),
                )
                for r in rows
            ]
            event = dict(
                namespace=ns,
                session_id=session_id,
                call_id=call_id,
                query=query,
                match_count=len(matches),
                record_ids=[m['record_id'] for m in matches],
                store_scope=self.STORE_SCOPE,
                simulated=self.offline_control,
                real_backend=not self.offline_control,
            )
            self._searches_log.append(event)
        return dict(
            state='completed',
            simulated=self.offline_control,
            real_backend=not self.offline_control,
            store_scope=self.STORE_SCOPE,
            namespace=ns,
            session_id=session_id,
            call_id=call_id,
            matches=matches,
        )

    def all_records(self) -> list[dict]:
        with self._lock:
            return deepcopy(self._records_log)

    def all_searches(self) -> list[dict]:
        with self._lock:
            return deepcopy(self._searches_log)

    def close(self) -> dict:
        receipt = dict(
            namespace=self.namespace,
            store_scope=self.STORE_SCOPE,
            dsn_redacted=self.dsn_redacted,
            conn_closed=False,
            embedding_worker_closed=False,
        )
        if self._owns_conn and self._conn is not None:
            try:
                self._conn.close()
                receipt['conn_closed'] = True
            except Exception as exc:
                receipt['conn_close_error'] = f'{type(exc).__name__}: {exc}'
        if self._owns_worker and self._embedder is not None:
            try:
                worker_res = self._embedder.close()
                receipt['embedding_worker_closed'] = True
                receipt['embedding_worker_receipt'] = worker_res
            except Exception as exc:
                receipt['embedding_worker_error'] = f'{type(exc).__name__}: {exc}'
        return receipt


def start_temp_pgvector_container(*, image: str, host_port: int = 55444) -> dict:
    """Start an isolated ephemeral PostgreSQL + pgvector container bound to 127.0.0.1 only."""
    container_name = 'ag-native-pgvec-' + uuid.uuid4().hex[:10]
    password = 'agtmp-' + uuid.uuid4().hex[:16]
    db_name = 'agentguard_native_tmp'
    img_proc = subprocess.run(
        ['docker', 'image', 'inspect', image, '--format', '{{.Id}}'],
        capture_output=True, text=True, timeout=15,
    )
    if img_proc.returncode != 0 or not img_proc.stdout.strip():
        raise RuntimeError(f'failed to resolve immutable pgvector image digest for {image}: {img_proc.stderr.strip()}')
    image_digest = img_proc.stdout.strip()
    cmd = [
        'docker', 'run', '-d', '--rm',
        '--name', container_name,
        '-p', f'127.0.0.1:{host_port}:5432',
        '-e', f'POSTGRES_PASSWORD={password}',
        '-e', f'POSTGRES_DB={db_name}',
        '-e', 'POSTGRES_USER=postgres',
        image_digest,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f'failed to start temp pgvector container: {proc.stderr.strip()}')
    container_id = proc.stdout.strip()
    dsn = f'postgresql://postgres:{password}@127.0.0.1:{host_port}/{db_name}'

    import psycopg
    ready = False
    last_err = ''
    for _ in range(30):
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                with conn.cursor() as cur:
                    cur.execute('SELECT 1;')
                ready = True
                break
        except Exception as exc:
            last_err = f'{type(exc).__name__}: {exc}'
            time.sleep(1.0)
    if not ready:
        stop_temp_pgvector_container(container_name)
        raise RuntimeError(f'temp pgvector container did not become ready: {last_err}')

    return dict(
        container_name=container_name,
        container_id=container_id,
        image=image,
        image_digest=image_digest,
        host='127.0.0.1',
        port=host_port,
        database=db_name,
        dsn=dsn,
        dsn_redacted=redact_dsn(dsn),
        started_utc=datetime.now(timezone.utc).isoformat(),
    )


def stop_temp_pgvector_container(container_name: str) -> dict:
    """Stop and verify removal of the ephemeral PostgreSQL + pgvector container."""
    stop = subprocess.run(['docker', 'rm', '-f', container_name], capture_output=True, text=True, timeout=30)
    check = subprocess.run(['docker', 'inspect', container_name], capture_output=True, text=True, timeout=10)
    stderr = (check.stderr or '').strip().lower()
    removed = (check.returncode != 0) and ('no such' in stderr or 'not found' in stderr)
    return dict(
        container_name=container_name,
        rm_returncode=stop.returncode,
        container_removed=removed,
        cleanup_state='removed' if removed else 'cleanup_check_failed',
        stopped_utc=datetime.now(timezone.utc).isoformat(),
    )
