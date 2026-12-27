"""F7: the embedding worker -- the host's model, in one bounded process.

A loaded sentence-transformer is hundreds of megabytes of resident memory, so it
belongs in a process whose memory the kernel bounds rather than in the host that
also holds the authority, the ledger and the session. Attachment B0 fixes that
worker: CPU only, one request at a time, a batch of one, and a 2048MiB ceiling on
the whole process tree. One worker serves the host, and the weights are read on
the first request that needs a vector -- so N agents share one copy instead of
each holding its own, and a session that never retrieves anything never loads a
model.

The wire is bounded newline-delimited JSON on the child's own stdin and stdout.
The host owns the argv: an isolated interpreter (``-I -B``), one root on
``sys.path``, and the model directory the host verified. The child reads no
network and inherits no credential -- its environment is built by the host, not
copied from the parent.

This module holds both ends. ``child_main`` is the child entry point, and
``EmbeddingWorker`` is the host's handle on it. Neither half is trusted by the
other: the host verifies the pinned resource and hashes the interpreter, the
worker script and the exact command line into the worker's provenance; it
compares the identity the child reports with the one it verified itself; and it
re-checks that the chunk rows a worker returns cover the original text. A reply
is data, never a fact this host accepts on the worker's word.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading

from .embedding_provider import (EmbeddingError, MAX_BATCH, MAX_TEXTS, MAX_TEXT_BYTES,
                                 covers, identity_from_manifest, verify_resource)
from .model_process import check_limit_ceiling
from .process_tree import ProcessTree

PROTOCOL = 'agentguard-embedding-worker-v1'

# Attachment B0's initial values for this component: 2048MiB for the whole
# process tree, one request at a time, a batch of one. They are what may only be
# lowered; the kernel readback below is what the host reports as enforced.
WORKER_MEMORY_MIB = 2048
WORKER_PIDS = 4
WORKER_BATCH = 1

# The worker runs one inference thread, and that is not a tuning choice: the
# measured load commits about 1.43GiB with one thread and about 2.91GiB with the
# default pool, whose thread arenas alone would refuse to fit under the 2048MiB
# job limit (probe-embedding-worker-memory-01.log in the F7 evidence directory,
# where the same run fails on the default pool and passes here). "One request at
# a time" is B0's concurrency of one; this is the same bound applied to the
# threads one request may use, and it is what makes the declared ceiling one the
# model actually fits inside rather than one it would have to raise.
THREAD_CAPS = {'OMP_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1',
               'OPENBLAS_NUM_THREADS': '1', 'NUMEXPR_NUM_THREADS': '1'}

# Frame bounds. A request is what the host sends and a reply is what the child
# sends, and both sides bound the other: the host refuses to *send* a frame
# larger than a request may be, and the child refuses to *buffer* one, so a bug
# on either side cannot make the other allocate without limit.
MAX_REQUEST_BYTES = 1024 * 1024
MAX_FRAME_BYTES = 4 * 1024 * 1024
MAX_DRAIN_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024

# The child is started from this interpreter with the environment ignored and
# only the root on ``sys.path``, so nothing outside the host's argv decides what
# the worker imports. The root travels as the first argument and the worker's own
# arguments follow it.
BOOTSTRAP = ('import sys;sys.path.insert(0,sys.argv.pop(1));'
             'from agentguard.core.embedding_worker import child_main;'
             'raise SystemExit(child_main(sys.argv[1:]))')

WORKER_SCRIPT = Path(__file__).resolve()
DEFAULT_ROOT = WORKER_SCRIPT.parents[2]

_STRINGS = {'SystemRoot', 'WINDIR', 'NUMBER_OF_PROCESSORS'}


def child_command(python, root, directory, *, max_batch: int = WORKER_BATCH) -> list:
    """The exact argv a host starts a worker with.

    Built in one place so the command a host hashes and the command it runs can
    never describe two different workers. ``-I`` makes the child ignore
    ``PYTHONPATH`` and the environment, ``-B`` writes no bytecode next to it.
    """
    if type(max_batch) is not int or not 1 <= max_batch <= MAX_BATCH:
        raise EmbeddingError('the embedding batch must be bounded and positive')
    return [str(python), '-I', '-B', '-X', 'utf8', '-c', BOOTSTRAP,
            str(root), '--model', str(directory), '--max-batch', str(max_batch)]


def parse_arguments(arguments):
    """Read the child's own argv. Paths and bounds, nothing else."""
    if type(arguments) is not list or not 1 <= len(arguments) <= 16:
        raise EmbeddingError('the worker takes a bounded argument list')
    options = {'model': None, 'max_batch': WORKER_BATCH}
    index = 0
    while index < len(arguments):
        name = arguments[index]
        if name not in {'--model', '--max-batch'} or index + 1 == len(arguments):
            raise EmbeddingError('unknown worker argument: %r' % (name,))
        value = arguments[index + 1]
        if name == '--model':
            if not value:
                raise EmbeddingError('the worker needs the model directory')
            options['model'] = Path(value)
        else:
            if not value.isdigit():
                raise EmbeddingError('the worker batch must be a positive integer')
            batch = int(value)
            if not 1 <= batch <= MAX_BATCH:
                raise EmbeddingError('the worker batch must be bounded and positive')
            options['max_batch'] = batch
        index += 2
    if options['model'] is None:
        raise EmbeddingError('the worker needs the model directory')
    return options


def _write(stream, frame):
    stream.write(json.dumps(frame, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    stream.write(b'\n')
    stream.flush()


def _say(stream, message):
    try:
        stream.write('embedding worker: %s\n' % message)
        stream.flush()
    except (OSError, ValueError):
        pass


def _drain(stream, limit: int = MAX_DRAIN_BYTES) -> bool:
    """Discard the rest of a refused frame, up to a bound.

    Returns whether a line boundary was found: a peer that never ends a line is
    not a peer this worker keeps reading.
    """
    drained = 0
    while drained <= limit:
        rest = stream.readline(limit + 1)
        if not rest or rest.endswith(b'\n'):
            return True
        drained += len(rest)
    return False


class _Worker:
    """The child half: one request per line, one reply per line.

    The provider is built on the first request that needs it, so the worker
    starts instantly and the weights are read exactly once, when an agent first
    asks for a vector. Nothing here re-implements the model, the chunking or the
    identity: the child runs the same :class:`EmbeddingProvider` an in-process
    host would, so the two cannot drift apart.
    """

    def __init__(self, options):
        self.model_directory = options['model']
        self.max_batch = options['max_batch']
        self._provider = None
        self.requests = 0

    def provider(self):
        if self._provider is None:
            from .embedding_provider import EmbeddingProvider
            self._provider = EmbeddingProvider(self.model_directory,
                                               max_batch=self.max_batch)
        return self._provider

    def handle(self, request):
        if type(request) is not dict or type(request.get('op')) is not str:
            raise EmbeddingError('a request is an object with an operation')
        unknown = set(request) - {'id', 'op', 'text', 'texts'}
        if unknown:
            raise EmbeddingError('unknown request fields: %s' % ', '.join(sorted(unknown)))
        op = request['op']
        self.requests += 1
        if op == 'stats':
            provider = self._provider
            return {'protocol': PROTOCOL, 'pid': os.getpid(), 'requests': self.requests,
                    'provider_built': provider is not None,
                    'weights_loaded': provider is not None and provider.loaded,
                    'batch_calls': 0 if provider is None else provider.batch_calls}
        if op == 'identity':
            provider = self.provider()
            return {'protocol': PROTOCOL, 'identity': provider.identity.as_dict(),
                    'key': provider.identity.key(), 'weights_loaded': provider.loaded}
        if op == 'chunk_map':
            text = self._text(request.get('text'))
            return {'rows': self.provider().chunk_map(text)}
        if op == 'embed_query':
            text = self._text(request.get('text'))
            provider = self.provider()
            return {'vector': provider.embed_query(text), 'weights_loaded': provider.loaded}
        if op == 'embed_documents':
            texts = request.get('texts')
            if type(texts) is not list or not texts or len(texts) > MAX_TEXTS:
                raise EmbeddingError('a bounded non-empty list of texts is required')
            provider = self.provider()
            return {'vectors': provider.embed_documents([self._text(text) for text in texts]),
                    'weights_loaded': provider.loaded}
        raise EmbeddingError('unknown operation: %s' % op)

    def _text(self, text):
        if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
            raise EmbeddingError('bounded non-empty UTF-8 text is required')
        return text


def child_main(arguments, *, stdin=None, stdout=None, stderr=None) -> int:
    """The child process's entry point. Returns the process exit status.

    The streams are arguments so the protocol can be driven in-process: every
    refusal below is checked without starting a process, and the real worker
    uses exactly the same code.
    """
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        options = parse_arguments(list(arguments))
    except EmbeddingError as error:
        _say(stderr, 'argument error: %s' % error)
        return 2
    # Offline before anything imports the model stack: a load is a read of the
    # pinned local files, never a download. The thread caps a real worker runs
    # under are set by the host that starts it, in ``EmbeddingWorker.start``:
    # they belong to the process boundary, not to this entry point, which tests
    # also drive in-process.
    os.environ['HF_HUB_OFFLINE'] = '1'
    os.environ['TRANSFORMERS_OFFLINE'] = '1'
    os.environ['TOKENIZERS_PARALLELISM'] = 'false'
    worker = _Worker(options)
    while True:
        raw = stdin.readline(MAX_REQUEST_BYTES + 1)
        if not raw:
            return 0
        if not raw.endswith(b'\n'):
            if not _drain(stdin):
                _say(stderr, 'oversized request frame')
                return 3
            _write(stdout, {'id': None, 'kind': 'frame',
                            'error': 'the request frame exceeded its bound'})
            continue
        try:
            request = json.loads(raw.decode('utf-8'))
        except (ValueError, UnicodeError):
            _write(stdout, {'id': None, 'kind': 'frame',
                            'error': 'the request frame is not JSON'})
            continue
        request_id = request.get('id') if type(request) is dict else None
        try:
            if type(request) is dict and request.get('op') == 'close':
                # A graceful stop: the host asked, so the job is emptied by the
                # child exiting rather than by terminating it.
                _write(stdout, {'id': request_id, 'result': {'closed': True}})
                return 0
            result = worker.handle(request)
        except EmbeddingError as error:
            _write(stdout, {'id': request_id, 'kind': 'refused', 'error': str(error)})
            continue
        except Exception as error:  # A defect in one request is not a dead worker.
            _write(stdout, {'id': request_id, 'kind': 'error',
                            'error': '%s: %s' % (type(error).__name__, str(error)[:500])})
            continue
        _write(stdout, {'id': request_id, 'result': result})


class EmbeddingWorker:
    """The host's handle on one worker process, and its provider.

    It answers the same calls an in-process :class:`EmbeddingProvider` does --
    ``identity``, ``chunk_map``, ``covers``, ``embed_documents``, ``embed_query``
    -- so the managed store can be built over either without a second code path.
    Concurrency is one: a single lock covers starting, every request and closing,
    so two model calls are never in flight at once and a close cannot interleave
    with a request.
    """

    def __init__(self, directory, *, python, root=None, workdir=None,
                 max_batch: int = WORKER_BATCH, memory_mib: int = WORKER_MEMORY_MIB,
                 pids: int = WORKER_PIDS, identity=None, timeout: float = 180.0):
        self.directory = Path(directory)
        self.python = Path(python)
        self.root = Path(DEFAULT_ROOT if root is None else root)
        self.workdir = None if workdir is None else Path(workdir)
        self._owned_workdir = workdir is None
        if (not self.python.is_file() or self.python.suffix.lower() in {'.bat', '.cmd'}
                or not self.root.is_dir() or not self.directory.is_dir()):
            raise EmbeddingError('a host-selected interpreter, root and model directory '
                                 'are required')
        check_limit_ceiling('memory_mib', memory_mib)
        check_limit_ceiling('pids', pids)
        if type(timeout) not in {int, float} or not 0 < timeout <= 3600:
            raise EmbeddingError('the worker timeout must be a bounded positive number')
        self.max_batch, self.memory_mib, self.pids, self.timeout = (
            max_batch, memory_mib, pids, float(timeout))
        # The host verifies the pinned resource itself. The index this host is
        # about to key is keyed by *its* finding, not by what the child reports,
        # and the child's report is compared against it before the first vector.
        document = verify_resource(self.directory)
        self.identity = identity or identity_from_manifest(document)
        if self.identity.revision != document.get('revision'):
            raise EmbeddingError('the declared embedding identity is not this resource')
        self.command = child_command(self.python, self.root, self.directory,
                                     max_batch=max_batch)
        self.provenance = dict(self._identity(),
                               command_sha256=_sha256_text('\0'.join(self.command)),
                               model_files_sha256=self.identity.files_sha256,
                               identity_key=self.identity.key())
        self.batch_calls, self.requests = 0, 0
        self.failure, self.closed, self.receipt = None, False, None
        self._lock = threading.RLock()
        self._tree, self._reader, self._watcher = None, None, None
        self._pending, self._next_id, self._pid = {}, 0, None
        self._limits, self._child_identity = None, None
        self._stderr = bytearray()

    # -- provenance ---------------------------------------------------------- #

    def _identity(self) -> dict:
        """Re-hash the interpreter and the worker script the command names."""
        return {'python_sha256': _sha256_file(self.python),
                'worker_sha256': _sha256_file(WORKER_SCRIPT)}

    def _verify_identity(self):
        actual = self._identity()
        if (actual['python_sha256'] != self.provenance['python_sha256']
                or actual['worker_sha256'] != self.provenance['worker_sha256']):
            raise EmbeddingError('the host-selected interpreter or worker changed')

    # -- lifecycle ----------------------------------------------------------- #

    @property
    def pid(self):
        return self._pid

    def start(self):
        """Own the worker process, and make it declare its identity once.

        Starting is separate from constructing so a host can prove what it has
        not done: nothing spawns, and no weight is read, until this is called.
        """
        with self._lock:
            if self._tree is not None:
                return self
            self._verify_identity()
            directory = self.workdir
            if directory is None:
                directory = Path(tempfile.mkdtemp(prefix='agentguard-embedding-'))
                self.workdir = directory
            elif not directory.is_dir():
                directory.mkdir(parents=True)
            environment = {key: os.environ[key] for key in _STRINGS if key in os.environ}
            environment.update(TEMP=str(directory), TMP=str(directory),
                               HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1',
                               TOKENIZERS_PARALLELISM='false')
            environment.update(THREAD_CAPS)
            tree = ProcessTree(list(self.command), shell=False, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               cwd=str(directory), env=environment,
                               memory_mib=self.memory_mib, pids=self.pids)
            self._tree, self._pid = tree, tree.process.pid
            self._limits = tree.resource_limits()
            self._reader = threading.Thread(target=self._read, daemon=True)
            self._watcher = threading.Thread(target=self._read_stderr, daemon=True)
            self._reader.start()
            self._watcher.start()
            try:
                reported = self._exchange({'op': 'identity'})
            except BaseException:
                self.close()
                raise
            if reported['identity'] != self.identity.as_dict():
                self.close()
                raise EmbeddingError('the worker reports another embedding identity')
            self._child_identity = reported['identity']
            return self

    def close(self):
        """Ask the worker to stop, then confirm the job is empty.

        The receipt is kept as well as returned: ``cleanup_confirmed`` is this
        host's evidence that no descendant of the worker is still running, and a
        close that could not confirm it says so rather than looking successful.
        """
        with self._lock:
            if self.closed:
                return dict(self.receipt or {})
            receipt = {'pid': self._pid, 'returncode': None, 'cleanup_confirmed': False,
                       'peak_memory_bytes': None, 'stderr_bytes': 0}
            try:
                if self._tree is not None:
                    try:
                        self._exchange({'op': 'close'})
                    except EmbeddingError:
                        # A worker that will not answer is still this host's to
                        # terminate; the receipt records which case this was.
                        receipt['graceful'] = False
                    else:
                        receipt['graceful'] = True
                    receipt['peak_memory_bytes'] = self._limits_of_peak()
                    if receipt['graceful']:
                        # Let the worker finish exiting before the job is closed.
                        # Closing the job first would terminate a process that had
                        # already said goodbye, and the receipt would then report
                        # this host's own termination code as the worker's exit.
                        try:
                            self._tree.process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            receipt['graceful'] = False
                    self._tree.close()
                    self._tree.process.wait(timeout=5)
                    receipt['returncode'] = self._tree.process.returncode
                    receipt['cleanup_confirmed'] = bool(self._tree.cleanup_confirmed)
            finally:
                self.closed = True
                receipt['stderr_bytes'] = len(self._stderr)
                self.receipt = receipt
                if self._owned_workdir and self.workdir is not None:
                    shutil.rmtree(self.workdir, ignore_errors=True)
            return dict(receipt)

    def _limits_of_peak(self):
        try:
            return self._tree.resource_limits()['peak_memory_bytes']
        except Exception:
            return None

    def limits(self) -> dict:
        """The kernel's readback of this worker's own job, including its peak.

        The peak is the job's accounting, so it covers the interpreter and every
        descendant it spawned -- the number attachment B0's ceiling is about.
        """
        if self._tree is None:
            raise EmbeddingError('the embedding worker has not started')
        return dict(self._tree.resource_limits())

    def stderr_text(self) -> str:
        return self._stderr.decode('utf-8', 'replace')

    # -- the wire ------------------------------------------------------------ #

    def _read(self):
        try:
            while True:
                raw = self._tree.process.stdout.readline(MAX_FRAME_BYTES + 1)
                if not raw:
                    self.failure = self.failure or 'the embedding worker exited'
                    return
                if not raw.endswith(b'\n'):
                    self.failure = 'the worker frame exceeded its bound'
                    return
                try:
                    reply = json.loads(raw.decode('utf-8'))
                except (ValueError, UnicodeError):
                    # Anything on this pipe that is not a frame is a protocol
                    # break, not a reply to be guessed at.
                    self.failure = 'the worker wrote a frame that is not JSON'
                    return
                if type(reply) is not dict:
                    self.failure = 'the worker wrote a frame that is not an object'
                    return
                waiter = self._pending.get(reply.get('id'))
                if waiter is None:
                    self.failure = 'the worker answered a request this host did not make'
                    return
                waiter.put(reply)
        except (OSError, ValueError):
            self.failure = self.failure or 'the worker output could not be read'
        finally:
            for waiter in list(self._pending.values()):
                try:
                    waiter.put_nowait(None)
                except queue.Full:
                    pass

    def _read_stderr(self):
        # ``os.read``, not ``stream.read``: a buffered read of n bytes waits for
        # all n of them, so a worker that writes one diagnostic line and then
        # waits for its next request would never have that line observed.
        stream = self._tree.process.stderr
        while True:
            try:
                chunk = os.read(stream.fileno(), 4096)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            # Kept, not printed: the child's diagnostics are evidence about this
            # worker, and a progress bar is not a reason to grow without bound.
            room = MAX_STDERR_BYTES - len(self._stderr)
            if room > 0:
                self._stderr.extend(chunk[:room])

    def _exchange(self, payload):
        """Send one request and wait for its reply. The caller holds the lock."""
        if self.failure:
            raise EmbeddingError(self.failure)
        request_id = self._next_id
        self._next_id += 1
        waiter = queue.Queue(maxsize=1)
        frame = json.dumps(dict(payload, id=request_id), ensure_ascii=False,
                           separators=(',', ':')).encode('utf-8')
        if len(frame) > MAX_REQUEST_BYTES:
            raise EmbeddingError('the request frame exceeded its bound')
        self._pending[request_id] = waiter
        try:
            self._tree.process.stdin.write(frame + b'\n')
            self._tree.process.stdin.flush()
        except (OSError, ValueError):
            self._pending.pop(request_id, None)
            self.failure = self.failure or 'the worker pipe is closed'
            raise EmbeddingError(self.failure) from None
        try:
            reply = waiter.get(timeout=self.timeout)
        except queue.Empty:
            self._pending.pop(request_id, None)
            raise EmbeddingError('the embedding worker did not answer within %.0fs'
                                 % self.timeout) from None
        self._pending.pop(request_id, None)
        if reply is None:
            raise EmbeddingError(self.failure or 'the embedding worker stopped')
        if 'error' in reply:
            raise EmbeddingError(reply['error'])
        return reply['result']

    def _request(self, payload):
        with self._lock:
            if self.closed:
                raise EmbeddingError('the embedding worker is closed')
            if self._tree is None:
                self.start()
            self._verify_identity()
            self.requests += 1
            return self._exchange(payload)

    # -- the provider surface ------------------------------------------------ #

    def stats(self) -> dict:
        """What the child reports about itself: built, loaded, calls served."""
        return self._request({'op': 'stats'})

    def chunk_map(self, text) -> list:
        """The windows this text is indexed as, checked to cover it here.

        The check is the host's, against the same free function the in-process
        provider uses: a reply whose windows leave a gap in the original would
        otherwise be stored as an indexed document whose tail was never indexed.
        """
        rows = self._request({'op': 'chunk_map', 'text': self._bounded_text(text)})['rows']
        if type(rows) is not list or not rows or not covers(rows, text):
            raise EmbeddingError('the worker chunk map does not cover the original text')
        return rows

    def embed_documents(self, texts) -> list:
        """Dense vectors for a bounded list of texts, one model batch at a time."""
        if type(texts) not in {list, tuple} or not texts or len(texts) > MAX_TEXTS:
            raise EmbeddingError('a bounded non-empty list of texts is required')
        vectors = []
        for start in range(0, len(texts), self.max_batch):
            batch = [self._bounded_text(text) for text in texts[start:start + self.max_batch]]
            self.batch_calls += 1
            vectors.extend(self._request({'op': 'embed_documents', 'texts': batch})['vectors'])
        self._check_vectors(vectors, len(texts))
        return vectors

    def embed_query(self, text) -> list:
        self.batch_calls += 1
        vector = self._request({'op': 'embed_query',
                                'text': self._bounded_text(text)})['vector']
        self._check_vectors([vector], 1)
        return vector

    def covers(self, rows, text) -> bool:
        """Whether a chunk map reconstructs the text: the host's own check."""
        return covers(rows, text)

    def _bounded_text(self, text):
        if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
            raise EmbeddingError('bounded non-empty UTF-8 text is required')
        return text

    def _check_vectors(self, vectors, expected):
        """A vector counts only if it is the width and norm this index stores."""
        if type(vectors) is not list or len(vectors) != expected:
            raise EmbeddingError('the worker returned the wrong number of vectors')
        for vector in vectors:
            if type(vector) is not list or len(vector) != self.identity.dimensions:
                raise EmbeddingError('the worker returned a vector of the wrong width')
            if any(type(value) not in {int, float} for value in vector):
                raise EmbeddingError('the worker returned a vector that is not numeric')
            norm = sum(float(value) * float(value) for value in vector) ** 0.5
            if abs(norm - 1.0) > 1e-3:
                raise EmbeddingError('the worker returned a vector that is not normalised')


def _sha256_file(path) -> str:
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()
