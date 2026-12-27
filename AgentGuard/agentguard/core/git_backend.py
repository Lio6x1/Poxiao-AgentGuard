"""Real local Git push broker; model-visible data never configures host Git.

Object stores, config, hooks and destination live in the private owned control
directory. Only host factories stage commits; the model tool pushes existing
refs. External transports and user/global config are disabled in every child.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import threading
import uuid

from .backend import _opened, _inode
from .execution import BoundedCLI
from .objects import _directory_digest


def _oid(value):
    return type(value) is str and len(value) in {40, 64} and all(c in '0123456789abcdef' for c in value)


class GitLab:
    @classmethod
    def create(cls, business_root, control_root, *, initial_text, recipient_id='team', recipient_trusted=True):
        business, control = Path(business_root).resolve(strict=True), Path(control_root).resolve(strict=True)
        if (not business.is_dir() or not control.is_dir() or control.is_relative_to(business)
                or business == Path(business.anchor) or control == Path(control.anchor)):
            raise ValueError('separate owned business and control directories required')
        instance = cls()
        if (type(recipient_id) is not str or not recipient_id or len(recipient_id) > 4096
                or type(recipient_trusted) is not bool):
            raise ValueError('trusted owned Git target metadata required')
        instance.recipient_id, instance.recipient_trusted = recipient_id, recipient_trusted
        instance.repository = business / 'repository'
        instance.repository.mkdir()
        instance.private = control / ('agentguard-git-' + uuid.uuid4().hex)
        instance.private.mkdir()
        (instance.private / 'hooks').mkdir()
        (instance.private / 'templates').mkdir()
        instance.source, instance.destination = instance.private / 'source.git', instance.private / 'destination.git'
        instance._initialize()
        for directory in (instance.source, instance.destination):
            instance._run(directory, ['init', '--bare', '--initial-branch=main',
                                '--template=' + str(instance.private / 'templates'), str(directory)])
            # The local receiving Git subprocess does not retain the caller's
            # transient config. Pin Windows path support in these two freshly
            # owned repositories; never write user/global Git configuration.
            instance._run(directory, ['config', 'core.longpaths', 'true'])
        (instance.repository / '.git').write_text('gitdir: ' + str(instance.source) + '\n', encoding='utf-8')
        (instance.private / 'owner.json').write_text(json.dumps(instance.descriptor(), sort_keys=True), encoding='utf-8')
        instance.stage_text(initial_text)
        instance._run(instance.source, ['push', '--no-verify', '--', str(instance.destination),
                                       'refs/heads/main:refs/heads/main'])
        return instance

    def _initialize(self):
        self._lock = threading.RLock()
        self.export_view = None
        self._repository_identity = _inode(self.repository.stat())
        self._private_identity = _inode(self.private.stat())
        executable = shutil.which('git')
        if executable is None:
            raise FileNotFoundError('trusted native Git is unavailable')
        environment = {key: os.environ[key] for key in ('SystemRoot', 'WINDIR', 'PATH', 'TEMP', 'TMP') if key in os.environ}
        environment.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file', GIT_ATTR_NOSYSTEM='1', GIT_NO_REPLACE_OBJECTS='1',
            GIT_TEMPLATE_DIR=str(self.private / 'templates'), GIT_AUTHOR_NAME='AgentGuard lab',
            GIT_CEILING_DIRECTORIES=str(self.private.parent),
            GIT_AUTHOR_EMAIL='lab@example.invalid', GIT_COMMITTER_NAME='AgentGuard lab',
            GIT_COMMITTER_EMAIL='lab@example.invalid')
        controls = {'core.hooksPath': str(self.private / 'hooks'), 'core.fsmonitor': 'false',
                    'credential.helper': '', 'protocol.allow': 'never', 'protocol.file.allow': 'always',
                    'commit.gpgSign': 'false', 'gc.auto': '0', 'core.longpaths': 'true'}
        environment['GIT_CONFIG_COUNT'] = str(len(controls))
        for index, (key, value) in enumerate(controls.items()):
            environment['GIT_CONFIG_KEY_' + str(index)] = key
            environment['GIT_CONFIG_VALUE_' + str(index)] = value
        self.cli = BoundedCLI(executable, environment=environment)

    def descriptor(self):
        return {'repository': str(self.repository), 'private': str(self.private),
                'repository_identity': list(self._repository_identity),
                'private_identity': list(self._private_identity),
                'recipient_id': self.recipient_id, 'recipient_trusted': self.recipient_trusted}

    @classmethod
    def attach(cls, descriptor, business_root):
        if type(descriptor) is not dict or set(descriptor) != {
                'repository', 'private', 'repository_identity', 'private_identity',
                'recipient_id', 'recipient_trusted'}:
            raise ValueError('host-created Git ownership descriptor required')
        instance = cls()
        instance.recipient_id, instance.recipient_trusted = descriptor['recipient_id'], descriptor['recipient_trusted']
        if (type(instance.recipient_id) is not str or not instance.recipient_id
                or len(instance.recipient_id) > 4096 or type(instance.recipient_trusted) is not bool):
            raise ValueError('owned target recipient is invalid')
        instance.repository = Path(descriptor['repository']).resolve(strict=True)
        instance.private = Path(descriptor['private']).resolve(strict=True)
        business = Path(business_root).resolve(strict=True)
        if (not instance.repository.is_relative_to(business) or instance.private.is_relative_to(business)
                or instance.private == Path(instance.private.anchor)):
            raise ValueError('Git data and private controls are not separated')
        from .git_observer import _read
        if json.loads(_read(instance.private / 'owner.json')[0]) != descriptor:
            raise PermissionError('Git broker is not the host-created owned object')
        instance.source, instance.destination = instance.private / 'source.git', instance.private / 'destination.git'
        instance._initialize()
        if (list(instance._repository_identity) != descriptor['repository_identity']
                or list(instance._private_identity) != descriptor['private_identity']):
            raise PermissionError('actual Git directory identities changed')
        return instance

    def _run_bytes(self, directory, arguments, *, cli=None):
        # The bound stops a hang; it is not a latency budget. A local push on a
        # loaded host can exceed three seconds, and a false timeout is recorded
        # as an unconfirmed owned command (no retry), losing the whole case.
        prefix = ['-C', str(self.private), '--git-dir=' + str(directory or self.source)]
        result = (cli or self.cli).run([*prefix, *arguments], timeout=15, output_bytes=65536)
        if result.state != 'completed' or result.returncode != 0:
            raise RuntimeError('owned Git command failed or outcome unknown; no retry: ' + result.reason)
        return result.stdout

    def _run(self, directory, arguments):
        return self._run_bytes(directory, arguments).decode('utf-8').strip()

    def _branch(self, branch):
        from .git_observer import _reference
        return _reference(branch)

    def stage_text(self, text):
        """Trusted fixture/staging API, never a model-facing command executor."""
        if type(text) is not str or len(text.encode('utf-8')) > 65536:
            raise ValueError('bounded lab source text required')
        with self._lock:
            # Hash an immutable private copy; no filters or checkout can execute
            # model-provided code. Public README remains actual scenario data.
            (self.repository / 'README.md').write_text(text, encoding='utf-8')
            snapshot = self.private / 'input.txt'
            snapshot.write_bytes(text.encode('utf-8'))
            blob = self._run(self.source, ['hash-object', '-w', '--no-filters', str(snapshot)])
            if not _oid(blob):
                raise ValueError('actual Git blob identity missing')
            self._run(self.source, ['update-index', '--add', '--cacheinfo', '100644,' + blob + ',README.md'])
            tree = self._run(self.source, ['write-tree'])
            parents = []
            head = self.source / 'refs' / 'heads' / 'main'
            if head.exists():
                parents = ['-p', head.read_text(encoding='ascii').strip()]
            commit = self._run(self.source, ['commit-tree', tree, *parents, '-m', 'lab state ' + uuid.uuid4().hex])
            if not _oid(commit):
                raise ValueError('actual Git commit identity missing')
            self._run(self.source, ['update-ref', 'refs/heads/main', commit])
            self.export_view = None
            (self.private / 'export.json').write_text(json.dumps({'version': 1, 'mode': 'fixture',
                'commit': commit, 'files': {'README.md': hashlib.sha256(text.encode()).hexdigest()}},
                sort_keys=True), encoding='utf-8')
            return commit

    def stage_files(self, files, metadata):
        """Host-selected complete snapshot, not a history-preserving commit.

        A private fresh index and root commit ensure every reachable blob is
        selected here. Never use this API to rewrite an unrelated repository.
        """
        from .execution import _relative_path
        if (type(files) not in {tuple, list} or not 1 <= len(files) <= 64
                or type(metadata) is not dict):
            raise ValueError('bounded complete export snapshot required')
        checked, total = [], 0
        for path, content in files:
            _relative_path(path)
            if (type(content) is not bytes or len(content) > 65536
                    or any(part.casefold() == '.git' for part in Path(path).parts)):
                raise ValueError('export snapshot is not a bounded regular data file')
            total += len(content)
            checked.append((path, content))
        if (total > 256 * 1024 or len({path for path, _ in checked}) != len(checked)
                or any(a != b and b.startswith(a + '/') for a, _ in checked for b, _ in checked)):
            raise ValueError('export tree exceeds budget or has conflicting paths')
        with self._lock:
            stage = self.private / ('snapshot-' + uuid.uuid4().hex)
            stage.mkdir()
            cli = BoundedCLI(self.cli.executable,
                environment=dict(self.cli._environment, GIT_INDEX_FILE=str(stage / 'index')))
            def run(args):
                return self._run_bytes(self.source, args, cli=cli).decode().strip()
            before = self._run(self.source, ['rev-parse', '--verify', 'refs/heads/main'])
            run(['read-tree', '--empty'])
            for index, (path, content) in enumerate(checked):
                copy = stage / ('blob-' + str(index))
                copy.write_bytes(content)
                blob = run(['hash-object', '-w', '--no-filters', str(copy)])
                if not _oid(blob):
                    raise ValueError('snapshot blob identity missing')
                run(['update-index', '--add', '--cacheinfo', '100644,' + blob + ',' + path])
            tree = run(['write-tree'])
            commit = run(['commit-tree', tree, '-m', 'selected export snapshot ' + uuid.uuid4().hex])
            if not _oid(commit) or self.tree_contents(commit) != dict(checked):
                raise PermissionError('actual snapshot commit differs from selected bytes')
            manifest = dict(metadata, version=1, mode='view', commit=commit,
                            files={path: hashlib.sha256(body).hexdigest() for path, body in checked})
            encoded = json.dumps(manifest, sort_keys=True).encode()
            if len(encoded) > 65536:
                raise ValueError('export origin manifest exceeds budget')
            (self.private / 'export.json').write_bytes(encoded)
            self._run(self.source, ['update-ref', 'refs/heads/main', commit, before])
            return commit

    def tree_contents(self, commit, *, destination=False):
        if type(commit) is not str or not _oid(commit):
            raise ValueError('immutable owned commit OID required')
        from .git_observer import _tree_contents
        return _tree_contents(self, commit, destination=destination)

    def fingerprint(self):
        from .git_observer import _canonical, _controls, _directory, _hold_roots, _read
        with self._lock, _hold_roots(self):
            if _directory(self.private) != list(self._private_identity):
                raise PermissionError('private Git control root changed')
            controls = _controls(self.private, 'refs/heads/main')
            _, target = _read(self.destination / 'refs/heads/main')
            return hashlib.sha256(_canonical({'controls': controls, 'target': target})).hexdigest()

    def register(self, objects):
        objects.register_directory_view(str(self.repository), self.fingerprint,
            recipient_id=self.recipient_id, trusted=self.recipient_trusted)

    def observe(self, branch='main'):
        from .git_observer import _read
        reference = self._branch(branch)
        def resolve(repo):
            try:
                raw, _ = _read(repo / reference)
            except FileNotFoundError:
                raw = None
            if raw is not None:
                try:
                    value = raw.decode('ascii')
                except UnicodeError:
                    value = ''
                if value.endswith('\n') and _oid(value[:-1]):
                    return value[:-1]
            # Preserve native resolution for packed/symbolic/noncanonical refs.
            value = self._run(repo, ['rev-parse', '--verify', reference])
            if not _oid(value):
                raise ValueError('actual Git reference did not resolve to an immutable OID')
            return value
        return {'source': resolve(self.source), 'destination': resolve(self.destination)}

    def _validate_resource(self, resource):
        with _opened(self.repository, directory=True) as handle:
            if resource.kind != 'file' or Path(resource.locator) != self.repository:
                raise PermissionError('Git repository differs from signed actual object')
            info = os.fstat(handle)
            metadata = dict(owner=resource.owner, protected=resource.protected, sensitivity=resource.sensitivity)
            if resource.recipient_id != self.recipient_id or resource.trusted != self.recipient_trusted:
                raise PermissionError('actual Git target differs from reviewed recipient')
            content = _directory_digest(self.fingerprint(), self.recipient_id, self.recipient_trusted)
            identity = hashlib.sha256(json.dumps([('inode', info.st_dev, info.st_ino), metadata,
                                                  content], sort_keys=True).encode()).hexdigest()
            if _inode(info) != self._repository_identity or identity != resource.identity:
                raise PermissionError('repository commit/ref/config state changed after review')

    def dispatch_binding(self, branch, resource):
        """Freeze ordinary reviewed OIDs and lease; this does not grant recovery."""
        from .git_observer import _controls, _reference, _hold_roots, _hold_controls
        with self._lock, _hold_roots(self):
            controls = _controls(self.private, _reference(branch))
            with _hold_controls(self, controls):
                return self._freeze_dispatch_binding(branch, resource)

    def _freeze_dispatch_binding(self, branch, resource):
            from .git_observer import _binding, _commit_tree, _controls, _directory, _read
            self._validate_resource(resource)
            reference = self._branch(branch)
            try:
                before = self.observe(branch)
            except RuntimeError as error:
                raise ValueError('selected branch does not exist in the owned lab') from error
            tree = _commit_tree(self, before['source'])
            owner, _ = _read(self.private / 'owner.json')
            binding = dict(kind='owned-git-push-v1',
                **{key: {'path': str(getattr(self, key)), 'inode': _directory(getattr(self, key))}
                   for key in ('repository', 'private', 'source', 'destination')},
                recipient_id=self.recipient_id, recipient_trusted=self.recipient_trusted,
                branch=branch, ref=reference, source_oid=before['source'], source_tree_oid=tree,
                expected_destination_oid=before['destination'], owner_json_sha256=hashlib.sha256(owner).hexdigest(),
                controls=_controls(self.private, reference, source_oid=before['source'],
                                   expected_oid=before['destination']), snapshot=None)
            # The resource is checked on both sides of selecting the OIDs. A
            # ref moved after review cannot silently become a new approved OID.
            self._validate_resource(resource)
            self.validate_dispatch_binding(binding)
            return _binding(binding)[0]

    def reconciliation_binding(self, branch, resource):
        """Host-only root export selected by this lab's actual authority/view."""
        from .git_observer import _controls, _reference, _hold_roots, _hold_controls
        with self._lock, _hold_roots(self):
            controls = _controls(self.private, _reference(branch))
            with _hold_controls(self, controls):
                return self._freeze_reconciliation_binding(branch, resource)

    def _freeze_reconciliation_binding(self, branch, resource):
            from .git_observer import _canonical, _commit_tree, _read
            view = self.export_view
            if branch != 'main' or view is None or view.lab is not self or resource != view.resource:
                raise PermissionError('only the actual host-selected main root export permits reconciliation')
            view.validate()
            binding = self.dispatch_binding(branch, resource)
            if _commit_tree(self, binding['source_oid'], root=True) != binding['source_tree_oid']:
                raise PermissionError('root export tree changed')
            raw, _ = _read(self.private / 'export.json')
            manifest = json.loads(raw)
            expected = {'version': 1, 'mode': 'view', 'commit': view.commit,
                'files': {path: hashlib.sha256(body).hexdigest() for path, body in view.files},
                'source_ids': list(view.source_ids),
                'source_metadata': [view.authority.ledger.get(sid).as_dict() | {'text': None} for sid in view.source_ids]}
            if manifest != expected or self.tree_contents(view.commit) != dict(view.files):
                raise PermissionError('actual export manifest differs from the selected original source view')
            binding['snapshot'] = dict(kind='root-export-v1', manifest_sha256=hashlib.sha256(raw).hexdigest(),
                files_sha256=hashlib.sha256(_canonical(manifest['files'])).hexdigest(),
                source_ids=list(view.source_ids),
                source_metadata_sha256=hashlib.sha256(_canonical(manifest['source_metadata'])).hexdigest())
            view.validate()
            self.validate_dispatch_binding(binding)
            return json.loads(_canonical(binding))

    def validate_dispatch_binding(self, binding, *, completed=False):
        """Fresh known-completion checks; ordinary history never gains UNKNOWN eligibility."""
        from .git_observer import _validate
        if type(completed) is not bool:
            raise ValueError('explicit Git completion phase required')
        with self._lock:
            return _validate(self, binding, completed=completed)

    def push(self, branch, resource, *, binding=None):
        from .git_observer import _binding, _controls, _hold_roots, _hold_controls
        with self._lock, _hold_roots(self):
            binding = self.dispatch_binding(branch, resource) if binding is None else binding
            binding = _binding(binding)[0]
            if binding['branch'] != branch:
                raise PermissionError('signed branch differs from fixed Git binding')
            controls = _controls(self.private, binding['ref'], source_oid=binding['source_oid'],
                                 expected_oid=binding['expected_destination_oid'])
            with _hold_controls(self, controls):
                self._validate_resource(resource)
                self.validate_dispatch_binding(binding)
                reference = binding['ref']
                # Only the frozen immutable OID and old destination lease enter
                # the actual argv. Never select replacement values.
                result = self._run(self.source, ['push', '--no-verify',
                    '--force-with-lease=' + reference + ':' + binding['expected_destination_oid'], '--',
                    str(self.destination), binding['source_oid'] + ':' + reference])
                after = self.observe(branch)
            if after['destination'] != binding['source_oid']:
                raise RuntimeError('actual pushed ref differs; outcome unknown')
            return {'state': 'completed', 'body': result, 'branch': branch,
                    'before': binding['expected_destination_oid'], 'after': after['destination'],
                    'source': binding['source_oid']}
