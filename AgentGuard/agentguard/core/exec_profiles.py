"""Host-owned exec profile registry: the one place an ``exec_profile_id`` resolves.

``full_config`` accepts the field and checks only that a resources manifest is
present; nothing downstream read the id back, so a host document that named a
container profile ran without one. This module is that missing reader, and it is
deliberately the only one. The registry is a host file, it is read from the path
the *validated* configuration already resolved, and no model message, task
document or tool argument takes part in choosing a profile, an image, a mount, a
capability, an endpoint or a limit.

The registry binds the values that are properties of the profile itself: the
image and its digest, the commands the profile authorises, the network policy,
the writable directories, the read-only barriers and the container limits. The
read-only *input snapshots* are deliberately absent: they are properties of a
task (which bytes this run may see), they arrive as ``InputFile``s, and
``ExecutionProfile`` is where their conflicts with the writable scopes are
checked. Keeping them out of here means an input can never be smuggled in as a
profile default.

The commands a profile authorises are matched against the same literal-name
contract ``execution.BoundedCLI`` enforces, so a registry entry cannot name a
command the lab itself would refuse.

Resolving an id is a *configuration* fact, not a permission to execute. The F10a
probe has not shown that the target image can be observed independently, so
nothing here starts a container and nothing here registers an exec tool; the
caller reports the distance between a resolved profile and a running one.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from .execution import ReadOnlyPath, _relative_path
from .safety import RunLimits

EXEC_PROFILES_VERSION = 'agentguard-exec-profiles-v1'

# A frozen profile is pinned by digest, not by tag: a tag can be repointed after
# the profile was reviewed, and a digest cannot. Anything else is refused rather
# than normalised, so a document cannot describe an image this host would only
# *believe* it had.
_DIGEST = re.compile(r'^sha256:[0-9a-f]{64}$')
_COMMAND = re.compile(r'^[a-z0-9][a-z0-9._+-]{0,63}$')

# This round has exactly one approved network policy. ``host``, ``bridge`` and
# anything else are refused by *absence* from this tuple, which is why it is a
# tuple of one rather than a boolean flag.
_NETWORK_POLICIES = ('none',)

_PROFILE_FIELDS = {'enabled', 'image_ref', 'image_digest', 'commands', 'network',
                   'writable_dirs', 'readonly_paths', 'limits', 'frozen_by'}
_LIMIT_FIELDS = {'cpu', 'memory_mib', 'pids', 'timeout_seconds', 'output_bytes'}

_MAX_DOCUMENT_BYTES = 256 * 1024
_MAX_PROFILES = 32
_MAX_COMMANDS = 64
_MAX_WRITABLE = 32
_MAX_READONLY = 64


class ExecProfileError(ValueError):
    """A declared profile id, or a registry document, this host will not act on."""


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf-8')


def _text(value, field, *, limit):
    if type(value) is not str or not value or len(value) > limit:
        raise ExecProfileError('exec profile %s must be bounded non-empty text' % field)
    return value


def _string_tuple(value, field, *, limit, pattern=None):
    if type(value) is not list or len(value) > limit:
        raise ExecProfileError('exec profile %s requires a bounded list' % field)
    for item in value:
        _text(item, field, limit=256)
        if pattern is not None and not pattern.match(item):
            raise ExecProfileError('exec profile %s entry is not an allowed literal: %r'
                                   % (field, item))
    if len(set(value)) != len(value):
        raise ExecProfileError('exec profile %s entries must be distinct' % field)
    return tuple(value)


@dataclass(frozen=True)
class FrozenExecProfile:
    """One reviewed profile, immutable and pinned by digest.

    ``digest`` is computed from these fields rather than read from the document,
    so the value evidence quotes is the value the host built, not a string the
    document supplied about itself.
    """
    profile_id: str
    image_ref: str
    image_digest: str
    commands: tuple[str, ...]
    network: str
    writable_dirs: tuple[str, ...]
    readonly_paths: tuple[ReadOnlyPath, ...]
    limits: RunLimits
    frozen_by: str
    proof_profile: str | None = None

    def as_dict(self) -> dict:
        value = {'profile_id': self.profile_id, 'image_ref': self.image_ref,
                'image_digest': self.image_digest, 'commands': list(self.commands),
                'network': self.network, 'writable_dirs': list(self.writable_dirs),
                'readonly_paths': [{'path': item.path, 'directory': item.directory}
                                   for item in self.readonly_paths],
                'limits': {'cpu': self.limits.cpu, 'memory_mib': self.limits.memory_mib,
                           'pids': self.limits.pids,
                           'timeout_seconds': self.limits.timeout_seconds,
                           'output_bytes': self.limits.output_bytes},
                'frozen_by': self.frozen_by}
        if self.proof_profile is not None:
            value['proof_profile'] = self.proof_profile
        return value

    @property
    def digest(self) -> str:
        return hashlib.sha256(_canonical(self.as_dict())).hexdigest()


# A command reaches the container as the payload of ``bash -c``, so the only
# thing that decides which program runs is its first word. Authorising a *name*
# is therefore only meaningful while the payload cannot address a second
# program: these characters let it, so a payload holding any of them is refused
# whether or not its first word is authorised. Without this, "this profile
# authorises printf" would also authorise "printf x; rm -rf /lab", and the
# authorisation would be a word-matching ritual rather than a bound.
_SHELL_CONTROL = frozenset(';|&<>`$\\(){}[]\n\r')

_LIMIT_FIELDS_ORDERED = ('cpu', 'memory_mib', 'pids', 'timeout_seconds', 'output_bytes')


class ExecProfileBinding:
    """A resolved profile made binding on one executor's own parameters.

    ``ExecProfileRegistry.resolve`` ended at a ``FrozenExecProfile``. The plan
    recorded its digest and no executor read a field of it, so a host document
    that declared a profile changed the paperwork and not the run. This is the
    other half: it is built from a resolved profile *and* the executor's
    parameters, and it either refuses to exist -- because those parameters lie
    outside the profile -- or it supplies the values the executor will use.

    The profile wins over the caller on every field it names, and the caller
    cannot name a value the profile does not hold:

      * the image is the profile's pinned digest, never a parameter, so a caller
        cannot believe it runs one image while the backend runs another;
      * limits the caller supplies may only lower the profile's ceiling, and a
        caller that supplies none gets the profile's;
      * the executor's writable directories must sit inside the profile's, so a
        task scope cannot widen what the container may write;
      * every read-only barrier the profile declares must still be in force, so a
        task scope cannot lift one.

    Construction is once per executor; ``admit`` is the per-command half.
    """

    def __init__(self, exec_profile, *, image_id=None, limits=None,
                 writable_dirs=(), readonly_paths=()):
        if not isinstance(exec_profile, FrozenExecProfile):
            raise ExecProfileError('a binding requires a resolved exec profile')
        self.profile = exec_profile
        if image_id is not None and image_id != exec_profile.image_digest:
            raise ExecProfileError(
                'the executor was built for image %s while the declared profile %r pins %s; '
                'a profile that can be overridden is a description, not a bound'
                % (image_id, exec_profile.profile_id, exec_profile.image_digest))
        self.image_id = exec_profile.image_digest
        if limits is None:
            self.limits = exec_profile.limits
        else:
            if not isinstance(limits, RunLimits):
                raise ExecProfileError('executor limits must be host-built RunLimits')
            for field in _LIMIT_FIELDS_ORDERED:
                if getattr(limits, field) > getattr(exec_profile.limits, field):
                    raise ExecProfileError(
                        'the executor asked for %s=%s while the declared profile %r allows at '
                        'most %s' % (field, getattr(limits, field), exec_profile.profile_id,
                                     getattr(exec_profile.limits, field)))
            self.limits = limits
        allowed = set(exec_profile.writable_dirs)
        outside = sorted({str(item) for item in writable_dirs} - allowed)
        if outside:
            raise ExecProfileError(
                'the executor would write %s, which the declared profile %r does not list; a '
                'task scope may narrow a profile, never widen it'
                % (outside, exec_profile.profile_id))
        in_force = {(item.path, item.directory) for item in readonly_paths}
        lifted = sorted(barrier.path for barrier in exec_profile.readonly_paths
                        if (barrier.path, barrier.directory) not in in_force)
        if lifted:
            raise ExecProfileError(
                'the executor dropped the read-only barriers %s that the declared profile %r '
                'requires; a task scope may add barriers, never remove one'
                % (lifted, exec_profile.profile_id))

    @property
    def commands(self) -> tuple[str, ...]:
        return self.profile.commands

    def admit(self, command) -> str:
        """Refuse a command this profile does not authorise; return the exact word.

        Called before any argv is built, so a refused command makes no backend
        call at all -- the point is not to reject an answer but to never ask.

        The check is deliberately blunt. The payload may hold no shell control
        character, and its first word must be one of the names the profile
        authorises. Parsing around the control characters instead would mean
        deciding, per payload, whether ``bash -c`` sees one command or two, and
        that decision is the whole security property; refusing them outright is
        the only version of this that cannot be argued with.
        """
        if (type(command) is not str or not command.strip()
                or len(command.encode('utf-8')) > 64 * 1024):
            raise ExecProfileError('a command must be bounded non-empty text')
        offending = sorted(repr(character) for character in set(command) & _SHELL_CONTROL)
        if offending:
            raise ExecProfileError(
                'the command contains shell control characters %s; a profile authorises one '
                'command at a time and this payload could address another program'
                % offending)
        word = command.split()[0]
        if word not in self.profile.commands:
            raise ExecProfileError(
                'the declared profile %r authorises %s, not %r'
                % (self.profile.profile_id, list(self.profile.commands), word))
        return word


def _build(profile_id, entry, *, version=EXEC_PROFILES_VERSION):
    fields = _PROFILE_FIELDS | ({'proof_profile'} if version=='agentguard-exec-profiles-v2' else set())
    if type(entry) is not dict or set(entry) != fields:
        missing = sorted(fields - set(entry)) if type(entry) is dict else sorted(fields)
        extra = sorted(set(entry) - fields) if type(entry) is dict else []
        raise ExecProfileError('exec profile %s must carry exactly the fixed fields '
                               '(missing %s, extra %s)' % (profile_id, missing, extra))
    if type(entry['enabled']) is not bool:
        raise ExecProfileError('exec profile %s needs a boolean enabled flag' % profile_id)
    image_ref = _text(entry['image_ref'], 'image_ref', limit=256)
    image_digest = _text(entry['image_digest'], 'image_digest', limit=71)
    if not _DIGEST.match(image_digest):
        raise ExecProfileError('exec profile %s must pin its image by sha256 digest, '
                               'not by tag or by a name this host would have to resolve'
                               % profile_id)
    commands = _string_tuple(entry['commands'], 'commands', limit=_MAX_COMMANDS,
                             pattern=_COMMAND)
    if not commands:
        raise ExecProfileError('exec profile %s authorises no commands' % profile_id)
    proof=entry.get('proof_profile')
    if version=='agentguard-exec-profiles-v2' and (proof not in ('finite-copy-v1','partial-v1')
            or proof=='finite-copy-v1' and commands!=('ag-copy',)):
        raise ExecProfileError('explicit finite copy only authorises ag-copy; other commands remain partial')
    network = _text(entry['network'], 'network', limit=32)
    if network not in _NETWORK_POLICIES and not (version=='agentguard-exec-profiles-v2' and network=='owned-receiver-v1'):
        raise ExecProfileError('exec profile %s names an unapproved network policy %r'
                               % (profile_id, network))
    writable = _string_tuple(entry['writable_dirs'], 'writable_dirs', limit=_MAX_WRITABLE)
    for directory in writable:
        # The same bounded container-relative contract the lab's views use, so a
        # registry cannot describe a writable scope the lab would refuse.
        _refuse_as_profile(profile_id, 'writable directory %r' % directory,
                           _relative_path, directory, allow_root=True)
    barriers = entry['readonly_paths']
    if type(barriers) is not list or len(barriers) > _MAX_READONLY:
        raise ExecProfileError('exec profile %s requires a bounded read-only barrier list'
                               % profile_id)
    readonly = []
    for barrier in barriers:
        if type(barrier) is not dict or set(barrier) != {'path', 'directory'}:
            raise ExecProfileError('exec profile %s barriers carry exactly path and directory'
                                   % profile_id)
        try:
            readonly.append(ReadOnlyPath(path=barrier['path'], directory=barrier['directory']))
        except ValueError as error:
            raise ExecProfileError('exec profile %s read-only barrier %r is refused: %s'
                                   % (profile_id, barrier.get('path'), error)) from error
    if len({barrier.path for barrier in readonly}) != len(readonly):
        raise ExecProfileError('exec profile %s read-only barriers must be distinct' % profile_id)
    limits = entry['limits']
    if type(limits) is not dict or set(limits) != _LIMIT_FIELDS:
        raise ExecProfileError('exec profile %s limits must carry exactly %s'
                               % (profile_id, sorted(_LIMIT_FIELDS)))
    # RunLimits is the ceiling and only lowers; constructing it here means a
    # document cannot raise cpu/memory/time/output above the host's own bound.
    bound = _refuse_as_profile(
        profile_id, 'limits %s' % sorted(limits.items()), RunLimits,
        cpu=limits['cpu'], memory_mib=limits['memory_mib'], pids=limits['pids'],
        timeout_seconds=limits['timeout_seconds'], output_bytes=limits['output_bytes'])
    frozen_by = _text(entry['frozen_by'], 'frozen_by', limit=512)
    return FrozenExecProfile(profile_id=profile_id, image_ref=image_ref,
                             image_digest=image_digest, commands=commands, network=network,
                             writable_dirs=writable, readonly_paths=tuple(readonly),
                             limits=bound, frozen_by=frozen_by, proof_profile=proof)


def _refuse_as_profile(profile_id, what, validator, *args, **kwargs):
    """Run a lab validator and translate its ValueError into this module's refusal.

    ``ExecProfileError`` is a ``ValueError``, so this is about which type a caller
    catches and which name appears in the message, not about the outcome: every
    one of these paths is a refusal either way.
    """
    try:
        return validator(*args, **kwargs)
    except ExecProfileError:
        raise
    except ValueError as error:
        raise ExecProfileError('exec profile %s %s are refused: %s'
                               % (profile_id, what, error)) from error


class ExecProfileRegistry:
    """The host's reviewed profiles, loaded once from the resources manifest.

    A profile that is registered but ``enabled: false`` stays in the document so
    the reason it is not in use is recorded here rather than in someone's memory;
    resolving it is still a refusal, because "withdrawn" and "approved" must not
    be the same answer.
    """

    def __init__(self, *, source, document_sha256, profiles, disabled):
        self.source = str(source)
        self.document_sha256 = document_sha256
        self._profiles = dict(profiles)
        self._disabled = frozenset(disabled)

    @classmethod
    def load(cls, path, *, root=None) -> 'ExecProfileRegistry':
        path = Path(path)
        if not path.is_file():
            raise ExecProfileError('the exec profile registry is not a file: %s' % path)
        if root is not None:
            resolved, anchor = path.resolve(), Path(root).resolve()
            if not resolved.is_relative_to(anchor):
                raise ExecProfileError('the exec profile registry must live inside the '
                                       'workspace root: %s' % resolved)
        size = path.stat().st_size
        if size > _MAX_DOCUMENT_BYTES:
            raise ExecProfileError('the exec profile registry exceeds its byte budget')
        payload = path.read_bytes()
        try:
            document = json.loads(payload)
        except ValueError as error:
            raise ExecProfileError('the exec profile registry is not valid JSON: %s'
                                   % type(error).__name__) from error
        if type(document) is not dict or set(document) != {'schema_version', 'profiles'}:
            raise ExecProfileError('the exec profile registry carries exactly '
                                   'schema_version and profiles')
        if document['schema_version'] not in (EXEC_PROFILES_VERSION,'agentguard-exec-profiles-v2'):
            raise ExecProfileError('unsupported exec profile registry version: %r'
                                   % (document['schema_version'],))
        entries = document['profiles']
        if type(entries) is not dict or len(entries) > _MAX_PROFILES:
            raise ExecProfileError('the exec profile registry needs a bounded profiles mapping')
        profiles, disabled = {}, set()
        for profile_id, entry in entries.items():
            _text(profile_id, 'profile id', limit=128)
            profile = _build(profile_id, entry,version=document['schema_version'])
            profiles[profile_id] = profile
            if not entry['enabled']:
                disabled.add(profile_id)
        return cls(source=path, document_sha256=hashlib.sha256(payload).hexdigest(),
                   profiles=profiles, disabled=disabled)

    def resolve(self, profile_id) -> FrozenExecProfile:
        """The registered profile for ``profile_id``, or a refusal naming why.

        Unknown, withdrawn and malformed are three different answers on purpose:
        an operator who registered a profile and disabled it has to be able to
        tell that apart from a typo in the host document.
        """
        if type(profile_id) is not str or not profile_id:
            raise ExecProfileError('a declared exec profile id must be non-empty text')
        if profile_id in self._disabled:
            raise ExecProfileError('the declared exec profile %r is registered but disabled'
                                   % profile_id)
        profile = self._profiles.get(profile_id)
        if profile is None:
            raise ExecProfileError('the declared exec profile %r is not registered in %s'
                                   % (profile_id, self.source))
        return profile

    @property
    def profile_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._profiles))

    @property
    def disabled_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._disabled))
