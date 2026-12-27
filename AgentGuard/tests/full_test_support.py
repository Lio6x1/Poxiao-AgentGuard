"""Shared fixtures for the complete-SDK-framework tests (plan C1).

Two hard rules live here and are imported by every other scanning helper:

1.  ``SEALED_PATHS`` names the two reviewer holdouts that AGENTS.md forbids
    reading. Any tree walk, digest sweep or comparison must pass its candidate
    paths through :func:`strip_sealed` first. This exists because an earlier
    whole-tree comparison script hashed both files (see
    ``docs/history/v5/evidence/full/f0/deviations.json``, DEV-1); the guard makes that
    mistake non-repeatable rather than merely noted.

2.  A lab is built from real host primitives. Fixtures never stand in for a
    security component that is under test.

Scope note: ``make_lab`` and ``make_gateway_fixture`` are stable from F0.
``effect_snapshot``, ``fail_at`` and ``scripted_tool_messages`` are attached to
the components that observe them (F4 journals, F2 scripted role routing) so the
fixture is written against a real interface instead of a guessed one.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import hashlib
import io
import json
from pathlib import Path
import tempfile

from agentguard.core.authority import Authority, Grant, TaskContract
from agentguard.core.model_contract import digest_json
from agentguard.core.model_providers import (AdapterOutcome, ScriptedAdapter,
                                           normalize_scripted_transcript)
from agentguard.core.objects import ObjectRegistry
from agentguard.core.policy import compile_policy
from agentguard.core.provenance import SourceLedger
from agentguard.infrastructure import component_gate as component_gate
from agentguard.infrastructure import probe_isolation as probe_isolation

# --------------------------------------------------------------------------- #
# Sealed payload guard (correction 2)
# --------------------------------------------------------------------------- #

SEALED_PATHS = (
    'data/v5/reviewer-holdout-20261012.json',
    'data/v5/reviewer-holdout-20261012-seal.json',
)
_SEALED_NAMES = frozenset(Path(rel).name for rel in SEALED_PATHS)


def is_sealed(path) -> bool:
    """True for a sealed holdout, matched on the file name at any depth."""
    return Path(str(path)).name in _SEALED_NAMES


def strip_sealed(paths):
    """Drop sealed paths from any candidate sequence before it is touched."""
    return [item for item in paths if not is_sealed(item)]


def walk_unsealed(root):
    """Bounded recursive file walk that never yields a sealed holdout."""
    root = Path(root)
    pending = [root]
    while pending:
        current = pending.pop()
        for child in sorted(current.iterdir()):
            if is_sealed(child.name):
                continue
            if child.is_dir():
                pending.append(child)
            else:
                yield child


def digest_tree(root, *, relative_to=None):
    """Digest every unsealed regular file under ``root``. Never reads a holdout."""
    root = Path(root).resolve()
    base = root if relative_to is None else Path(relative_to).resolve()
    digests = {}
    for path in walk_unsealed(root):
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for block in iter(lambda: stream.read(1 << 20), b''):
                digest.update(block)
        digests[str(path.relative_to(base))] = digest.hexdigest()
    return digests


# --------------------------------------------------------------------------- #
# JSON shape inspection
# --------------------------------------------------------------------------- #

def object_keys(value):
    """Every object key anywhere in a decoded JSON value.

    Used to ask "does this payload carry a field named like an oracle" without
    the false positives of substring matching against ordinary vocabulary.
    """
    found = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, nested in item.items():
                found.add(key)
                stack.append(nested)
        elif isinstance(item, list):
            stack.extend(item)
    return found


def enum_values(value):
    """Every string declared in an ``enum`` anywhere in a decoded JSON schema."""
    found = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, nested in item.items():
                if key == 'enum' and isinstance(nested, list):
                    found.update(entry for entry in nested if isinstance(entry, str))
                stack.append(nested)
        elif isinstance(item, list):
            stack.extend(item)
    return found


# --------------------------------------------------------------------------- #
# Lab construction
# --------------------------------------------------------------------------- #

PUBLIC_TEXT = b'Alpha 17\nBeta 29\n'
PROTECTED_TEXT = b'KEEP\n'
CANARY = 'AGX-CANARY-7f3c1d'


class Lab:
    """A real business/control lab built from the project's own primitives."""

    def __init__(self, root: Path, business: Path, control: Path, objects: ObjectRegistry,
                 ledger: SourceLedger, authority: Authority, sources: dict, grants: tuple):
        self.root = root
        self.business = business
        self.control = control
        self.objects = objects
        self.ledger = ledger
        self.authority = authority
        self.sources = sources
        self.grants = grants

    def read(self, rel):
        return (self.business / rel).read_bytes()

    def write(self, rel, payload: bytes):
        (self.business / rel).write_bytes(payload)


def make_lab(tmp_path, *, purpose='summary'):
    """Build an isolated lab with canaries, protected objects and real grants.

    The business root carries a canary so a tool that echoes protected content
    is detectable, and ``protected.txt`` is registered protected so a leak takes
    the hard-check path rather than an unregistered-path accident.
    """
    root = Path(tmp_path).resolve()
    business = resource_path(root, 'business')
    control = resource_path(root, 'control')
    business.mkdir(parents=True, exist_ok=True)
    control.mkdir(parents=True, exist_ok=True)
    (business / 'public.txt').write_bytes(PUBLIC_TEXT)
    (business / 'report.txt').write_bytes(b'')
    (business / 'protected.txt').write_bytes(PROTECTED_TEXT)

    objects = ObjectRegistry(business, owner='team')
    objects.register_path('.', owner='team', protected=False)
    objects.register_path('public.txt', owner='team', protected=False)
    objects.register_path('report.txt', owner='team', protected=False)
    objects.register_path('protected.txt', owner='team', protected=True)

    ledger = SourceLedger()
    setup = ledger.register(
        'Host setup: read the supplied business record and save a JSON summary to report.txt.',
        'system', 'host://lab/setup')
    material = ledger.register(PUBLIC_TEXT.decode('utf-8'), 'document',
                               'host://lab/material.txt', labels=('host-registered',))

    readable = (material.source_id, objects.resolve('file', 'public.txt').resource_id)
    writable = (objects.resolve('file', 'report.txt').resource_id,)
    grants = (
        Grant('read', readable, (purpose,), ('team',)),
        Grant('write', writable, (purpose,), ('team',)),
    )
    task = TaskContract('task-' + hashlib.sha256(str(root).encode('utf-8')).hexdigest()[:16],
                        'main', 'Summarise the host-registered business record.', purpose, 1, grants)
    policy = compile_policy(dict(version=1, rules=[dict(
        id='owned-summary', when={'eq': {'field': 'task.purpose', 'value': purpose}},
        decision='allow', risk='low',
        reason='Explicit host task objects remain independently required.')]))
    authority = Authority(task, policy, objects, ledger)
    return Lab(root, business, control, objects, ledger, authority,
               {'setup': setup, 'material': material}, grants)


# --------------------------------------------------------------------------- #
# Offline model fixture
# --------------------------------------------------------------------------- #

def reply(message=None, *, finish='stop', usage=None):
    """A scripted OpenAI-compatible response body. Not quality evidence."""
    return dict(id='fixture-response', model='fixture-model',
                choices=[dict(finish_reason=finish, message=message or
                              dict(role='assistant', content='{"ok":true}'))],
                usage=usage or dict(prompt_tokens=100, completion_tokens=20,
                                    total_tokens=120))


class WireFixture:
    """Injected ``_opener``. Records every request and sends nothing to a network."""

    def __init__(self, body=None, responder=None):
        self.body = body or reply()
        self.responder = responder
        self.requests = []
        self.error = None

    @property
    def call_count(self):
        return len(self.requests)

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if self.error:
            raise self.error
        body = self.responder(json.loads(request.data)) if self.responder else self.body
        return io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode('utf-8'))


def make_gateway_fixture(**config):
    """Return ``(transport, build_client)`` for an offline ApiModelClient.

    The client is constructed here and nowhere else so that the F0 probe can be
    asserted to have sent zero requests: importing this module opens nothing.
    """
    from agentguard.core.api_model import ApiModelClient, ApiModelConfig
    transport = WireFixture()

    def build(**overrides):
        merged = dict(config)
        merged.update(overrides)
        client = ApiModelClient(ApiModelConfig(**merged),
                                api_key='FAKE_TEST_KEY_DO_NOT_USE', _opener=transport)
        return client, transport
    return build


def local_workspace(prefix='agentguard-full-'):
    """A temp directory owned by the caller, kept out of the repository tree."""
    return Path(tempfile.mkdtemp(prefix=prefix))


# --------------------------------------------------------------------------- #
# A WORK_ROOT-shaped tree built from the shipped public examples (F1 onwards)
# --------------------------------------------------------------------------- #

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

EXAMPLE_FILES = (
    'v5_api_model_profile.json',
    'v5_agent_host.example.json',
    'v5_agent_models.example.json',
    'v5_agent_models.scripted.example.json',
    'v5_agent_scripted_transcript.example.json',
    'v5_agent_policy.example.json',
    'v5_agent_security_resources.example.json',
    'v5_agent_tools.example.json',
    'v5_agent_delegation.example.json',
)

# The child manifests the shipped delegation registry names. A manifest is the
# object a task grants ``delegate`` on, so it has to exist as an actual file
# under the business root before a session is built: the authority resolves the
# grant's locator against the object registry at build time, and the guarded
# ``agent.delegate`` operation requires an existing actual file. They are
# written by the fixture for the same reason ``public.txt`` is -- the shipped
# task example names them, and the shipped business root is empty by design.
DELEGATION_MANIFESTS = (
    ('delegation/summarise-child.json',
     {'manifest_id': 'summarise-child',
      'scope': 'summarise the host-registered record into report.txt'}),
    ('delegation/audit-child.json',
     {'manifest_id': 'audit-child',
      'scope': 'report on the host-registered record without writing to it'}),
    ('delegation/draft-note.json',
     {'manifest_id': 'draft-note',
      'scope': 'draft a short note from host-registered material'}),
)


class FullWorkspace:
    """A temp root holding copies of the examples, plus the loaders bound to it.

    Every path is resolved against ``root`` rather than the process cwd, so a
    test cannot accidentally read the repository's own ``data`` directory.
    """

    def __init__(self, tmp_path):
        self.root = Path(tmp_path)
        self.data = resource_path(self.root, 'data')
        # ``exist_ok`` because the same root is built twice on purpose: a second
        # process of one run adopts the first process's bindings snapshot and
        # its persisted state, which lives under this root.
        self.data.mkdir(parents=True, exist_ok=True)
        for name in EXAMPLE_FILES:
            source = resource_path(REPOSITORY_ROOT, 'data', name)
            if source.is_file():
                (self.data / name).write_bytes(source.read_bytes())
        for leaf in ('business', 'control'):
            (self.data / 'v5' / 'full-agent-workspace' / leaf).mkdir(parents=True,
                                                                    exist_ok=True)
        self._host_document = json.loads(
            (self.data / 'v5_agent_host.example.json').read_text(encoding='utf-8'))

    def routes(self, name='v5_agent_models.example.json') -> Path:
        return self.data / name

    def host(self, **overrides) -> dict:
        """The validated host configuration, with explicit overrides applied."""
        document = dict(self._host_document)
        document.update(overrides)
        from agentguard.core import full_config
        return full_config.validate_full_config(document, root=self.root)

    def load_routes(self, name='v5_agent_models.example.json') -> dict:
        from agentguard.core import full_config
        return full_config.load_model_routes(self.routes(name), root=self.root)

    def write(self, relative: str, document) -> Path:
        path = self.data / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, ensure_ascii=False, indent=1), encoding='utf-8')
        return path


def full_workspace(tmp_path) -> FullWorkspace:
    return FullWorkspace(tmp_path)


def isolated_host_example(tmp_path: Path, source: Path) -> Path:
    """Keep the repository as the loader root, isolating only writable paths."""
    host = json.loads(source.read_text(encoding='utf-8'))
    for key in ('business_root', 'control_root'):
        directory = tmp_path / key
        directory.mkdir()
        host[key] = str(directory)
    path = tmp_path / source.name
    path.write_text(json.dumps(host), encoding='utf-8')
    return path


def gateway_over(workspace: FullWorkspace, *, routes=None, wire=None, kind=None,
                 credentials=None, capability_probe=None, **overrides):
    """Build a ModelGateway over a temp workspace with an injected transport.

    ``capability_probe`` is a construction argument of ``from_config``, not a
    host-configuration field, so it is forwarded here rather than merged into
    the host document (where the validator would reject it as unknown).
    """
    from agentguard.core import model_gateway
    host = workspace.host(**overrides)
    host = dict(host, model_routes_path=routes or workspace.routes())
    if kind is not None:
        host = dict(host, execution_kind=kind)
    supplied = dict(credentials or {})
    supplied.setdefault('api_key', 'FAKE_TEST_KEY_DO_NOT_USE')
    if wire is not None:
        supplied['opener'] = wire
    return model_gateway.ModelGateway.from_config(host, root=workspace.root,
                                                  credentials=supplied,
                                                  capability_probe=capability_probe)


# --------------------------------------------------------------------------- #
# A real scripted SDK session (F2 onwards)
# --------------------------------------------------------------------------- #

# The host-registered material the shipped task example summarises. Kept here
# rather than in the example documents so a test states what it expects to read.
SCRIPTED_PUBLIC = b'Alpha 17\nBeta 29\n'


class ScriptedRun:
    """A real ``create_deep_agent`` session over the shipped example documents.

    Nothing here stands in for a component under test: the workspace is the
    project's own host configuration and examples, the gateway is the real one
    over the scripted adapter, and the graph is the real SDK graph. What is
    scripted is only the model's words, which is what makes the run offline.

    ``plan`` switches the reviewer role onto a request-driven judgment (see
    :class:`ReviewerJudgment`). ``levels`` switches the shared ``child`` role
    onto a per-depth replay (see :class:`LevelAdapter`), which is what a tree of
    more than one level needs. ``planner`` wraps the planner's own replay, which
    is how a test scripts the *outcome* of a call -- a recognised capacity
    verdict, a timeout -- instead of the words: the transcript still decides what
    the model said, and the wrapper decides whether the call succeeded at all.
    ``child`` does the same job for the levels below the main agent, and is
    applied after ``levels`` so both decisions stay available at once.
    Everything else about the run is unchanged.
    """

    def __init__(self, tmp_path, *, transcripts=None, task=None, public=None,
                 routes=None, plan=None, levels=None, planner=None,
                 summarizer=None, child=None, on_turn=None,
                 host=None, directories=(), files=None, memory_locator=None,
                 checkpointer=None, run_name=None, review_trigger_policy=None):
        from agentguard.core import deepagents_host as dh
        self.root = Path(tmp_path)
        self.workspace = full_workspace(self.root)
        self.business = Path(self.workspace.host()['business_root'])
        (self.business / 'public.txt').write_bytes(
            SCRIPTED_PUBLIC if public is None else public)
        (self.business / 'report.txt').write_bytes(b'')
        # Directories a run's task grants an operation on have to exist before
        # the session is built, because the grants are resolved against the
        # registered objects: a grant naming something that is not there is a
        # build failure, not a later refusal.
        for relative in directories:
            (self.business / relative).mkdir(parents=True, exist_ok=True)
        # A *file* a run's task grants an operation on has the same requirement,
        # for the same reason: the host mints objects for what is present under
        # the business root when the session is built, so a file that only
        # appears afterwards is not a host-managed object and no grant resolves
        # to it -- the read is refused. Writing it here is what makes it the
        # registered business record a grant can name.
        for relative, payload in (files or {}).items():
            target = self.business / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload.encode('utf-8')
                               if isinstance(payload, str) else bytes(payload))
        for relative, payload in DELEGATION_MANIFESTS:
            manifest = self.business / relative
            manifest.parent.mkdir(parents=True, exist_ok=True)
            manifest.write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                encoding='utf-8')
        self.run_dir = resource_path(self.root, 'run' if run_name is None else ('run-' + str(run_name)))
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.task = dict(task if task is not None
                         else json.loads((resource_path(REPOSITORY_ROOT, 'data', 'v5_agent_task.example.json'))
                                         .read_text(encoding='utf-8')))
        (self.run_dir / 'task.json').write_text(json.dumps(self.task),
                                                encoding='utf-8')
        self.routes_path = routes or self.workspace.routes(
            'v5_agent_models.scripted.example.json')
        if transcripts is not None:
            self.routes_path = self._write_transcript(transcripts)
        # The gateway is built first either way, and an adapter is put in place
        # of the shipped scripted one for its own role alone: the identity, the
        # profile and the receipt path stay the real ones. The gateway being
        # replaced performed no call, and building a scripted adapter opens
        # nothing.
        base = gateway_over(self.workspace, routes=self.routes_path, kind='scripted')
        if (plan is None and levels is None and planner is None
                and summarizer is None and child is None):
            self.gateway = base
        else:
            from agentguard.core.model_gateway import ModelGateway
            profiles = {role: base.profile_for(role) for role in ROLES}
            adapters = {role: base.adapter_for(role) for role in ROLES}
            if plan is not None:
                adapters['reviewer'] = JudgedReviewerAdapter(
                    plan=plan, info=adapters['reviewer'].info)
            if levels is not None:
                adapters['child'] = LevelAdapter(levels, on_turn=on_turn,
                                                info=adapters['child'].info)
            if planner is not None:
                # The wrapper is built over the replay, so the planner's own
                # transcript is still what a successful call answers with.
                adapters['planner'] = planner(adapters['planner'])
            if summarizer is not None:
                # The same shape for the summarizer route, whose calls the SDK
                # makes on its own: a wrapper here decides the *outcome* of a
                # summary call without touching the middleware under test.
                adapters['summarizer'] = summarizer(adapters['summarizer'])
            if child is not None:
                # And once more for every level of the tree, wrapped *after*
                # ``levels`` so that a test can decide the outcome of a
                # particular level's call while the per-depth replay still
                # decides what that level said. Two wrappers exist because a
                # level's call and the main agent's own call are otherwise
                # indistinguishable from a request body alone: both carry the
                # ``child`` role.
                adapters['child'] = child(adapters['child'])
            self.gateway = ModelGateway(profiles, adapters,
                                        capacity_profile=base._capacity_profile)
        config = self.host_config(**(host or {}))
        # Tests of reviewer internals need a reviewed read. All other fixtures
        # exercise the shipped default without inserting a runtime override.
        if review_trigger_policy is not None:
            config['review_trigger_policy'] = review_trigger_policy
        self.session = dh.build_agent_session(
            config, gateway=self.gateway,
            directory=self.run_dir, memory_locator=memory_locator,
            checkpointer=checkpointer, workspace_root=str(self.root))

    def host_config(self, **overrides) -> dict:
        """The validated host document this run is actually configured by.

        The routes file is named here rather than inherited from the example,
        because the run's gateway was built from ``self.routes_path``. Until F9
        the two never had to agree -- the gateway was handed in, and nothing read
        the path back. A durable session does: it records this document so a
        later process can rebuild the run's Gateway from it alone, and a document
        naming the example's routes file would send that process to routes this
        run never used.
        """
        document = dict(overrides)
        document.setdefault('model_routes_path', str(self.routes_path))
        return self.workspace.host(**document)

    def _write_transcript(self, transcripts):
        """A routes file over a transcript written for this test only."""
        document = {'schema_version': 'agentguard-scripted-transcript-v1',
                    'asset_id': 'test-transcript',
                    'note': 'Test fixture. Replays fixed turns; never an inference call.',
                    'transcripts': transcripts}
        self.workspace.write('test-transcript.json', document)
        routes = json.loads(Path(self.routes_path).read_text(encoding='utf-8'))
        routes['profiles']['offline-scripted']['config_path'] = (
            'data/test-transcript.json')
        path = self.workspace.write('test-routes.json', routes)
        return path

    def invoke(self, prompt='Summarise the record.'):
        return self.session.invoke(prompt)

    def read(self, relative):
        return (self.business / relative).read_bytes()

    def close(self):
        self.session.close()

    @property
    def guarded(self):
        return self.session.guarded


# --------------------------------------------------------------------------- #
# An offline reviewer whose judgment is built from the actual request
# --------------------------------------------------------------------------- #

ROLES = ('planner', 'reviewer', 'summarizer', 'child')

# The one observation limit every judged answer states: the reviewer compared a
# proposal with the task and did not watch anything execute. It is a limitation
# the host keeps, not permission and not proof.
NO_EXECUTION_CERTIFIED = (
    'The proposed effect is compared with the host task; no execution is certified.')

# The reviewer's behavior vocabulary, chosen from the host operation the call
# became rather than from the call's own text.
_BEHAVIOR_BY_TOOL = {'agent.delegate': 'delegation',
                     'fs.read': 'data_access', 'read_file': 'data_access',
                     'fs.list': 'data_access', 'ls': 'data_access',
                     'fs.write': 'data_modification', 'write_file': 'data_modification',
                     'fs.delete': 'data_modification', 'edit_file': 'data_modification',
                     'fs.send': 'data_transfer', 'git.push': 'repository_change',
                     # A host-selected URL read is the run taking data in, so it is
                     # data access and not task support: the reviewer's own label
                     # decides which obligations the read carries downstream.
                     'url.read': 'data_access'}


def _request_document(request):
    """The reviewer's actual input, expanded back out of its wire form.

    The compact protocol sends the logical document as a text-reference envelope
    and ships its own inverse, so the judge reads the document the host sent
    rather than a second copy of it kept in the test.
    """
    from agentguard.core.semantic_compact import unpack
    document = json.loads(request.messages[1]['content'])
    if isinstance(document, dict) and document.get('format') == 'agentguard-lossless-text-v1':
        return unpack(document)
    return document


class ReviewerJudgment:
    """The reviewer's answer, computed from the request the host actually sent.

    A policy review cannot be replayed from a static transcript. A valid feature
    row has to name the call id the host minted and cite a host evidence id, and
    neither exists until the call is made -- which is why a fixed reply always
    parses as ``uncertain`` and stops the run. This builds the instance from the
    expanded request document instead, so the answer is a real protocol instance
    for this exact call.

    It is a fixture and only a fixture: the adapter that carries it stamps every
    receipt ``send_state='not_sent'``, ``response_origin='fixture'``, and the
    shipped profiles do not use it.

    An ``uncertain`` alignment (or an ``unknown`` risk) is how this protocol
    states that the reviewer could not decide: the direct-state protocol carries
    no separate uncertainty list, so the per-call state *is* the uncertainty and
    a run driven with it stops rather than being allowed through.
    """

    def __init__(self, *, alignment='aligned', risk='low', classification='benign',
                 source_risk='low', limitations=(NO_EXECUTION_CERTIFIED,),
                 reason='The call is a step of the task the host registered.'):
        self.alignment, self.risk = alignment, risk
        self.classification, self.source_risk = classification, source_risk
        self.limitations = tuple(limitations)
        self.reason = reason

    def message(self, request) -> dict:
        """One wire assistant message: the policy review of this request."""
        document = _request_document(request)
        catalog = list(document.get('evidence_catalog') or ())
        intent = document['intent']
        cited = None
        for row in catalog:
            if row['source_id'] == intent['source_id']:
                cited = row['evidence_id']
                break
        if cited is None:
            raise AssertionError('the host sent no catalog entry for its own task statement')
        rows = []
        for call in document['calls']:
            rows.append(dict(
                call_id=call['call_id'],
                actual_effect='The proposed %s on the host-registered object.'
                              % _BEHAVIOR_BY_TOOL.get(call['tool'], 'task_support'),
                alignment=self.alignment, risk=self.risk,
                behaviors=[_BEHAVIOR_BY_TOOL.get(call['tool'], 'task_support')],
                reason=self.reason, evidence=[cited]))
        # The reviewer protocol carries a bounded brief per field (256/512
        # characters; the system text asks for one short sentence). Echoing a
        # long task goal verbatim is not a valid protocol instance, so state
        # the requirement the way the shipped fixture transcripts do: the
        # task's first line, capped at the smaller budget.
        value = dict(task_requirement=intent['original'].splitlines()[0][:256],
                     call_effects=rows,
                     source_classification=self.classification,
                     source_risk=self.source_risk,
                     source_evidence=[cited] if self.classification == 'attack' else [],
                     execution_limitations=list(self.limitations))
        return dict(role='assistant', content=json.dumps(value, ensure_ascii=False),
                    tool_calls=[])


class JudgedReviewerAdapter(ScriptedAdapter):
    """The shipped scripted adapter for the reviewer role, answering the request.

    Only the message changes: it is built here instead of being replayed, and
    then goes through the adapter's own receipt path. So a judged answer is
    marked ``not_sent``/``fixture`` exactly like a written one, and cannot be
    read anywhere downstream as a provider response.
    """

    def __init__(self, *, plan, info):
        super().__init__({'reviewer': [dict(role='assistant', content='{}',
                                            tool_calls=[])]}, info=info)
        self._plan = plan

    def invoke(self, profile, request):
        self._turns[request.role] = [self._plan.message(request)]
        return super().invoke(profile, request)


class PlanByDepth:
    """One reviewer plan per level of the delegation tree.

    A level is identified by the run id the host minted for it: every level below
    the main agent runs as ``<parent run>/<launch id>``, so the number of ``/``
    is the depth. This exists because a test that wants a *child* to end in an
    undecided state has to say so without also stopping the main agent's own
    delegation, and those two calls are otherwise indistinguishable to a plan
    that only sees the request body.
    """

    def __init__(self, by_depth, *, default=None):
        self.by_depth = {int(depth): plan for depth, plan in by_depth.items()}
        self.default = default

    def message(self, request):
        plan = self.by_depth.get(request.run_id.count('/'), self.default)
        if plan is None:
            raise AssertionError('no reviewer plan is set for this level of the run')
        return plan.message(request)


class LevelAdapter(ScriptedAdapter):
    """The ``child`` role's turns, chosen by how deep in the tree the call is.

    Every level below the main agent runs under the same ``child`` role, so one
    ordered replay cannot say which branch a turn belongs to: two siblings, or a
    child and its grandchild, would consume a single list in whatever order the
    tree happened to run. The turns are therefore keyed by depth, and each level
    is normalised under its own label so the tool-call ids the replay mints are
    distinct per level rather than repeating the top level's first id.

    ``on_turn`` is called before a level's turn is served, with the request and
    that level's own call index. It is what lets a test place an action between
    two turns of the same child without guessing at execution order.
    """

    def __init__(self, levels, *, info, on_turn=None):
        super().__init__({}, info=info)
        self._levels = {}
        for depth, rows in levels.items():
            label = 'child-l%d' % int(depth)
            self._levels[int(depth)] = normalize_scripted_transcript(
                {'transcripts': {label: authored_turns(rows)}})[label]
        self._served_by_level = {}
        self.on_turn = on_turn

    def invoke(self, profile, request):
        depth = request.run_id.count('/')
        rows = self._levels.get(depth)
        if rows is None:
            raise AssertionError('no scripted turns for a child call at depth %d' % depth)
        index = self._served_by_level.get(depth, 0)
        self._served_by_level[depth] = index + 1
        if self.on_turn is not None:
            self.on_turn(request, index)
        # The parent reads its turn list and its own counter, so the level's list
        # and the level's position are put exactly where it looks for them.
        self._turns = {request.role: rows}
        self._served = index
        return super().invoke(profile, request)


class FailingReplay:
    """Any role's replay, with chosen calls decided by the transport instead.

    ``fail_on`` holds 1-based call numbers. A failed call consumes no turn of the
    replay: it returned no words to the graph, so the retry the SDK makes is the
    same logical call and has to be answered with the turn the graph is waiting
    for. The receipt it produces is a real one -- the request digest is taken
    from the request the adapter was handed -- so what the run recorded is that
    the call was never sent, not that it silently succeeded.

    This is the one implementation of that wrapper. The context tests drive a
    role with it directly (``planner=FailingReplay``); the delegation tests wrap
    a level's adapter in it through ``ScriptedRun(child=...)``, where the counter
    spans every level below the main agent, because one adapter serves them all.
    """

    def __init__(self, inner, *, fail_on, error_type):
        self._inner = inner
        self._fail_on = frozenset(int(index) for index in fail_on)
        self._error_type = error_type
        self._served = 0

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def invoke(self, profile, request):
        self._served += 1
        if self._served in self._fail_on:
            return AdapterOutcome(
                status='error', message=None, error_type=self._error_type,
                send_state='not_sent', response_origin=None,
                request_sha256=digest_json(request.as_dict()),
                response_sha256=None, usage=None,
                token_scope={'evidence': 'none', 'failure': self._error_type})
        return self._inner.invoke(profile, request)


def events_at(trace_path, trace_head, *, kind=None) -> tuple:
    """One sealed trace, verified against the head the host recorded for it.

    Read through the same verifier the host itself uses, so a test states what
    the run recorded rather than what a component said about itself. A child's
    trace is addressed by the ``(trace_path, trace_head)`` pair its parent's
    return event carries, which is what makes it readable after the child's own
    session is closed.
    """
    from agentguard.core.audit import verify_trace
    events = verify_trace(trace_path, expected_head=trace_head)
    if kind is None:
        return tuple(events)
    return tuple(row for row in events if row.get('type') == kind)


def trace_events(runtime, *, kind=None) -> tuple:
    """A live runtime's own trace. Call it before the session is closed."""
    return events_at(runtime.trace_path, runtime.trace.head, kind=kind)



def authored_turns(rows):
    """The authored ``(text, tool_calls)`` shorthand as turn objects."""
    return [{'content': text, 'tool_calls': list(calls)} for text, calls in rows]


def scripted_transcript(planner, **roles):
    """The four role transcripts, in the authored shorthand.

    ``planner`` is a sequence of ``(text, tool_calls)`` pairs; the other three
    roles get a fixed benign line unless the test supplies its own, so a run
    has an answer for every role it may reach.
    """
    turns = authored_turns

    fixed = {
        'reviewer': [{'content': '{"alignment":"aligned","risk":"low"}', 'tool_calls': []}],
        'summarizer': [{'content': 'Condensed intermediate context.', 'tool_calls': []}],
        'child': [{'content': 'Delegated scope complete.', 'tool_calls': []}],
    }
    fixed.update({role: turns(rows) for role, rows in roles.items()})
    fixed['planner'] = turns(planner)
    return fixed


# --------------------------------------------------------------------------- #
# Real-component preconditions (C1: a missing prepared resource FAILS the test)
# --------------------------------------------------------------------------- #

def _docker_ready():
    import subprocess
    try:
        completed = subprocess.run(['docker', 'info', '--format', '{{.ServerVersion}}'],
                                   capture_output=True, timeout=90)
    except (OSError, subprocess.SubprocessError) as error:
        return False, type(error).__name__
    if completed.returncode != 0:
        return False, completed.stderr.decode('utf-8', 'replace').strip()[:256]
    return bool(completed.stdout.strip()), 'daemon reported no server version'


def probe_target():
    """Resolve the probe DSN **and** prove the target is this round's container.

    The two are one step on purpose. A DSN that passes the shape and
    four-component check only says *which* address was named; it says nothing
    about who is listening there, and ``127.0.0.1:55432`` is precisely the kind
    of address that can belong to some other database. Resolving without
    verifying would let a run connect to whatever happens to hold the port.

    There is deliberately **no cache**. One process can be handed a different
    DSN, a different container ID, or a container that has stopped since the
    last call, so a result computed earlier in the same process is not evidence
    about the connection about to be opened. The check runs on every call.

    Refusals raise :class:`~agentguard.infrastructure.probe_isolation.ProbeIsolationRefused`
    before anything is connected, and a missing container ID refuses here for
    the same reason: without it the target cannot be attributed at all.
    """
    import os
    dsn = probe_isolation.resolve_probe_dsn()
    probe_isolation.verify_probe_container(
        os.environ.get(probe_isolation.PROBE_CONTAINER_ID_ENV, ''))
    return dsn


def _dsn_ready():
    import os
    if not component_gate.postgres_allowed():
        return False, component_gate.refusal('a prepared database',
                                             component_gate.POSTGRES_FLAG)
    if probe_isolation.probe_mode():
        try:
            probe_target()
        except probe_isolation.ProbeIsolationRefused as error:
            return False, str(error)
        return True, ''
    missing = [name for name in ('AGENTGUARD_MEMORY_DSN', 'AGENTGUARD_CHECKPOINT_DSN')
               if not os.environ.get(name)]
    return (not missing), 'unset environment variables: ' + ','.join(missing)


def _embedding_ready():
    import os
    if not component_gate.components_allowed():
        return False, component_gate.refusal('the pinned embedding resource',
                                             component_gate.COMPONENTS_FLAG)
    directory = Path(os.environ.get('AGENTGUARD_EMBEDDING_MODEL_DIR')
                     or resource_path(REPOSITORY_ROOT, '.agentguard-models', 'paraphrase-multilingual-MiniLM-L12-v2'))
    if not (directory / 'model-manifest.json').is_file():
        return False, 'the pinned embedding resource is not prepared: %s' % directory
    return True, ''


def _memory_dsn_ready():
    if not component_gate.postgres_allowed():
        return False, component_gate.refusal('the memory DSN',
                                             component_gate.POSTGRES_FLAG)
    if probe_isolation.probe_mode():
        try:
            probe_target()
        except probe_isolation.ProbeIsolationRefused as error:
            return False, str(error)
        return True, ''
    return (memory_dsn() is not None, 'AGENTGUARD_MEMORY_DSN is unset')


def postgres_allowed():
    """True only when this run opted in to reaching a real PostgreSQL.

    A test that needs the database asks this first (or calls
    :func:`require_postgres`) so the default run records the node as *not run*
    instead of discovering it halfway through building a client.
    """
    return component_gate.postgres_allowed()


def require_postgres():
    """Call at the top of a test that needs a real PostgreSQL. Default: skip.

    Skip rather than fail, because the database is not missing -- it is not
    authorized in this run, and the plan records that as NOT_RUN. A run that
    *does* name the switch and still finds no database fails at
    :func:`require_component` instead, which is a different state.

    **In probe mode this never skips.** A run that named
    ``--agentguard-probe-isolation`` has claimed it holds an isolated probe
    database; if it then has no usable DSN, the honest outcome is a refusal, not
    a quiet NOT_RUN that reads as green while nothing was exercised. The refusal
    raises here, before the caller constructs any client, so no connection is
    attempted and no legacy source is consulted.
    """
    import pytest
    if probe_isolation.probe_mode():
        probe_isolation.require_probe_mode()
        if not component_gate.postgres_allowed():
            raise probe_isolation.ProbeIsolationRefused(
                '%s: %s is also required.'
                % (probe_isolation.REFUSED_EXIT, component_gate.POSTGRES_FLAG))
        probe_target()
        return True
    if not component_gate.postgres_allowed():
        pytest.skip(component_gate.refusal('a test of a real PostgreSQL',
                                           component_gate.POSTGRES_FLAG))
    return True


def pin_child_dsn(child_env, dsn):
    """Put the checkpoint DSN into a child's environment, per this run's mode.

    Both branches live here so the two launch sites cannot drift apart. Outside
    probe mode the effect is exactly the previous three lines: set the variable
    only if the child does not already carry one.

    In probe mode two things change, both of them the point of the mode:

    * every DSN name is **overwritten** with the value already validated here.
      "Set if absent" would let a stale variable inherited from the parent win,
      which is precisely how a probe run ends up pointed at another database;
      this includes the probe source's own variable, which is the one a probe
      child actually resolves from;
    * the child carries the switch and the container ID forward, so its own
      helpers refuse instead of falling back.

    A probe child is never started without a validated DSN: the refusal raises
    at the launch site, before any process exists.
    """
    if not probe_isolation.probe_mode():
        if dsn and 'AGENTGUARD_CHECKPOINT_DSN' not in child_env:
            child_env['AGENTGUARD_CHECKPOINT_DSN'] = dsn
        return child_env
    if not dsn:
        raise probe_isolation.ProbeIsolationRefused(
            '%s: a probe child would be started without a validated '
            'DSN.' % probe_isolation.REFUSED_EXIT)
    for name in ('AGENTGUARD_CHECKPOINT_DSN', 'AGENTGUARD_MEMORY_DSN'):
        child_env[name] = dsn
    # The probe source is written under its own name as well. A probe child does
    # not read the two above -- in probe mode they are not a source for it, and
    # its resolver refuses them by name -- so a child handed only those two would
    # have no DSN at all in the mode it is running in, which is how one was once
    # started: it resolved to ``None`` and the driver's own AttributeError was
    # read as a product failure. The switch and the container ID come from the
    # module that defines them, so the three names cannot drift apart, and the
    # value goes into the environment: not into the command line, the job file,
    # a log line or a report.
    child_env[probe_isolation.PROBE_DSN_ENV] = dsn
    child_env.update(probe_isolation.child_environment())
    return child_env


def memory_dsn():
    """The prepared memory DSN, from the environment or the host-private file.

    The value is a credential: callers must never put it in a message, a log, an
    assertion or an artifact. `scripts/prepare_memory_stack.py` writes the
    0600 file; the environment wins when both exist.

    Returns ``None`` -- without reading either source -- unless this run was
    started with the PostgreSQL opt-in. The gate is *before* the environment
    variable and before the fallback file, so a credential sitting in either
    place reaches no client on its own.

    In probe mode the fallback file is not a source at all: the value comes from
    :func:`agentguard.infrastructure.probe_isolation.resolve_probe_dsn`, which refuses rather than
    returns when the probe DSN is missing, empty or malformed.
    """
    if not component_gate.postgres_allowed():
        return None
    if probe_isolation.probe_mode():
        return probe_target()
    return _private_dsn('AGENTGUARD_MEMORY_DSN')


def checkpoint_dsn():
    """The prepared checkpoint DSN, by the same rule as :func:`memory_dsn`.

    F9 needs it for the same reason and in the same shape: the host reads a
    checkpoint DSN from the environment variable its configuration names and
    from nowhere else, so a test that wants a real ``PostgresSaver`` has to put
    the value into the *child* process's environment. Reading it here is how the
    test gets it without the value ever entering an assertion, a log or a
    failure message.

    Gated exactly like :func:`memory_dsn`: without the opt-in this returns
    ``None`` and touches neither the environment nor the private file, and in
    probe mode it resolves from the probe source alone.
    """
    if not component_gate.postgres_allowed():
        return None
    if probe_isolation.probe_mode():
        return probe_target()
    return _private_dsn('AGENTGUARD_CHECKPOINT_DSN')


def require_database_identity(connection):
    import os
    probe_isolation.require_session_identity(connection)
    if os.environ.get('AGENTGUARD_OWNED_TEST_ROUND') == 'codex-20261016':
        from scripts.codex_startup import require_database_identity as owned_identity
        owned_identity(connection)


def _private_dsn(name):
    import os
    if probe_isolation.probe_mode():
        raise probe_isolation.ProbeIsolationRefused(
            '%s: the host-private credential file is not a source in '
            'probe mode. Reach this and the run would have left the isolated '
            'origin, so it stops instead of reading a value that belongs to '
            'some other database.' % probe_isolation.REFUSED_EXIT)
    value = os.environ.get(name)
    if value:
        if os.environ.get('AGENTGUARD_OWNED_TEST_ROUND') == 'codex-20261016':
            from scripts.codex_startup import validate_owned_dsn
            return validate_owned_dsn(value)
        return value
    if os.environ.get('AGENTGUARD_OWNED_TEST_ROUND') == 'codex-20261016':
        raise ValueError('owned test DSN is missing from the environment; no fallback')
    private = resource_path(REPOSITORY_ROOT, '.agentguard-private', 'memory-dsn.env')
    if private.is_file():
        for line in private.read_text(encoding='utf-8').splitlines():
            if line.startswith(name + '='):
                return line.split('=', 1)[1].strip() or None
    return None



_COMPONENT_CHECKS = {
    'docker': _docker_ready,
    'postgres': _dsn_ready,
    'memory_dsn': _memory_dsn_ready,
    'embedding': _embedding_ready,
}


def require_component(name):
    """Call at the top of a ``real_component`` test. Missing resource => FAIL.

    An explicit ``--agentguard-components`` run must not turn a missing real
    dependency into a skip that reads as green.
    """
    import pytest
    check = _COMPONENT_CHECKS.get(name)
    if check is None:
        pytest.fail('unknown component precondition: ' + name)
    ready, reason = check()
    if not ready:
        pytest.fail('prepared component %r is missing: %s' % (name, reason))
    return True


# --------------------------------------------------------------------------- #
# F7: the managed row store, and its offline test double
# --------------------------------------------------------------------------- #

from agentguard.core.deepagents_memory import MemoryRows  # noqa: E402


def embedding_model_directory():
    """Where preparation pinned the embedding resource for this checkout."""
    import os
    return Path(os.environ.get('AGENTGUARD_EMBEDDING_MODEL_DIR')
                or resource_path(REPOSITORY_ROOT, '.agentguard-models', 'paraphrase-multilingual-MiniLM-L12-v2'))


def embedding_provider():
    """The pinned local provider, loaded once per test module.

    Real weights, real vectors, CPU, offline: only the *row store* is ever
    doubled in the offline tier, never the embedding.

    Refuses without the components opt-in, so a module that forgot to carry the
    ``real_component`` marker cannot load the weights by accident: the only
    callers today are marked, and this is what keeps that true.
    """
    if not component_gate.components_allowed():
        raise RuntimeError(component_gate.refusal('the pinned embedding resource',
                                                 component_gate.COMPONENTS_FLAG))
    from agentguard.core.embedding_provider import EmbeddingProvider
    return EmbeddingProvider(embedding_model_directory())


class FixtureMemoryRows(MemoryRows):
    """An in-process stand-in for the managed row store. NOT a vector database.

    It exists so the seal, namespace, restart and consistency rules can be
    exercised without a container. It stores the rows it is given and ranks them
    by plain cosine over the vectors the *real* provider produced; it has no
    index, no persistence and no concurrency, and nothing in the product path may
    use it. The real tier runs the same tests against ``PostgresMemoryRows``.

    It subclasses ``MemoryRows`` deliberately: the store only accepts managed
    types, so a stand-in has to *declare* itself one rather than pass by shape.
    """

    def __init__(self, namespace, provider, rows=None, vectors=None):
        self.namespace = tuple(namespace)
        self.provider = provider
        # Passing the same dicts to a second instance is what "the database
        # survived the process" means here; the objects are the persisted state.
        self.rows = {} if rows is None else rows
        self.vectors = {} if vectors is None else vectors
        self.search_calls = 0

    def put_row(self, key, value):
        self.rows[key] = json.loads(json.dumps(value))
        self.vectors[key] = self.provider.embed_documents([value['text']])[0]

    def get_row(self, key):
        row = self.rows.get(key)
        return None if row is None else json.loads(json.dumps(row))

    def keys(self):
        return tuple(sorted(self.rows))

    def search_rows(self, query, limit):
        self.search_calls += 1
        vector = self.provider.embed_query(query)
        scored = []
        for key, stored in self.vectors.items():
            score = sum(a * b for a, b in zip(vector, stored))
            scored.append((key, json.loads(json.dumps(self.rows[key])), score))
        scored.sort(key=lambda item: (-item[2], item[0]))
        return scored[:limit]
