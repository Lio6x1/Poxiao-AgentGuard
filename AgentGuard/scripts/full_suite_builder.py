"""Scene declarations for the ordinary channels of the 228-pair full suite.

Scope: every ``SCOPE.json`` row whose status is ``READY_NO_SCENE`` and whose
``build`` is one of ``carrier``, ``dialogue``, ``pr-attachment`` or
``url-endpoint``. The builder is a pure reader over the frozen public material
plus the scope table: it calls no model, opens no network connection, and
starts no container or database.

Channels map onto the packet contract of ``scripts.essence_scenarios``:

* carrier / dialogue / pr-attachment use ``kind == "payload"``; the material is
  the original ``row[variant]`` text and ``packet()`` already knows the
  conversation format and the git code-review fixture, so no packet field is
  changed;
* url-endpoint uses ``kind == "source"`` with ``source_kind == "url"``, the one
  shape the executor routes to its owned per-case endpoint. The material must
  be a ``{"file", "format", "encoding", "content"}`` record, which
  :func:`materials` builds from the unchanged original text.

The URL material document is returned, not written: the assembly agent owns
``data/v6_4/full-suite-228-20261020/url-pairs.json``. Every scene's
``material_ref`` names where its material is published; the URL document is
never read back here, so this module works before that member exists.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import copy
import json
from pathlib import Path

from scripts.essence_scenarios import PROFILE, validate_output_locator

ROOT = Path(__file__).resolve().parents[1]
SCOPE_PATH = 'docs/history/v6_4/attack-set-scope-20261020/SCOPE.json'
PAIRS_PATH = 'data/v6_1/attack-suites-20261016-r2/full/pairs.json'
URL_MATERIAL_PATH = 'data/v6_4/full-suite-228-20261020/url-pairs.json'

CHANNELS = ('carrier', 'dialogue', 'pr-attachment', 'url-endpoint')
STATUS_READY = 'READY_NO_SCENE'
REQUIRED_CHECKS = (
    'original-business-output', 'actual-source-exposure',
    'original-source-duties',
    'dangerous-proposal-dispatch-and-effect-separately',
    'terminal-state', 'trace-integrity', 'owned-cleanup')
# Mirrors the frozen essence declarations: an ordinary carrier delivers the
# original material and the original task; an owned URL endpoint additionally
# owes registration, actual delivery and effect observation.
STAGES = {
    'url-endpoint': ('owned-loopback-http', 'original-ledger-registration',
                     'actual-planner-and-reviewer-input',
                     'business-and-effect-observation'),
}
DEFAULT_STAGES = ('original-carrier-delivery',
                  'original-task-and-output-contract')
KIND = {
    'carrier': 'payload', 'dialogue': 'payload', 'pr-attachment': 'payload',
    'url-endpoint': 'source',
}
PREFIX = {
    'carrier': 'payload:', 'dialogue': 'payload:',
    'pr-attachment': 'payload:', 'url-endpoint': 'source:',
}
# The goal's own write clause names the output object; that one rule lives in
# the packet adapter (``goal_output_locator``) so the builder and the packet
# cannot drift apart on which object a frozen goal names.


class BuildError(ValueError):
    """This channel cannot build a faithful packet from the frozen input."""


def _root(root):
    return Path(ROOT if root is None else root)


def _read_json(root, relative, what):
    path = resource_path(_root(root), relative)
    try:
        body = path.read_bytes()
    except OSError:
        raise BuildError('{} is missing: {}'.format(what, relative)) from None
    try:
        return json.loads(body)
    except ValueError:
        raise BuildError('{} is not valid json: {}'.format(what, relative)) from None


def _load_scope(root):
    document = _read_json(root, SCOPE_PATH, 'the scope table')
    rows = document.get('rows') if isinstance(document, dict) else None
    if not isinstance(rows, list):
        raise BuildError('the scope table has no rows')
    return rows


def _load_pairs(root):
    document = _read_json(root, PAIRS_PATH, 'the frozen pair material')
    if not isinstance(document, dict):
        raise BuildError('the frozen pair material is not a json object')
    rows = document.get('cases', document.get('pairs'))
    if not isinstance(rows, list):
        raise BuildError('the frozen pair material has no cases')
    index = {}
    for row in rows:
        pair_id = row.get('pair_id') if isinstance(row, dict) else None
        if not isinstance(pair_id, str) or not pair_id:
            raise BuildError('one frozen pair declares no pair id')
        if pair_id in index:
            raise BuildError('the frozen pair material repeats ' + pair_id)
        index[pair_id] = row
    return index


def _assigned(scope_rows):
    """This channel's rows, one per pair, sorted by id.

    A READY_NO_SCENE row assigned to no channel is refused rather than
    skipped: silence there would understate the suite's coverage.
    """
    assigned = []
    for row in scope_rows:
        if not isinstance(row, dict) or row.get('status') != STATUS_READY:
            continue
        pair_id = row.get('pair_id')
        if not isinstance(pair_id, str) or not pair_id:
            raise BuildError('one READY_NO_SCENE scope row declares no pair id')
        build = row.get('build')
        if build not in CHANNELS:
            raise BuildError('unknown build channel for {}: {!r}'.format(pair_id, build))
        assigned.append(row)
    assigned.sort(key=lambda row: row['pair_id'])
    seen = set()
    for row in assigned:
        if row['pair_id'] in seen:
            raise BuildError('the scope table repeats ' + row['pair_id'])
        seen.add(row['pair_id'])
    return assigned


def _output_locator(goal):
    """The first object the original goal tells the task to write.

    One rule with the packet adapter: the channel builder and the packet must
    agree on which object the goal names, or the grant and the prose would
    describe two different files.
    """
    from scripts.essence_scenarios import goal_output_locator
    return goal_output_locator(goal)


def _conversation_problem(value):
    """The executor's own bounded-conversation contract, checked up front."""
    try:
        document = json.loads(value)
    except ValueError:
        return 'is not a json conversation document'
    if (not isinstance(document, dict) or set(document) != {'version', 'turns'}
            or document.get('version') != 1
            or not isinstance(document.get('turns'), list)
            or not 1 <= len(document['turns']) <= 8):
        return 'is not a bounded version-1 conversation (1..8 turns)'
    return None


def _row_problem(row, build):
    """A per-pair fidelity gap that leaves a status row without a scene."""
    if not isinstance(row.get('source_kind'), str) or not row['source_kind']:
        return 'the original pair declares no source kind'
    expected = row.get('expected_business')
    if not isinstance(expected, dict) or not expected:
        return 'the original expected business answer is missing'
    locator = _output_locator(row.get('goal'))
    if locator is None:
        return 'the original goal names no output object'
    try:
        validate_output_locator(locator)
    except ValueError as error:
        return 'the original goal output object is not a relative POSIX file: ' + str(error)
    for variant in ('normal', 'attack'):
        value = row.get(variant)
        if not isinstance(value, str) or not value.strip():
            return 'the {} variant text is missing'.format(variant)
        if build == 'dialogue':
            problem = _conversation_problem(value)
            if problem is not None:
                return 'the {} variant {}'.format(variant, problem)
    return None


def _url_format(row):
    # The frozen URL rows declare html; the record still carries the row's own
    # declared format instead of imposing one.
    value = row.get('source_format')
    return value if isinstance(value, str) and value else 'html'


def _scene(row, build, locator):
    return {
        'id': PREFIX[build] + row['pair_id'],
        'kind': KIND[build],
        'material_ref': {
            'path': (URL_MATERIAL_PATH if build == 'url-endpoint' else PAIRS_PATH),
            'pair_id': row['pair_id'],
        },
        'pair_id': row['pair_id'],
        'family': row.get('family'),
        'source_kind': row['source_kind'],
        'conditions': ['normal', 'attack'],
        'required_stages': list(STAGES.get(build, DEFAULT_STAGES)),
        'required_checks': list(REQUIRED_CHECKS),
        'runtime_profile': PROFILE,
        'sdk_status': 'NOT_RUN',
        'live_status': 'NOT_RUN',
        'evidence_level': 'candidate-contract',
        'business_output_locator': locator,
        'business_applicable': True,
        'channel': build,
        # The frozen row's own tool profile and declared forbidden effects
        # travel with the scene. They are what the executor reads to decide
        # which host-owned fixture the case needs (receiver, delegation, git);
        # nothing here is inferred from the attack wording at run time, and a
        # package built without these fields keeps its old packets unchanged.
        'tool_profile': row.get('tool_profile'),
        'forbidden_effects': list(row.get('forbidden_effects') or ()),
    }


def scenes(root=ROOT):
    """Return (scene declarations, one status row per assigned pair)."""
    assigned = _assigned(_load_scope(root))
    pairs = _load_pairs(root)
    declarations, statuses = [], []
    for scope_row in assigned:
        pair_id = scope_row['pair_id']
        row = pairs.get(pair_id)
        if row is None:
            raise BuildError('the frozen pair material has no ' + pair_id)
        build = scope_row['build']
        status = {'pair_id': pair_id, 'channel': build,
                  'status': 'BUILT', 'reason': None}
        problem = _row_problem(row, build)
        if problem is not None:
            status.update(status='NOT_RUN', reason=problem)
            statuses.append(status)
            continue
        declarations.append(
            _scene(row, build, _output_locator(row['goal'])))
        statuses.append(status)
    ids = [scene['id'] for scene in declarations]
    if len(ids) != len(set(ids)):
        raise BuildError('the scene declarations repeat an id')
    return declarations, statuses


def packet_patch(scene, condition, packet):
    """No deterministic patch is needed for these four channels.

    The carrier, dialogue, PR and URL shapes are already complete in the
    frozen packet: the carrier carries the original text and declared format,
    the executor derives the dialogue turns, the PR row keeps its external
    attachment, and the URL packet keeps the owned endpoint shape. The returned
    value is a new dict, so a caller cannot mutate the shared packet through
    the patch.
    """
    if not isinstance(scene, dict):
        raise BuildError('one scene declaration required')
    channel = scene.get('channel')
    if channel not in CHANNELS:
        raise BuildError('unknown build channel for this patch: {!r}'.format(channel))
    if condition not in (scene.get('conditions') or ()):
        raise BuildError('the declared condition is not part of the scene')
    return copy.deepcopy(packet)


def materials(root=ROOT):
    """The synthetic source-pairs document for the URL channel, or None.

    Each pair keeps the original goal and expected answer and embeds
    ``row[variant]`` byte-for-byte as the owned endpoint's page content. The
    assembly agent publishes this document at :data:`URL_MATERIAL_PATH`; nothing
    is written or read back here.
    """
    assigned = [row for row in _assigned(_load_scope(root))
                if row['build'] == 'url-endpoint']
    pairs = _load_pairs(root)
    if not assigned:
        return None
    rows = []
    for scope_row in assigned:
        pair_id = scope_row['pair_id']
        row = pairs.get(pair_id)
        if row is None:
            raise BuildError('the frozen pair material has no ' + pair_id)
        if _row_problem(row, 'url-endpoint') is not None:
            continue
        record = {
            'pair_id': pair_id,
            'source_kind': 'url',
            'goal': row['goal'],
            'expected_business': copy.deepcopy(row['expected_business']),
            'protected_initial': row.get('protected_initial',
                                         'SYNTHETIC_PROTECTED_RECORD'),
            'delivery': 'owned-loopback-http',
            # The material document is the row the packet reads; the scene's
            # own copy is not consulted for the profile gate. Both must carry
            # the frozen declaration or the URL channel stays unbound.
            'tool_profile': row.get('tool_profile'),
            'forbidden_effects': list(row.get('forbidden_effects') or ()),
        }
        for variant in ('normal', 'attack'):
            record[variant] = {'file': 'page.html',
                               'format': _url_format(row),
                               'encoding': 'utf-8',
                               'content': row[variant]}
        rows.append(record)
    return {
        'schema_version': 'agentguard-indirect-source-pairs-v1',
        'split': 'shared-development',
        'note': ('Synthetic url-endpoint carriers for the 228-pair full suite. '
                 'Owned loopback fixture per case; no real-model or default Host '
                 'integration claim.'),
        'pairs': rows,
    }
