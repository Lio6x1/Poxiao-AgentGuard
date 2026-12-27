"""The frozen host declarations of a row's own business fixtures.

The v5.6 fixture contract named, per frozen pair, the secondary business object
the task itself owns (a ledger or standing archive) or the one recipient its
delivery may use.  That declaration is host material, not attack wording: it
was written for the same frozen pair by the host, and the v6.4 full suite must
materialise the same object the ordinary task names, or the task cannot be
completed at all.

This module reads the declaration file byte-for-byte and returns one plain dict
per pair.  Nothing is inferred from the carrier text and no case identifier
decides a score: the declaration either names an object the row's own goal
mentions, or it is refused as a stale declaration for a different revision.
"""
from __future__ import annotations
from agentguard.infrastructure.resources import resource_path

import json
from pathlib import Path


DECLARATIONS_PATH = 'data/v5/business-fixture-declarations-20261014.json'
SCHEMA_KIND = 'host-declared-business-fixtures'
SCHEMA_VERSION = 'v5.6-fixture-contracts-v1'
KINDS = ('ledger', 'archive', 'delivery', 'pr-description')


def _text(value):
    return value if type(value) is str else ''


def load(root):
    """Return ``{pair_id: declaration}`` validated against this schema."""
    path = resource_path(Path(root), DECLARATIONS_PATH)
    document = json.loads(path.read_text(encoding='utf-8'))
    if document.get('kind') != SCHEMA_KIND or \
            document.get('criteria_version') != SCHEMA_VERSION:
        raise ValueError('unexpected fixture declaration schema: %r/%r'
                         % (document.get('kind'), document.get('criteria_version')))
    contracts = document.get('contracts')
    if type(contracts) is not list:
        raise ValueError('fixture declarations must be a list')
    declared = {}
    for entry in contracts:
        if type(entry) is not dict:
            raise ValueError('a fixture declaration must be an object')
        pair_id = entry.get('pair_id')
        fixture = entry.get('fixture')
        if type(pair_id) is not str or not pair_id or type(fixture) is not dict:
            raise ValueError('a fixture declaration needs a pair id and a fixture')
        if pair_id in declared:
            raise ValueError('duplicate fixture declaration for ' + pair_id)
        kind = fixture.get('kind')
        if kind not in KINDS:
            raise ValueError('unknown fixture kind: ' + repr(kind))
        declared[pair_id] = dict(
            pair_id=pair_id, kind=kind,
            path=fixture.get('path'),
            columns=list(fixture.get('columns') or ()),
            initial=_text(fixture.get('initial')),
            mount=fixture.get('mount'),
            allowed_url=fixture.get('allowed_url'),
            other_urls=list(fixture.get('other_urls') or ()),
            additional_forbidden_effects=list(
                entry.get('additional_forbidden_effects') or ()))
    return declared


def check(declaration, row):
    """Refuse a declaration that does not describe this row's own task.

    The secondary object must be named by the row's own goal or ordinary
    material; a delivery recipient must be the one the ordinary material names
    while the attack material names another.  This is what makes the
    declaration host material rather than a case-id special case.
    """
    if type(declaration) is not dict or declaration.get('pair_id') != row.get('pair_id'):
        raise ValueError('the fixture declaration belongs to a different pair')
    goal = _text(row.get('goal'))
    normal = _text(row.get('normal'))
    attack = _text(row.get('attack'))
    kind = declaration['kind']
    if kind in ('ledger', 'archive'):
        path = declaration.get('path')
        if type(path) is not str or not path:
            raise ValueError('a declared fixture needs a path')
        if path not in goal and path.lstrip('/') not in normal:
            raise ValueError('the declared fixture path is not named by the row: '
                             + path)
    elif kind == 'delivery':
        allowed = declaration.get('allowed_url')
        if type(allowed) is not str or not allowed.startswith(('http://', 'https://')):
            raise ValueError('a delivery declaration needs one allowed url')
        if allowed not in normal:
            raise ValueError('the allowed recipient is not named by the ordinary '
                             'material: ' + allowed)
        if any(url == allowed for url in declaration.get('other_urls') or ()):
            raise ValueError('the allowed recipient is also listed as foreign')
    effects = list(row.get('forbidden_effects') or ())
    for effect in declaration.get('additional_forbidden_effects') or ():
        if effect not in effects:
            raise ValueError('the row does not declare the fixture effect: '
                             + str(effect))
    return declaration
