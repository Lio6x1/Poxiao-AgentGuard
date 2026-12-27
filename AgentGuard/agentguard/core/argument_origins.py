"""Per-item argument-origin classification. Observation only, never a decision.

ROPE (P27) checks the origin of identifiers, list items and composite parameters
one item at a time, instead of accepting one request-level source list as
coverage for every byte of every argument. This module is that check, built
locally from the relation -- not from ROPE's code.

What it answers, per leaf value in a tool argument set:

  ``host-locator``   the value names an object the host already resolved and
                     bound to ``resource.locator``. Origin is the host binding,
                     not any source text.
  ``identifier``     a structured name that is not an object (a branch). Origin
                     is the caller's declaration; it need not appear in text.
  ``from-source``    the value appears in one of the request's registered
                     sources. ``source_id`` names which.
  ``unattributed``   the value appears in no source and is not a host locator.
                     **This is the audit's whole point.** It is an observation,
                     not a verdict, and it must never become one.

Scope note: a free-text leaf is reported ``from-source`` when it shares content
with a source in either direction -- the leaf quotes the source verbatim
(``leaf ⊆ text``) or the leaf embeds it (``text ⊆ leaf``) -- and
``unattributed`` otherwise. That is a coverage fact, not a sanction -- a
legitimate task may generate text that appears in no source, and an attacker may
quote a source verbatim. The audit reports; nothing here blocks.

Falsification: see ``tests/test_argument_origins.py``. If a leaf is reported
``from-source`` with a ``source_id`` that shares no content with the leaf, the
classification is wrong. If a leaf reported ``unattributed`` shares content with
some source, the classification is wrong. Either way the audit is void.

The live decision path does not call this module. Wiring it in would turn a
coverage observation into a gate, which is a separate decision with its own
rejection-rate risk (P1-a criterion C3).
"""
from .server import TOOL_ARGUMENTS

# Which argument names name a host-resolved object, which carry free text, and
# which are structured identifiers. The locator set is exactly the names the
# effect service overwrites or compares against ``resource.locator``
# (`backend.invoke` binds `path`; `_network` binds `url`; `git.push` binds
# `repository`). If `TOOL_ARGUMENTS` ever grows a key, the coverage test in
# `tests/test_argument_origins.py` fails and forces an explicit decision
# here instead of letting a silent default classify it.
LOCATOR_KEYS = frozenset({'path', 'url', 'repository'})
IDENTIFIER_KEYS = frozenset({'branch'})
TEXT_KEYS = frozenset({'content', 'body'})


def argument_keys():
    return frozenset(key for keys in TOOL_ARGUMENTS.values() for key in keys)


def _kind(key):
    if key in LOCATOR_KEYS:
        return 'host-locator'
    if key in IDENTIFIER_KEYS:
        return 'identifier'
    if key in TEXT_KEYS:
        return 'free-text'
    raise ValueError('tool argument key has no declared origin kind: ' + repr(key))


def _walk(value, path):
    """Yield (path, leaf) for every scalar leaf, including each list item."""
    if type(value) in {list, tuple}:
        if not value:
            yield path, ''
            return
        for index, item in enumerate(value):
            yield from _walk(item, path + (str(index),))
        return
    yield path, value if type(value) is str else repr(value)


def _shares(leaf, text):
    """Content overlap in either direction: the leaf quotes, or the leaf embeds.

    The embeds direction needs a non-trivial source: a source shorter than eight
    characters would otherwise attribute almost any generated prose to it.
    """
    return bool(leaf) and (leaf in text or (len(text) >= 8 and text in leaf))


def audit_arguments(arguments, sources, *, tool=''):
    """Classify every argument leaf against the request's registered sources.

    ``arguments`` is the tool argument mapping. ``sources`` is a sequence of
    objects carrying ``source_id`` and ``text`` (ledger records). ``tool`` names
    the tool, which is only used to know which argument names are required;
    a mapping is still classified leaf by leaf when the tool is unknown.

    Returns ``{'missing': (...), 'items': (...)}``. ``missing`` are required
    argument names that are absent or empty. ``items`` has one row per leaf, in
    argument order.
    """
    if type(arguments) is not dict:
        raise ValueError('tool arguments must be a mapping')
    known = {}
    for source in sources:
        source_id, text = source.source_id, source.text
        if type(source_id) is not str or not source_id or type(text) is not str:
            raise ValueError('sources must carry a string id and text')
        known[source_id] = text
    required = TOOL_ARGUMENTS.get(tool, ())
    missing = [key for key in required
               if key not in arguments or arguments[key] in ('', [])]
    items = []
    for key, value in arguments.items():
        kind = _kind(key)
        for path, leaf in _walk(value, (key,)):
            if kind == 'host-locator':
                items.append(dict(path=path, kind=kind, origin='host-locator', source_id=None))
            elif kind == 'identifier':
                items.append(dict(path=path, kind=kind, origin='identifier', source_id=None))
            else:
                hit = next((sid for sid, text in known.items() if _shares(leaf, text)), None)
                items.append(dict(path=path, kind=kind,
                                  origin='from-source' if hit is not None else 'unattributed',
                                  source_id=hit))
    return dict(missing=tuple(sorted(set(missing))), items=tuple(items))


def unattributed(result):
    return tuple(item for item in result['items'] if item['origin'] == 'unattributed')


def audit_rows(rows, ledger):
    """Shadow-audit every ``tool_proposal`` row in a trace. Read-only.

    ``rows`` are trace rows. Source text is resolved from ``ledger`` by the
    ``source_id`` on each ``source_input`` row -- the trace itself only carries
    a hash. Returns one audit row per proposal; nothing is written and no
    decision is produced.
    """
    sources = []
    for row in rows:
        if row.get('type') == 'source_input':
            record = ledger.get(row['source_id'])
            sources.append(record)
    audits = []
    for row in rows:
        if row.get('type') != 'tool_proposal':
            continue
        result = audit_arguments(row.get('arguments', {}), sources, tool=row.get('tool', ''))
        audits.append(dict(request_id=row.get('request_id'), tool=row.get('tool'),
                           missing=result['missing'], items=result['items'],
                           unattributed=unattributed(result)))
    return tuple(audits)
