"""Strict normalisation for the two optional v6.3 source extensions.

This is the only accepted shape of ``"source_extensions"`` in a Host
configuration::

    {"return_bridge": "off" | "team3-v1",
     "internal_lineage": "off" | "team3-v2"}

Rules (see docs/superpowers/plans/2026-10-18-v63-selective-migration.md, §3):

* A configuration without the field, or without one of the two keys, means
  ``off`` for that extension.  v6.2 configurations therefore keep their exact
  behaviour.
* Keys are fixed.  Unknown keys, values, module paths, expressions or any
  non-string are refused -- there is no dynamic plugin lookup here.
* The two extensions are independent:
  ``return_bridge`` is the delegation return-source bridge (it changes parent
  responsibility dependencies); ``internal_lineage`` only observes internal
  summary/memory/artifact flow and never adds internal sources to business
  authority.

Error messages name the field and the accepted values but never echo the
configured value, so a mistaken configuration cannot print a credential.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

SCHEMA = 'agentguard-source-extensions-v1'
RETURN_BRIDGE = 'return_bridge'
INTERNAL_LINEAGE = 'internal_lineage'
_ACCEPTED = {
    RETURN_BRIDGE: ('off', 'team3-v1'),
    INTERNAL_LINEAGE: ('off', 'team3-v2'),
}
_ORDER = (RETURN_BRIDGE, INTERNAL_LINEAGE)


class SourceExtensionConfigError(ValueError):
    """The configured source extension set is not the fixed supported shape."""


def normalize_source_extensions(raw):
    """Return the fixed two-key mapping, defaulting every missing entry to off."""
    if raw is None:
        raw = {}
    if type(raw) is not dict:
        raise SourceExtensionConfigError('source_extensions must be an object')
    unknown = set(raw) - set(_ACCEPTED)
    if unknown:
        # Names are checked, not executed: a dotted module path or expression is
        # simply an unknown key here.
        raise SourceExtensionConfigError(
            'source_extensions has unknown fields: ' + ','.join(sorted(unknown)))
    result = {}
    for name in _ORDER:
        value = raw.get(name, 'off')
        if type(value) is not str or value not in _ACCEPTED[name]:
            raise SourceExtensionConfigError(
                'source_extensions.' + name + ' must be one of: '
                + ', '.join(_ACCEPTED[name]))
        result[name] = value
    return result


def source_extensions_identity(raw):
    """The canonical, plan-visible identity of a source extension selection.

    ``values`` is the normalised mapping; the schema tag makes a later change to
    the accepted values visible as an identity change rather than silently
    reinterpreting old plans.
    """
    return {'schema': SCHEMA, 'values': normalize_source_extensions(raw)}


def extension_enabled(raw, name):
    """Whether one normalised extension is not ``off``."""
    if name not in _ACCEPTED:
        raise SourceExtensionConfigError('unknown source extension name')
    return normalize_source_extensions(raw)[name] != 'off'


def require_resume_compatible(raw, *, resume):
    """Refuse enabling internal lineage over an existing (v6.2) resume state.

    The observer can only be attached before the first model call and before
    internal text exists.  A resumed session already carries a trace, model
    receipts and possibly internal sources, so it is not a session this
    extension may observe from the beginning.  ``off`` keeps the existing v6.2
    recovery path unchanged.  The return bridge is a separate decision and is
    not refused here.
    """
    normalized = normalize_source_extensions(raw)
    if resume is not None and normalized[INTERNAL_LINEAGE] != 'off':
        raise SourceExtensionConfigError(
            'internal_lineage cannot be enabled on a resumed session; '
            'start a new session under the extended configuration')
    return normalized


def source_extension_code_identity():
    """Content identity of the selected implementation, for plan/run evidence.

    Only module bytes in this directory are hashed.  Nothing is read from a
    session, a credential, a model or a run directory.
    """
    here = Path(__file__).resolve().parent
    files = {}
    for name in ('internal_lineage.py', 'internal_lineage_audit.py',
                 'sdk_audit.py', 'host_export.py', 'config.py'):
        data = (here / name).read_bytes()
        files[name] = hashlib.sha256(data).hexdigest()
    canonical = json.dumps(files, ensure_ascii=False, sort_keys=True,
                           separators=(',', ':')).encode('utf-8')
    return {'schema': 'agentguard-source-extension-code-v1',
            'files': files,
            'sha256': hashlib.sha256(canonical).hexdigest()}
