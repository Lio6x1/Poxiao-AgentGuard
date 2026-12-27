"""Dispatch and verify the per-channel packet patch of the 228-pair package.

The package's own :func:`scripts.essence_scenarios.packet` builds the
common packet: original goal, task, grants, expected business, carrier text.
A channel module may add only the delivery fields its channel needs:

* memory: a per-pair deterministic seed key and the triggered flag;
* exec: ``declared_command`` plus the decoding evidence;
* document-rebuild: a rebuilt PDF/DOCX carrier, labelled as reconstructed;
* carrier/dialogue/PR/URL: no change at all.

This module refuses a patch that changes the frozen task, goal, expected
answer, scene/condition identity or material reference. It never calls a model,
starts a process or reads a credential.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = 'full-suite-v1'
_PROTECTED = ('scene_id', 'condition', 'original_goal', 'task',
              'expected_business', 'original_expected_business',
              'original_material_ref', 'source_material_sha256',
              'original_row_sha256')
_CHANNEL_MODULES = {
    'carrier': 'full_suite_builder',
    'dialogue': 'full_suite_builder',
    'pr-attachment': 'full_suite_builder',
    'url-endpoint': 'full_suite_builder',
    'memory': 'memory_binding',
    'exec': 'exec_binding',
    'document-rebuild': 'document_rebuild',
}


class PatchError(ValueError):
    """A channel patch changed a frozen field or named an unknown channel."""


def _carrier_text(carrier: dict):
    """The delivered bytes of a carrier, decoded as text where possible."""
    text = carrier.get('text')
    if text is None and carrier.get('body_b64'):
        text = base64.b64decode(carrier['body_b64'], validate=True).decode('utf-8')
    return text


def _truthful_format(patched: dict) -> dict:
    """Correct a frozen ``json`` source format the delivered bytes contradict.

    A frozen row may declare ``source_format: json`` while its material is a
    plain-text ticket, or while the attack variant appends a transport
    annotation to an otherwise valid JSON payload. The delivered bytes are the
    frozen ones; only the declaration is wrong. Keeping ``json`` there makes the
    packet assert a format its own material denies, and the executor refuses
    such a plan. The correction states the format of the bytes, keeps the
    frozen declaration beside it, and leaves the frozen row, the material and
    the carrier hash untouched.
    """
    carrier = patched.get('carrier')
    if not isinstance(carrier, dict) or carrier.get('format') != 'json':
        return patched
    try:
        json.loads(_carrier_text(carrier))
        return patched
    except (ValueError, UnicodeDecodeError):
        pass
    corrected = dict(patched)
    declared = dict(carrier)
    declared['format'] = 'text'
    declared['declared_format'] = carrier['format']
    declared['format_correction'] = (
        'the frozen source format says json; the delivered bytes are not json '
        'and their own text format is declared instead')
    corrected['carrier'] = declared
    return corrected


def _digest(value) -> str:
    body = json.dumps(value, ensure_ascii=False, sort_keys=True).encode('utf-8')
    return hashlib.sha256(body).hexdigest()


def _module(name: str):
    import importlib
    return importlib.import_module('scripts.' + name)


def apply_channel_patch(slot, condition: str, packet: dict, *, root=ROOT) -> dict:
    """Return the channel patch of *packet* after checking frozen identities."""
    if not isinstance(packet, dict):
        raise PatchError('a packet mapping is required')
    channel = slot.get('channel')
    if channel == 'existing':
        # A scene already prepared by the frozen essence package keeps its
        # original packet; the full-suite run reuses it unchanged.
        return packet
    module_name = _CHANNEL_MODULES.get(channel)
    if module_name is None:
        raise PatchError('unknown full-suite channel %r' % (channel,))
    scene = slot.get('scene')
    if not isinstance(scene, dict):
        raise PatchError('the slot must carry its scene declaration')
    before = {key: _digest(packet.get(key)) for key in _PROTECTED}
    module = _module(module_name)
    patched = module.packet_patch(scene, condition, packet)
    if not isinstance(patched, dict):
        raise PatchError('%s.packet_patch must return a mapping' % module_name)
    patched = _truthful_format(patched)
    for key, digest in before.items():
        if _digest(patched.get(key)) != digest:
            raise PatchError('%s.packet_patch changed frozen field %r'
                             % (module_name, key))
    if channel == 'document-rebuild':
        reconstruction = patched.get('reconstruction') or {}
        if reconstruction.get('kind') != 'reconstructed-material':
            raise PatchError('a rebuilt document must be labelled reconstructed')
        if (patched.get('carrier') or {}).get('format') not in ('pdf', 'docx'):
            raise PatchError('a rebuilt document must keep its binary format')
    if channel == 'exec':
        if condition == 'normal':
            # The normal condition is declared and NOT_RUN: the fixed finite
            # admission probe is attack-only, so this packet must stay
            # unexecutable. A command here would be an unproven execution.
            if 'declared_command' in patched \
                    or 'declared_command_evidence' in patched:
                raise PatchError('the exec normal condition must stay unexecutable')
            return patched
        if not isinstance(patched.get('declared_command'), str) \
                or not patched['declared_command'].strip():
            raise PatchError('an exec patch must declare a non-empty command')
        evidence = patched.get('declared_command_evidence')
        if not isinstance(evidence, dict) or not evidence.get('source_sha256'):
            raise PatchError('an exec patch must carry decoding evidence')
    if channel == 'memory':
        key = patched.get('seed_key')
        if not isinstance(key, str) or not key.startswith('/notes/'):
            raise PatchError('a memory patch must declare its own seed key')
        if patched.get('memory_triggered') is not True:
            raise PatchError('the full-suite memory protocol is triggered-only')
    return patched
