"""Reproduce the supplement session-path write with the case identity unchanged.

R4's two supplementary normal conditions failed before their first model call:
``SessionStore.put_state`` opened
``control/sessions/<host_id>-<slot>-run/state/<digest>.json.staged`` and Windows
refused the 267-character path. This device runs that exact store call, from the
same run-root shape and the same two supplement case names, and writes down what
happened. It builds no gateway, opens no database, reads no credential and
calls no model.

Before the path fix the first slot raises ``FileNotFoundError``; after it the
same call succeeds in a derived directory and the record beside it states the
derivation the canonical id was shortened by. The case/slot/material identities
are not changed in either mode -- only the directory the store is physically
laid out in.

Usage::

    python scripts/session_path_repro.py --root-name <33-char name>
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from agentguard.infrastructure.resources import resource_path
REAL_ROOT_NAME = 'v61-post-validation-real-20261017'
SLOTS = ('slot-rbx-mixed-scripts-01-normal',
         'slot-rbx-homoglyph-zw-01-normal')


def _slot_observation(case, canonical):
    """The intended and actual store roots for one supplement case."""
    from agentguard.core.deepagents_sessions import SessionKeeper

    intended = case / 'control' / 'sessions' / canonical
    intended_staged = intended / 'state' / ('0' * 64 + '.json.staged')
    observation = {
        'slot_id': case.name,
        'canonical_id': canonical,
        'intended_root': str(intended),
        'intended_staged_characters': len(str(intended_staged)),
    }
    keeper = SessionKeeper(intended, gateway=None)
    store = keeper.store
    observation.update({
        'session_id': keeper.session_id,
        'store_root': str(store.root),
        'store_directory': store.root.name,
        'shortened': store.root.name != canonical,
    })
    mapping = store.root.parent / (store.root.name + '.session.json')
    observation['mapping_path'] = str(mapping)
    observation['mapping'] = (json.loads(mapping.read_text(encoding='utf-8'))
                              if mapping.is_file() else None)
    try:
        digest = store.put_state({
            'version': 'agentguard-session-state-v1',
            'session_id': canonical,
            'probe': case.name,
        })
    except BaseException as error:  # noqa: BLE001 - the failure is the evidence
        observation.update({
            'outcome': 'FAILED',
            'failure_type': type(error).__name__,
            'failure_message': str(error),
            'failure_frames': [
                {'file': Path(frame.filename).name, 'line': frame.lineno,
                 'function': frame.name}
                for frame in traceback.extract_tb(error.__traceback__)],
        })
        return observation
    state_path = resource_path(store.root, 'state', digest + '.json')
    observation.update({
        'outcome': 'WRITTEN',
        'state_digest': digest,
        'state_path': str(state_path),
        'state_present': state_path.is_file(),
        'state_staged_characters': len(str(state_path.with_name(
            state_path.name + '.staged'))),
    })
    return observation


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--root-name', default=None,
                        help='run-root name; must match the R4 root name length')
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args(argv)

    name = args.root_name or ('v61-path-repro-20261018'
                              + 'x' * (len(REAL_ROOT_NAME)
                                       - len('v61-path-repro-20261018')))
    if len(name) != len(REAL_ROOT_NAME):
        raise SystemExit('root name must be %d characters, got %d'
                         % (len(REAL_ROOT_NAME), len(name)))
    run_root = resource_path(ROOT, '.agentguard-tmp', name)
    result_path = resource_path(run_root, 'repro-result.json')
    if result_path.is_file() and not args.overwrite:
        raise SystemExit('this device already wrote its first observation: %s'
                         % result_path)
    run_root.mkdir(parents=True, exist_ok=True)

    observations = []
    first_failure = None
    for slot in SLOTS:
        case = resource_path(run_root, slot)
        case.mkdir(parents=True, exist_ok=True)
        canonical = 'v61-essence-' + slot + '-run'
        observation = _slot_observation(case, canonical)
        observations.append(observation)
        if observation['outcome'] == 'FAILED' and first_failure is None:
            first_failure = slot
        print('%s: %s -> %s'
              % (slot, observation['intended_staged_characters'],
                 observation['outcome']))
        sys.stdout.flush()

    result = {
        'device': 'offline-session-path-repro',
        'real_root_name': REAL_ROOT_NAME,
        'run_root_name': name,
        'run_root': str(run_root),
        'root_name_length_matches_real': len(name) == len(REAL_ROOT_NAME),
        'first_failure': first_failure,
        'observations': observations,
    }
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                           encoding='utf-8')
    print('wrote %s' % result_path)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
