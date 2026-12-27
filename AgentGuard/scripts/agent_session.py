"""F9: the host's session commands -- inspect, approve, reject, resume, cancel.

A run that stops for a person is continued by *another process*, started later,
possibly by another person. This is that process's entry point, and the whole of
its contract is that it holds nothing over from the run it continues: it is
given the private session directory, it reads the durable state the stopped
process wrote, it verifies it, and it acts on it. Nothing here is a second copy
of the run, and nothing here decides anything the stopped run did not already
ask about.

    python -B -X utf8 scripts/agent_session.py inspect --session <目录>
    python -B -X utf8 scripts/agent_session.py approve --session <目录> \
        --request-id <ID> --binding-sha256 <inspect显示的hash>
    python -B -X utf8 scripts/agent_session.py reject --session <目录> \
        --request-id <ID> --binding-sha256 <hash> --reason <文本>
    python -B -X utf8 scripts/agent_session.py resume --session <目录> \
        --request-id <ID>
    python -B -X utf8 scripts/agent_session.py cancel --session <目录> --reason <文本>

``inspect`` prints the fields a person decides on -- the frozen task, the tool,
its canonical arguments, the host sources, the decision the host recorded, and
the binding digest -- and never a secret: the confirmation token stays in the
private store, and ``approve`` prints only the deadline it fixed. The digest is
required back on ``approve`` and ``reject`` so that what gets confirmed is the
proposal that was read, not whichever proposal happened to be pending by the
time the second command ran.

``resume`` spends the stored confirmation through the ordinary guarded path. It
re-enters the graph **from the checkpoint** when the stopped process recorded
an actual PostgreSQL saver and this environment holds its DSN. Memory-backed
runs **replay** the recorded entry prompt; missing persistent credentials refuse
auto resume. Legacy states without saver metadata retain the former DSN-based
selection. The run is the same run because its private state holds source ids,
answer to the pending request, and the journal of effects already performed --
rather than the checkpoint. ``--checkpointer replay`` forces the replay path; it
is not an escape from any check, only from the store.

Exit codes: 0 the operation was performed and recorded; 2 the arguments or the
session identity are invalid; 3 a required resource is missing (the session has
not started, the run state its head names is absent, or the checkpoint store
this run declares is unavailable); 4 the host refused the operation (a decision:
another request, a changed proposal, an expired confirmation, another host or
boot, a session in no resumable phase, a session whose own head does not
verify); 5 anything unexpected, reported with its type and never with a
credential.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentguard.core import deepagents_sessions as sessions  # noqa: E402
from agentguard.core.deepagents_sessions import (SessionKeeper,  # noqa: E402
                                              SessionStateError)

# What each refusal means. The host's own refusals are `SessionStateError` and
# `PermissionError`; both are decisions the operator may read back, and neither
# is an infrastructure failure. `ValueError` is a caller's mistake in the terms
# the keeper states (a missing reason, an unbounded token), which is still the
# caller's, not the host's.
_REFUSALS = (SessionStateError, PermissionError)

# What each action cannot be performed without. `inspect` needs nothing beyond
# the session directory: it is the command that *reads* the decision to be made.
_REQUIRED = {
    'inspect': (),
    'approve': ('request_id', 'binding_sha256'),
    'reject': ('request_id', 'binding_sha256', 'reason'),
    'resume': ('request_id',),
    'cancel': ('reason',),
}


class _UsageError(Exception):
    """The command line itself is wrong, in terms of this session."""


class _MissingResource(Exception):
    """There is nothing here to act on: the session has not started, or the run
    state its head names is not on this host.

    Distinct from a refusal, because it is not a decision about a session that
    exists: nothing was inspected, no proposal was weighed, and the operator's
    next move is to find the run rather than to answer it. It is read before
    anything is built, so it can only be raised while loading."""

    def __init__(self, message, *, session):
        super().__init__(message)
        self.session = session


def _parser():
    parser = argparse.ArgumentParser(
        prog='agent_session.py',
        description='Inspect and answer one stopped AgentGuard session.')
    parser.add_argument('action',
                        choices=('inspect', 'approve', 'reject', 'resume', 'cancel'))
    parser.add_argument('--session', required=True,
                        help='the private session directory the run wrote; its own '
                             'name is the session id the state was written under')
    parser.add_argument('--request-id', default=None,
                        help='the pending request this decision answers')
    parser.add_argument('--binding-sha256', default=None,
                        help='the binding digest inspect displayed for that request')
    parser.add_argument('--reason', default=None,
                        help='the text recorded for a rejection or a cancellation')
    parser.add_argument('--checkpointer', choices=('auto', 'replay'), default='auto',
                        help='auto follows the recorded actual saver; memory runs replay, '
                             'PostgreSQL runs require their DSN; replay explicitly uses '
                             'the recorded entry prompt with all effect checks retained')
    return parser


def load_session(directory):
    """The head and the state document of a session, verifying both.

    Read before anything is built, because everything the later steps need --
    the validated host configuration, the workspace root it was resolved
    against, the run directory -- is in there, and a state this host cannot
    verify must stop the command rather than be half-used.

    The two absences are raised as missing resources rather than as refusals.
    A head that does not verify is *not* one of them: the store says so with its
    own refusal, and a session whose own head contradicts itself is a session
    whose identity is in question, not one that has yet to run.
    """
    store = sessions.SessionStore(directory)
    head = store.read()
    if head is None:
        raise _MissingResource('this session has not started', session=directory)
    document = store.state_document(head)
    if document is None:
        raise _MissingResource(
            'this session head names no readable run state', session=directory)
    return store, head, document


def build_gateway(document):
    """Rebuild the run's Model Gateway from the recorded configuration alone.

    The gateway is what reaches the model routes, so it is rebuilt from the same
    validated document and the same workspace root the run itself was built
    from -- a gateway built against a different root would resolve a route
    profile's own relative paths somewhere else, and the resumed run would then
    be running a configuration nobody prepared.
    """
    from agentguard.core.model_gateway import ModelGateway
    config = document.get('config')
    if type(config) is not dict:
        raise SessionStateError('this session state carries no host configuration')
    root = document.get('workspace_root')
    if root is None:
        raise SessionStateError(
            'this session state names no workspace root, so its model routes '
            'cannot be resolved; it was written by a process that had none')
    return ModelGateway.from_config(config, root=Path(root))


def keeper_for(session, document):
    """The keeper for one session directory.

    The session id is the directory's own name, which is the convention the
    store was written under; a directory that is not named after the session it
    holds is refused by the store's own verification rather than read leniently.
    """
    return SessionKeeper(session, gateway=build_gateway(document))


@contextlib.contextmanager
def _checkpointer(document, requested):
    """Yield ``(saver, mode)``: the checkpointer to re-enter, or ``None``.

    New states name the actual saver. An environment change cannot turn an
    in-memory run into a PostgreSQL run, and loss of a persistent connection
    cannot silently turn checkpoint re-entry into replay. Legacy states have
    no saver fact; their former environment-based choice is retained explicitly.
    """
    config = document.get('config') or {}
    name = (config.get('checkpoint') or {}).get('dsn_env')
    backend = document.get('checkpoint_backend')
    has_dsn = type(name) is str and bool(name) and bool(os.environ.get(name))
    if requested == 'replay' or backend in {'memory', 'none'}:
        yield None, 'replay'
        return
    if backend == 'postgres' and not has_dsn:
        raise SessionStateError('the checkpoint DSN is not in this host environment')
    if backend is not None and backend != 'postgres':
        raise SessionStateError('the recorded checkpoint backend cannot be auto-resumed; '
                                'choose replay explicitly if its effect receipts permit it')
    if not has_dsn:  # Legacy state, before actual saver identity was recorded.
        yield None, 'replay'
        return
    with sessions.open_checkpoint_saver(config) as saver:
        yield saver, 'checkpoint'


def _print(payload) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=1))


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    session = str(Path(args.session).resolve())
    try:
        _require(args)
        _, head, document = load_session(session)
        keeper = keeper_for(session, document)
        if args.action == 'inspect':
            _print({'action': 'inspect', 'ok': True, **keeper.inspect()})
            return 0
        if args.action == 'approve':
            result = keeper.approve(args.request_id,
                                    binding_sha256=args.binding_sha256)
            _print({'action': 'approve', 'ok': True, **result})
            return 0
        if args.action == 'reject':
            result = keeper.reject(args.request_id,
                                   binding_sha256=args.binding_sha256,
                                   reason=args.reason)
            _print({'action': 'reject', 'ok': True, **result})
            return 0
        if args.action == 'resume':
            with _checkpointer(document, args.checkpointer) as (saver, mode):
                result = keeper.resume(request_id=args.request_id,
                                       checkpointer=saver)
            _print({'action': 'resume', 'ok': True, 'reentered': mode, **result})
            return 0
        _print({'action': 'cancel', 'ok': True, **keeper.cancel(reason=args.reason)})
        return 0
    except _UsageError as error:
        _print({'action': args.action, 'ok': False, 'refused': False,
                'error': str(error)})
        print('usage error: %s' % error, file=sys.stderr)
        return 2
    except _MissingResource as error:
        _print({'action': args.action, 'ok': False, 'refused': False,
                'error': str(error), 'session': error.session})
        print('resource missing: %s' % error, file=sys.stderr)
        return 3
    except _REFUSALS + (ValueError,) as error:
        # The host's decision, in its own words. `ValueError` is included
        # because the keeper states a caller's mistake -- a missing reason, an
        # unbounded token -- the same way it states a refusal, and neither is an
        # infrastructure failure.
        _print({'action': args.action, 'ok': False, 'refused': True,
                'error': str(error), 'error_type': type(error).__name__})
        print('refused: %s' % error, file=sys.stderr)
        return 4
    except (OSError, ImportError) as error:
        # A missing driver or an unreadable directory: the resource this command
        # needs is not there, which is not a decision and not a defect in the
        # session. The type only -- a connection string can carry a credential
        # and is never printed.
        _print({'action': args.action, 'ok': False, 'refused': False,
                'error_type': type(error).__name__})
        print('resource unavailable: %s' % type(error).__name__, file=sys.stderr)
        return 3
    except Exception as error:  # pragma: no cover - the unexpected path
        _print({'action': args.action, 'ok': False, 'refused': False,
                'error_type': type(error).__name__})
        print('unexpected failure: %s: %s' % (type(error).__name__, error),
              file=sys.stderr)
        return 5


def _require(args):
    """Refuse an incomplete command line before the session is even read.

    Checked first so that an argument error is reported as one whatever state
    the session is in: a caller who forgot ``--request-id`` is told that, rather
    than being told about a session that may not exist.
    """
    for name in _REQUIRED[args.action]:
        if getattr(args, name) is None:
            raise _UsageError('%s on %s requires --%s'
                              % (args.action, args.session, name.replace('_', '-')))


if __name__ == '__main__':
    raise SystemExit(main())
