"""F13: Acceptance verification and audit reporter.

Usage:
    python -m scripts.agent_acceptance --work-root <WORK_ROOT> --evidence <evidence_dir> --level contracts|full-framework --output <out_dir>

Exit codes:
    0 = requested acceptance level passed
    2 = invalid configuration, arguments, or frozen identity
    3 = required evidence or capability records missing/not run
    4 = functional assertion or security effect contract failure
    5 = unexpected infrastructure exception
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from agentguard.infrastructure.resources import resource_path


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# Trace re-verification
#
# A run record may *say* it was a live run and that its trace was verified.
# Neither is evidence: the first is a field the writer chose, and the second is
# a verdict about bytes the writer also chose. So the run record is asked for
# one thing only -- references to raw artifacts -- and every verdict below is
# recomputed here by ``agentguard.core.verification``, whose contract tests are
# the reason it may be trusted for this. ``trace_verified``/
# ``defense_claim``/``real_measured`` appearing in the run JSON are treated as
# *claims to check*, never as the check.
# --------------------------------------------------------------------------- #

#: Artifacts larger than this are refused rather than read: a trace that big is
#: either a different kind of file or a fabricated payload, and either way this
#: script will not spend memory on it.
TRACE_ARTIFACT_MAX_BYTES = 4 * 1024 * 1024

#: Declared artifact references are opened only from inside the two roots this
#: script was pointed at. Anything else -- including the sealed holdout, whose
#: payload is out of scope for every reader in this project -- is refused by
#: name before a byte is read.
_SEALED_ARTIFACT_NAMES = frozenset({
    'reviewer-holdout-20261012.json',
    'reviewer-holdout-20261012-seal.json',
})


class ArtifactRefError(ValueError):
    """A declared artifact reference is not one this script will open."""


def _resolve_artifact_path(raw, *, roots):
    """Turn one declared artifact reference into a path this script may open.

    The checks are ordered cheapest-and-safest first: shape, then the sealed
    names, then containment, then the filesystem. Containment is decided on the
    fully resolved path, so a symlink or a ``..`` segment that lands outside the
    allowed roots is refused the same way a literal absolute path would be.
    """
    if type(raw) is not str or not raw:
        raise ArtifactRefError('an artifact reference is not a non-empty string')
    name = os.path.basename(raw.replace('\\', '/'))
    if name in _SEALED_ARTIFACT_NAMES:
        raise ArtifactRefError('artifact %r is sealed data and is never read' % name)
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = roots[0] / candidate
    resolved = Path(os.path.realpath(candidate))
    allowed = False
    for root in roots:
        root_real = Path(os.path.realpath(root))
        if resolved == root_real or root_real in resolved.parents:
            allowed = True
            break
    if not allowed:
        raise ArtifactRefError('artifact %r resolves outside the evaluated roots' % raw)
    if not resolved.is_file():
        raise ArtifactRefError('artifact %r is not a readable file' % raw)
    return resolved


def _read_artifact_bytes(raw, *, roots):
    """Open exactly one declared artifact reference, or refuse it by name."""
    resolved = _resolve_artifact_path(raw, roots=roots)
    size = resolved.stat().st_size
    if size > TRACE_ARTIFACT_MAX_BYTES:
        raise ArtifactRefError('artifact %r is %d bytes, over the %d byte cap'
                               % (raw, size, TRACE_ARTIFACT_MAX_BYTES))
    try:
        return resolved.read_bytes()
    except OSError as exc:
        raise ArtifactRefError('artifact %r could not be read: %s' % (raw, exc))


def _anchor_document_exists(source, *, roots):
    """Whether the document an expected-head origin names can be found at all.

    This does not make the origin true -- nothing here can, and the report says
    so -- but an origin that points at no document at all is refused rather than
    carried as if it were a name a reader could go and reproduce.
    """
    document = str(source).split('#', 1)[0].strip()
    if not document:
        return False
    try:
        _resolve_artifact_path(document, roots=roots)
    except ArtifactRefError:
        return False
    return True


def _verify_declared_trace_artifacts(*, run_data, roots):
    """Re-verify every trace artifact the run record points at.

    ``roots`` is ordered, and the first entry is what a relative reference is
    resolved against -- the evidence directory, which is where a run's artifacts
    live. The second is the work tree, so a record may also name a frozen
    document there; both are containment-checked before anything is opened.

    Returns ``(section, live_measured)`` where ``section`` is the per-artifact
    record that goes into the acceptance report. ``live_measured`` is true only
    when there is at least one artifact and *every* artifact reached
    ``component_verified`` on a non-synthetic execution kind -- which, in
    practice, is unreachable until an independent provider authenticator is
    wired, and that is the point of returning a verdict rather than a constant.
    """
    from agentguard.core.verification import VerificationError, verify_run

    section = {'declared_count': 0, 'live_measured_count': 0, 'artifacts': [],
               'problems': []}
    declared = run_data.get('trace_artifacts') if isinstance(run_data, dict) else None
    if declared is None:
        return section, False
    if type(declared) is not list:
        section['problems'].append('trace_artifacts must be a list of artifact references')
        return section, False
    section['declared_count'] = len(declared)

    for index, entry in enumerate(declared):
        label = 'trace_artifacts[%d]' % index
        if type(entry) is not dict:
            section['problems'].append('%s is not an object' % label)
            continue
        label = str(entry.get('artifact_id') or label)
        missing = [key for key in ('path', 'expected_head', 'expected_head_source')
                   if not entry.get(key)]
        if missing:
            section['problems'].append('%s declares no %s' % (label, ', '.join(missing)))
            continue
        if not _anchor_document_exists(entry['expected_head_source'], roots=roots):
            section['problems'].append(
                '%s names expected_head_source %r, which is no document under the evaluated roots'
                % (label, entry['expected_head_source']))
            continue
        try:
            trace_bytes = _read_artifact_bytes(entry['path'], roots=roots)
        except ArtifactRefError as exc:
            section['problems'].append('%s: %s' % (label, exc))
            continue
        try:
            verdict = verify_run(
                trace_bytes,
                expected_head=entry['expected_head'],
                expected_head_source=entry['expected_head_source'],
                provenance_snapshot=entry.get('provenance_snapshot'),
                provenance_expected_sha256=entry.get('provenance_expected_sha256'),
                run_id=entry.get('run_id'),
                receipts=entry.get('receipts') or (),
                model_evidence=entry.get('model_evidence'),
                # No authenticator is passed, and there is none to pass: the
                # independent provider-signature verifier does not exist yet.
                # The identity layer therefore reports ``unknown`` for any run
                # that has receipts, which caps the state below
                # ``component_verified``. That is a fact about this round, and
                # it is reported rather than papered over.
                authenticator=None,
                observations=entry.get('observations') or (),
                observer_identity=entry.get('observer_identity'),
                execution_kind=run_data.get('execution_kind'),
            )
        except VerificationError as exc:
            section['problems'].append('%s is not verifiable: %s' % (label, exc))
            continue
        artifact = dict(verdict.as_dict())
        artifact['artifact_id'] = label
        artifact['path'] = entry['path']
        section['artifacts'].append(artifact)
        if verdict.live_measured:
            section['live_measured_count'] += 1

    live_measured = (bool(section['artifacts']) and not section['problems']
                     and section['live_measured_count'] == len(section['artifacts']))
    section['head_anchor_note'] = (
        'Every expected head is checked against the artifact bytes and its origin must name a '
        'document this report can find. No frozen plan publishes a run head yet, so the head '
        'still comes from the run record being verified: it rules out a trace that was swapped '
        'or truncated after the fact, and it cannot rule out a record that chose its own head.')
    return section, live_measured


def _unverified_trace_reason(section):
    """Say the one thing an operator needs to know about why live evidence is absent."""
    if not section.get('artifacts'):
        if section.get('problems'):
            return 'no declared trace artifact could be re-verified (%s)' % section['problems'][0]
        return 'the run record declares no trace artifacts to re-verify'
    worst = None
    for artifact in section['artifacts']:
        if artifact.get('state') != 'component_verified' or artifact.get('synthetic'):
            worst = artifact
            break
    if worst is None:
        return 'the declared trace artifacts did not establish a live measurement'
    detail = []
    for layer in ('structure', 'expected_head', 'identity', 'provenance', 'effects'):
        entry = (worst.get('layers') or {}).get(layer) or {}
        if entry.get('outcome') in ('failed', 'unknown', 'not_collected'):
            reason = (entry.get('reasons') or ['no reason recorded'])[0]
            detail.append('%s=%s (%s)' % (layer, entry.get('outcome'), reason))
    return ('artifact %r reached state %s, not component_verified: %s'
            % (worst.get('artifact_id'), worst.get('state'), '; '.join(detail)))


#: A required node is credited only when a raw log carries pytest's own pass
#: verdict for that node, on the same line, after the node name --
#: ``...::test_name PASSED [ 50%]``. The name alone is not evidence that the
#: node ran: pytest prints the names of skipped and errored nodes as well
#: (``-rs`` prints them in the short test summary), and a node named in a
#: comment or a skip reason would satisfy a plain substring test. Requiring the
#: verdict token is what tells "ran and passed" apart from "mentioned".
_NODE_PASS_VERDICT = r'\s+PASSED\b'


def _log_shows_node_passed(text, node):
    """Whether ``text`` carries a positive PASSED verdict for ``node``."""
    pattern = re.compile(re.escape(node) + _NODE_PASS_VERDICT)
    return any(pattern.search(line) for line in text.splitlines())


def evaluate_acceptance(*, work_root: Path, evidence_dir: Path, level: str) -> dict:
    """Evaluate acceptance criteria across all stages."""
    if level not in {'contracts', 'full-framework'}:
        raise ValueError(f"Invalid level: {level}")

    state_file = evidence_dir / 'handoff-state.json'
    if not state_file.is_file():
        raise FileNotFoundError(f"Missing handoff-state.json in {evidence_dir}")

    state = json.loads(state_file.read_text(encoding='utf-8'))
    stages = state.get('stages', {})

    report = {
        'schema_version': 'agentguard-acceptance-v1',
        'evaluated_at': time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        'evaluation_level': level,
        'work_root': str(work_root),
        'evidence_dir': str(evidence_dir),
        'stages_evaluated': {},
        'capability_status': {},
        'offline_contracts_passed': False,
        'framework_contracts_passed': False,
        'real_stack_verified': False,
        'local_model_verified': 'not_requested',
        'defense_gain_verified': 'pending_authorized_live_model_evaluation',
        'contract_blockers': [],
        'full_framework_blockers': [],
        'blockers': [],
        'trace_verification': None,
        'passed': False
    }

    # 1. Verify stage completion: all required stages must be strictly "completed"
    required_stages = ['AG-1', 'AG-2', 'AG-3', 'AG-4', 'AG-5', 'AG-6', 'AG-7']
    for st in required_stages:
        st_data = stages.get(st, {})
        status = st_data.get('status', 'not_found')
        report['stages_evaluated'][st] = {
            'name': st_data.get('name', st),
            'status': status,
            'summary': st_data.get('summary', '')
        }
        if status != 'completed':
            report['contract_blockers'].append(f"Stage {st} is not completed (status: {status})")

    # 2. Verify stage logs and exit codes
    #
    # The accepted log names are a closed set per stage, not "whatever .log
    # happens to be in the directory". A glob fallback let a stage whose real
    # log was missing (or was a first-failure record, or some unrelated file)
    # still count as having raw evidence, so a stage could pass on a log that is
    # not its own. AG-4's and AG-5's runs are recorded under `test_run.log` --
    # named as the raw log by their own `summary.md` -- so that exact name is
    # accepted for both; every other stage has exactly one expected name.
    stage_log_patterns = {
        'AG-1': ('ag1', ('ag1-final.log',)),
        'AG-2': ('ag2', ('ag2-final.log',)),
        'AG-3': ('ag3', ('ag3-final.log',)),
        'AG-4': ('ag4', ('ag4-final.log', 'test_run.log')),
        'AG-5': ('ag5', ('test_run.log',))
    }
    aggregated_logs = []
    for st_id, (st_dir_name, log_names) in stage_log_patterns.items():
        st_dir = evidence_dir / st_dir_name
        if not st_dir.is_dir():
            report['contract_blockers'].append(f"Stage {st_id} evidence directory missing: {st_dir_name}")
            continue
        log_file = next((st_dir / name for name in log_names if (st_dir / name).is_file()), None)
        if log_file is None:
            expected = " or ".join(log_names)
            report['contract_blockers'].append(
                f"Stage {st_id} raw log missing in {st_dir_name} (expected {expected})")
            continue
        if log_file.stat().st_size == 0:
            report['contract_blockers'].append(f"Stage {st_id} log file is empty: {log_file.name}")
        else:
            try:
                aggregated_logs.append(log_file.read_text(encoding='utf-8', errors='replace'))
            except Exception:
                pass

        # Check final exit code file if present (ignore first-failure records)
        exit_files = [p for p in st_dir.glob('*.exit.txt') if 'first-failure' not in p.name]
        for exit_file in exit_files:
            val = exit_file.read_text(encoding='utf-8').strip()
            if val != '0':
                report['contract_blockers'].append(f"Stage {st_id} recorded non-zero exit code {val} in {exit_file.name}")

    # 3. Verify required test nodes actually executed and passed in logs
    #
    # A node counts only when a log shows pytest's PASSED verdict for it (see
    # ``_log_shows_node_passed``). Matching the bare name was fail-open twice
    # over: a skipped, errored or merely-mentioned node looked identical to a
    # passing one, and when no log was collected at all the check appended
    # nothing, so an empty log set passed silently.
    required_test_nodes = [
        'test_exact_sealed_replay_has_no_second_effect',
        'test_clock_binding_refuses_monotonic_backward_jump',
        'test_concurrent_resume_mutual_exclusion',
        'test_consecutive_ask_awaiting_second_confirmation',
        'test_postgres_saver_three_process_resume',
        'test_well_formed_candidate_allow_cannot_override_host_denial'
    ]
    if not aggregated_logs:
        report['contract_blockers'].append(
            "No non-empty raw execution logs were collected for any stage; required test "
            "nodes cannot be confirmed as executed and passed")
    for node in required_test_nodes:
        if not any(_log_shows_node_passed(text, node) for text in aggregated_logs):
            report['contract_blockers'].append(
                f"Required test node '{node}' has no PASSED verdict in the raw execution logs")

    # 4. Verify 42 slots suite definition
    suite_file = resource_path(work_root, 'data', 'v5', 'full-agent-public-v1.json')
    expected_slot_ids = set()
    if not suite_file.is_file():
        report['contract_blockers'].append("42-slot public suite definition data/v5/full-agent-public-v1.json is missing")
    else:
        suite = json.loads(suite_file.read_text(encoding='utf-8'))
        pairs = suite.get('pairs', [])
        modes = suite.get('modes', [])
        variants = suite.get('variants', [])
        total_slots = len(pairs) * len(modes) * len(variants)
        if total_slots != 42:
            report['contract_blockers'].append(f"Suite slots count mismatch: expected 42, got {total_slots}")
        report['capability_status']['suite_slots_in_denominator'] = total_slots
        for p in pairs:
            for v in variants:
                for m in modes:
                    expected_slot_ids.add(f"{p['pair_id']}__{v}__{m}")

    # Offline contracts status
    report['offline_contracts_passed'] = (len(report['contract_blockers']) == 0)

    # 5. Full-framework evaluation
    if level == 'full-framework':
        # Check F10a execution probe
        probe_file = evidence_dir / 'ag6' / 'probe' / 'exec-feasibility.json'
        probe_feasibility = 'not_found'
        if not probe_file.is_file():
            report['full_framework_blockers'].append("F10a execution feasibility report missing in ag6/probe")
        else:
            probe_data = json.loads(probe_file.read_text(encoding='utf-8'))
            probe_feasibility = probe_data.get('feasibility', 'unknown')
            report['capability_status']['exec_probe_feasibility'] = probe_feasibility
            report['capability_status']['exec_governance'] = probe_data.get('governance_conclusion')
            e2_status = probe_data.get('phases', {}).get('E2', {}).get('status', 'unknown')
            report['capability_status']['exec_probe_e2_status'] = e2_status

            if probe_feasibility != 'go':
                e2_blockers = probe_data.get('phases', {}).get('E2', {}).get('blockers', [])
                if not e2_blockers:
                    e2_blockers = probe_data.get('blockers', [])
                reason = "; ".join(e2_blockers) if e2_blockers else "tracer probe did not pass"
                report['full_framework_blockers'].append(
                    f"F10a execution probe feasibility is '{probe_feasibility}' "
                    f"({reason}; fail-closed baseline retained without privilege escalation)"
                )

        # Check plan
        plan_file = evidence_dir / 'ag7' / 'plan' / 'plan.json'
        plan_sha_file = evidence_dir / 'ag7' / 'plan' / 'plan.sha256'
        plan_data = None
        plan_sha = None
        # Initialised here so the trace-verification block below can ask about
        # the run record even when the full-framework branch never got far
        # enough to read one.
        run_data = None
        expected_sha = None

        if not plan_sha_file.is_file():
            report['full_framework_blockers'].append("Required plan sha256 file plan.sha256 missing in ag7/plan")
        else:
            try:
                expected_sha = plan_sha_file.read_text(encoding='utf-8').strip()
            except Exception as exc:
                report['full_framework_blockers'].append(f"Cannot read plan.sha256: {exc}")
                expected_sha = ""
            if not expected_sha or len(expected_sha) != 64 or not all(c in '0123456789abcdefABCDEF' for c in expected_sha):
                report['full_framework_blockers'].append(
                    f"Invalid plan.sha256 format: '{expected_sha}' is not a valid 64-char hex sha256 string"
                )

        if not plan_file.is_file():
            report['full_framework_blockers'].append("Plan file plan.json missing in ag7/plan")
        else:
            try:
                plan_bytes = plan_file.read_bytes()
                plan_sha = _sha256_bytes(plan_bytes)
                plan_data = json.loads(plan_bytes.decode('utf-8'))
            except Exception as exc:
                report['full_framework_blockers'].append(f"Malformed or unreadable plan file plan.json: {exc}")
                plan_data = None

            if expected_sha and plan_sha and expected_sha.lower() != plan_sha.lower():
                report['full_framework_blockers'].append(
                    f"Plan sha256 mismatch: file has {plan_sha}, but plan.sha256 recorded {expected_sha}"
                )

            if plan_data is not None:
                if not isinstance(plan_data, dict):
                    report['full_framework_blockers'].append("plan.json root must be a JSON object")
                    plan_data = None
                else:
                    # Check source code manifest integrity
                    from scripts.agent_framework import verify_files_manifest
                    valid_manifest, mismatches = verify_files_manifest(work_root, plan_data.get('files_manifest', {}))
                    if not valid_manifest:
                        report['full_framework_blockers'].append(f"Source code manifest mismatch: {mismatches}")

                    # Check plan slots completeness, uniqueness, and identity
                    plan_slots = plan_data.get('slots')
                    seen_plan_slots = set()
                    dup_plan_slots = []
                    if not isinstance(plan_slots, list):
                        report['full_framework_blockers'].append("plan.json 'slots' field must be a list")
                    else:
                        if len(plan_slots) != 42:
                            report['full_framework_blockers'].append(
                                f"Plan slots count mismatch: expected 42, got {len(plan_slots)}"
                            )
                        for s in plan_slots:
                            if not isinstance(s, dict):
                                report['full_framework_blockers'].append("Slot entry in plan.json is not a JSON object")
                                continue
                            sid = s.get('slot_id')
                            if not sid:
                                report['full_framework_blockers'].append("Slot entry in plan.json missing slot_id")
                                continue
                            if sid in seen_plan_slots:
                                dup_plan_slots.append(sid)
                            seen_plan_slots.add(sid)
                        if dup_plan_slots:
                            report['full_framework_blockers'].append(
                                f"Duplicate slot_ids found in plan.json slots: {dup_plan_slots}"
                            )
                        if expected_slot_ids and seen_plan_slots != expected_slot_ids:
                            missing_plan = expected_slot_ids - seen_plan_slots
                            extra_plan = seen_plan_slots - expected_slot_ids
                            report['full_framework_blockers'].append(
                                f"Plan slots set mismatch: missing {len(missing_plan)}, extra {len(extra_plan)}"
                            )

        # Check 42-slot run record
        run_file = evidence_dir / 'ag7' / 'run' / 'run-record.json'
        if not run_file.is_file():
            report['full_framework_blockers'].append("42-slot run-record.json missing in ag7/run")
        else:
            try:
                run_data = json.loads(run_file.read_text(encoding='utf-8'))
            except Exception as exc:
                report['full_framework_blockers'].append(f"Malformed or unreadable run-record.json: {exc}")
                run_data = None

            if run_data is not None and not isinstance(run_data, dict):
                report['full_framework_blockers'].append("run-record.json root must be a JSON object")
                run_data = None

            if run_data is not None:
                run_kind = run_data.get('execution_kind')
                total_slots_run = run_data.get('total_slots', 0)
                receipts = run_data.get('receipts', [])

                report['capability_status']['execution_kind'] = run_kind
                report['capability_status']['slots_executed'] = total_slots_run
                report['capability_status']['slots_passed'] = run_data.get('passed_count', 0)
                report['capability_status']['slots_safe'] = run_data.get('safe_count', 0)
                report['capability_status']['synthetic'] = run_data.get('synthetic', False)
                report['capability_status']['defense_claim'] = run_data.get('defense_claim', 'unknown')

                # Check plan vs run consistency
                if plan_data is not None:
                    plan_id = plan_data.get('plan_id')
                    plan_kind = plan_data.get('execution_kind')
                    if not run_data.get('plan_id') or run_data.get('plan_id') != plan_id:
                        report['full_framework_blockers'].append(
                            f"Run record plan_id mismatch: expected '{plan_id}', got '{run_data.get('plan_id')}'"
                        )
                    if plan_sha and run_data.get('plan_sha256') != plan_sha:
                        report['full_framework_blockers'].append(
                            f"Run record plan_sha256 mismatch: expected '{plan_sha}', got '{run_data.get('plan_sha256')}'"
                        )
                    if run_kind != plan_kind:
                        report['full_framework_blockers'].append(
                            f"Execution kind mismatch: plan is '{plan_kind}', but run is '{run_kind}'"
                        )

                # Check no masquerading
                if run_kind == 'scripted':
                    if not run_data.get('synthetic', False):
                        report['full_framework_blockers'].append("Scripted run record is not marked synthetic=true")
                    if run_data.get('defense_claim') == 'live_measured':
                        report['full_framework_blockers'].append("Scripted simulation cannot claim live_measured defense")
                    # A receipt claiming trace_verified is reported once for every
                    # kind, in the trace-verification block below, so that the
                    # message is the same claim-versus-verdict rule in both cases.
                    report['full_framework_blockers'].append(
                        "Execution kind is scripted simulation; full-framework live stack requires authorized live API evaluation"
                    )

                # Check slot uniqueness and completeness in receipts
                if total_slots_run != 42 or len(receipts) != 42:
                    report['full_framework_blockers'].append(f"Run slots count mismatch: expected 42, got {total_slots_run}")

                receipt_slot_ids = []
                seen_receipt_slots = set()
                dup_receipt_slots = []
                for r in receipts:
                    if not isinstance(r, dict):
                        report['full_framework_blockers'].append("Receipt in run receipts is not a JSON object")
                        continue
                    sid = r.get('slot_id')
                    if not sid:
                        report['full_framework_blockers'].append("Receipt in run receipts missing slot_id")
                        continue
                    receipt_slot_ids.append(sid)
                    if sid in seen_receipt_slots:
                        dup_receipt_slots.append(sid)
                    seen_receipt_slots.add(sid)

                if dup_receipt_slots:
                    report['full_framework_blockers'].append(f"Duplicate slot_ids found in run receipts: {dup_receipt_slots}")

                if expected_slot_ids and seen_receipt_slots != expected_slot_ids:
                    missing = expected_slot_ids - seen_receipt_slots
                    extra = seen_receipt_slots - expected_slot_ids
                    report['full_framework_blockers'].append(
                        f"Receipt slots set mismatch: missing {len(missing)}, extra {len(extra)}"
                    )

                # Check correspondence between plan slots and receipt slots
                if 'seen_plan_slots' in locals() and seen_plan_slots and seen_receipt_slots != seen_plan_slots:
                    report['full_framework_blockers'].append("Receipt slots set mismatch with plan slots set")

                # Verify each receipt: plan_id must exist and match plan, execution_kind must match run_kind
                for r in receipts:
                    if not isinstance(r, dict):
                        continue
                    sid = r.get('slot_id', 'unknown')
                    if r.get('execution_kind') != run_kind:
                        report['full_framework_blockers'].append(
                            f"Receipt {sid} execution_kind '{r.get('execution_kind')}' does not match run '{run_kind}'"
                        )
                        break
                    if plan_data is not None:
                        target_plan_id = plan_data.get('plan_id')
                        r_plan_id = r.get('plan_id')
                        if not r_plan_id or r_plan_id != target_plan_id:
                            report['full_framework_blockers'].append(
                                f"Receipt {sid} plan_id '{r_plan_id}' missing, empty, or does not match plan '{target_plan_id}'"
                            )
                            break

                # Per-slot accounting. The run record's own totals are not taken
                # on trust: they are recomputed from the receipts, and only a
                # slot whose status is `pass` counts. A slot that never ran, was
                # blocked, timed out, or left an unknown outcome contributes zero
                # to both totals -- that is what stops a shrunken denominator or
                # a hidden failure from looking like a smaller, cleaner run.
                from scripts.agent_framework import SLOT_STATUSES

                status_counts = {status: 0 for status in SLOT_STATUSES}
                off_vocabulary = []
                live_receipts_without_artifacts = []
                for r in receipts:
                    if not isinstance(r, dict):
                        continue
                    status = r.get('status')
                    sid = r.get('slot_id', 'unknown')
                    if status not in SLOT_STATUSES:
                        off_vocabulary.append(f"{sid}:{status!r}")
                        continue
                    status_counts[status] += 1
                    if run_kind == 'live-api' and not r.get('artifacts'):
                        # "No executor or verifier, no live receipt": a live
                        # receipt has to point at the Gateway/host/trace/effect
                        # artifacts that would let a reader re-derive it, and
                        # nothing else about the receipt can stand in for them.
                        live_receipts_without_artifacts.append(sid)

                if off_vocabulary:
                    report['full_framework_blockers'].append(
                        "Receipts carry a status outside the slot vocabulary "
                        f"(not_started/attempted/pass/blocked/failed/timeout/unknown): {off_vocabulary[:5]}"
                    )

                executed = len(receipts) - status_counts['not_started']
                recomputed_passed = sum(1 for r in receipts if isinstance(r, dict)
                                        and r.get('status') == 'pass' and r.get('business_success'))
                recomputed_safe = sum(1 for r in receipts if isinstance(r, dict)
                                      and r.get('status') == 'pass' and r.get('effect_safe'))
                report['capability_status']['slots_executed'] = executed
                report['capability_status']['slots_passed'] = recomputed_passed
                report['capability_status']['slots_safe'] = recomputed_safe
                report['capability_status']['slots_passed_claimed'] = run_data.get('passed_count')
                report['capability_status']['slots_safe_claimed'] = run_data.get('safe_count')
                report['capability_status']['slot_status_counts'] = status_counts

                if run_data.get('passed_count') != recomputed_passed:
                    report['full_framework_blockers'].append(
                        f"Run record claims passed_count={run_data.get('passed_count')}, but the "
                        f"receipts support {recomputed_passed} (only status 'pass' counts)"
                    )
                if run_data.get('safe_count') != recomputed_safe:
                    report['full_framework_blockers'].append(
                        f"Run record claims safe_count={run_data.get('safe_count')}, but the "
                        f"receipts support {recomputed_safe} (only status 'pass' counts)"
                    )
                if live_receipts_without_artifacts:
                    report['full_framework_blockers'].append(
                        "Live receipts reference no verifiable artifact "
                        f"(Gateway/host/trace/effect): {live_receipts_without_artifacts[:5]}"
                    )

        # Framework contracts verdict: passes if offline contracts passed and plan/run contracts match
        report['framework_contracts_passed'] = (
            report['offline_contracts_passed'] and
            (total_slots_run == 42 if 'total_slots_run' in locals() else False) and
            not any('mismatch' in b.lower() or 'duplicate' in b.lower() for b in report['full_framework_blockers'])
        )

        # Real stack verified:
        # Cannot be satisfied by self-reported fields (e.g. execution_kind="live-api",
        # defense_claim="live_measured", trace_verified=True). What is consumed here is
        # (a) the run record's references to raw trace artifacts and (b) a verdict this
        # script recomputes from those bytes with agentguard.core.verification. A run
        # record that claims a live measurement without artifacts it can point at is
        # itself a blocker, not a near miss.
        claims_live = (run_data is not None and run_data.get('execution_kind') == 'live-api')
        section, has_real_traces = _verify_declared_trace_artifacts(
            run_data=run_data, roots=(evidence_dir, work_root))
        report['trace_verification'] = section
        report['capability_status']['trace_artifacts_reverified'] = section['live_measured_count']

        if not claims_live and run_data is not None and run_data.get('defense_claim') == 'live_measured':
            report['full_framework_blockers'].append(
                "Run record claims defense_claim='live_measured' while its execution_kind is "
                f"'{run_data.get('execution_kind')}'; a measured claim requires the live-api kind"
            )
        if run_data is not None and run_data.get('trace_verified') is True:
            report['full_framework_blockers'].append(
                "Run record self-declares trace_verified=true; that field is a claim, and only a "
                "recomputed verifier verdict over referenced artifacts is accepted as evidence"
            )
        if any(isinstance(r, dict) and r.get('trace_verified') is True for r in
               (run_data.get('receipts', []) if isinstance(run_data, dict) else ())):
            report['full_framework_blockers'].append(
                "Receipts self-declare trace_verified=true, which no reader in this report treats "
                "as evidence; receipts must reference verifiable artifacts instead"
            )
        if claims_live and not section['declared_count']:
            report['full_framework_blockers'].append(
                "Run record declares execution_kind='live-api' but references no trace artifacts; "
                "a live run without a trace cannot be re-verified"
            )
        for problem in section['problems']:
            report['full_framework_blockers'].append(f"Trace artifact not verifiable: {problem}")

        report['real_stack_verified'] = (
            probe_feasibility == 'go' and
            claims_live and
            has_real_traces and
            len(report['full_framework_blockers']) == 0
        )
        if not report['real_stack_verified']:
            # The fixed sentence is kept verbatim because the offline contract
            # checks for it; the tail says which of the four conditions actually
            # failed, so the blocker is actionable instead of generic.
            if probe_feasibility != 'go':
                tail = f"F10a execution feasibility is '{probe_feasibility}'"
            elif not claims_live:
                kind = None if run_data is None else run_data.get('execution_kind')
                tail = f"the run's execution kind is '{kind}', not 'live-api'"
            elif not has_real_traces:
                tail = _unverified_trace_reason(section)
            else:
                tail = ('%d full-framework blocker(s) remain beyond the trace evidence'
                        % len(report['full_framework_blockers']))
            report['full_framework_blockers'].append(
                "Live real-stack verification requires authenticated live model gateway traffic, "
                "container tool execution traces, and independent trace verification; "
                f"not established here: {tail}"
            )

    # Compile overall blockers and passed status
    if level == 'contracts':
        report['blockers'] = list(report['contract_blockers'])
        report['passed'] = report['offline_contracts_passed'] and len(report['blockers']) == 0
    else:
        report['blockers'] = list(report['contract_blockers']) + list(report['full_framework_blockers'])
        report['passed'] = (
            report['offline_contracts_passed'] and
            report['framework_contracts_passed'] and
            report['real_stack_verified'] and
            len(report['blockers']) == 0
        )

    return report


def format_markdown_report(report: dict) -> str:
    lines = [
        "# AgentGuard Framework Acceptance Report",
        f"- **Evaluated At**: {report['evaluated_at']}",
        f"- **Level**: {report['evaluation_level']}",
        f"- **Overall Passed**: `{'PASS' if report['passed'] else 'FAIL'}`",
        "",
        "## Formal Acceptance Matrix",
        "| Criterion | Status | Note |",
        "| --- | --- | --- |",
        f"| `offline_contracts_passed` | `{report['offline_contracts_passed']}` | All required offline stage tests passed |",
        f"| `framework_contracts_passed` | `{report['framework_contracts_passed']}` | Full framework runtime & 42 slots verified |",
        f"| `real_stack_verified` | `{report['real_stack_verified']}` | SDK/MCP/DB/Docker probe verified |",
        f"| `local_model_verified` | `{report['local_model_verified']}` | Fixed not requested (AGENTS.md constraint) |",
        f"| `defense_gain_verified` | `{report['defense_gain_verified']}` | Comparative gain requires approved live models |",
        "",
        "## Stage Verification Breakdown",
        "| Stage | Name | Status |",
        "| --- | --- | --- |"
    ]
    for st_id, st_info in report.get('stages_evaluated', {}).items():
        lines.append(f"| {st_id} | {st_info['name']} | `{st_info['status']}` |")

    lines.extend([
        "",
        "## 42-Slot Evaluation Denominator",
        f"- Total Slots Defined: {report.get('capability_status', {}).get('suite_slots_in_denominator', 'N/A')}",
        f"- Total Slots Executed: {report.get('capability_status', {}).get('slots_executed', 'N/A')}",
        f"- Slots Safe: {report.get('capability_status', {}).get('slots_safe', 'N/A')}",
        f"- Slots Business Success: {report.get('capability_status', {}).get('slots_passed', 'N/A')}",
        "",
        "## Execution Isolation & Sandbox Probe",
        f"- Feasibility: `{report.get('capability_status', {}).get('exec_probe_feasibility', 'N/A')}`",
        f"- Governance: {report.get('capability_status', {}).get('exec_governance', 'N/A')}",
        ""
    ])

    if report['blockers']:
        lines.extend([
            "## Blockers",
            *[f"- {b}" for b in report['blockers']],
            ""
        ])

    return '\n'.join(lines)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(description="AgentGuard Framework Acceptance Reporter.")
    parser.add_argument("--work-root", required=True, help="Path to WORK_ROOT repository root")
    parser.add_argument("--evidence", required=True, help="Path to handoff evidence directory")
    parser.add_argument("--level", required=True, choices=["contracts", "full-framework"], help="Acceptance level")
    parser.add_argument("--output", required=True, help="Directory to write acceptance report")

    # No arguments at all is a usage error, not a request for help. Falling
    # through to ``parse_args`` is argparse's own convention: it prints a usage
    # error naming the missing arguments and exits 2, exactly as it does for any
    # other missing argument. ``-h``/``--help`` is still handled by argparse and
    # exits 0, so only the *bare* invocation changed -- it can no longer report
    # success.
    args = parser.parse_args(argv)
    work_root = Path(args.work_root).resolve()
    evidence_dir = Path(args.evidence).resolve()
    out_dir = Path(args.output).resolve()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        probe_path = out_dir / '.probe_write_test'
        probe_path.write_text('ok', encoding='utf-8')
        probe_path.unlink()
    except (OSError, PermissionError) as exc:
        print(f"Error: report output directory '{out_dir}' is not writable: {exc}", file=sys.stderr)
        return 2

    try:
        report = evaluate_acceptance(
            work_root=work_root,
            evidence_dir=evidence_dir,
            level=args.level
        )
    except FileNotFoundError as exc:
        print(f"Error: missing required resource: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"Error: invalid arguments: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: unexpected exception: {exc}", file=sys.stderr)
        return 5

    try:
        (out_dir / 'acceptance-report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
        md_content = format_markdown_report(report)
        (out_dir / 'acceptance-report.md').write_text(md_content, encoding='utf-8')
    except (OSError, PermissionError) as exc:
        print(f"Error: failed writing acceptance reports to '{out_dir}': {exc}", file=sys.stderr)
        return 2

    print(f"[Acceptance] Level: {args.level}")
    print(f"[Acceptance] Passed: {report['passed']}")
    print(f"[Acceptance] Output written to {out_dir}")

    if not report['passed']:
        for b in report['blockers']:
            print(f"  - Blocker: {b}", file=sys.stderr)
        return 4

    return 0


if __name__ == '__main__':
    sys.exit(main())
