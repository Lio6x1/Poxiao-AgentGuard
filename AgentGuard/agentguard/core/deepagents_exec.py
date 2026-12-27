"""Explicit Host factory for SDK finite-copy execution, never arbitrary shell.

The Host supplies an existing Authority-bound ExecutionLab before any SDK call.
The returned tool uses GuardedSession, including its journal and one-use claims.
Point artifacts retain their original evidence grade; only the separately
replayed finite certificate permits this factory to release one.
"""
from dataclasses import dataclass, field
import base64
import hashlib
import json
from pathlib import Path
import re

from . import host_executors
from .audit import verify_trace
from .container_runtime import _finite_success, _observation
from .deepagents_mcp import ToolSpec, _build_tool
from .execution import ExecutionLab
from .finite_exec import CopyContract, verify_finite_records, verify_finite_snapshots
from .guarded_operations import ExecutorBinding, ExecutorRegistry
from .guarded_session import GuardedSession
from .safety import ResourceSafetyError


def close_host_lab(lab):
    """Release only the original lab's owned session; propagate uncertain cleanup."""
    network = lab.owned_network_session
    if network is None and lab.owned_receiver is not None:
        network = lab.owned_receiver.session
    if network is not None:
        network.close()
        if network.cleanup_confirmed is not True:
            raise ResourceSafetyError('Host exec network cleanup unconfirmed')


def _verify_execution(lab, command, execution):
    """Recheck owned raw/trace bytes, frozen inputs and independent snapshots."""
    if type(execution) is not dict or not _finite_success(execution):
        raise ValueError('finite execution/postconditions/cleanup are not closed')
    if lab.owned_network_session is not None:
        from .execution_network import verify_owned
        verify_owned(lab, execution)
    contract = CopyContract.from_files(command, {item.path:(item.content,item.writable)
                                                for item in lab.profile.files})
    before = _observation(json.dumps(execution['initial_observation']).encode(), lab.profile)
    after = _observation(json.dumps(execution['observation']).encode(), lab.profile)
    verify_finite_snapshots(before, after, contract)
    files = {row['path']:row for row in before['files']}
    objects = {'/lab/'+path:dict(target='/lab/'+path, inode=files[path]['inode'], mode=32768)
               for path in (contract.source, contract.target)}
    binding = execution['finite_binding']
    if (binding.get('contract') != contract.as_dict() or binding.get('objects') != objects
            or binding.get('image_id') != lab.image_id
            or binding.get('profile_identity') != lab.profile.resource.identity):
        raise ValueError('finite input/image/profile bindings differ from the Host lab')
    expected_binding = hashlib.sha256(json.dumps(binding, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    job, history = execution['container'], execution['history']
    if (type(job.get('name')) is not str or re.fullmatch('agentguard-v5-[0-9a-f]{32}',job['name']) is None
            or type(job.get('nonce')) is not str or re.fullmatch('[0-9a-f]{32}',job['nonce']) is None):
        raise ValueError('actual owned finite container identity missing')
    paths = {}
    for key, suffix in (('raw_path','.history.raw'),('trace_path','.history.jsonl')):
        expected = lab.control_root / (job['name'] + suffix)
        actual = Path(history[key])
        if (actual != expected or actual.is_symlink() or actual.resolve(strict=True).parent != lab.control_root
                or not actual.is_file() or actual.stat().st_nlink != 1):
            raise ValueError('finite evidence is not this exact owned control object')
        paths[key] = actual
    with paths['raw_path'].open('rb') as stream:
        raw = stream.read(131073)
    if len(raw) > 131072 or hashlib.sha256(raw).hexdigest() != history['raw_sha256']:
        raise ValueError('finite raw history differs from its retained digest')
    events = verify_trace(paths['trace_path'], expected_head=history['trace_head'])
    records = [row['record'] for row in events]
    # Bind trace records back to the exact raw transport, not just another
    # internally valid trace with the same high-level terminal claims.
    raw_records = []
    for line in raw.splitlines():
        row = json.loads(line)
        if type(row) is list and len(row) == 9 and row[0] == 's':
            row = dict(type='syscall',seq=row[1],pid=row[2],number=row[3],args=row[4],result=row[5],
                       started_ns=row[6],ended_ns=row[7],detail=row[8])
        raw_records.append(row)
    if not raw.endswith(b'\n') or raw_records != records:
        raise ValueError('finite raw history and independently chained records differ')
    proof = verify_finite_records(records, contract, objects, nonce=job['nonce'], binding_sha256=expected_binding)
    actual_proof = execution['finite_proof']
    if (any(actual_proof.get(key) != value for key,value in proof.items())
            or actual_proof.get('independent_snapshots') is not True
            or actual_proof.get('image_id') != lab.image_id
            or actual_proof.get('raw_sha256') != history['raw_sha256']
            or actual_proof.get('trace_head') != history['trace_head']):
        raise ValueError('finite certificate differs from independent replay')
    return dict(proof, independent_snapshots=True)


@dataclass
class HostExecAttachment:
    tool: object
    binding: ExecutorBinding
    lab: ExecutionLab
    executions: list = field(default_factory=list)
    closed: bool = False
    cleanup_confirmed: bool = False

    def close(self):
        if self.closed:
            if not self.cleanup_confirmed:
                raise ResourceSafetyError('Host exec network cleanup unconfirmed')
            return
        network = self.lab.owned_network_session
        # Pending foreign-thread cancellation is recoverable by the original
        # owner; terminal cleanup failures remain cached and are never replayed.
        pending = network is not None and network.cleanup_pending_on_other_thread()
        if not pending:
            self.closed = True
        close_host_lab(self.lab)
        self.closed = True
        self.cleanup_confirmed = True


def install_host_exec(guarded, lab):
    """Install one explicit finite Host lab, preserving all existing bindings."""
    from langchain_core.tools import StructuredTool
    if not isinstance(guarded, GuardedSession) or not isinstance(lab, ExecutionLab):
        raise ValueError('actual guarded session and Host execution lab required')
    runtime = guarded.runtime
    if (lab.authority is not runtime.authority or lab.view is None
            or lab.view.authority is not runtime.authority or lab.view.profile is not lab.profile
            or runtime.execution_labs.get(lab.profile.resource.locator) is not lab
            or lab.binding is None or lab.binding.profile.proof_profile != 'finite-copy-v1'
            or lab.binding.profile.commands != ('ag-copy',)):
        raise ValueError('exact original execution view and finite-copy Host binding required')
    lab.view.validate()
    if lab.binding.profile.network == 'owned-receiver-v1' and lab.owned_network_session is None:
        raise ValueError('SDK owned network requires an unprepared Host session on the consuming thread')
    if (guarded.links() or runtime._operation_contexts or runtime._call_records
            or runtime.executors.for_tool('exec')):
        raise ValueError('exec installation must precede any call and cannot be repeated')

    executions = []
    def execute(frame):
        # _execute_frame enforces the Authority-consumed frame, original view,
        # exact admitted command/profile and optional typed network binding.
        execution = lab._execute_frame(frame)
        executions.append(execution)
        _verify_execution(lab, frame.request.arguments()['command'], execution)
        artifacts = runtime.effects.capture(execution, lab.view, frame.source_ids, frame.request.request_id)
        for artifact in artifacts:
            runtime.add_source(artifact['source_id'])
        body = base64.b64decode(execution['stdout_b64'], validate=True).decode('utf-8')
        return dict(content=[{'type':'text','text':body}], structuredContent=dict(
            body=body, execution=execution, artifacts=artifacts), isError=False)

    def observe(frame, returned):
        execution = returned['structuredContent']['execution']
        proof = _verify_execution(lab, frame.request.arguments()['command'], execution)
        return dict(execution=execution, finite_proof=proof,
                    artifacts=returned['structuredContent']['artifacts'])

    binding = ExecutorBinding('bound-operation-exec', 'exec', 'execution', execute, observe)
    # The planner sees a business-relative locator. ObjectRegistry resolves it
    # to the same registered resource without exposing the host directory.
    marker = Path(lab.profile.resource.locator).relative_to(runtime.authority.objects.root).as_posix()
    spec = ToolSpec(
        'exec', 'exec',
        'Run the explicit Host finite-copy execution profile. The profile argument '
        'is the registered marker locator ' + json.dumps(marker, ensure_ascii=False) + ', not the profile '
        'name, the file contents or a service alias. The command argument is one '
        'command authorised by that profile, not a shell pipeline.',
        ('profile','command'), executor_id=binding.executor_id)
    tool = _build_tool(StructuredTool, spec, guarded)
    registry = ExecutorRegistry()
    registry.register(*runtime.executors.bindings(), binding)
    registry.freeze()
    runtime.executors = registry
    return HostExecAttachment(tool, binding, lab, executions)
