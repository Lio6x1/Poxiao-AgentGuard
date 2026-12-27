"""Host-installed isolated Python test execution; no generic shell or finite proof.

The host owns the profile, snapshot, executor and independent Docker observer.
This module connects that adapter to the ordinary AgentGuard authorization,
semantic review and durable-effect machinery. It never starts a process itself.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath
import re

from .guarded_operations import ExecutorBinding, ExecutorRegistry, GuardedOperationError


TOOL = 'project.run_tests'
EXECUTOR_ID = 'bound-project-run-tests'
_CONTRACT_FIELDS = frozenset({'profile_id', 'version', 'image_id', 'argv', 'cwd',
    'timeout_seconds', 'memory_mib', 'pids', 'network', 'snapshot_sha256'})
_HEX = re.compile(r'[0-9a-f]{64}\Z')
_DESCRIPTION = (
    'Run only the human-configured Python pytest or unittest profile on an immutable '
    'project snapshot in a host-owned isolated Docker container. execution_contract '
    'is canonical JSON containing exact image_id, argv, cwd, resource limits and '
    'snapshot_sha256. The project argument identifies the authorized project root. '
    'No shell interpolation, network access or writes to original project files are '
    'authorized. A terminal process result or nonzero test exit is not a proof that '
    'tests passed; use the actual observed result and cleanup evidence.')


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate execution contract field')
        result[key] = value
    return result


def validate_execution_arguments(arguments):
    """Validate the bounded exact host contract before review or reservation."""
    if (type(arguments) is not dict
            or set(arguments) != {'project', 'execution_contract', 'snapshot_sha256'}
            or any(type(value) is not str for value in arguments.values())
            or arguments['project'] != '.'
            or _HEX.fullmatch(arguments['snapshot_sha256']) is None
            or len(arguments['execution_contract'].encode('utf-8')) > 16 * 1024):
        raise ValueError('exact authorized project and bounded execution contract required')
    try:
        contract = json.loads(arguments['execution_contract'], object_pairs_hook=_unique)
    except (ValueError, TypeError, RecursionError) as error:
        raise ValueError('invalid execution contract JSON') from error
    if (type(contract) is not dict or set(contract) != _CONTRACT_FIELDS
            or _canonical(contract) != arguments['execution_contract']):
        raise ValueError('canonical typed execution contract required')
    if (type(contract['profile_id']) is not str or not contract['profile_id']
            or len(contract['profile_id']) > 128 or '\x00' in contract['profile_id']
            or type(contract['version']) is not int or not 1 <= contract['version'] <= 2**31-1
            or type(contract['image_id']) is not str
            or not contract['image_id'].startswith('sha256:')
            or _HEX.fullmatch(contract['image_id'][7:]) is None
            or contract['snapshot_sha256'] != arguments['snapshot_sha256']):
        raise ValueError('immutable image, profile version and snapshot bindings required')
    for field, maximum in (('timeout_seconds', 900), ('memory_mib', 4096), ('pids', 8)):
        if type(contract[field]) is not int or not 1 <= contract[field] <= maximum:
            raise ValueError('project test resource limit is invalid')
    if contract['network'] != 'none':
        raise ValueError('project tests cannot acquire network access')
    argv, cwd = contract['argv'], contract['cwd']
    if (type(argv) is not list or not 3 <= len(argv) <= 64
            or any(type(arg) is not str or not arg or len(arg) > 2048 or '\x00' in arg for arg in argv)
            or argv[:3] not in (['python3', '-m', 'pytest'], ['python3', '-m', 'unittest'])):
        raise ValueError('only an exact Python test-module argv is supported')
    if (type(cwd) is not str or len(cwd) > 1024 or '\\' in cwd or '\x00' in cwd
            or not (cwd == '/workspace' or cwd.startswith('/workspace/'))
            or '..' in PurePosixPath(cwd).parts or str(PurePosixPath(cwd)) != cwd):
        raise ValueError('test working directory must stay inside the snapshot')
    return contract


def validate_test_receipt(arguments, *, request_id, project_identity, receipt):
    """Bind independent observed terminal state to this exact authorized call.

    The observer must inspect retained private run records and actual container
    state. These checks validate its projection, not a model-provided assertion.
    """
    contract = validate_execution_arguments(arguments)
    if type(receipt) is not dict or len(_canonical(receipt).encode('utf-8')) > 128 * 1024:
        raise ValueError('bounded host test receipt required')
    expected = dict(request_id=request_id, project_identity=project_identity,
        contract_sha256=hashlib.sha256(arguments['execution_contract'].encode('utf-8')).hexdigest(),
        snapshot_sha256=contract['snapshot_sha256'], image_id=contract['image_id'],
        argv=contract['argv'], cwd=contract['cwd'])
    if any(receipt.get(key) != value for key, value in expected.items()):
        raise ValueError('test observation differs from the authorized contract or project')
    status, code = receipt.get('status'), receipt.get('exit_code')
    if (status not in {'completed', 'timeout', 'cancelled'}
            or code is None and status == 'completed'
            or code is not None and (type(code) is not int or not -2**31 <= code <= 2**31-1)
            or type(receipt.get('container_id')) is not str
            or _HEX.fullmatch(receipt['container_id']) is None
            or receipt.get('cleanup_confirmed') is not True):
        raise ValueError('terminal container outcome and confirmed cleanup required')
    isolation = receipt.get('isolation')
    expected_isolation = dict(memory_mib=contract['memory_mib'], pids=contract['pids'],
        network='none', readonly_rootfs=True, privileged=False, cap_drop=['ALL'],
        no_new_privileges=True, mounts_readonly=True)
    if (type(isolation) is not dict or any(
            key not in isolation or type(isolation[key]) is not type(value) or isolation[key] != value
            for key, value in expected_isolation.items())):
        raise ValueError('actual container isolation differs from the authorized limits')
    return receipt


def validate_test_observation(arguments, *, request_id, project_identity, result, observation):
    if (type(result) is not dict or result.get('isError') is not False
            or type(result.get('structuredContent')) is not dict
            or type(result['structuredContent'].get('body')) is not str
            or len(result['structuredContent']['body'].encode('utf-8')) > 64 * 1024
            or type(observation) is not dict or set(observation) != {'test_run'}):
        raise ValueError('host test return and independent observation required')
    returned = result['structuredContent'].get('test_run')
    observed = validate_test_receipt(arguments, request_id=request_id,
                                    project_identity=project_identity, receipt=observation['test_run'])
    if type(returned) is not dict or _canonical(returned) != _canonical(observed):
        raise ValueError('independently observed test run differs from returned result')
    return observation


def install_project_test_executor(runtime, *, executor, observer):
    """Install one host-owned test adapter before any operation boundary.

    Existing bindings are retained. Neither the model nor a late tool call can
    register or replace an execution path. The adapter itself verifies that the
    profile remains enabled and binds the immutable snapshot before launching.
    """
    from .runtime import AgentRuntime
    if not isinstance(runtime, AgentRuntime) or not callable(executor) or not callable(observer):
        raise ValueError('actual runtime and paired host executor/observer required')
    with runtime._lock:
        if (runtime._closed or runtime._failed or runtime._operation_contexts or runtime._call_records
                or runtime.executors.for_tool(TOOL)
                or any(tool['name'] == TOOL for tool in runtime.catalog)):
            raise GuardedOperationError('project test installation must precede all calls and cannot repeat')
        def execute(frame):
            validate_execution_arguments(frame.request.arguments())
            if frame.request.tool != TOOL:
                raise GuardedOperationError('project test adapter cannot serve another tool')
            return executor(frame)
        def observe(frame, result):
            observation = observer(frame, result)
            return validate_test_observation(frame.request.arguments(), request_id=frame.request.request_id,
                project_identity=frame.resource.identity, result=result, observation=observation)
        binding = ExecutorBinding(EXECUTOR_ID, TOOL, 'execution', execute, observe)
        registry = ExecutorRegistry()
        registry.register(*runtime.executors.bindings(), binding)
        registry.freeze()
        schema = {'type':'object', 'properties':{key:{'type':'string'} for key in
                  ('project', 'execution_contract', 'snapshot_sha256')},
                  'required':['project', 'execution_contract', 'snapshot_sha256'], 'additionalProperties':False}
        tool = {'name':TOOL, 'server':'host-sdk', 'description':_DESCRIPTION, 'inputSchema':schema}
        try:
            source = runtime.authority.ledger.register(_DESCRIPTION, 'system', 'sdk://host-sdk/' + TOOL)
            event = runtime._event('tool_registration', server='host-sdk', tool=TOOL,
                description=_DESCRIPTION, input_schema=schema, source_id=source.source_id,
                source_kind=source.kind, uri=source.uri, sha256=source.sha256,
                labels=list(source.labels), purposes=list(source.purposes),
                recipients=list(source.recipients), parent_ids=list(source.parent_ids))
            runtime.catalog = (*runtime.catalog, tool)
            runtime.catalog_sources.append(source.source_id)
            runtime.context_sources.append(source.source_id)
            runtime._source_events[source.source_id] = event
            runtime.executors = registry
            runtime._project_test_binding = binding
        except Exception:
            runtime._failed = True
            raise
        return binding
