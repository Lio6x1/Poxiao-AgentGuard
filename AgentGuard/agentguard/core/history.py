"""Host-owned bounded history, kept outside all model-visible file views.

The input is the trusted observer's channel, never the payload's stdout. Kernel
events are evidence; this first decoder does not claim all possible effects are
interpreted. Missing terminal/unsupported operations always retain unknown.
"""
import base64
import hashlib
import json
from pathlib import Path

from .audit import TraceLog, _freeze
from .history_effects import explain_history
from .history_worker import decode_siginfo


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _bytes(value, limit):
    if type(value) is not str or len(value) > (limit + 2) // 3 * 4:
        raise ValueError('history byte representation exceeds budget')
    body = base64.b64decode(value, validate=True)
    if len(body) > limit:
        raise ValueError('history body exceeds budget')
    return body


def collect_history(payload, prefix, *, nonce, agent_id, finite=None):
    """Validate records individually and preserve the valid causal prefix.

    The complete raw transport is retained even on a malformed/lost terminal;
    the independent hash-chain head and compact references go to Runtime. Do
    not embed the syscall array into a tool result or reuse attacker file paths.
    """
    if (type(payload) is not bytes or len(payload) > 131072 or type(nonce) is not str
            or len(nonce) != 32 or any(c not in '0123456789abcdef' for c in nonce)):
        raise ValueError('invalid bounded history transport or run nonce')
    prefix = Path(prefix)
    raw_path, trace_path = Path(str(prefix) + '.raw'), Path(str(prefix) + '.jsonl')
    with raw_path.open('xb') as stream:
        stream.write(payload)
    trace = TraceLog(trace_path)
    summary = dict(execution_status='unknown', command_started=True, history_complete=False,
                   returncode=None, stdout_b64='', stderr_b64='', gaps=[], record_count=0,
                   raw_path=str(raw_path), raw_sha256=hashlib.sha256(payload).hexdigest(),
                   trace_path=str(trace_path), trace_head=trace.head,
                   coverage='kernel syscall/process records; effect decoder incomplete')
    known, exited, root, observer, terminal, previous = set(), {}, None, None, None, None
    validated = []
    try:
        if not payload:
            raise ValueError('empty historical transport')
        lines = payload.splitlines()
        if len(lines) > 1024:
            raise ValueError('historical event count exceeds budget')
        for index, line in enumerate(lines):
            row = _freeze(json.loads(line))
            if type(row) is list and len(row) == 9 and row[0] == 's':
                row = dict(type='syscall', seq=row[1], pid=row[2], number=row[3], args=row[4],
                           result=row[5], started_ns=row[6], ended_ns=row[7], detail=row[8])
            if type(row) is not dict or terminal is not None:
                raise ValueError('historical record is invalid or follows terminal')
            kind = row.get('type')
            if index == 0:
                start_fields={'type', 'version', 'nonce', 'observer_pid', 'abi'}
                if finite is not None:
                    start_fields.add('finite_sha256')
                if (set(row) != start_fields
                        or kind != 'start' or row['version'] != (1 if finite is None else 2) or type(row['version']) is not int
                        or row['nonce'] != nonce or row['abi'] != 'linux-x86_64'
                        or not _integer(row['observer_pid'], 1, 2147483647)
                        or finite is not None and row.get('finite_sha256')!=finite['binding_sha256']):
                    raise ValueError('history start is not this observer/ABI/run')
                observer = row['observer_pid']
            elif not _integer(row.get('seq'), index, index):
                raise ValueError('historical sequence is missing or repeated')
            elif kind == 'process':
                if (set(row) != {'type', 'seq', 'pid', 'parent', 'kind'}
                        or not _integer(row['pid'], 1, 2147483647) or row['pid'] in known
                        or row['pid'] == observer or len(known) >= 64):
                    raise ValueError('historical process identity is invalid')
                if root is None:
                    if row['kind'] != 'root' or row['parent'] != observer:
                        raise ValueError('root process has no observer ancestry')
                    root = row['pid']
                elif (row['parent'] not in known or row['parent'] in exited
                        or row['kind'] not in ('fork', 'vfork', 'clone')):
                    raise ValueError('process has no live observed parent')
                known.add(row['pid'])
            elif kind == 'syscall':
                if (set(row) != {'type', 'seq', 'pid', 'number', 'args', 'result',
                                 'started_ns', 'ended_ns', 'detail'}
                        or row['pid'] not in known or row['pid'] in exited
                        or not _integer(row['number'], 0, 1073741823)
                        or type(row['args']) is not list or len(row['args']) != 6
                        or any(not _integer(a, 0, 2**64 - 1) for a in row['args'])
                        or not _integer(row['result'], -2**63, 2**63 - 1)
                        or not _integer(row['started_ns'], 0, 2**63 - 1)
                        or not _integer(row['ended_ns'], row['started_ns'], 2**63 - 1)
                        or type(row['detail']) is not dict):
                    raise ValueError('syscall has invalid actual process/arguments/result')
                if 'body_b64' in row['detail']:
                    _bytes(row['detail']['body_b64'], 65536)
            elif kind == 'signal':
                if (set(row)!={'type','seq','pid','signal','signal_code','sender_pid','sender_uid',
                               'forwarded','raw_siginfo_b64'}
                        or row['pid'] not in known or row['pid'] in exited
                        or type(row['forwarded']) is not bool):
                    raise ValueError('invalid actual signal stop')
                info = decode_siginfo(_bytes(row['raw_siginfo_b64'],128))
                if any(row[key]!=value or type(row[key]) is not type(value) for key,value in info.items()):
                    raise ValueError('signal metadata differs from the raw kernel siginfo_t')
            elif kind == 'exit':
                if (set(row) != {'type', 'seq', 'pid', 'returncode'}
                        or row['pid'] not in known or row['pid'] in exited
                        or not _integer(row['returncode'], -128, 255)):
                    raise ValueError('process exit does not match observed process')
                exited[row['pid']] = row['returncode']
            elif kind == 'end':
                if (set(row) != {'type', 'seq', 'nonce', 'status', 'payload_started', 'returncode',
                                 'history_complete', 'stdout_b64', 'stderr_b64', 'gaps'}
                        or row['nonce'] != nonce or row['history_complete'] is not False
                        or type(row['payload_started']) is not bool
                        or row['status'] not in ('completed', 'refused', 'unknown')
                        or type(row['gaps']) is not list or len(row['gaps']) > 32
                        or any(type(g) is not str or len(g) > 512 for g in row['gaps'])):
                    raise ValueError('invalid history terminal')
                output = _bytes(row['stdout_b64'], 16384) + _bytes(row['stderr_b64'], 16384)
                if len(output) > 16384:
                    raise ValueError('combined payload output exceeds budget')
                if row['status'] == 'completed':
                    if (not row['payload_started'] or root is None or known != set(exited)
                            or row['returncode'] != exited[root] or type(row['returncode']) is not int):
                        raise ValueError('terminal does not match actual complete process exits')
                elif row['status'] == 'refused' and (row['payload_started'] or root is not None
                                                    or row['returncode'] is not None):
                    raise ValueError('refused observer claims a dispatched payload')
                terminal = row
            else:
                raise ValueError('unknown historical event type')
            previous = trace.append(dict(type='execution_history', agent_id=agent_id,
                                         parents=[] if previous is None else [previous], record=row))
            validated.append(dict(event_id=previous,record=row))
            summary['record_count'] += 1
        if not payload.endswith(b'\n'):
            raise ValueError('partial historical transport')
        if terminal is None:
            raise ValueError('historical terminal is missing')
        summary.update(command_started=terminal['payload_started'], returncode=terminal['returncode'],
                       stdout_b64=terminal['stdout_b64'], stderr_b64=terminal['stderr_b64'],
                       gaps=terminal['gaps'])
        if terminal['status'] == 'refused':
            summary['execution_status'] = 'not_started'
        elif terminal['status'] == 'completed' and not terminal['gaps']:
            summary['execution_status'] = 'completed'
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        summary['gaps'].append(str(error)[:512])
    summary['trace_head'] = trace.head
    if finite is not None and summary['execution_status']=='completed' and not summary['gaps']:
        try:
            from .finite_exec import verify_finite_records
            summary['finite_proof']=verify_finite_records([v['record'] for v in validated],
                finite['contract'],finite['objects'],nonce=nonce,binding_sha256=finite['binding_sha256'])
        except (ValueError,TypeError,KeyError) as error:
            summary['gaps'].append(str(error)[:512])
            summary['execution_status']='unknown'
    explanation = explain_history(validated,transport_gaps=summary['gaps'])
    explanation.update(trace_path=str(trace_path),trace_head=trace.head,
                       raw_sha256=summary['raw_sha256'])
    wire = json.dumps(explanation,ensure_ascii=True,separators=(',',':')).encode('utf-8')
    effects_path = Path(str(prefix)+'.effects.json')
    with effects_path.open('xb') as stream:
        stream.write(wire)
    summary.update(effects_path=str(effects_path),effects_sha256=hashlib.sha256(wire).hexdigest(),
                   explained_observations=len(explanation['observations']),
                   omitted_effect_observations=explanation['omitted_observations'],effect_safety='unknown')
    return summary
