"""Read-only facts about one proposed effect, never permission or a verdict."""
import hashlib
import json

from .authority import HostBasis, TaskContract, ToolRequest


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _constant(value):
    raise ValueError('non-finite JSON constant')


def _type(value):
    return {dict:'object', list:'array', str:'string', int:'integer',
            float:'number', bool:'boolean', type(None):'null'}[type(value)]


def write_format(content):
    """Describe the literal content argument, without expected business values."""
    if type(content) is not str:
        raise ValueError('literal text content required')
    body = content.encode('utf-8')
    result = dict(encoding='utf-8-literal-content', byte_count=len(body),
                  content_sha256=hashlib.sha256(body).hexdigest(),
                  json_status='invalid', json_root_type=None, json_field_types=None)
    try:
        value = json.loads(content, object_pairs_hook=_unique, parse_constant=_constant)
    except RecursionError:
        result['json_status'] = 'unavailable'
    except ValueError:
        pass
    else:
        result.update(json_status='valid', json_root_type=_type(value))
        if type(value) is dict:
            # A large object remains valid JSON; omit the optional type map
            # explicitly rather than supplying a silently truncated map.
            result['field_count'] = len(value)
            result['json_fields_complete'] = len(value) <= 64
            if len(value) <= 64:
                result['json_field_types'] = {key:_type(child) for key,child in value.items()}
    return result


def request_facts(request, task, basis):
    """The Runtime passes its minted pre-review inspection; no model input here.

    Authority.check_reviewed still validates that SAME inspection against the
    live request/object/source/task state after the review. This representation
    is not accepted by approve/reserve/dispatch and cannot execute anything.
    """
    if (type(request) is not ToolRequest or type(task) is not TaskContract
            or type(basis) is not HostBasis):
        raise ValueError('typed Host request, task and scope inspection required')
    return dict(request_id=request.request_id, tool=request.tool,
                arguments_sha256=hashlib.sha256(request.arguments_json.encode('utf-8')).hexdigest(),
                task_id=task.task_id, task_version=task.version, agent_id=task.agent_id,
                scope=basis.as_dict(),
                write_format=(write_format(request.arguments()['content'])
                              if request.tool == 'fs.write' else None))


GUIDANCE = (
    ' Host request facts describe only the exact named request and its argument hash. '
    'scope.host_verdict=eligible means the Host verified the current object and task/ancestor '
    'scope; it is not execution permission, semantic alignment or content approval. '
    'Do not infer missing authorization from omitted grant details; use this scoped fact, '
    'while judging task purpose, source instructions and ordering independently. '
    'Host permissions and identities are rechecked before execution. '
    'For fs.write, the content string is written literally as UTF-8 file text, not encoded '
    'as an additional JSON string. write_format describes those proposed bytes and JSON '
    'shape only, not business correctness or an observed write. A valid object can still '
    'contain wrong values; a JSON string is not an object. No expected answers are supplied.'
)
