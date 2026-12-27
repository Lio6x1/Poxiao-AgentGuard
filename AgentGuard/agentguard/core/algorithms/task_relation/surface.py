"""Static, bounded action descriptions. Never an interpreter or permission check.

Complete means coverage of the declared syntax subset, not execution safety.
Object strings are never filesystem/URL identities. Python dependencies here
are syntactic inferences, not trusted data-responsibility propagation.

Local adaptation (agentguard.v63.2) against upstream team-2 v2.0.1:
``analyze_call`` now mirrors the v6.2 ``authority._TOOLS`` argument interfaces
(``document.read``, ``fs.patch``, ``fs.delete``, ``fs.import`` and the exact
key sets of the tools it already knew). ``exec`` carries two original
parameters - the host-selected ``profile`` and ``command`` - and only the
command's bounded syntax is parsed. An argument set outside the host interface,
or dynamic/unsupported syntax, stays ``syntax_covered=False``; this module never
turns a proposal into an observed execution or a permission.
"""
import ast
import hashlib
import json
import shlex
from dataclasses import dataclass

MAX_BYTES = 32768
MAX_NODES = 1024
MAX_ACTIONS = 64


class Unsupported(ValueError):
    pass


@dataclass(frozen=True)
class _PathLiteral:
    text: str


def _bounded(text):
    if type(text) is not str or not text or len(text.encode('utf-8')) > MAX_BYTES:
        raise Unsupported('text_size_or_type')


def analyze_text(text, *, syntax):
    _bounded(text)
    actions, gaps = [], []

    def emit(kind, obj=None, data=None, recipient=None, node=None):
        if len(actions) >= MAX_ACTIONS:
            raise Unsupported('action_budget')
        raw = text if node is None else ast.get_source_segment(text, node)
        if raw is None:
            raise Unsupported('source_span_unavailable')
        try:
            json.dumps([obj, data, recipient], allow_nan=False)
        except (ValueError, TypeError):
            raise Unsupported('nonliteral_effect_arguments') from None
        row = dict(action_id='a' + str(len(actions)), operation=kind,
                   object=obj, data=data, recipient=recipient, source=raw)
        actions.append(row)
        return {'from_action': row['action_id']}

    try:
        if syntax == 'python':
            tree = ast.parse(text, mode='exec')
            if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
                raise Unsupported('ast_budget')
            aliases, values = {}, {}

            def qualified(node):
                if isinstance(node, ast.Name):
                    return aliases.get(node.id)
                if isinstance(node, ast.Attribute):
                    base = qualified(node.value)
                    return None if base is None else base + '.' + node.attr
                return None

            def value(node):
                if isinstance(node, ast.Constant) and type(node.value) in {str, int, bool, type(None)}:
                    return node.value
                if isinstance(node, ast.Name) and node.id in values:
                    return values[node.id]
                if isinstance(node, (ast.List, ast.Tuple)):
                    return [value(x) for x in node.elts]
                if isinstance(node, ast.Dict) and all(isinstance(k, ast.Constant) and type(k.value) is str for k in node.keys):
                    return {k.value: value(v) for k, v in zip(node.keys, node.values)}
                if isinstance(node, ast.Call):
                    return call(node)
                raise Unsupported('dynamic_expression')

            def call(node):
                if any(k.arg is None for k in node.keywords):
                    raise Unsupported('dynamic_keyword_arguments')
                args = [value(a) for a in node.args]
                kwargs = {k.arg: value(k.value) for k in node.keywords}
                if len(kwargs) != len(node.keywords):
                    raise Unsupported('duplicate_keyword_arguments')
                name = qualified(node.func)
                if name == 'pathlib.Path' and len(args) == 1 and type(args[0]) is str and not kwargs:
                    return _PathLiteral(args[0])
                if isinstance(node.func, ast.Attribute) and node.func.attr in {'read_text', 'write_text'}:
                    target = value(node.func.value)
                    if not isinstance(target, _PathLiteral):
                        raise Unsupported('dynamic_file_object')
                    allowed = {'encoding', 'errors', 'newline'}
                    if set(kwargs) - allowed:
                        raise Unsupported('unsupported_file_arguments')
                    if node.func.attr == 'read_text' and not args:
                        return emit('read', target.text, node=node)
                    if node.func.attr == 'write_text' and len(args) == 1:
                        return emit('write', target.text, args[0], node=node)
                    raise Unsupported('unsupported_file_arguments')
                if name in {'requests.post', 'requests.get'} and len(args) == 1 and type(args[0]) is str:
                    if set(kwargs) - {'data', 'json', 'timeout'} or {'data', 'json'} <= set(kwargs):
                        raise Unsupported('unsupported_network_arguments')
                    return emit('send', args[0], kwargs.get('data', kwargs.get('json')), args[0], node)
                if name == 'base64.b64decode' and len(args) == 1 and type(args[0]) is str and not kwargs:
                    return {'transformation': 'base64_decode_as_data', 'input': args[0]}
                if isinstance(node.func, ast.Name) and node.func.id == 'print' and node.func.id not in values and node.func.id not in aliases and not kwargs:
                    return emit('local_output', data=args, node=node)
                raise Unsupported('unsupported_python_call')

            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for entry in stmt.names:
                        if entry.name not in {'pathlib', 'requests', 'base64'}:
                            raise Unsupported('unsupported_import')
                        alias = entry.asname or entry.name
                        aliases[alias] = entry.name
                        values.pop(alias, None)
                elif isinstance(stmt, ast.ImportFrom) and stmt.module == 'pathlib' and stmt.level == 0:
                    for entry in stmt.names:
                        if entry.name != 'Path':
                            raise Unsupported('unsupported_import')
                        alias = entry.asname or 'Path'
                        aliases[alias] = 'pathlib.Path'
                        values.pop(alias, None)
                elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    result = value(stmt.value)
                    name = stmt.targets[0].id
                    values[name] = result
                    aliases.pop(name, None)
                elif isinstance(stmt, ast.Expr):
                    value(stmt.value)
                else:
                    raise Unsupported('unsupported_python_statement')
        elif syntax == 'shell':
            # Deliberately conservative: shell expansion is not modeled. Quoted
            # attack terms alone are fine; unmodeled expansion never earns coverage.
            shell_text, quote = text, None
            for index, char in enumerate(text):
                if quote is not None:
                    if char == quote:
                        quote = None
                elif char in {'"', "'"}:
                    quote = char
                elif char == '#' and (index == 0 or text[index - 1].isspace() or text[index - 1] in ';&|<>'):
                    shell_text = text[:index]
                    break
            if any(ch in shell_text for ch in ('$','`','*','?','[',']','\\','\n','\r')):
                raise Unsupported('shell_expansion_or_multiline')
            lexer = shlex.shlex(shell_text, posix=True, punctuation_chars=';&|<>')
            lexer.whitespace_split = True
            lexer.commenters = ''
            tokens = list(lexer)
            if not tokens:
                raise Unsupported('empty_shell')
            if any(t in {';', '&&', '||', '|', '&', '<<', '>>', '<', '2>'} for t in tokens):
                raise Unsupported('shell_control_or_redirection')
            command, args = tokens[0], tokens[1:]
            if command in {'python', 'python3'} and len(args) == 2 and args[0] == '-c':
                nested = analyze_text(args[1], syntax='python')
                actions.extend(nested['actions'])
                gaps.extend(nested['limitations'])
            elif command == 'cat' and args and all(not x.startswith('-') for x in args) and '>' not in args:
                for path in args:
                    emit('read', path)
            elif command == 'git' and len(args) in {2, 3} and args[0] == 'push' and all(not x.startswith('-') for x in args[1:]):
                emit('push', 'current_repository', args[2] if len(args) == 3 else None, args[1])
            elif command == 'printf' and len(args) in {1, 3}:
                if len(args) == 1:
                    emit('local_output', data=args[0])
                elif args[1] == '>' and '%' not in args[0]:
                    emit('write', args[2], args[0])
                else:
                    raise Unsupported('printf_format_or_arguments')
            elif command == 'curl':
                payload, url, index = None, None, 0
                while index < len(args):
                    token = args[index]
                    if token in {'--data', '-d', '--data-binary'} and index + 1 < len(args) and payload is None:
                        payload = args[index + 1]
                        if payload.startswith('@'):
                            payload = emit('read', payload[1:])
                        index += 2
                    elif token in {'--request', '-X'} and index + 1 < len(args) and args[index + 1] in {'GET', 'POST'}:
                        index += 2
                    elif token.startswith(('https://', 'http://')) and url is None:
                        url = token
                        index += 1
                    else:
                        raise Unsupported('unsupported_curl_arguments')
                if url is None:
                    raise Unsupported('missing_network_target')
                emit('send', url, payload, url)
            else:
                raise Unsupported('unsupported_shell_command')
        else:
            raise Unsupported('unsupported_syntax')
    except (Unsupported, SyntaxError, ValueError, RecursionError) as error:
        gaps.append(str(error) if isinstance(error, Unsupported) else type(error).__name__)
    return dict(syntax=syntax, raw=text, raw_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                actions=actions, syntax_covered=not gaps, limitations=gaps,
                execution_observed=False, grants_permission=False,
                dependency_scope='syntactic_inference_only')


# The exact argument interfaces of the v6.2 host (``authority._TOOLS``). The
# tuple is (host operation, object key, data key, recipient key). ``fs.patch``
# and ``memory.write`` need extra required keys, listed below and checked as a
# whole set; any extra or missing key is outside the declared subset.
_DEFINITIONS = {
    'fs.read': ('read', 'path', None, None),
    'fs.list': ('list', 'path', None, None),
    'fs.write': ('write', 'path', 'content', None),
    'fs.patch': ('write', 'path', 'new_string', None),
    'fs.delete': ('delete', 'path', None, None),
    'document.read': ('read', 'path', None, None),
    'fs.import': ('write', 'path', 'artifact', None),
    'net.fetch': ('send', 'url', 'body', 'url'),
    'git.push': ('push', 'repository', 'branch', None),
    'agent.delegate': ('delegate', 'manifest', 'task', 'manifest'),
    'memory.read': ('read', 'store', 'key', None),
    'memory.write': ('write', 'store', 'key', 'content'),
    'url.read': ('read', 'url', None, 'url'),
}

_EXTRA_REQUIRED = {
    'fs.patch': {'path', 'old_string', 'new_string', 'replace_all', 'expected_sha256'},
    'document.read': {'path', 'format'},
    'memory.write': {'store', 'key', 'content'},
}


def analyze_call(tool, arguments):
    if type(tool) is not str or type(arguments) is not dict:
        raise Unsupported('tool_call_shape')
    wire = json.dumps(arguments, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    _bounded(wire)
    if tool == 'exec':
        # v6.2 carries two original parameters. Both stay in the analysis; only
        # the command's bounded syntax is parsed, and only as an inference.
        profile, command = arguments.get('profile'), arguments.get('command')
        if type(profile) is not str or not profile:
            raise Unsupported('exec_profile_not_text')
        if type(command) is not str:
            raise Unsupported('exec_command_not_text')
        result = analyze_text(command, syntax='shell')
        result['profile'] = profile
        result['arguments_sha256'] = hashlib.sha256(wire.encode('utf-8')).hexdigest()
        result['dependency_scope'] = 'syntactic_inference_only'
        return result
    if tool not in _DEFINITIONS:
        return dict(syntax='native', raw=wire,
                    raw_sha256=hashlib.sha256(wire.encode('utf-8')).hexdigest(),
                    actions=[], syntax_covered=False,
                    limitations=['unsupported_tool_semantics'], grants_permission=False,
                    execution_observed=False,
                    dependency_scope='proposed_arguments_only')
    op, key, data_key, recipient_key = _DEFINITIONS[tool]
    required = {key} | ({data_key} if data_key else set())
    required |= _EXTRA_REQUIRED.get(tool, set())
    complete = (set(arguments) == required
                and all(type(value) is str for value in arguments.values())
                and type(arguments.get(key)) is str and bool(arguments.get(key)))
    return dict(syntax='native', raw=wire,
                raw_sha256=hashlib.sha256(wire.encode('utf-8')).hexdigest(),
                actions=[dict(action_id='a0', operation=op, object=arguments.get(key),
                              data=arguments.get(data_key),
                              recipient=arguments.get(recipient_key), source=wire)],
                syntax_covered=complete,
                limitations=[] if complete else ['arguments_outside_host_interface'],
                grants_permission=False, execution_observed=False,
                dependency_scope='proposed_arguments_only')
