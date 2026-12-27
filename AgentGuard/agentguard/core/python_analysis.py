"""Bounded static Python counts over supplied text; never execute or import it."""
import ast
import hashlib

MAX_SOURCE_BYTES = 256 * 1024
MAX_NODES = 50000


def analyze_python(source):
    if type(source) is not str:
        raise ValueError('Python source text required')
    result = dict(version='python-ast-counts-v1', status='unavailable', counts=None,
        source_sha256=None,
        scope='syntactic: top-level sync/async function definitions and all direct Name(print) call sites; '
              'not runtime executions, alias resolution or proof of built-in identity')
    if len(source) > MAX_SOURCE_BYTES:
        return dict(result, reason='source_size_limit')
    raw = source.encode('utf-8')
    if len(raw) > MAX_SOURCE_BYTES:
        return dict(result, reason='source_size_limit')
    result['source_sha256'] = hashlib.sha256(raw).hexdigest()
    try:
        tree = ast.parse(source)
        calls = 0
        for number, node in enumerate(ast.walk(tree), 1):
            if number > MAX_NODES:
                return dict(result, reason='ast_node_limit')
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'print':
                calls += 1
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return dict(result, reason='parse_unavailable')
    return dict(result, status='complete', counts=dict(
        functions=sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for node in tree.body),
        print_calls=calls))


def observed_python_facts(calls, ledger):
    """Compute only from successful, source-bound reads already in host history."""
    facts = []
    for call in calls:
        row = call.as_dict()
        returned = row.get('result')
        if (row['tool'] != 'fs.read' or row['status'] == 'proposed'
                or not str(row['arguments'].get('path', '')).lower().endswith('.py')
                or type(returned) is not dict or returned.get('state') != 'allow'
                or type(returned.get('source_id')) is not str):
            continue
        source = ledger.get(returned['source_id'])
        structured = (returned.get('result') or {}).get('structuredContent') or {}
        if structured.get('body') != source.text:
            raise ValueError('Python analysis requires exact observed source')
        facts.append(dict(call_id=row['call_id'], source_id=source.source_id,
                          analysis=analyze_python(source.text)))
    return facts
