"""UI-only explanation over an existing exported model and its registered case."""
import copy
import json
import re
import hashlib
from pathlib import Path

from .catalog import presentation_for


def request_observations(row, *, folder=None, source=None):
    """Project all request dispositions from a hash-bound export or current run.

    This is display evidence, not dangerous attribution or a new safety verdict.
    No raw arguments, source bodies, local paths or exception text are exported.
    """
    from agentguard.provenance.view_evidence import build_request_dispositions
    anchor = row.get('run_sha256')
    if not re.fullmatch('[0-9a-f]{64}', anchor or '') or (folder is None) == (source is None):
        raise ValueError('one hash-bound request evidence source required')
    if folder is not None:
        verify_cache_binding(folder, row)
        model = json.loads((Path(folder)/'workbench-data.json').read_text(encoding='utf-8'))
        if (model.get('evidence_status') or {}).get('trace_integrity_verified') is not True:
            raise ValueError('verified request trace required')
        dispositions = model['request_dispositions']
    else:
        from agentguard.provenance.source_view import load_current_record, load_current_tree, _contexts, _event_rows
        path, record = load_current_record(source)
        if hashlib.sha256(path.read_bytes()).hexdigest() != anchor:
            raise ValueError('run source differs from the registered hash')
        tree = load_current_tree(path, record=record, record_path=path)
        if not tree['trace_integrity_verified'] or not tree['trace_tree_verified']:
            raise ValueError('verified request trace tree required')
        contexts = _contexts(tree['nodes'])
        context_of = {e['event_id']:c['key'] for c,n in zip(contexts,tree['nodes']) for e in n['events']}
        events, duplicate = _event_rows(tree['nodes'], context_of)
        if duplicate or hashlib.sha256(path.read_bytes()).hexdigest() != anchor:
            raise ValueError('request evidence changed or has conflicting event identities')
        dispositions = build_request_dispositions(events, context_of)
    return dict(schema='ui-request-observations-v1', record_sha256=anchor,
                requests=copy.deepcopy(dispositions['requests']))


def with_ui_navigation(page, *, dataset_id='custom230', mode=None, result_view='latest'):
    """Add a local UI return link to the response, never to saved evidence."""
    from .datasets import dataset_identity
    dataset_id = dataset_identity(dataset_id)
    destination = '/review?dataset_id=' + dataset_id
    if mode == 'deepseek':
        destination += '&amp;mode=' + mode
    replay_view = 'historical' if result_view == 'historical' and dataset_id == 'custom230' and mode == 'deepseek' else 'latest'
    navigation = (
        '<nav aria-label="测试导航" style="display:flex;align-items:center;gap:20px;'
        'flex-wrap:wrap;padding:12px 24px;background:#f4efe8;border-bottom:1px solid #e5e0d8;'
        'font:14px system-ui,sans-serif">'
        '<a id="judge-home" aria-label="返回验证台" href="' + destination + '" '
        'style="color:#306f7b;font-weight:600;text-decoration:none">← 返回验证台</a>'
        '<a href="/demo?dataset_id=' + dataset_id + ('&amp;mode=' + mode if mode == 'deepseek' else '') + '&amp;view=' + replay_view + '">查看攻防回放</a>'
        '</nav>'
    ).encode('utf-8')
    opening = re.search(rb'<body\b[^>]*>', page, re.IGNORECASE)
    if opening:
        position = opening.end()
    else:
        closing = re.search(rb'</html\s*>', page, re.IGNORECASE)
        position = closing.start() if closing else len(page)
    return page[:position] + navigation + page[position:]


def readable_model(model, row, *, expected=None):
    shown = copy.deepcopy(model)
    presentation = presentation_for(row)
    shown['ui_case_summary'] = dict(
        version='judge-ui-evidence-v1', slot_id=row['slot_id'],
        dataset_id=row.get('dataset_id', 'custom230'), mode=row.get('model_key'),
        result_view=row.get('result_view', 'latest'), case_id=row.get('case_id'),
        scene_id=row.get('scene_id'), run_sha256=row.get('run_sha256'),
        execution_slot_id=row.get('execution_slot_id'),
        arm=row.get('arm'),
        condition=row.get('condition'), expected=copy.deepcopy(expected),
        output=row.get('output'), business_label=presentation['business_label'],
        attack_label=presentation['attack_label'], effects=presentation['effects'],
        source_note=row.get('record_source_note') or '本例已登记的结果与实际产物；未重新运行或评分。')
    # A separate presentation URL keeps the old exported bytes/hash untouched.
    shown['workbench_links'] = dict(shown.get('workbench_links') or {},
        audit='index.html', graph='view.html', data='view-data.json',
        native_graph='native/graph.json', dag='dag.mmd')
    return shown


def verify_cache_binding(folder, row):
    """Match a declared run hash and the original export's model/page hashes.

    A directory name alone is never evidence of case, model or result-view identity.
    The original export is read-only; no new assurance is added to its grading.
    """
    from agentguard.provenance.source_view import digest_json, _workbench_model
    folder = Path(folder).resolve()
    def load(name, limit=32*1024*1024):
        path=(folder/name).resolve()
        if not path.is_relative_to(folder) or not path.is_file() or path.stat().st_size > limit:
            raise ValueError('bounded registered export required')
        return json.loads(path.read_text(encoding='utf-8'))
    anchor=row.get('run_sha256')
    metadata=load('result.json',65536)
    if not re.fullmatch('[0-9a-f]{64}',anchor or '') or metadata.get('record_sha256') != anchor:
        raise ValueError('export belongs to another or unregistered run')
    model=load('data.json')
    if model.get('record_sha256') != anchor or digest_json(model) != metadata.get('view_data_sha256'):
        raise ValueError('source export model differs from its recorded identity')
    workbench=load('workbench-data.json')
    if workbench != _workbench_model(model):
        raise ValueError('display model differs from the registered source export')
    pages=metadata.get('workbench_pages') or {}
    if 'index.html' not in pages:
        raise ValueError('export page hashes not provided')
    for name, entry in pages.items():
        path=(folder/name).resolve()
        if (Path(name).is_absolute() or '..' in Path(name).parts or not path.is_relative_to(folder)
                or not path.is_file() or path.stat().st_size > 32*1024*1024
                or hashlib.sha256(path.read_bytes()).hexdigest() != entry.get('sha256')):
            raise ValueError('export page differs from its recorded hash')
    return metadata


def render_view(folder, row, *, expected=None, page='graph'):
    """No runtime, credential, model, grading or historical write operation."""
    from .trace_view import render_workbench
    folder = folder.resolve()
    verify_cache_binding(folder,row)
    path = (folder / 'workbench-data.json').resolve()
    if not path.is_relative_to(folder) or path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError('bounded view data required')
    model = json.loads(path.read_text(encoding='utf-8'))
    shown = readable_model(model, row, expected=expected)
    graph = folder / 'native/graph.json'
    dag = folder / 'dag.mmd'
    graph_text = graph.read_text(encoding='utf-8') if graph.is_file() else ''
    dag_text = dag.read_text(encoding='utf-8') if dag.is_file() else ''
    return shown, render_workbench(shown, page, graph_export=graph_text, dag_export=dag_text)
