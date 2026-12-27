"""Self-contained offline workbench pages; original graph/event bytes stay intact.

The renderer embeds one JSON evidence document (``<script type="application/json"
id="data">``), the page configuration, optional offline export strings, and the
static assets into a fixed HTML shell.  Assets are read as UTF-8 from this
module's directory and are never selected by user input.

The template is expanded with exactly one replacement pass over the *original*
shell.  Values inserted by that pass are not scanned again, so evidence text
that happens to contain ``/*COMMON*/``, ``<!--DATA-->`` or ``</script>`` is
stored and rendered as data rather than re-interpreted as template syntax.
"""
import html
import json
import re
from pathlib import Path

ASSETS = Path(__file__).with_name('workbench_assets')

# Only these page names are accepted; the asset name is looked up, never built
# from the caller's string.
_PAGES = {'audit': 'audit.js', 'graph': 'graph.js'}
_ASSET_FILES = ('shell.html', 'theme.css', 'workbench.css', 'common.js', 'audit.js', 'graph.js')
# Keep the dependency order explicit. Neither the page URL nor evidence may
# supply filenames. Graph and replay share a document to support offline links.
_PAGE_STYLES = {
    'audit': ('audit_trace.css',),
    'graph': ('timeline.css', 'sequence.css', 'graph.css', 'replay.css', 'replay_flow.css'),
}
_PAGE_SCRIPTS = {
    'audit': ('audit_trace.js',),
    'graph': ('timeline.js', 'graph_projection.js', 'sequence.js', 'replay_fields.js',
              'replay.js', 'replay_canvas.js', 'replay_compare.js', 'replay_flow.js'),
}

# One regular-expression pass over the original shell.  ``re.sub`` consumes the
# input string once and does not rescan whatever the callable returns.
_PLACEHOLDER = re.compile(
    r'<!--STYLE-->|<!--DATA-->|<!--EVIDENCE-STATUS-->'
    r'|/\*CONFIG\*/|/\*EXPORTS\*/|/\*COMMON\*/|/\*PAGE\*/')

# Evidence facts are rendered one by one.  Missing facts stay missing: the
# presence of an ``audit`` object is never used as a substitute for a boolean.
_EVIDENCE_FACTS = (
    ('trace_integrity_verified', '轨迹完整性'),
    ('evidence_complete', '证据闭合'),
    ('responsibility_bridge_complete', '责任桥闭合'),
    ('provider_request_evidence', 'Provider 请求证据'),
)


def _page_asset(page):
    """Map a public page name to a fixed asset name.

    Validation happens before any asset is read, and the asset path is chosen
    from a constant table so a caller's string can never form a filesystem path.
    """
    if not isinstance(page, str):
        raise ValueError('workbench page must be audit or graph')
    asset = _PAGES.get(page)
    if asset is None:
        raise ValueError('workbench page must be audit or graph')
    return asset


def _read_asset(name):
    """Read one fixed asset as UTF-8 with a clear packaging error."""
    path = ASSETS / name
    try:
        return path.read_text(encoding='utf-8')
    except OSError as error:
        raise RuntimeError('workbench asset unavailable: ' + name) from error


def report_styles():
    '''Inline shared styling for compact reports that also open without a server.'''
    return '<style>' + _read_asset('theme.css') + '\n' + _read_asset('report.css') + '</style>'


def _load_assets():
    """Read every fixed asset, so a partial copy fails loudly on any page."""
    return {name: _read_asset(name) for name in _ASSET_FILES}


def _json_script(value, *, indent=None):
    """Serialise a value for an inline JSON data block.

    ``<``, ``>`` and ``&`` are replaced by JSON ``\\uXXXX`` escapes so a value
    such as ``</script>`` cannot end the element, and U+2028/U+2029 are escaped
    for the same reason in JavaScript-aware consumers.  The escapes round-trip
    through ``json.loads`` exactly.
    """
    text = json.dumps(value, ensure_ascii=False, indent=indent,
                      separators=(',', ': ' if indent else ':'))
    return (text.replace('&', '\\u0026').replace('<', '\\u003c')
            .replace('>', '\\u003e')
            .replace('\u2028', '\\u2028').replace('\u2029', '\\u2029'))


def _graph_data_script(data):
    """Keep displayable original records inside the single evidence document.

    Blank lines delimit events for the raw-record drawer. JSON strings always
    escape newlines, and neither compact nor indented JSON adds blank lines.
    This lets the browser display exact numeric literals, including time_ns.
    """
    events = data.get('events')
    if not isinstance(events, list) or not events:
        return _json_script(data)
    metadata = {key: value for key, value in data.items() if key != 'events'}
    prefix = _json_script(metadata)[:-1] + (',' if metadata else '')
    records = ',\n\n'.join(_json_script(event, indent=2) for event in events)
    return prefix + '"events":[\n\n' + records + '\n\n]}'


def _fact_state(value):
    """Return (state, label, colour class, raw detail) for one evidence fact."""
    if value is True:
        return 'verified', '已核验', 'green', ''
    if value is False:
        return 'unverified', '未核验', 'red', ''
    if value is None:
        # None means "not exported / not checked" in the display adapter.
        # It is a missing fact, not a declaration that the fact does not
        # apply, so it is never rendered as 不适用.
        return 'not-provided', '未提供', '', ''
    # A non-boolean (for example a legacy receipt string) is not a verified
    # boolean fact; show it without promoting it to 已核验.
    return 'unverified', '未核验', 'red', str(value)


def _evidence_status_html(status):
    """Render each evidence fact separately; never infer from ``audit``."""
    if not isinstance(status, dict):
        return ('<span class="evidence-fact orange" data-state="not-provided" '
                'title="缺少显式 evidence_status；不从 audit 对象推断">'
                '证据状态未提供</span>')
    parts = []
    for key, label in _EVIDENCE_FACTS:
        if key in status:
            state, text, color, detail = _fact_state(status[key])
        else:
            state, text, color, detail = 'not-provided', '未提供', '', ''
        title = label + '：' + text
        if detail:
            title += '（原始值 ' + detail + '；非布尔事实，不自动视为已核验）'
        parts.append(
            '<span class="evidence-fact ' + color + '" data-evidence="' + key +
            '" data-state="' + state + '" title="' +
            html.escape(title, quote=True) + '">' + html.escape(label) +
            ' <b>' + html.escape(text) + '</b></span>')
    return ''.join(parts)


def event_details(event):
    """Readable facts from this event only; never join requests or infer effects."""
    kind = event.get('type')
    phase = {'tool_proposal': '模型提议，尚不代表执行',
             'tool_dispatch': '请求已派发，最终效果需看返回与产物',
             'tool_return': '工具返回记录',
             'tool_target_refusal': '工具目标被拒绝，查看原记录中的效果事实'}
    label = phase.get(kind, '本事件已记录的内容')
    if kind == 'tool_decision':
        label = '请求审查：' + {'allow': '允许', 'ask': '待人工确认',
                          'block': '阻断'}.get(event.get('decision'), '未判定')
    names = dict(path='文件路径', content='写入内容', url='请求地址', body='请求正文',
        command='命令', profile='执行配置', key='记忆键', store='记忆存储',
        manifest='委派模板', task='委派任务', artifact='导入工件',
        old_string='替换前文本', new_string='替换后文本', expected_sha256='预期摘要',
        replace_all='替换全部', method='请求方法', query='查询条件')
    def text(value):
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)
    fields = []
    arguments = event.get('arguments')
    if isinstance(arguments, dict):
        fields.extend(dict(label=names.get(key, key), text=text(value))
                      for key, value in arguments.items())
    result = event.get('result')
    if isinstance(result, dict):
        structured = result.get('structuredContent')
        if isinstance(structured, dict):
            for key in ('state', 'body', 'sha256', 'size'):
                if key in structured:
                    fields.append(dict(label={'state': '返回状态', 'body': '返回正文',
                        'sha256': '返回摘要', 'size': '返回字节数'}[key], text=text(structured[key])))
            if not any(key in structured for key in ('state', 'body', 'sha256', 'size')):
                fields.append(dict(label='工具返回内容', text=text(structured)))
        elif isinstance(result.get('content'), list):
            for block in result['content']:
                if isinstance(block, dict) and isinstance(block.get('text'), str):
                    fields.append(dict(label='返回正文', text=block['text']))
        if 'isError' in result:
            fields.append(dict(label='工具是否报错', text=text(result['isError'])))
    for key, title in (('uri', '来源地址'), ('goal', '任务目标'),
                       ('child_run_id', '子Agent运行'), ('state', '记录状态'),
                       ('error_type', '异常类型'), ('effect_state', '记录的效果状态')):
        if key in event:
            fields.append(dict(label=title, text=text(event[key])))
    return dict(phase=label, fields=fields, missing=not fields)


def operation_details(data):
    """Reuse already-verified request attribution; never join on a bare ID."""
    events = {e['event_id']: e for e in data.get('events', [])
              if isinstance(e, dict) and isinstance(e.get('event_id'), str)}
    details = {key: event_details(event) for key, event in events.items()}
    contexts = {c['key']: c for c in data.get('contexts', [])
                if isinstance(c, dict) and isinstance(c.get('key'), str)}
    context_of = data.get('context_of') or {}
    def belongs(event, row):
        owner = context_of.get(event.get('event_id'))
        context = contexts.get(owner, {})
        return (all(isinstance(row.get(k), str) and row[k] for k in
                    ('owner_context', 'run_id', 'agent_id', 'request_id'))
                and owner == row['owner_context']
                and context.get('run_id') == row['run_id']
                and event.get('run_id', row['run_id']) == row['run_id']
                and event.get('agent_id') == row['agent_id']
                and event.get('request_id') == row['request_id'])
    dispositions = data.get('request_dispositions') or {}
    for row in dispositions.get('requests', []):
        if row.get('binding_status') != 'bound':
            continue
        proposal = events.get(row.get('proposal_event_id'), {})
        if proposal.get('type') != 'tool_proposal' or not belongs(proposal, row):
            continue
        related = details[proposal['event_id']]['fields']
        for key in list(row.get('decision_event_ids') or []) + list(row.get('dispatch_event_ids') or []):
            event = events.get(key, {})
            if belongs(event, row) and not details[key]['fields']:
                details[key]['related_fields'] = related
                details[key]['proposal_event_id'] = proposal['event_id']
    return details


def render_workbench(data: dict, page: str = 'audit', *, observed: bool = False,
                     standalone: bool = False, graph_export: str = '',
                     dag_export: str = '') -> str:
    """Render one self-contained offline workbench page.

    ``page`` is restricted to ``audit`` or ``graph`` and is validated before any
    asset is read.  ``data`` must already be the display model produced by the
    adapter; this renderer does not read traces, receipts or run records.
    """
    if not isinstance(data, dict):
        raise TypeError('workbench data must be a dict')
    page_asset = _page_asset(page)
    assets = _load_assets()
    config = dict(page=page, observed=bool(observed), standalone=bool(standalone))
    details = operation_details(data)
    if details:
        config['operation_details'] = details
    # Only complete local evidence can support an offline token preview.
    if page == 'audit' and 'public_run' not in data and data.get('calls') and data.get('sources'):
        from agentguard.provenance.audit_token_preview import configured_preview
        preview = configured_preview(data)
        if preview and preview.get('sources'):
            config['field_token_preview'] = preview
    values = {
        '<!--STYLE-->': '\n'.join([assets['theme.css'], assets['workbench.css'],
                                   *map(_read_asset, _PAGE_STYLES[page])]),
        '<!--DATA-->': _graph_data_script(data) if page == 'graph' else _json_script(data),
        '<!--EVIDENCE-STATUS-->': _evidence_status_html(data.get('evidence_status')),
        '/*CONFIG*/': _json_script(config),
        '/*EXPORTS*/': _json_script(dict(graph=graph_export, dag=dag_export)),
        '/*COMMON*/': assets['common.js'],
        '/*PAGE*/': '\n'.join([*map(_read_asset, _PAGE_SCRIPTS[page]), assets[page_asset]]),
    }
    template = assets['shell.html']
    found = _PLACEHOLDER.findall(template)
    if len(found) != len(values) or sorted(found) != sorted(values):
        # The shell ships with this module; a different marker set is a
        # packaging error rather than evidence content.
        raise ValueError('workbench shell placeholder set does not match renderer')
    return _PLACEHOLDER.sub(lambda match: values[match.group(0)], template)


def render_graph(graph: dict, dag_export: str = '') -> str:
    """Render a standalone graph page from an exported graph object.

    The exporter's ``nodes``/``edges`` contract is unchanged.  Optional display
    fields already present on the graph object (``observation_edges``,
    ``contexts``, ``context_of``, ``request_dispositions``, ``ask_pending``,
    ``unknowns``, ``gaps``, ``attack_evidence``, ``sources``, ``calls``,
    ``outcome``, ``evidence_status``) are passed through unchanged; only
    ``observation_edges`` is normalised to the model's ``from``/``to`` shape.
    """
    if not isinstance(graph, dict):
        raise ValueError('graph export requires a dict')
    nodes, edges = graph.get('nodes'), graph.get('edges')
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError('graph export requires nodes and edges')
    events = []
    for node in nodes:
        if not isinstance(node, dict) or not isinstance(node.get('event'), dict):
            raise ValueError('graph export node is missing its event object')
        events.append(node['event'])

    # Standalone graph exports have no SDK-tree attribution for events without a
    # run_id.  Keep them explicitly unassigned instead of inferring from role.
    runs = list(dict.fromkeys(event.get('run_id') or '__unassigned__'
                              for event in events))
    contexts = graph.get('contexts')
    if not isinstance(contexts, list) or not contexts:
        contexts = []
        for index, run in enumerate(runs):
            node = next(row for row in nodes
                        if (row['event'].get('run_id') or '__unassigned__') == run)
            member = node['event']
            depth = node.get('depth')
            if type(depth) is not int:
                depth = member.get('depth')
            contexts.append(dict(
                key='R' + str(index), run_id=run,
                depth=depth if type(depth) is int else None,
                agent_id=member.get('agent_id')))
    context_of = graph.get('context_of')
    if not isinstance(context_of, dict):
        context_of = {}
        for event in events:
            run = event.get('run_id') or '__unassigned__'
            context_of[event['event_id']] = next(
                row['key'] for row in contexts if row.get('run_id') == run)

    observation_edges = []
    for edge in graph.get('observation_edges') or ():
        if not isinstance(edge, dict):
            continue
        source = edge.get('from', edge.get('from_event'))
        target = edge.get('to', edge.get('to_event'))
        if not isinstance(source, str) or not isinstance(target, str):
            continue
        row = dict(edge)
        # Normalise to one convention; the legacy alias is not carried forward.
        row.pop('from_event', None)
        row.pop('to_event', None)
        row['from'], row['to'] = source, target
        observation_edges.append(row)

    evidence_status = graph.get('evidence_status')
    if not isinstance(evidence_status, dict):
        trust = graph.get('integrity_verified_against_trusted_heads')
        evidence_status = dict(
            trace_integrity_verified=trust if type(trust) is bool else None,
            evidence_complete=None, responsibility_bridge_complete=None,
            provider_request_evidence=None)

    model = dict(
        events=events, graph_edges=edges, contexts=contexts,
        timeline_order=graph.get('timeline_order'),
        context_of=context_of, sources=graph.get('sources') or {},
        calls=graph.get('calls') or [],
        # Pass absence through: the page renders "未记录攻击标注" rather than
        # turning a missing key into a silently empty result.
        attack_evidence=graph.get('attack_evidence'),
        observation_edges=observation_edges,
        request_dispositions=graph.get('request_dispositions'),
        ask_pending=graph.get('ask_pending'),
        unknowns=graph.get('unknowns'),
        gaps=graph.get('gaps'),
        unrelated_blocks=graph.get('unrelated_blocks'),
        outcome=graph.get('outcome'),
        evidence_status=evidence_status,
        task_state=graph.get('task_state', 'unknown'),
        case_status=graph.get('case_status'),
        run_status=graph.get('run_status'),
        model_mode=graph.get('model_mode', 'unknown'))
    return render_workbench(
        model, 'graph', standalone=True,
        graph_export=json.dumps(graph, ensure_ascii=False, indent=2),
        dag_export=dag_export)
