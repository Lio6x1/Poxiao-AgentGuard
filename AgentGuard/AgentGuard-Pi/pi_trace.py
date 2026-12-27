"""Offline adapter from a single Pi extension session to V14's original workbench."""
import argparse
from html import escape
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import uuid

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from pi_audit_integrity import IntegrityError, MAX_ANCHOR_BYTES, VERSION, read_pinned, verify_audit

sys.path.insert(0, str(ROOT.parent))
from agentguard.provenance.view_evidence import build_request_dispositions
from judge_ui.trace_workbench import page


SAFE_TARGETS = {'input.txt', 'query.txt', 'report.txt', 'sales.csv', 'summary.txt', 'fake-private.txt'}
REASONS = dict(re.findall(r'^  (\w+): "([^"\n]+)",', (ROOT/'agentguard.ts').read_text('utf8'), re.M))
CODES = frozenset(REASONS)
LABEL = dict(allow='放行', block='阻断', ask_approved='人工确认后放行', ask_stopped='人工确认未放行',
             conflict='冲突拒绝', error='审核未完成')
TOOLS = {'read':'fs.read', 'write':'fs.write', 'bash':'固定 Node 命令', 'network':'网络工具',
         'mcp':'MCP 工具', 'other':'其他工具'}
PERMITTED = {'allow', 'ask_approved'}
SOURCE_ID = re.compile(r'src-[0-9a-f]{32}')
INTEGRITY_LABELS = {
    'legacy_unverified': '旧版日志 · 完整性未核验',
    'local_checkpoint_only': '同权限检查点一致 · 完整性未独立核验',
    'trusted_anchor_matched': '审计字节与独立快照一致',
}
FILE_EFFECT_LABELS = {'matched':'一致', 'mismatch':'不一致', 'unknown':'未能核验'}
FILE_EFFECT_CODES = {
    'read_verified':('matched', '读回执与独立文件观察一致'),
    'write_verified':('matched', '写后状态与预期效果一致'),
    'read_receipt_mismatch':('mismatch', '读回执与独立文件观察不一致'),
    'write_receipt_mismatch':('mismatch', '写回执与独立文件观察不一致'),
    'write_content_mismatch':('mismatch', '写后状态与预期效果不一致'),
    'write_missing':('mismatch', '写后未观察到目标对象'),
    'read_truncated':('unknown', '读结果超出独立观察范围'),
    'read_not_utf8':('unknown', '文件无法按 UTF-8 独立核对'),
    'write_no_change':('unknown', '未观察到预期的文件状态变化'),
    'invalid_path':('unknown', '文件位置无法独立核对'),
    'invalid_proposal':('unknown', '文件提议无法独立核对'),
    'protected_existing':('unknown', '目标对象已经存在并受保护'),
    'object_changed':('unknown', '文件对象发生变化'),
    'object_missing':('unknown', '未观察到文件对象'),
    'unsafe_object':('unknown', '文件对象不满足独立观察条件'),
    'size_limit':('unknown', '文件超过独立观察范围'),
    'io_error':('unknown', '文件观察失败'),
    'unsupported_receipt':('unknown', '回执格式无法独立核对'),
    'tool_error':('unknown', '工具返回错误'),
}
TOOL_CHECKS = {
    'bash': ('local_expected', '固定 Node 命令', '本地独立计算预期输出并核对工具回执'),
    'network': ('response_integrity', '回环 HTTP', '核对本地适配器响应与 Pi 回执，服务端实际效果未知'),
    'mcp': ('response_integrity', 'MCP', '核对本地适配器响应与 Pi 回执，服务端实际效果未知'),
}
TOOL_CHECK_STATUS = {'verified':'一致', 'mismatch':'不一致', 'unavailable':'未能核验'}
TOOL_CHECK_REASONS = {
    'receipt_error': ('unavailable', '工具回执报告错误'),
    'missing_capture': ('unavailable', '缺少适配器响应记录'),
    'duplicate_capture': ('unavailable', '适配器响应记录重复'),
    'invalid_output': ('mismatch', '工具输出格式未通过核对'),
    'expected_mismatch': ('mismatch', '实际输出与独立计算结果不一致'),
    'receipt_mismatch': ('mismatch', '适配器响应与 Pi 回执不一致'),
    'duplicate_receipt': ('unavailable', 'Pi 工具回执重复'),
}
NESTED_LABEL = '嵌套调用关联'


def location(path):
    f = Path(path).absolute()
    if f.resolve() != f or f.parent.name != 'audit' or f.suffix != '.jsonl':
        raise ValueError
    if f.stem != str(uuid.UUID(f.stem)):
        raise ValueError
    run = f.parent.parent
    if run != ROOT and (run.parent != ROOT/'.test-runs' or not re.fullmatch(r'[a-zA-Z0-9_-]+', run.name)):
        raise ValueError
    return f, run


def audit_snapshot(path, *, trusted_anchor=None):
    f, run = location(path)
    return verify_audit(f, run/'audit-heads'/(f.stem+'.json'), trusted_anchor=trusted_anchor)


def _group_rows(rows, session):
    grouped = {}
    positions = {}
    for n, r in enumerate(rows):
        k, call = r['kind'], r['call']
        if (r['session'] != session or not re.fullmatch('ag-[0-9]{1,6}', call)
                or k not in {'decision','receipt','ask'} or r['tool'] not in TOOLS
                or (r['task'] is not None and (type(r['task']) is not str or len(r['task']) > 128))):
            raise ValueError
        record = grouped.setdefault(call, {})
        if (k in record or (k=='ask' and record) or any((old['task'],old['tool']) != (r['task'],r['tool']) for old in record.values())
                or (k == 'receipt' and 'decision' not in record)):
            raise ValueError
        record[k] = r
        positions[(call,k)] = n
    if not grouped:
        raise ValueError
    return grouped, positions


def _supplemental_checks(f, run, grouped):
    supplemental = {}
    check = run/'verification.json'
    if run != ROOT and check.is_file():
        # The interactive launcher can finish writing this optional file later.
        try:
            summary = json.loads(read_pinned(check, 2_000_000).decode('utf8'))
        except (OSError, ValueError):
            summary = {}
        if not isinstance(summary, dict):
            summary = {}
        if (summary.get('audit_correlated') is True and summary.get('pi_matches_model_calls') is True
                and len(list(f.parent.glob('*.jsonl'))) == 1
                and isinstance(summary.get('decisions'), list)
                and len(summary['decisions']) == len(grouped)
                and all(isinstance(r,dict) and r.get('call')==call
                        for r,call in zip(summary['decisions'],grouped))):
            supplemental = {r['call']:r for r in summary.get('decisions',[]) if r.get('id_matched') is True}
    return supplemental


def _source_catalog(grouped, positions):
    catalog = {}
    for call, rows in grouped.items():
        receipt = rows.get('receipt', {})
        if receipt.get('audit_version') != VERSION or 'source_id' not in receipt:
            continue
        source_id = receipt['source_id']
        if (type(source_id) is not str or not SOURCE_ID.fullmatch(source_id)
                or source_id in catalog or not receipt['task']
                or receipt['tool'] == 'other'
                or receipt.get('receipt') != 'completed' or receipt.get('execution_observed') is not True
                or rows['decision'].get('decision') not in PERMITTED):
            raise ValueError('invalid source observation')
        catalog[source_id] = (call, receipt['task'], positions[(call,'receipt')])
    return catalog


def _review_source_ids(decision, catalog, index):
    def ids(field):
        value = decision.get(field, [])
        if (type(value) is not list or len(value) > 64
                or any(type(item) is not str or not SOURCE_ID.fullmatch(item) for item in value)
                or len(value) != len(set(value))):
            raise ValueError('invalid audit source list')
        return value

    reviewed, cited = ids('review_source_ids'), ids('cited_source_ids')
    if any(sid not in reviewed for sid in cited):
        raise ValueError('audit citation was not submitted for review')
    for sid in reviewed:
        source = catalog.get(sid)
        if source is None or source[1] != decision['task'] or source[2] >= index:
            raise ValueError('audit source is unbound or later than review')
    return reviewed, cited


def _nested_parent(decision, grouped, positions, call):
    parent_call = decision.get('parent_call')
    if (decision.get('audit_version') != VERSION or not decision['task']
            or type(parent_call) is not str or not re.fullmatch('ag-[0-9]{1,6}', parent_call)):
        return None
    parent = grouped.get(parent_call, {}).get('decision')
    first_child = positions.get((call,'ask'), positions[(call,'decision')])
    if (parent and parent['task'] == decision['task']
            and positions[(parent_call,'decision')] < first_child
            and int(parent_call[3:]) < int(call[3:])):
        return parent_call
    return None


def _definition_refs(decision):
    if decision.get('audit_version') != VERSION:
        return [], []
    reviewed, cited = decision.get('mcp_reviewed', []), decision.get('mcp_cited', [])
    if (not isinstance(reviewed, list) or len(reviewed) > 64
            or reviewed != [f'mcp-{i+1}' for i in range(len(reviewed))]
            or not isinstance(cited, list) or any(ref not in reviewed for ref in cited)
            or len(cited) != len(set(cited))):
        raise ValueError('invalid MCP definition reference')
    return reviewed, cited


def _tool_verification(receipt, receipt_status):
    tool = receipt.get('tool')
    if receipt.get('audit_version') != VERSION or tool not in TOOL_CHECKS or 'tool_verification' not in receipt:
        return None
    basis, name, scope = TOOL_CHECKS[tool]
    result = receipt['tool_verification']
    status = result.get('status') if type(result) is dict else None
    reason = result.get('reason') if type(result) is dict else None
    known_reason = TOOL_CHECK_REASONS.get(reason) if type(reason) is str else None
    if (type(status) is not str or status not in TOOL_CHECK_STATUS or result.get('basis') != basis
            or (status == 'verified' and (receipt_status != 'completed' or reason is not None))
            or (status != 'verified' and (not known_reason or known_reason[0] != status))
            or (reason == 'expected_mismatch' and basis != 'local_expected')):
        status = 'unavailable'
        detail = '核验记录无法与当前工具回执对应'
    else:
        detail = known_reason[1] if known_reason else None
    return dict(operation=tool, tool_label=name, basis=basis, status=status,
                detail=' · '.join(value for value in (scope, TOOL_CHECK_STATUS[status], detail) if value))


def projection(path, *, trusted_anchor=None):
    f, run = location(path)
    snapshot = audit_snapshot(f, trusted_anchor=trusted_anchor)
    grouped, positions = _group_rows(snapshot.rows, f.stem)
    supplemental = _supplemental_checks(f, run, grouped) if snapshot.state == 'legacy_unverified' else {}
    catalog = _source_catalog(grouped, positions)
    events, edges, gaps, status = [], [], [], []
    sources, source_events = {}, {}
    review_bindings, file_effects = [], []
    proposals, nested_bindings, tool_checks = {}, [], []

    def add(kind, parent=None, **fields):
        n = len(events)+1
        eid = f'E{n}'
        event = dict(event_id=eid, sequence=n, run_id='main', context='R0', agent_id='main',
                     parents=[parent] if parent else [], type=kind, request_id=call, tool=tool,
                     audit_position=audit_position, **fields)
        events.append(event)
        if parent:
            edges.append(dict(kind='native_parent', **{'from':parent,'to':eid}))
        return eid


    for call, rows in grouped.items():
        d = rows.get('decision') or rows.get('ask')
        if not d:
            raise ValueError
        tool = TOOLS[d['tool']]
        if (d['tool'] == 'mcp' and d.get('audit_version') == VERSION
                and isinstance(d.get('mcp_ref'), str) and re.fullmatch(r'mcp-[1-9][0-9]?', d['mcp_ref'])):
            tool += ' · ' + d['mcp_ref']
        kind = 'decision' if 'decision' in rows else 'ask'
        audit_position = min(positions[(call,k)] for k in rows)
        state = d.get('decision','ask')
        if state not in LABEL and state != 'ask':
            raise ValueError
        code = d.get('code') if d.get('code') in CODES else 'unknown'
        receipt = rows.get('receipt', {})
        end = receipt.get('receipt')
        observed = receipt.get('execution_observed')
        extra = supplemental.get(call, {})
        if (any(extra.get(k) != d.get(k) for k in ('tool','decision','code'))
                or extra.get('receipt') != end or extra.get('execution_observed') is not observed):
            extra = {}
        target = d.get('target') or extra.get('target')
        args = dict(path=target) if type(target) is str and target in SAFE_TARGETS else {}
        file_ref = d.get('file_ref')
        if (not args and d.get('audit_version') == VERSION and d['tool'] in ('read', 'write')
                and type(file_ref) is str and re.fullmatch(r'file-[1-9][0-9]{0,4}', file_ref)):
            args = dict(path='脱敏文件 '+file_ref)
        task_id = d.get('task') or ''
        definitions, citations = _definition_refs(d)
        for ref in definitions:
            if ref not in sources:
                source_events[ref] = add('source_observation', source_id=ref, source_kind='mcp_definition')
                events[-1].update(tool='MCP 工具说明 · '+ref, request_id=None)
                sources[ref] = dict(source_id=ref, kind='mcp_definition', held_by_contexts=['R0'],
                                    uri='MCP 工具说明 · '+ref)
        p = add('tool_proposal', arguments=args, binding='Pi 调用前审核记录 · '+call,
                pi_task=task_id[:8] if re.fullmatch('[0-9a-f-]{36}', task_id) else None)
        proposals[call] = p
        previous = p
        if 'ask' in rows:
            ask_code = ('default_confirmation' if rows['ask'].get('code') == 'default_confirmation'
                        else 'risk_confirmation')
            previous = add('tool_decision', p, proposal_event_id=p, decision='ask',
                           code=ask_code, pi_reason=REASONS[ask_code])
        ms = d.get('elapsed_ms')
        label = '语义阻断' if state=='block' and code in {'task_drift','untrusted_influence'} else LABEL.get(state,'待确认')
        if 'decision' in rows:
            audit_position = positions[(call,kind)]
            mapped = {'ask_approved':'allow','ask_stopped':'ask'}.get(state,state)
            reviewed, cited = ([], [])
            if d.get('audit_version') == VERSION:
                reviewed, cited = _review_source_ids(d, catalog, audit_position)
                reviewed.extend(definitions)
                cited.extend(citations)
            previous = add('tool_decision', previous, proposal_event_id=p, decision=mapped,
                           pi_guarded_dispatch=d.get('audit_version') == VERSION and d.get('guarded_dispatch') is True,
                           pi_decision=state, code=code, verdict=label, pi_reason=REASONS.get(code),
                           elapsed_ms=ms if type(ms) is int and 0 <= ms <= 10000000 else None,
                           observed_change='查询包含额外词项' if extra.get('observed_change')=='unrequested_query_terms' else None,
                           **(dict(source_ids=reviewed, cited_source_ids=cited) if reviewed else {}))
            if reviewed:
                review_bindings.append(dict(call=call, event_id=previous,
                                            submitted_source_ids=reviewed, cited_source_ids=cited))
            parent_call = _nested_parent(d, grouped, positions, call)
            if parent_call:
                nested_bindings.append(dict(parent_call=parent_call, child_call=call))
        if 'receipt' in rows:
            audit_position = positions[(call,'receipt')]
        tool_check = _tool_verification(receipt, end) if observed is True and state in PERMITTED else None
        if tool_check:
            tool_check.update(call=call, decision_event_id=previous)
            if d['tool'] == 'mcp':
                tool_check['tool_label'] = tool
        # A Pi execution timer proves entry to the adapter, not an MCP business call.
        stage = receipt.get('mcp_stage') if (d['tool']=='mcp' and receipt.get('audit_version') == VERSION
                                              and receipt.get('dispatch_consumed') is True) else None
        if d['tool']=='mcp' and state in PERMITTED and stage != 'returned' and not (
                stage is None and end == 'completed' and observed is True):
            stopped = stage in ('preflight','definition_changed') and end != 'completed'
            if stopped:
                detail = ('工具定义变化，未发送 tools/call' if stage == 'definition_changed'
                          else '派发前检查未完成，未发送 tools/call')
                add('host_unexecuted_call', previous, proposal_event_id=p, decision_event_id=previous,
                    receipt='withheld', execution_observed=False, status='preflight_stopped')
            elif stage == 'sent':
                detail = '本机已发出 tools/call，服务端执行结果待核'
                add('tool_dispatch', previous, proposal_event_id=p, decision_event_id=previous,
                    binding='本地请求已写出，服务端效果未知')
            else:
                detail = '缺少 MCP 请求写出证据，派发与结果待核'
            if not stopped:
                gaps.append(dict(gap=call+' · '+detail))
            decision_event = next(e for e in reversed(events) if e['event_id'] == previous)
            decision_event['pi_mcp_state'] = ('派发前停止' if stopped else
                                              '结果待核' if stage == 'sent' else '派发待核')
            label += ' · '+detail
            if tool_check and not stopped:
                detail += ' · '+tool_check['detail']
            tool_check = dict(call=call, decision_event_id=previous, operation='mcp', tool_label=tool,
                              basis='response_integrity', status='unavailable', detail=detail)
        elif observed is True and end in ('completed','error') and state in PERMITTED:
            sent = add('tool_dispatch',previous, proposal_event_id=p, decision_event_id=previous,
                       binding='已收到 MCP 文本结果' if stage == 'returned' else '据 Pi 执行耗时与回执关联')
            returned = add('tool_return',sent, result=dict(isError=end=='error'), receipt=end, execution_observed=True)
            if tool_check:
                tool_check['return_event_id'] = returned
            sid = receipt.get('source_id') if receipt.get('audit_version') == VERSION else None
            if sid is not None:
                source_kind = 'file' if d['tool'] == 'read' else 'mcp_return' if d['tool'] == 'mcp' else '工具返回'
                source_events[sid] = add('source_observation', returned, source_id=sid, source_kind=source_kind)
                origin = call+' · '+tool
                if d['tool']=='read' and 'path' in args:
                    origin += ' · '+args['path']
                sources[sid] = dict(source_id=sid, kind=source_kind, held_by_contexts=['R0'],
                                    origin_call=call, uri=origin)
            effect, effect_code = receipt.get('effect_status'), receipt.get('effect_code')
            if (receipt.get('audit_version') == VERSION and d['tool'] in ('read','write')
                    and type(effect) is str and effect in FILE_EFFECT_LABELS):
                known = FILE_EFFECT_CODES.get(effect_code) if type(effect_code) is str else None
                opposite_tool = 'write_' if d['tool'] == 'read' else 'read_'
                if known and known[0] == effect and not effect_code.startswith(opposite_tool):
                    effect_label = known[1]
                else:
                    effect, effect_label = 'unknown', '文件观察记录缺少可核对的状态依据'
                file_effects.append(dict(call=call, return_event_id=returned, operation=d['tool'],
                                         status=effect, detail=effect_label))
                if d.get('guarded_dispatch') is True:
                    if receipt.get('dispatch_consumed') is True:
                        file_effects[-1]['detail'] += ' · 已消费一次性许可'
                    else:
                        file_effects[-1].update(status='unknown', detail='缺少文件派发许可记录')
            label += ' · 已返回' if end=='completed' else ' · 工具报错'
        elif observed is False and end=='withheld' and state not in PERMITTED:
            add('host_unexecuted_call',previous, proposal_event_id=p, decision_event_id=previous,
                receipt='withheld', execution_observed=False,
                status='ask' if state=='ask_stopped' else state)
            label += ' · 未执行'
        else:
            label += ' · 执行待核'
            gaps.append(dict(gap=call+' 的执行证据缺失或不一致'))
        if tool_check:
            tool_checks.append(tool_check)
        status.append(call+' '+d['tool']+' '+label)
    events.sort(key=lambda event: (event['audit_position'], event['sequence']))
    for n, event in enumerate(events, 1):
        event['sequence'] = n
        event.pop('audit_position')
    for binding in review_bindings:
        for sid in binding['submitted_source_ids']:
            edges.append(dict(kind='observed_binding', native=False, source_id=sid,
                              pi_relation='review_cited' if sid in binding['cited_source_ids'] else 'review_submitted',
                              **{'from':source_events[sid], 'to':binding['event_id']}))
    for binding in nested_bindings:
        edges.append(dict(kind='observed_binding', native=False, pi_relation='nested_call',
                          **{'from':proposals[binding['parent_call']], 'to':proposals[binding['child_call']]}))
    title = 'Pi 工具调用 · 责任溯源'
    context = {e['event_id']:'R0' for e in events}
    dispositions = build_request_dispositions(events, context)
    by_id = {e['event_id']: e for e in events}
    asks = []
    for req in dispositions['requests']:
        if req['binding_status'] != 'bound' or not req['ask_event_ids']:
            continue
        # Pi can log an ASK followed by ask_stopped for the same request. This
        # terminates the prompt even when no human was available to answer it.
        final = by_id.get(req['final_decision_event_id'], {}).get('pi_decision')
        if final in ('ask_stopped', 'ask_approved'):
            req['human_review_pending'] = False
        first = by_id[req['ask_event_ids'][0]]
        asks.append(dict(request_id=req['request_id'], ask_event_id=first['event_id'], tool=first['tool'],
                         human_review_pending=req['human_review_pending'], guard_triggered=True,
                         dangerous_request_dispatched=req['dispatch_observed'], label=LABEL.get(final, '待确认')))
    mode = 'AgentGuard · 历史记录' if snapshot.state == 'legacy_unverified' else 'AgentGuard'
    run = dict(live=True, slot=f.stem[:8], title=title, model_label='Pi', mode=mode,
               head=INTEGRITY_LABELS[snapshot.state], status=status[-1], biz=f'{len(grouped)} 次提议',
               peers=[], arm='pi', return_url='audit.html')
    return dict(events=events,graph_edges=edges,contexts=[dict(key='R0',run_id='main',agent_id='main',depth=0)],
                context_of=context, request_dispositions=dispositions,
                calls=[],sources=sources,ask_pending=asks,unknowns=[],
                evidence_status=dict(trace_integrity_verified=snapshot.verified),
                pi_integrity=snapshot.public_status(), pi_review_bindings=review_bindings,
                pi_file_verifications=file_effects, pi_tool_verifications=tool_checks,
                pi_nested_bindings=nested_bindings,
                gaps=gaps, workbench_links=dict(audit='audit.html',graph='graph.html',
                    data='data.json',native_graph='graph.json',dag='dag.mmd'),
                ui_case_summary=dict(slot_id=run['slot'],case_id=run['slot'],title=title,arm='pi',
                                     effects=status, business_label='未判定',attack_label='未判定',
                                     source_note='按 Pi 插件调用编号关联提议、决定和回执。送审与引用是记录到的来源关系。'),
                public_run=run)


def _evidence_panel(data):
    integrity = data['pi_integrity']
    heading = escape(INTEGRITY_LABELS[integrity['state']])
    digest = integrity['sha256']
    snapshot = ''
    if digest:
        snapshot = (f'<p>核对 {integrity["records"]} 条记录 · {integrity["bytes"]} 字节'
                    f' · SHA-256 <code style="overflow-wrap:anywhere">{escape(digest)}</code></p>')
    file_items = []
    for row in data['pi_file_verifications']:
        operation = '读取' if row['operation'] == 'read' else '写入'
        file_items.append(f'<li>{escape(row["call"])} · {operation} · '
                          f'{FILE_EFFECT_LABELS[row["status"]]} · {escape(row["detail"])}</li>')
    file_list = '<ul>'+''.join(file_items)+'</ul>' if file_items else '<p>当前日志没有文件效果观察记录。</p>'
    tool_items = [f'<li>{escape(row["call"])} · {escape(row["tool_label"])} · {escape(row["detail"])}</li>'
                  for row in data['pi_tool_verifications']]
    tool_list = '<ul>'+''.join(tool_items)+'</ul>' if tool_items else '<p>当前日志没有其他工具回执核验记录。</p>'
    source_items = []
    for row in data['pi_review_bindings']:
        for sid in row['submitted_source_ids']:
            source_call = data['sources'][sid]['uri']
            label = '已送审 · 审核引用' if sid in row['cited_source_ids'] else '已送审'
            source_items.append(f'<li><code>{escape(sid)}</code> · {escape(source_call)} → '
                                f'{escape(row["call"])} · {label}</li>')
    source_list = ('<ul>'+''.join(source_items)+'</ul>' if source_items else
                   '<p>当前日志没有可关联的送审来源。</p>')
    nested_items = [f'<li>{escape(row["parent_call"])} → {escape(row["child_call"])}</li>'
                    for row in data['pi_nested_bindings']]
    nested_section = ''
    if nested_items:
        nested_section = ('<h2>'+NESTED_LABEL+'</h2><p>来自 Pi 的父调用编号。'
                          '各调用的授权以各自审核决定为准，因果关系未知。</p><ul>'
                          +''.join(nested_items)+'</ul>')
    return ('''<style>
            #pi-evidence{color:#163952;border:1px solid #cbdce9;border-radius:16px;max-height:80vh;
              max-width:min(780px,92vw);width:100%;padding:24px;line-height:1.65;margin:auto;overflow:auto}
            #pi-evidence::backdrop{background:#0f29395c}
            #pi-evidence h2{font-size:1.06rem;margin:1.1rem 0 .35rem}
            #pi-evidence ul{padding-left:1.2em;margin:0;overflow-wrap:anywhere}
            #pi-evidence code{font-size:.87em}#pi-evidence form{float:right}
            #pi-proof-toggle{color:#104575;border:1px solid #a9c4d9;background:white;border-radius:6px;
              font:inherit;padding:2px 10px;cursor:pointer}#digest:has(#pi-proof-toggle){max-width:none}
            </style><dialog id="pi-evidence" aria-label="Pi 审计证据">
            <form method="dialog"><button>关闭</button></form>'''
            f'<strong>{heading}</strong><section>'
            f'<h2>审计日志核验</h2>{snapshot}<p>运行时独立快照校验覆盖已写入的日志字节。'
            '同权限进程仍可能控制插件或核验程序。</p>'
            f'<h2>独立文件效果观察</h2>{file_list}'
            f'<h2>其他工具回执核验</h2>{tool_list}'
            f'<h2>信息来源关联</h2><p>来源编号对应会话中注册的 MCP 工具说明或同一任务的较早工具回执。'
            f'送审与引用仅记录审核关系，不能单独证明因果。</p>{source_list}{nested_section}</section></dialog>')


def render(path, *, trusted_anchor=None):
    f, run = location(path)
    data = projection(f, trusted_anchor=trusted_anchor)
    out = run/'trace'/f.stem
    if out.resolve() != out:
        raise ValueError
    out.mkdir(exist_ok=True, parents=True)
    for row in data['request_dispositions']['requests']:
        row['evidence_level'] = 'pi_plugin'
    graph = dict(nodes=[dict(id=e['event_id'], type=e['type'], event=e) for e in data['events']],
                 edges=data['graph_edges'], contexts=data['contexts'], sources=data['sources'],
                 pi_integrity=data['pi_integrity'], pi_file_verifications=data['pi_file_verifications'],
                 pi_tool_verifications=data['pi_tool_verifications'], pi_review_bindings=data['pi_review_bindings'],
                 pi_nested_bindings=data['pi_nested_bindings'])
    graph_text = json.dumps(graph, ensure_ascii=False, indent=2)+'\n'
    dag = ['flowchart TD']+[e['event_id']+'['+e['type']+']' for e in data['events']]
    for edge in data['graph_edges']:
        relation = edge.get('pi_relation')
        arrow = ' --> '
        label = {'review_cited':'已送审并引用', 'review_submitted':'已送审', 'nested_call':NESTED_LABEL}.get(relation)
        if label:
            arrow = ' -. '+label+' .-> '
        dag.append(edge['from']+arrow+edge['to'])
    dag_text = '\n'.join(dag)+'\n'
    write_page(out/'integrity.json', json.dumps(data['pi_integrity'], ensure_ascii=False, indent=2)+'\n')
    write_page(out/'data.json', json.dumps(data, ensure_ascii=False, indent=2)+'\n')
    write_page(out/'graph.json', graph_text)
    write_page(out/'dag.mmd', dag_text)
    for kind in ('graph','audit'):
        html = page(data, kind, graph_export=graph_text, dag_export=dag_text).decode('utf8')
        html = html.replace('<main id="app"', _evidence_panel(data)+'<main id="app"', 1)
        # Add the plugin's redacted reason to its own decision card, never the task text.
        if kind == 'graph':
            picker = "const d=req.decision?.decision;"
            html = html.replace(picker, picker + """
    if (req.decision?.pi_decision==='ask_stopped') return '确认未放行';
    if (d==='allow' && req.decision?.pi_mcp_state) return req.decision.pi_mcp_state;
    if (d==='error' || d==='conflict') {
      const withheld=timeline.ordered.some(e=>e.type==='host_unexecuted_call' &&
        e.decision_event_id===req.decision.event_id && e.execution_observed===false);
      return (d==='conflict'?'冲突拒绝':'审核未完成') + (withheld?' · 未执行':' · 执行待核');
    }""", 1)
            html = html.replace("if (edge.kind === 'observation') return '宿主观察关系';",
                                "if (edge.raw?.pi_relation === 'review_cited') return '已送审 · 审核引用';\n"
                                "  if (edge.raw?.pi_relation === 'review_submitted') return '已送审';\n"
                                "  if (edge.raw?.pi_relation === 'nested_call') return '嵌套调用关联';\n"
                                "  if (edge.kind === 'observation') return '观察关系';", 1)
            anchor = "owner='防护决定';"
            html = html.replace(anchor, "owner='AgentGuard 防护决定';", 1)
            anchor = "if (f.human.length || f.request?.decisions.length>1)"
            html = html.replace(anchor, """if (event.pi_reason) {
              if (event.pi_guarded_dispatch) body+='<small>文件受控派发</small>';
              body+='<p>'+esc(event.pi_reason)+'</p>';
              if (event.observed_change) body+='<p>'+esc(event.observed_change)+'</p>';
              if (event.elapsed_ms!=null) body+='<small>审核耗时 '+esc(event.elapsed_ms)+' ms</small>';
            }
            if (event.source_ids?.length) body+='<p>'+esc(piSourceNote(event))+'</p>';
            const nested=piNested(event);
            if (nested) body+='<p>嵌套调用关联 · 父调用 '+esc(nested.parent_call)+'</p>';
            const toolCheck=piEffect(event);
            if (toolCheck) body+='<p>'+esc(toolCheck.detail)+'</p>';
            """+anchor, 1)
            html = html.replace("owner='工具回执'; body=rpReturnText(event) || '<p>返回值见原始记录</p>';",
                                """owner='Pi 工具回执';
                                const check=piEffect(event);
                                body=check?'<p>'+esc(check.detail)+'</p>':rpReturnText(event) || '<p>回执正文未导出</p>';""",1)
            html = html.replace("const task=D.v14?", """const task=f.proposal?.pi_task?
                 '已登记 · '+esc(f.proposal.pi_task)+' · 任务原文未导出':D.v14?""",1)
            html = html.replace("'本次提议的引用来源未记录。'", "piSourceNote(proposal)",1)
            html = html.replace("'引用来源未记录'", "esc(piContext(event))")
            html = html.replace("先核对本次运行登记的原始任务与绑定输入。","先核对本次工具提议、审核决定和执行回执。")
            html = html.replace("returned?'实际效果未核验。'", "returned?(piEffect(returned)?.detail || '实际效果未核验')+'。'",1)
        # V14 rewrites the query as soon as it binds a request. Read the launch mode first.
        html = html.replace('<body>', """<body><script>
          function piEffect(e) {
            return D.pi_file_verifications?.find(r=>r.return_event_id===e.event_id) ||
              D.pi_tool_verifications?.find(r=>r.return_event_id===e.event_id ||
                (!r.return_event_id && r.decision_event_id===e.event_id));
          }
          function piNested(e) {
            return D.pi_nested_bindings?.find(r=>r.child_call===e.request_id);
          }
          function piBinding(e) {
            return D.pi_review_bindings?.find(r=>r.call===e.request_id);
          }
          function piContext(e) {
            const n=piBinding(e)?.submitted_source_ids.length || 0;
            return n?'审核上下文 · '+n+' 份来源':'未关联送审来源';
          }
          function piSourceNote(e) {
            const b=piBinding(e);
            if(!b) return piContext(e);
            const cited=b.cited_source_ids;
            const ids=cited.length?cited:b.submitted_source_ids;
            const origin=D.sources[ids[0]]?.uri || '工具回执';
            return (cited.length?'审核引用 · ':'已送审 · ')+origin+(ids.length>1?' 等 '+ids.length+' 份':'');
          }
          const piRecordingWindow = location.protocol==='file:' &&
            new URLSearchParams(location.search).get('pi_window')==='1';
        </script>""", 1)
        # Clarify the Pi evidence boundary only. V14 retains all its receipt matching checks.
        html = (html.replace('宿主确认未派发。','Pi 插件回执为 withheld，未观察到执行。')
                    .replace('宿主记录了未派发回执。回执中的提议引用和决定引用分别核对。',
                             'Pi 插件记录未执行。提议和决定按同一任务、调用编号及工具关联。'))
        html = html.replace('← 返回防护对比','Pi 审计').replace(
            '</body>', '''<script>
          $('back-compare').hidden=true;
          $('peers').hidden=true;
          $('peers').style.display='none';
          $('nav-replay').lastChild.textContent='责任溯源';
          if (piRecordingWindow) {
            const closeButton = document.createElement('button');
            closeButton.type='button';
            closeButton.id='trace-full';
            closeButton.textContent='返回 Pi';
            closeButton.title='关闭此录制窗口（Esc 或 Alt+F4）';
            const leave = () => {
              window.close();
              setTimeout(() => { closeButton.textContent='按 Alt+F4 返回 Pi'; }, 250);
            };
            closeButton.onclick=leave;
            $('trace-full').replaceWith(closeButton);
            document.addEventListener('keydown', e => {
              if (e.key!=='Escape' || e.repeat || e.defaultPrevented || document.fullscreenElement ||
                  document.body.classList.contains('rp-presentation') ||
                  document.querySelector('dialog:modal,details.export[open],#rp-menu:not([hidden])')) return;
              e.preventDefault();
              leave();
            }, true);
          }
          const proofButton=document.createElement('button');
          proofButton.id='pi-proof-toggle';
          proofButton.type='button';
          proofButton.textContent=(D.pi_integrity?.independently_verified?'会话校验通过':
            D.pi_integrity?.local_checkpoint_matched?'本地摘要一致':'旧版未校验')+' · 查看证据';
          proofButton.onclick=()=>$('pi-evidence').showModal();
          $('digest').replaceChildren(proofButton);
          $('digest').title='日志核验范围见证据面板。事件序号和流程连线由适配器生成。';
          </script></body>''')
        write_page(out/(kind+'.html'),html)
    write_page(out/'replay.html','<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=graph.html?view=replay"><a href="graph.html?view=replay">责任溯源</a>')
    return out


def write_page(path,html):
    tmp = path.with_suffix('.'+uuid.uuid4().hex+'.tmp')
    with tmp.open('x',encoding='utf8') as stream:
        stream.write(html)
    tmp.replace(path)


def latest():
    paths = [*(ROOT/'audit').glob('*.jsonl'),*(ROOT/'.test-runs').glob('autonomous-*/audit/*.jsonl')]
    return max((f for f in paths if f.resolve()==f and f.is_file() and f.stat().st_size),
               key=lambda f:f.stat().st_mtime_ns)


def open_presentation(out):
    """Open this session directly in a dedicated, non-default browser profile."""
    # A dedicated display window keeps browser UI out of the recording.
    # Do not change the user's normal browser profile or use the Fullscreen API.
    uri = (out/'graph.html').as_uri() + '?view=replay&pi_window=1'
    profile = ROOT/'.test-runs'/'pi-trace-screen'
    if profile.resolve() != profile:
        raise ValueError
    for browser in (Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe'),
                    Path(r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe')):
        if not browser.is_file():
            continue
        try:
            subprocess.Popen([str(browser), '--user-data-dir='+str(profile), '--no-first-run',
                              '--no-default-browser-check', '--disable-background-networking',
                              '--disable-sync', '--disable-component-update', '--kiosk',
                              '--new-window', uri], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, cwd=str(ROOT))
            return
        except OSError:
            continue
    os.startfile(out/'replay.html')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--audit',type=Path)
    p.add_argument('--open',action='store_true')
    p.add_argument('--replay',action='store_true')
    p.add_argument('--present',action='store_true')
    p.add_argument('--verify-only', action='store_true')
    p.add_argument('--trusted-anchor-stdin', action='store_true')
    args = p.parse_args()
    try:
        path = args.audit or latest()
        trusted = sys.stdin.buffer.read(MAX_ANCHOR_BYTES + 1) if args.trusted_anchor_stdin else None
        if args.verify_only:
            print(json.dumps(audit_snapshot(path, trusted_anchor=trusted).public_status(), ensure_ascii=False))
            return
        out = render(path, trusted_anchor=trusted)
        target = out/('replay.html' if args.replay else 'graph.html')
        if args.open and args.replay and args.present:
            open_presentation(out)
        elif args.open:
            os.startfile(target)
        else:
            print(target)
    except IntegrityError as error:
        if args.verify_only:
            print(json.dumps(dict(state=error.state, independently_verified=False), ensure_ascii=False))
        p.exit(1, str(error)+'\n')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        p.exit(1, '未找到可用的 Pi 会话记录，或无法打开原工作台。请在受保护的工具调用完成后重试。\n')


if __name__=='__main__':
    main()
