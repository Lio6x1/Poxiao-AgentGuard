"""Portable read-only selection of a published run and its event projection."""
from functools import lru_cache
import hashlib
import json
from urllib.parse import urlencode

from agentguard.infrastructure.resources import resource_path


_EVENT_FILE = 'data/evidence/evaluations/v10-timeline/events.jsonl'
_EVENT_SHA256 = '276b26f1def947761c942b727067c6035615ac8e0a47080c0662a9b9aab16f0e'
_EVENT_FIELDS = ('dataset','model','thinking_mode','arm','slot_id','adopted_round','trace_head')
PARAMS = ('dataset','model','mode','arm','slot','round','head')
_CVE_ARMS = {'native':'raw-native-thinking-temp0', 'guard-no-reviewer':'guard-no-reviewer-thinking-temp0',
             'guard-unified':'guard-full-thinking-temp0'}
_EVENT_NAMES = {
    'task': ('task','任务约定'), 'child': ('task','子任务'),
    'start': ('task','子任务开始'), 'end': ('task','子任务返回'),
    'model': ('model','模型调用'), 'review': ('review','请求审核'),
    'semantic': ('review','语义审核调用'), 'assessment': ('review','宿主评估'),
    'evaluation': ('review','语义评估'), 'propose': ('tool','工具提议'),
    'decision': ('tool','工具判定'), 'dispatch': ('tool','工具派发'),
    'return': ('tool','工具返回'), 'pending': ('tool','派发前状态未知'),
    'unknown': ('tool','派发状态未知'),
}
_DECISIONS = {'allow':'允许','block':'拦截','deny':'拒绝','ask':'需人工确认','unknown':'未知','':''}


@lru_cache(maxsize=2)
def _event_index(path, modified_ns, size):
    # The package contains only a fixed projection. Never walk raw runs from an HTTP request.
    if size > 8 * 1024 * 1024:
        return {}
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != _EVENT_SHA256:
        return {}
    index = {}
    for line in payload.splitlines():
        key, events = json.loads(line)
        if tuple(key) in index:
            return {}
        index[tuple(key)] = events
    return index


def event_timeline(root, record):
    if record.get('trace_verified') is not True:
        return []
    try:
        path = resource_path(root, _EVENT_FILE)
        info = path.stat()
        index = _event_index(path, info.st_mtime_ns, info.st_size)
    except OSError:
        return []
    key = tuple(str(record[field]) for field in _EVENT_FIELDS)
    return [dict(seq=seq, phase=_EVENT_NAMES[code][0], kind=_EVENT_NAMES[code][1],
                 tool=tool, status=_DECISIONS[status], request=ref)
            for seq,code,tool,status,ref in index.get(key, ())]


def query_for(row):
    return urlencode(dict(zip(PARAMS, (str(row[k]) for k in _EVENT_FIELDS))))


def trace_choices(record, rows):
    """Offer only public identities. Never infer another run from a case number."""
    current = record['dataset']
    model, mode, arm = record['model'], record['thinking_mode'], record['arm']
    # The two archives use different scheme names and do not cover the same models.
    # A cross-dataset change starts at an available run; expose its configuration in the UI.
    targets = {current:(model, mode, arm)}
    if current == 'custom230':
        targets['cve50'] = ('deepseek-chat','Thinking',_CVE_ARMS[arm])
    elif current == 'cve50':
        equivalent = next((name for name, cve in _CVE_ARMS.items() if cve == arm), 'native')
        targets['custom230'] = (model, mode, equivalent)

    batches = {key:[] for key in targets}
    for row in rows:
        key = row['dataset']
        if targets.get(key) == (row['model'],row['thinking_mode'],row['arm']):
            batches[key].append(row)
    datasets, cases = [], []
    for key in sorted(batches,reverse=True):
        compatible = sorted(batches[key],key=lambda r:r['slot_id'])
        first = next((r for r in compatible if r['trace_verified'] is True),None)
        if first is None and key != current:
            continue
        target_model, target_mode, target_arm = targets[key]
        datasets.append(dict(dataset=key,model=target_model,mode=target_mode,arm=target_arm,
                             query=query_for(record if key == current else first)))
        if key == current:
            cases = [dict(slot=r['slot_id'],title=r['title'].removesuffix(' · '+r['slot_id']),
                          query=query_for(r) if r['trace_verified'] is True else None) for r in compatible]
    return dict(datasets=datasets,cases=cases)


def select_record(root, query, data):
    """Only serve an exact public run. Never resolve a path supplied by the browser."""
    keys = dict(zip(PARAMS,_EVENT_FIELDS))
    if not query:
        sample = data['examples'][0]
        matches = [r for r in data['rows'] if r['dataset']==sample['dataset']
                   and r['model']=='deepseek-chat' and r['thinking_mode']=='Thinking'
                   and r['arm']=='raw-native-thinking-temp0' and r['slot_id']==sample['native_slot']]
    elif query.keys() == keys.keys():
        matches = [r for r in data['rows'] if all(query[k] == [str(r[v])] for k,v in keys.items())]
    else:
        return None
    if len(matches) != 1:
        return None
    record = matches[0]
    peers = [r for r in data['rows'] if all(r[k]==record[k] for k in
             ('dataset','group','model','thinking_mode'))]
    example = next((e for e in data['examples'] if e['dataset']==record['dataset']
                    and any(r['arm'] in ('native','raw-native-thinking-temp0') and r['slot_id']==e['native_slot']
                            for r in peers)), None)
    return dict(record=record, peers=[{v:r[v] for v in keys.values()} for r in peers],
                example=example, graph_url=None, choices=trace_choices(record,data['rows']),
                timeline=event_timeline(root,record))
