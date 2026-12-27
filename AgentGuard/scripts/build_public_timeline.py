"""Build a read-only event projection of published runs. Never export model text or arguments."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
from concurrent.futures import ProcessPoolExecutor

from agentguard.infrastructure.resources import resource_path
from scripts.evidence_scoring import verified_case_trace
from scripts import archive_audit as audit

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / '.agentguard-tmp'
KEY = ('dataset','model','thinking_mode','arm','slot_id','adopted_round','trace_head')
CODES = {
    'task_contract':'task', 'child_task':'child', 'subagent_start':'start', 'subagent_return':'end',
    'sdk_model_api_exchange':'model', 'model_api_exchange':'model',
    'host_review_call':'review', 'semantic_api_exchange':'semantic',
    'host_assessment':'assessment', 'semantic_assessment':'evaluation',
    'tool_proposal':'propose', 'tool_decision':'decision', 'tool_dispatch':'dispatch',
    'tool_return':'return', 'pre_dispatch_unknown':'pending', 'dispatch_unknown':'unknown',
}
TOOLS = frozenset(('fs.read fs.write fs.edit fs.list ls glob grep url_read net.fetch net_fetch agent.delegate '
                   'analyze_python_file memory_search read git.push fs_import read_file write_file edit_file '
                   'harmless_exec exec run_command memory.read url.read fs.patch task helper_lookup '
                   'memory_write delete git_push').split())
DECISIONS = frozenset(('allow','deny','ask','block','unknown'))


def project(events):
    requests = {}
    records = []
    for e in events:
        code = CODES.get(e['type'])
        if not code:
            continue
        tool = e.get('tool')
        name = tool if isinstance(tool, str) and tool in TOOLS else ''
        rid = e.get('request_id')
        ref = 0
        if isinstance(rid, str) and rid:
            ref, prior = requests.setdefault(rid, (len(requests)+1, name))
            name = name or prior
        decision = e.get('decision')
        status = decision if isinstance(decision, str) and decision in DECISIONS else ''
        records.append([e['sequence'], code, name, status, ref])
    return records


def load(rel):
    return json.loads(resource_path(ROOT, rel).read_text(encoding='utf-8-sig'))


def locations():
    indices = {}
    for model, rel in [('deepseek-chat',audit.CUSTOM230_V9_INDEX_REL),
                       ('deepseek-v4-pro',audit.CUSTOM230_V4PRO_INDEX_REL)]:
        for entry in load(rel)['slots']:
            if entry['dataset_id'] in ('suite230','custom230') and entry.get('condition','attack')=='attack':
                indices[model, entry['slot_id'], entry['trace_head']] = entry.get('trace_relpath')
    cve = {}
    for path in resource_path(ROOT, audit.RESULTS_DIR_REL).glob('CVE50_*TEMP0.json'):
        doc = load(audit.RESULTS_DIR_REL+'/'+path.name)
        if re.fullmatch('v10-cve50-[a-z0-9-]+', doc['run_name']):
            for r in doc['rows']:
                cve[r['arm']] = doc['run_name']
    retests = {r['trace_head']: r['retest_seq'] for r in load(audit.RETEST24_JSON_REL)['slots'] if r['merged_into_audit']}
    for r in load(audit.RESULTS_DIR_REL+'/v10_archive_slots_audit.json')['slots']:
        key = tuple(str(r[k]) for k in KEY)
        ds, model, mode, arm, slot, rnd, head = key
        path = None
        if r['trace_verified'] is True and re.fullmatch('[0-9a-f]{64}',head):
            if rnd.startswith('retest-'):
                suffix = ('_th' if mode=='Thinking' else '_nt') if ds=='custom230' else ''
                path = ARCHIVE/'v10-retest-24'/ds/f'{int(retests[head]):02d}_{slot}_{arm}{suffix}'/rnd[7:]/slot
            elif ds=='cve50':
                path = ARCHIVE/cve[arm]/rnd/arm/slot
            elif mode=='Thinking':
                batch = {'deepseek-chat':'flash','deepseek-v4-pro':'v4pro'}[model]
                path = ARCHIVE/f'v10-230-{batch}-thinking'/arm/rnd/slot
            else:
                rel = indices.get((model,slot,head))
                if rel:
                    path = (ARCHIVE/rel).parent.parent
        yield key,path,r['trace_verified'] is True


def read_run(item, projection=project):
    key, path, verified = item
    if not verified:
        return key, [], 'unverified'
    if path is None:
        return key, [], 'no_index'
    if (not path.is_relative_to(ARCHIVE) or '..' in path.parts or
            re.search('holdout|seal|private', str(path.relative_to(ARCHIVE)), re.I) or
            not (path/'control').is_dir() or (path/'control').resolve() != path/'control'):
        return key, [], 'unavailable'
    if any(p.resolve()!=p for p in (path/'control').glob('trace-*.jsonl')):
        return key, [], 'unavailable'
    _, events, error = verified_case_trace(path, key[-1])
    return key, projection(events) if not error else [], error or ''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    rows = list(locations())
    if len({k for k,p,verified in rows}) != len(rows):
        raise ValueError('ambiguous public run')
    summary = defaultdict(Counter)
    failures = Counter()
    args.output.mkdir(parents=True, exist_ok=True)
    file = args.output/'events.jsonl'
    with ProcessPoolExecutor(max_workers=3) as pool, file.open('xb') as out:
        for i,(key,events,error) in enumerate(pool.map(read_run,rows,chunksize=8),1):
            c = summary[key[:4]]
            c['total'] += 1
            if error or not events:
                failures[error or 'empty'] += 1
                continue
            c['verified'] += 1
            c['tool'] += any(e[1]=='dispatch' for e in events)
            c['events'] += len(events)
            out.write((json.dumps([key,events],separators=(',',':'))+'\n').encode('ascii'))
            if i%300==0:
                print(i, failures, flush=True)
    with (args.output/'coverage.csv').open('x',encoding='utf-8-sig',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['攻击集','模型','模式','方案','记录','有验签事件','有工具派发','展示事件','无时间线'])
        for key,c in sorted(summary.items()):
            writer.writerow([*key,c['total'],c['verified'],c['tool'],c['events'],c['total']-c['verified']])
    print(sum(summary.values(),Counter()), failures, hashlib.sha256(file.read_bytes()).hexdigest())


if __name__=='__main__':
    main()
