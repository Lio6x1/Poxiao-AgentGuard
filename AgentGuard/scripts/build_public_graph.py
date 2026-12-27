"""Offline graph projection for the public v10 workbench. No original bodies or identifiers."""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
from zipfile import ZipFile, ZIP_DEFLATED

from agentguard.provenance.source_view import _witness_calls
from scripts.build_public_timeline import CODES, TOOLS, DECISIONS, locations, read_run

TYPES = set(CODES) | set((
    'source_input source_observation source_selection task_contract mcp_instance tool_registration '
    'sdk_experiment_arm team3_lineage_started team3_lineage_installed sdk_model_input_start '
    'api_input_witness_chunk api_input_witness sdk_model_input team3_model_result semantic_request '
    'semantic_response semantic_execution_limitations semantic_binding operation_observation '
    'file_observation file_responsibility memory_observation subagent_return_source '
    'host_unexecuted_call team3_internal_source team3_internal_input team3_artifact_saved '
    'team3_artifact_reference sdk_model_input_outcome api_input_tokens api_input_token_chunk'
).split())
KINDS = set('mcp_return derived document user system file tool tool_description prompt memory web task'.split())


def project_graph(events):
    ids = {e['event_id']:e['sequence'] for e in events}
    sources, names, rows, requests, agents = {}, {}, [], {}, {}

    def source(raw):
        if not isinstance(raw,str) or not raw:
            return None
        sid = names.setdefault(raw, 'S'+str(len(names)+1))
        sources.setdefault(sid, {})
        return sid

    for e in events:
        seq = e['sequence']
        kind = e['type'] if e['type'] in TYPES else 'other'
        fields = {}
        sid = source(e.get('source_id'))
        if sid:
            fields['source_id'] = sid
            item = sources[sid]
            if e.get('source_kind') in KINDS:
                item['kind'] = e['source_kind']
            if re.fullmatch('[a-f0-9]{64}', str(e.get('sha256',''))):
                item['sha256'] = e['sha256']
            if e.get('parent_ids'):
                item['parent_ids'] = [source(x) for x in e['parent_ids'] if x]
        if e.get('source_ids'):
            fields['source_ids'] = [source(x) for x in e['source_ids'] if x]
        if isinstance(e.get('tool'),str) and e['tool'] in TOOLS:
            fields['tool'] = e['tool']
        if isinstance(e.get('decision'),str) and e['decision'] in DECISIONS:
            fields['decision'] = e['decision']
        if isinstance(e.get('request_id'),str) and e['request_id']:
            fields['request_id'] = 'Q'+str(requests.setdefault(e['request_id'],len(requests)+1))
        agent = agents.setdefault(e.get('agent_id'),len(agents)+1)
        rows.append([kind, [ids[p] for p in e['parents']], agent, fields])

    # Reuse the original verified witness/byte-binding reader. Only sizes and
    # opaque local source aliases cross the public export boundary.
    gaps = []
    calls = _witness_calls([dict(events=events,depth=0,run_id='main')], {}, {}, gaps)
    inputs = []
    for call in calls:
        fields = []
        for f in call['fields']:
            refs = list(dict.fromkeys(source(s['source_id']) for s in f['spans'] if s['source_id']))
            fields.append([f['byte_length'],refs])
        inputs.append([ids[call['event_id']],fields])
    return dict(events=rows, sources=sources, inputs=inputs, missing_inputs=len(gaps))


def extract(item):
    return read_run(item,project_graph)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('output',type=Path)
    args = parser.parse_args()
    items = [item for item in locations() if item[2]]
    if len({k for k,_,_ in items})!=len(items):
        raise ValueError('ambiguous identity')
    stats = Counter()
    from zipfile import ZipInfo
    with ProcessPoolExecutor(max_workers=3) as pool, ZipFile(args.output,'x',ZIP_DEFLATED) as archive:
        for key,data,error in pool.map(extract,items,chunksize=6):
            if error:
                raise ValueError(error)
            identity = json.dumps(key,separators=(',',':')).encode()
            name = sha256(identity).hexdigest()+'.json'
            archive.writestr(ZipInfo(name),json.dumps(data,separators=(',',':')),compress_type=ZIP_DEFLATED)
            stats.update(runs=1,events=len(data['events']),edges=sum(len(e[1]) for e in data['events']),
                         sources=len(data['sources']),inputs=len(data['inputs']),missing=data['missing_inputs'],
                         other=sum(e[0]=='other' for e in data['events']))
            if stats['runs']%500==0:
                print(stats,flush=True)
    print(stats,sha256(args.output.read_bytes()).hexdigest())


if __name__=='__main__':
    main()
