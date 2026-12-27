"""Pure verification of a host-observed persistent-source ID restoration.

No disk, network, ledger writes, retrieval or source matching by text. The host
provides independently pinned bytes/digests and the actual restoration map.
Missing observations preserve old restrictions and return unknown.
"""
import hashlib
import json

FIELDS={'source_id','text','sha256','kind','uri','parent_ids','labels','purposes','recipients'}
KINDS={'user','system','url','document','ide','ticket','email','issue','pr','mcp_description',
       'mcp_return','memory','vector','knowledge','derived'}


def canonical(value):
    return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw, expected, maximum):
    if type(raw) is not bytes or len(raw)>maximum or sha(raw)!=expected:
        raise ValueError('independently pinned persistent evidence changed or exceeds bound')
    try:
        value=json.loads(raw)
        if canonical(value)!=raw:raise ValueError('canonical evidence required')
        return value
    except (RecursionError,UnicodeError) as error:
        raise ValueError('persistent evidence encoding/shape invalid') from error


def source_rows(rows):
    if type(rows) is not list or not 1<=len(rows)<=1024:
        raise ValueError('bounded source rows required')
    result={}
    total=0
    for row in rows:
        if type(row) is not dict or set(row)!=FIELDS:
            raise ValueError('persistent source schema invalid')
        for key in ('source_id','text','sha256','kind','uri'):
            if type(row[key]) is not str:raise ValueError('source string required')
        if (not 1<=len(row['source_id'])<=4096 or row['source_id'] in result
                or row['kind'] not in KINDS or not 1<=len(row['uri'])<=4096
                or len(row['text'].encode())>2*1024**2 or sha(row['text'].encode())!=row['sha256']):
            raise ValueError('source identity/content invalid')
        for key in ('parent_ids','labels','purposes','recipients'):
            value=row[key]
            if (type(value) is not list or len(value)>1024
                    or any(type(v) is not str or not 1<=len(v)<=4096 for v in value)
                    or value!=sorted(set(value))):raise ValueError('canonical bounded source tags required')
        if row['kind']=='derived' and not row['parent_ids']:raise ValueError('derived dependencies missing')
        total+=len(canonical(row))
        if total>16*1024**2:raise ValueError('source aggregate exceeds bound')
        result[row['source_id']]=row
    return result


def closure(records, root):
    if root not in records:raise ValueError('persistent root missing')
    wanted=set();pending=[(root,False)];active=set()
    while pending:
        sid,leaving=pending.pop()
        if leaving:active.remove(sid);wanted.add(sid);continue
        if sid in active:raise ValueError('persistent dependency cycle')
        if sid in wanted:continue
        if sid not in records:raise ValueError('persistent parent missing')
        active.add(sid);pending.append((sid,True))
        pending.extend((p,False) for p in records[sid]['parent_ids'])
    return wanted


def verify_restoration(*, snapshot_bytes, expected_store_head, key, current_source_bytes,
                       expected_current_sha256, observation_bytes, expected_observation_sha256,
                       expected_context):
    snapshot=decode(snapshot_bytes,expected_store_head,8*1024**2)
    if (type(snapshot) is not dict or set(snapshot)!={'version','rows'}
            or type(snapshot['version']) is not int or snapshot['version']!=1
            or type(snapshot['rows']) is not dict or len(snapshot['rows'])>128
            or type(key) is not str or key not in snapshot['rows']):
        raise ValueError('selected bounded persistent key missing')
    entry=snapshot['rows'][key]
    if type(entry) is not dict or set(entry)!={'bundle','vector'}:
        raise ValueError('persistent entry schema invalid')
    bundle=entry['bundle']
    if type(bundle) is not dict or set(bundle)!={'root','sources'}:
        raise ValueError('persistent source bundle invalid')
    old=source_rows(bundle['sources']);wanted=closure(old,bundle['root'])
    if wanted!=set(old):raise ValueError('persistent bundle contains unrelated sources')
    current=source_rows(decode(current_source_bytes,expected_current_sha256,16*1024**2))
    observation=decode(observation_bytes,expected_observation_sha256,1024*1024)
    if (type(expected_context) is not dict or set(expected_context)!=
            {'writer_session','reader_session','task_id','task_version','agent_id'}
            or type(expected_context['task_version']) is not int or expected_context['task_version']<1
            or any(type(expected_context[k]) is not str or not 1<=len(expected_context[k])<=256
                   for k in expected_context if k!='task_version')):
        raise ValueError('independent session/task context required')
    if (type(observation) is not dict or set(observation)!={'version','store_head','context','row_mappings'}
            or type(observation['version']) is not int or observation['version']!=1
            or observation['store_head']!=expected_store_head or observation['context']!=expected_context
            or type(observation['row_mappings']) is not dict or len(observation['row_mappings'])>1024
            or any(type(k) is not str or len(k)!=64 or type(v) is not str or not 1<=len(v)<=4096
                   for k,v in observation['row_mappings'].items())):
        raise ValueError('host restoration observation/context invalid')
    mapping={};gaps=[]
    for sid,row in old.items():
        new_id=observation['row_mappings'].get(sha(canonical(row)))
        if new_id is None:gaps.append('missing host restoration:'+sid)
        elif new_id not in current:gaps.append('missing restored source:'+sid)
        else:mapping[sid]=new_id
    if len(set(mapping.values()))!=len(mapping):
        raise ValueError('distinct persistent sources were merged by restoration')
    for sid,new_id in mapping.items():
        before,after=old[sid],current[new_id]
        if any(before[k]!=after[k] for k in FIELDS-{'source_id','parent_ids'}):
            raise ValueError('restored source content/metadata/restrictions differ')
        if any(p not in mapping for p in before['parent_ids']):
            gaps.append('missing restored parent:'+sid)
        elif after['parent_ids']!=sorted(mapping[p] for p in before['parent_ids']):
            raise ValueError('restored source parent identities differ')
    root=old[bundle['root']]
    return dict(version='team3-persistent-r3',status='unknown' if gaps else 'verified_restoration',
        store_head=expected_store_head,key=key,context=expected_context,
        persisted_root=bundle['root'],restored_root=mapping.get(bundle['root']),
        mappings=[dict(persisted_id=sid,restored_id=mapping[sid],persisted_row_sha256=sha(canonical(old[sid])))
                  for sid in sorted(mapping)],gaps=sorted(set(gaps)),
        retained_restrictions={k:root[k] for k in ('labels','purposes','recipients')},
        evidence_scope='host-observed identity restoration and conservative dependency; not retrieval quality, '
            'model generated-token causality, authority or provider token evidence')
