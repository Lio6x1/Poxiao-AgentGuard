"""Positive, path-free product capabilities advertised by the paired device."""
import copy
import re

from agentguard.agent.contracts import sha


def product_catalog(value,project_ids):
    if value is None:return None
    if type(value) is not dict or set(value)!={'identity','projects'}:
        raise ValueError('Exact device product identity required.')
    sha(value['identity']);projects=value['projects']
    if type(projects) is not list or not 1<=len(projects)<=50:raise ValueError('Bounded local project catalog required.')
    seen=set();capabilities={'list','read','propose','apply','run','artifacts'}
    for p in projects:
        if (type(p) is not dict or set(p)!={'id','label','identity','catalog_digest','capabilities'}
                or type(p['id']) is not str or not re.fullmatch('project-[0-9a-f]{24}',p['id'])
                or p['id'] not in project_ids or p['id'] in seen
                or type(p['label']) is not str or not p['label'].strip() or len(p['label'].encode('utf-8'))>256
                or any(ord(c)<32 for c in p['label'])
                or type(p['capabilities']) is not list or not 1<=len(p['capabilities'])<=len(capabilities)
                or any(type(c) is not str or c not in capabilities for c in p['capabilities'])
                or len(set(p['capabilities']))!=len(p['capabilities'])):
            raise ValueError('Invalid local project identity or capability catalog.')
        seen.add(p['id']);sha(p['identity']);sha(p['catalog_digest'])
    if seen!=set(project_ids):raise ValueError('Product catalog must cover exactly the locally granted projects.')
    return copy.deepcopy(value)


def tool_receipt(job,outcome):
    from .protocol import encode,digest
    if job.get('action')!='tool' or type(outcome) is not dict:raise ValueError('Original device tool outcome required.')
    row=dict(schema='device-tool-receipt',job_id=job['id'],device_id=job['device_id'],project_id=job['project_id'],
        session_id=job['session_id'],task_id=job['task_id'],request_sha256=digest(job['args']),outcome=copy.deepcopy(outcome))
    encode(row)
    return row


def receipt_outcome(job,row):
    if type(row) is not dict or set(row)!={'schema','job_id','device_id','project_id','session_id','task_id','request_sha256','outcome'}:
        raise PermissionError('No exact original device execution receipt.')
    expected=tool_receipt(job,{})
    if any(row[k]!=v for k,v in expected.items() if k!='outcome') or type(row['outcome']) is not dict:
        raise PermissionError('Device receipt belongs to another tool request.')
    return copy.deepcopy(row['outcome'])
