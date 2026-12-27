"""Exact user confirmation borrowed from the original accepted remote task."""
import copy
import hashlib
import json
import re
import secrets
import threading

from .storage import digest
from agentguard.remote.protocol import encode


class RemoteApprovalBroker:
    def __init__(self,budget_broker,*,confirm):
        if not callable(confirm):raise ValueError('Original authenticated human confirmation callback required.')
        self.broker=budget_broker;self.confirm_callback=confirm
        self._lock=threading.Lock();self._seen=set()

    def confirm(self,device_id,job_id,proposal):
        bound=self.broker.live_job(device_id,job_id)
        forbidden={'owner','owner_id','root_task_id','session_id','device_id','context','approved','ticket','authorization'}
        if (type(proposal) is not dict or forbidden.intersection(proposal) or len(encode(proposal).encode('utf-8'))>500*1024
                or type(proposal.get('request_id')) is not str or not re.fullmatch('[A-Za-z0-9_.:-]{1,128}',proposal['request_id'])
                or type(proposal.get('tool')) is not str or not re.fullmatch('[A-Za-z0-9_-]{1,64}',proposal['tool'])
                or type(proposal.get('digest')) is not str or not re.fullmatch('[0-9a-f]{64}',proposal['digest'])
                or 'project_id' in proposal and proposal['project_id']!=bound['job']['project_id']):
            raise ValueError('Exact original device proposal required.')
        body=copy.deepcopy(proposal);original=body.pop('digest')
        # Existing hosts use compact canonical JSON or the original spaced
        # canonical JSON. Both bind the complete preview, without its digest.
        candidates={digest(body),hashlib.sha256(json.dumps(body,sort_keys=True,ensure_ascii=False,allow_nan=False).encode()).hexdigest()}
        if original not in candidates:raise PermissionError('Device proposal changed after its exact preview.')
        key=(device_id,job_id,proposal['request_id'])
        with self._lock:
            if key in self._seen or len(self._seen)>=4096:
                raise PermissionError('Original approval request was already presented or evidence capacity reached.')
            # A refusal, cancelled wait or lost response cannot be retried as a
            # fresh approval for the same native request.
            self._seen.add(key)
        wrapped=copy.deepcopy(body)
        wrapped.update(request_id='remote-'+secrets.token_hex(12),original_request_id=proposal['request_id'],
            original_digest=original,remote_job_id=job_id,remote_device_id=device_id,remote_project_id=bound['job']['project_id'])
        wrapped['digest']=digest(wrapped)
        approved=self.confirm_callback(bound['host'],bound['context'],wrapped,bound['stop'])
        self.broker.live_job(device_id,job_id)
        if type(approved) is not bool:raise PermissionError('Human confirmation must be explicit.')
        return dict(approved=approved,digest=original)
