"""Image references stay in checkpoints; only a trusted sender reads pixels."""
from __future__ import annotations

import base64
import copy
import re

MARKER=re.compile(r'\n\[image-ref:(img-[0-9a-f]{24}):([0-9a-f]{64})\]')


def image_marker(metadata):
    return '\n[image-ref:'+metadata['id']+':'+metadata['sha256']+']'


def materialize_images(messages,store,allowed_refs):
    allowed={r['id']:r for r in allowed_refs};result=copy.deepcopy(messages)
    for message in result:
        content=message.get('content')
        if message.get('role')!='user' or type(content) is not str:continue
        found=list(MARKER.finditer(content))
        if not found:continue
        parts=[{'type':'text','text':MARKER.sub('',content)}]
        for match in found:
            expected=allowed.get(match[1])
            if expected is None or expected['sha256']!=match[2]:raise ValueError('Unbound image reference in task context.')
            metadata,raw=store.read(match[1])
            if metadata!=expected:raise ValueError('Image identity changed after task acceptance.')
            parts.append({'type':'image_url','image_url':{'url':'data:'+metadata['mime']+';base64,'+base64.b64encode(raw).decode('ascii')}})
        message['content']=parts
    return result
