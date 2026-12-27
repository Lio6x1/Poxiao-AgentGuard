"""Exact browser operations through the conversation's original guard runtime."""
import copy
import hashlib
from dataclasses import asdict
import secrets
import time
from urllib.parse import urlsplit,urlunsplit
from agentguard.core.chat_stream import ChatStreamError
from agentguard.core.browser_actions import canonical,digest,validate_arguments,install,EXECUTOR_ID,EMPTY_SHA
from agentguard.agent.browser_sessions import validate_snapshot
from agentguard.tools.public_https import public_url
from agentguard.core.api_capacity import provider_capacity


def source_frontier(ledger,identifiers):
    """Keep original ancestry without repeating every transitive parent edge.

    No source is removed from the ledger or review context. Existing immutable
    descendants already inherit their ancestors' obligations and identities.
    """
    ordered=tuple(dict.fromkeys(identifiers));ancestors=set();pending=[]
    for identifier in ordered:pending.extend(ledger.get(identifier).parent_ids)
    while pending:
        identifier=pending.pop()
        if identifier in ancestors:continue
        ancestors.add(identifier);pending.extend(ledger.get(identifier).parent_ids)
    return tuple(identifier for identifier in ordered if identifier not in ancestors)


class BrowserToolHost:
    def __init__(self,base,*,context,supervisor,session_id,task_spec=None,artifacts=None,artifact_source_resolver=None):
        from agentguard.agent.contracts import TaskContext,TaskSpec
        from agentguard.agent.artifacts import ArtifactStore
        if not isinstance(context,TaskContext):raise ValueError('Original browser task context required.')
        if ((task_spec is None)!=(artifacts is None) or task_spec is not None and
                (not isinstance(task_spec,TaskSpec) or task_spec.session_id!=context.session_id or not isinstance(artifacts,ArtifactStore))):
            raise ValueError('Accepted task specification and original artifact store required.')
        if artifact_source_resolver is not None and not callable(artifact_source_resolver):raise ValueError('Trusted artifact source resolver required.')
        supervisor.sessions.live_scope(context,session_id)
        self.base=base;self.context=context;self.supervisor=supervisor;self.session_id=session_id
        self._views={};self._prepared=None;self._active_frame=None;self._installed=None
        self.task_spec=task_spec;self.artifacts=artifacts;self._private_material=None;self._selected_uploads={}
        self._retained_snapshots={}
        self.artifact_source_resolver=artifact_source_resolver;self._resolved_artifact_sources={}
        if hasattr(supervisor,'bind_action_authorizer'):supervisor.bind_action_authorizer(self._authorize_dispatch)
        original=base.configure_runtime
        def configure(runtime):
            original(runtime)
            self._installed=install(runtime,executor=self._execute,observer=self._observe)
        base.configure_runtime=configure
        if base.runtime is not None:self._installed=install(base.runtime,executor=self._execute,observer=self._observe)

    @property
    def runtime(self):return self.base.runtime
    @property
    def ledger(self):return self.base.ledger
    @property
    def sources(self):return self.base.sources

    def _ensure(self):
        from agentguard.tools.project_host import ensure_project_runtime
        runtime=ensure_project_runtime(self.base,'.')
        if self._installed is None:self._installed=install(runtime,executor=self._execute,observer=self._observe)
        elif runtime.executors.resolve(EXECUTOR_ID) is not self._installed:raise PermissionError('Original browser binding changed.')
        return runtime

    def _ready(self):
        if self.base.stop.is_set():raise ChatStreamError('cancelled')
        self.base.workspace.require_resolved()
        self.supervisor.sessions.live_scope(self.context,self.session_id)
        if self.runtime is not None:self.runtime.effect_reconciler.require_resolved()

    def _record_view(self,view):
        view=validate_snapshot(view)
        self._views[view['page_id']]=copy.deepcopy(view)
        parents=source_frontier(self.ledger,self.sources)
        source=self.ledger.register(view['text'],'url',view['url'],parent_ids=parents)
        metadata=self.ledger.derive(canonical(view),(source.source_id,))
        for row in (source,metadata):self.sources.append(row.source_id);self.runtime.add_source(row.source_id)
        self._retained_snapshots[source.source_id]=dict(source_ref=source.source_id,url=view['url'],revision=view['revision'],observed_at=int(time.time()))
        return dict(view,source_ref=source.source_id)

    def resolve_snapshot(self,ctx,source_ref):
        if ctx!=self.context or source_ref not in self._retained_snapshots:raise PermissionError('No original task snapshot observation.')
        return copy.deepcopy(self._retained_snapshots[source_ref])

    def resolve_blocked_request(self,ctx,request_id):
        if ctx!=self.context:raise PermissionError('Blocked request belongs to another task.')
        return self.supervisor.resolve_blocked_request(ctx,self.session_id,request_id)

    @provider_capacity()
    def snapshot(self,page_id):
        self._ready();self._ensure()
        return self._record_view(self.supervisor.snapshot(self.context,self.session_id,page_id))

    @provider_capacity()
    def open(self,url,page_id=None,network_requests=()):
        """Internal navigation entry; confirmation covers the complete URL."""
        self._ready();self._ensure();url,host=public_url(url)
        page=(self.supervisor.sessions.reserve_page(self.context,self.session_id,'https://'+host) if page_id is None
            else self.supervisor.sessions.page(self.context,self.session_id,page_id))
        return self._perform(page_id=page['id'],revision=None,node_id=None,action='open',values={},url=url,
            requests=self._requests([self._request(url)],network_requests))

    @staticmethod
    def _request(url):return dict(url=url,method='GET',body_sha256=EMPTY_SHA,body_size=0,content_type='')

    def _requests(self,primary,extras):
        if type(extras) not in (list,tuple) or len(primary)+len(extras)>16:raise ValueError('At most16 exact browser requests required.')
        scope=self.supervisor.sessions.live_scope(self.context,self.session_id);result=copy.deepcopy(primary)
        for row in primary:
            url,host=public_url(row['url'])
            if url!=row['url'] or 'https://'+host not in scope.origins or row['method'] not in scope.methods:
                raise PermissionError('Primary request outside original browser scope.')
        for row in extras:
            if (type(row) is not dict or set(row)!={'url','method'} or type(row['method']) is not str
                    or row['method'] not in ('GET','HEAD')):raise ValueError('Additional browser resources must be explicit GET/HEAD URLs.')
            url,host=public_url(row['url'])
            if url!=row['url'] or 'https://'+host not in scope.origins or row['method'] not in scope.methods:
                raise PermissionError('Additional resource outside original browser scope.')
            result.append(dict(self._request(url),method=row['method']))
        if len({canonical(row) for row in result})!=len(result):raise ValueError('Duplicate browser resource approval.')
        return result

    @provider_capacity()
    def act(self,*,page_id,revision,node_id,action,values,network_requests=()):
        self._ready();self._ensure()
        if action not in ('click','fill','submit','upload') or type(values) is not dict:raise ValueError('Unsupported browser action.')
        view=self._views.get(page_id)
        if view is None or view['revision']!=revision:raise PermissionError('Original snapshot revision required.')
        node=next((n for n in view['nodes'] if n['node_id']==node_id),None)
        if node is None or node['secret'] or node.get('disabled') is not False:raise PermissionError('Original visible enabled target required.')
        if action=='fill':
            if (set(values)!={'text'} or type(values['text']) is not str or '\x00' in values['text']
                    or len(values['text'].encode())>16384 or node['tag'] not in ('INPUT','TEXTAREA')
                    or node.get('input_type') in ('password','hidden','file','submit','button','checkbox','radio')):raise ValueError('Only exact ordinary text fill is supported.')
        elif action=='click' and values:raise ValueError('Click has no arbitrary values.')
        uploads=[];private={};parts=None
        if action=='upload':
            if set(values)!={'artifact_id'} or node['tag']!='INPUT' or node.get('input_type')!='file':raise ValueError('Original file input and accepted artifact required.')
            upload,attachment=self._attachment(values['artifact_id']);uploads=[upload];private['attachment']=attachment
        submit=action=='submit' or action=='click' and (node.get('input_type')=='submit' or node['tag']=='BUTTON' and node.get('form_action'))
        if submit:
            if node.get('form_supported') is not True or node.get('form_method') not in ('GET','POST'):raise PermissionError('Only explicitly supported visible forms are available.')
            parts,uploads=self._form_parts(view,node,values if action=='submit' else {})
            private['request_material']=parts
        destination=node.get('form_action') if submit else node.get('destination') if action=='click' else None
        url=destination or view['url'];url,host=public_url(url)
        scope=self.supervisor.sessions.live_scope(self.context,self.session_id)
        if 'https://'+host not in scope.origins:raise PermissionError('Destination outside original browser scope.')
        requests=[self._request(url)] if destination else []
        if submit:
            from agentguard.core.browser_forms import encode_fields,parts_contract
            method=node['form_method'];encoding=node.get('form_encoding') or 'application/x-www-form-urlencoded'
            if method not in scope.methods:raise PermissionError('Form method outside original browser scope.')
            if method=='GET':
                query=encode_fields(parts,'application/x-www-form-urlencoded').decode('ascii');target=urlsplit(url)
                url=urlunsplit((target.scheme,target.netloc,target.path,query,''));requests=[self._request(url)]
            elif encoding=='multipart/form-data':
                metadata=parts_contract(parts)
                requests=[dict(url=url,method='POST',body_sha256=None,body_size=None,content_type=encoding,
                    parts_contract=metadata,parts_sha256=digest(metadata))]
            else:
                body=encode_fields(parts,encoding)
                requests=[dict(url=url,method='POST',body_sha256=hashlib.sha256(body).hexdigest(),body_size=len(body),content_type=encoding)]
        result=self._perform(page_id=page_id,revision=revision,node_id=node_id,action=action,values=values,url=url,
            requests=self._requests(requests,network_requests),uploads=uploads,private=private)
        if action=='upload' and result.get('ok'):
            self._selected_uploads[(page_id,node.get('form_id'),node.get('field_name'))]=uploads[0]
        return result

    def _attachment(self,artifact_id):
        if self.task_spec is None or artifact_id not in self.task_spec.artifact_ids:raise PermissionError('Attachment was not accepted in this TaskSpec.')
        metadata=self.artifacts.metadata(self.context,artifact_id)
        if metadata['task_id'] not in (None,self.context.task_id):raise PermissionError('Attachment belongs to another task.')
        with self.artifacts.open_read(self.context,artifact_id) as stream:raw=stream.read(5*1024**2+1)
        if len(raw)!=metadata['size'] or hashlib.sha256(raw).hexdigest()!=metadata['sha256']:raise PermissionError('Accepted attachment bytes changed.')
        visited=set()
        def carry(row,verified=None):
            if row['id'] in visited:return
            visited.add(row['id'])
            if len(visited)>40:raise ValueError('Artifact provenance exceeds bound.')
            if row['task_id'] not in (None,self.context.task_id):raise PermissionError('Artifact provenance belongs to another task.')
            if not row['source_refs']:raise PermissionError('Attachment has no resolved original source material.')
            ids=[];unresolved=[]
            for source_id in row['source_refs']:
                try:self.ledger.get(source_id);ids.append(source_id)
                except ValueError:unresolved.append(source_id)
            if unresolved:
                if self.artifact_source_resolver is None or row['id'] not in self.task_spec.artifact_ids:
                    raise PermissionError('Original attachment source reference is unresolved.')
                if verified is None:
                    with self.artifacts.open_read(self.context,row['id']) as stream:verified=stream.read(5*1024**2+1)
                if len(verified)!=row['size'] or hashlib.sha256(verified).hexdigest()!=row['sha256']:
                    raise PermissionError('Artifact source resolver requires verified accepted original bytes.')
                key=(row['id'],digest(row));resolved=self._resolved_artifact_sources.get(key)
                if resolved is None:
                    resolved=self.artifact_source_resolver(self.context,copy.deepcopy(row),verified)
                    if type(resolved) not in (list,tuple) or not 1<=len(resolved)<=40:raise PermissionError('Trusted resolver must return registered original source identities.')
                    for source_id in resolved:self.ledger.get(source_id)
                    resolved=tuple(resolved);self._resolved_artifact_sources[key]=resolved
                ids.extend(resolved)
            for source_id in dict.fromkeys(ids):
                self.ledger.get(source_id)
                if source_id not in self.sources:self.sources.append(source_id)
                if source_id not in self.runtime.context_sources:self.runtime.add_source(source_id)
            for identifier in row['parent_ids']:carry(self.artifacts.metadata(self.context,identifier))
        carry(metadata,raw)
        bound=dict(artifact_id=artifact_id,sha256=metadata['sha256'],mime_type=metadata['mime'],size=metadata['size'],
            owner_id=metadata['owner_id'],session_id=metadata['session_id'],task_id=metadata['task_id'],accepted_task_sha256=digest(self.task_spec.as_dict()))
        attachment=dict(artifact_id=artifact_id,sha256=metadata['sha256'],mime_type=metadata['mime'],size=metadata['size'],body=raw)
        return bound,attachment

    def _form_parts(self,view,target,values):
        if values=={}:fields=[];uploads=[]
        elif (set(values) in ({'fields'},{'fields','uploads'}) and type(values['fields']) is list
                and type(values.get('uploads',[])) is list):fields=values['fields'];uploads=values.get('uploads',[])
        else:raise ValueError('Exact explicit form fields and upload references required.')
        if len(fields)>200 or len(uploads)>1:raise ValueError('Form value bound exceeded.')
        text_map={};file_map={}
        for field in fields:
            if (type(field) is not dict or set(field)!={'node_id','text'} or type(field['node_id']) is not str
                    or type(field['text']) is not str or field['node_id'] in text_map):raise ValueError('Unique original text fields required.')
            text_map[field['node_id']]=field['text']
        for upload in uploads:
            if (type(upload) is not dict or set(upload)!={'node_id','artifact_id'} or type(upload['node_id']) is not str
                    or type(upload['artifact_id']) is not str or upload['node_id'] in file_map):raise ValueError('Unique original file input required.')
            file_map[upload['node_id']]=upload['artifact_id']
        form_id=target.get('form_id')
        if form_id is None and (fields or uploads):raise PermissionError('Original form identity required.')
        controls=[n for n in view['nodes'] if n.get('form_id')==form_id and n.get('field_name')]
        parts=[];bindings=[];seen_text=set();seen_file=set()
        for node in controls:
            if node.get('secret') or node.get('disabled') or node.get('input_type') in ('hidden','password','checkbox','radio','submit','button') or node['tag'] not in ('INPUT','TEXTAREA'):
                raise PermissionError('Form contains unsupported successful controls.')
            identifier=node['node_id']
            if node.get('input_type')=='file':
                if identifier not in file_map:raise PermissionError('File control was not explicitly approved.')
                binding,attachment=self._attachment(file_map[identifier]);seen_file.add(identifier)
                # Public per-snapshot form/node tokens rotate. The worker checks
                # the retained native input/form/File identity independently.
                if not any(v==binding for (p,f,n),v in self._selected_uploads.items() if p==view['page_id'] and n==node['field_name']):
                    raise PermissionError('Attachment has not been selected by an original approved upload.')
                parts.append(dict(name=node['field_name'],kind='file',**attachment));bindings.append(binding)
            else:
                if identifier not in text_map:raise PermissionError('Every successful form field must be explicit.')
                seen_text.add(identifier);parts.append(dict(name=node['field_name'],kind='text',text=text_map[identifier]))
        if seen_text!=set(text_map) or seen_file!=set(file_map):raise PermissionError('Field belongs to a different original form.')
        from agentguard.core.browser_forms import parts_contract
        parts_contract(parts)
        return parts,bindings

    def _perform(self,*,page_id,revision,node_id,action,values,url,requests,uploads=None,private=None):
        from agentguard.core.authority import Grant,TaskContract
        from agentguard.core.api_capacity import capacity_scope
        runtime=self.runtime;scope=self.supervisor.sessions.live_scope(self.context,self.session_id)
        values=copy.deepcopy(values)
        from agentguard.core.browser_actions import receiver_binding
        resources=[runtime.authority.objects.resolve('network',receiver) for receiver in dict.fromkeys([url,*(row['url'] for row in requests)])]
        c=dict(version=3,context=asdict(self.context),session_id=self.session_id,page_id=page_id,revision=revision,
            node_id=node_id,action=action,values_sha256=digest(values),values_size=len(canonical(values).encode()),
            url=url,requests=requests,receivers=[receiver_binding(resource) for resource in resources],uploads=copy.deepcopy(uploads or []),
            expires_at=min(scope.expires_at,int(time.time())+120),proposal_id='proposal-'+secrets.token_hex(12))
        c['proposal_digest']=digest(c);arguments=dict(url=url,action_contract=canonical(c));validate_arguments(arguments)
        # Preserve the full material, including inherited purpose/recipient restrictions.
        source=self.ledger.derive(canonical(dict(kind='browser-action-values',values=values)),source_frontier(self.ledger,runtime.context_sources))
        self.sources.append(source.source_id);runtime.add_source(source.source_id)
        old=runtime.authority.contract
        grants=tuple(Grant('send',(resource.resource_id,),(old.purpose,),(resource.recipient_id,),require_confirmation=index==0,max_uses=1)
            for index,resource in enumerate(resources))
        runtime.authority.update_contract(TaskContract(old.task_id,old.agent_id,old.goal,old.purpose,old.version+1,grants))
        context=runtime.mint_operation_context(sdk_call_id='browser-action-'+secrets.token_hex(12),agent_id=old.agent_id,
            origin='model_tool',parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
        self._prepared=(copy.deepcopy(c),values)
        self._private_material=private or {}
        try:
            self.base.report(dict(phase='tool_review'))
            with capacity_scope('provider-v1'):
                outcome=runtime.call_bound_operation('browser.action',arguments,context=context,executor_id=EXECUTOR_ID)
                if outcome['state']=='ask':
                    observed=self._views.get(page_id,{})
                    descriptors={n['node_id']:n for n in observed.get('nodes',[])} if observed.get('revision')==revision else {}
                    def describe(identifier):
                        node=descriptors.get(identifier)
                        return None if node is None else {key:copy.deepcopy(node.get(key)) for key in
                            ('node_id','tag','role','name','field_name','input_type','form_action','form_method')}
                    fields=[describe(row['node_id']) for row in values.get('fields',[])+values.get('uploads',[])]
                    proposal=dict(tool='browser_action',request_id=outcome['request_id'],contract=copy.deepcopy(c),
                        values=copy.deepcopy(values),url=url,digest=c['proposal_digest'],target=describe(node_id),
                        fields=fields,guard_reasons=list(outcome.get('reasons',[])))
                    if self.base.confirm(proposal) is not True:raise ChatStreamError('rejected')
                    if self.base.stop.is_set():raise ChatStreamError('cancelled')
                    ticket=runtime.authority.approve(outcome['request_id'])
                    outcome=runtime.call_bound_operation('browser.action',arguments,context=context,executor_id=EXECUTOR_ID,
                        approval=dict(request_id=outcome['request_id'],ticket=ticket))
            if outcome['state']!='allow':
                if outcome.get('fenced') or outcome.get('effect_state')=='unknown' or outcome['state']=='unknown':raise ChatStreamError('browser_unknown')
                return dict(ok=False,state=outcome['state'],error='Browser guard did not allow the action.')
            view=self._record_view(outcome['observation']['snapshot'])
            return dict(ok=True,business_status='unverified',action=outcome['result']['structuredContent']['browser_action'],
                snapshot=view,network_receipts=outcome['observation']['network_receipts'])
        finally:self._prepared=None;self._active_frame=None;self._private_material=None

    @provider_capacity()
    def _authorize_dispatch(self,ctx,session,contract,values):
        frame=self._active_frame
        if (frame is None or ctx!=self.context or session!=self.session_id or self._prepared!=(contract,values)
                or validate_arguments(frame.request.arguments())!=contract or time.time()>=contract['expires_at']
                or digest(values)!=contract['values_sha256'] or len(canonical(values).encode())!=contract['values_size']):
            raise PermissionError('Original active browser dispatch required.')
        self.runtime.effect_reconciler.require_active_dispatch(frame,self.runtime._effect_marker,
            trace_path=self.runtime.trace_path,trace_head=self.runtime.trace.head)
        return True

    def _execute(self,frame):
        c=validate_arguments(frame.request.arguments())
        if self._prepared is None or c!=self._prepared[0]:raise PermissionError('Original browser preparation required.')
        from agentguard.core.browser_actions import validate_secondary_grants
        validate_secondary_grants(self.runtime,frame)
        self._active_frame=frame
        try:
            self._authorize_dispatch(self.context,self.session_id,c,self._prepared[1])
            if self.base.stop.is_set():raise ChatStreamError('cancelled')
            self.base.report(dict(phase='tool_execute'))
            # Re-read accepted originals after user confirmation; the earlier
            # preview cannot authorize a changed artifact or task attribution.
            for original in c['uploads']:
                current,attachment=self._attachment(original['artifact_id'])
                if current!=original:raise PermissionError('Accepted attachment changed after review.')
                if c['action']=='upload' and attachment!=self._private_material.get('attachment'):raise PermissionError('Attachment bytes changed after preview.')
            result=self.supervisor.action(self.context,self.session_id,c,copy.deepcopy(self._prepared[1]),**(self._private_material or {}))
            body=canonical(result)
            return dict(content=[dict(type='text',text=body)],structuredContent=dict(body=body,browser_action=result),isError=False)
        finally:self._active_frame=None

    def _observe(self,frame,result):
        c=validate_arguments(frame.request.arguments())
        return dict(snapshot=self.supervisor.snapshot(self.context,self.session_id,c['page_id']),
            network_receipts=self.supervisor.network_receipts(self.context,self.session_id,c['proposal_id']))

    def close(self):pass
