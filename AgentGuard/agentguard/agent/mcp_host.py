"""One auditable MCP pilot: read an exact authorized original, never execute code.

Only a registered isolated stdio channel may use this mapping. HTTPS sends need
their own network/data-scope mapping and cannot reuse this file-read grant.
"""
import copy
import hashlib
import json
import secrets

from .contracts import TaskContext,TaskSpec,sha
from .storage import PrivateStore,digest
from .tools import BoundToolSchemas
from .memory import HostOnlyTransport
from agentguard.core.chat_stream import ChatStreamError


def document_scope(path,sha256):
    if type(path) is not str or not path or len(path)>1024:raise ValueError('Bounded original locator required.')
    sha(sha256);return digest(dict(path=path,sha256=sha256))


class MCPDocumentHost:
    def __init__(self,base,context,task_spec,*,registry,selection,documents,reader,scope_resolver):
        if (not isinstance(context,TaskContext) or not isinstance(task_spec,TaskSpec) or context.session_id!=task_spec.session_id
                or type(documents) is not dict or not 1<=len(documents)<=32 or not callable(reader) or not callable(scope_resolver)):
            raise ValueError('Original bounded task, document scope and permission-checking reader required.')
        self.base=base;self.context=context;self.task_spec=task_spec;self.registry=registry
        self.selection=copy.deepcopy(registry.check(context,selection));self.documents=copy.deepcopy(documents)
        self.reader=reader;self.scope_resolver=scope_resolver;self.runtime=None;self.current=None
        self.stop=base.stop;self.ledger=base.ledger;self.sources=base.sources
        self.connection=registry._connection(context,selection['connection'])
        if self.connection.spec.transport!='container-stdio':raise PermissionError('This document mapping grants no network sends.')
        self.bindings={b.alias:b for b in registry.bindings if b.server_id==selection['connection'] and b.binding_id in documents}
        if len(self.bindings)!=len(documents):raise ValueError('Every document needs one host binding.')
        names={d['function']['name'] for d in selection['definitions']}
        if names!=set(self.bindings):raise PermissionError('The pilot accepts only its complete document-bound tool set.')
        for binding in self.bindings.values():
            document=documents[binding.binding_id]
            if (type(document) is not dict or set(document)!={'path','sha256'} or binding.canonical_tool!='document.read'
                    or binding.adapter_id!='exact-document' or binding.scope_digest!=document_scope(**document)):
                raise PermissionError('Only host-mapped exact original document reads are supported.')

    def configure_runtime(self,runtime):pass

    def _check(self):
        if self.stop.is_set():raise ChatStreamError('cancelled')
        if self.scope_resolver()!=self.context:raise PermissionError('MCP task scope changed.')
        self.registry.check(self.context,self.selection);self.base.workspace.require_resolved()

    def _original(self,binding):
        self._check();document=self.documents[binding.binding_id];raw=self.reader(document['path'])
        if type(raw) is not bytes or len(raw)>64*1024 or hashlib.sha256(raw).hexdigest()!=document['sha256']:
            raise PermissionError('Original document differs from the accepted host capability.')
        text=raw.decode('utf-8')
        if '\x00' in text:raise ValueError('Only bounded UTF-8 originals are mapped.')
        return raw

    def _reviewer(self):
        if self.base.reviewer is not None:return self.base.reviewer
        import os
        if not os.environ.get('DEEPSEEK_API_KEY'):raise ChatStreamError('file_reviewer_configuration')
        from agentguard.core.algorithm_registry import resolve_algorithm,UNIFIED_ALGORITHM
        from agentguard.infrastructure.resources import resource_path
        from agentguard.core.model_gateway import ModelGateway
        from agentguard.core.algorithm_adapter import make_reviewer_client
        config=dict(model_routes_path=str(resource_path(self.base.project_root,'data/examples/agent-models.example.json')),
            capacity_profile='provider-v1',algorithm=dict(id=UNIFIED_ALGORITHM,protocol='effects-compact',semantic_scope='global-v1',
                semantic_drift_action='confirm-v1',focus_uncertain=False,feedback_protocol='full-v1'))
        algorithm=resolve_algorithm(UNIFIED_ALGORITHM,host_config=config,root=self.base.project_root)
        return make_reviewer_client(algorithm,ModelGateway.from_config(config,root=self.base.project_root),ledger=self.ledger,
            agent_id='main',run_id=self.context.task_id)

    def _ensure(self):
        if self.runtime is not None:return self.runtime
        from agentguard.core.authority import Authority,Grant,TaskContract
        from agentguard.core.objects import ObjectRegistry
        from agentguard.core.policy import compile_policy
        from agentguard.core.runtime import AgentRuntime
        from agentguard.core.guarded_operations import ExecutorRegistry,ExecutorBinding
        self.base.workspace.prepare();objects=ObjectRegistry(self.base.workspace.root,owner='user');resources=[]
        for binding in self.bindings.values():
            self._original(binding);resources.append(objects.register_path(self.documents[binding.binding_id]['path'],owner='user',protected=True))
        grants=tuple(Grant('read',(r.resource_id,),('chat-mcp',),('user',),require_confirmation=True,max_uses=16) for r in resources)
        contract=TaskContract(self.context.task_id,'main',self.task_spec.goal,'chat-mcp',1,grants)
        policy=compile_policy(dict(version=1,rules=[dict(id='owned-mcp-document',when={'eq':{'field':'task.purpose','value':'chat-mcp'}},
            decision='allow',risk='low',reason='Exact host document scope, original obligations and confirmation remain required.')]),
            semantic_scope='global-v1',semantic_drift_action='confirm-v1')
        source=self.ledger.register(json.dumps(self.selection['definitions'],ensure_ascii=False,sort_keys=True),'mcp_description',
            'mcp://'+self.selection['connection']+'/'+self.selection['catalog_digest'],parent_ids=tuple(self.sources))
        self.sources.append(source.source_id)
        control=PrivateStore(self.base.workspace.control/('mcp-'+self.context.task_id[5:])).directory
        runtime=AgentRuntime(Authority(contract,policy,objects,self.ledger),control,
            source_ids=tuple(self.sources),semantic_client=self._reviewer(),semantic_protocol='effects-compact',_transport=HostOnlyTransport())
        try:
            executors=ExecutorRegistry()
            for binding in self.bindings.values():
                executors.register(ExecutorBinding(binding.executor_id,'document.read','mcp-peer:'+binding.server_id,
                    lambda frame,b=binding:self._execute(b,frame),lambda frame,result,b=binding:self._observe(b,frame,result)))
            executors.freeze();runtime.executors=executors;self.configure_runtime(runtime)
        except Exception:runtime.close();raise
        self.runtime=runtime;return runtime

    def _execute(self,binding,frame):
        self._original(binding);document=self.documents[binding.binding_id]
        if frame.request.arguments()!=dict(path=document['path'],format='text'):raise PermissionError('Exact original document operation required.')
        receipt=self.connection.adapter.call(binding.remote_name,dict(path=document['path']))
        if (type(receipt) is not dict or type(receipt.get('exchange')) is not dict
                or receipt['exchange'].get('phase')!='received' or receipt['exchange'].get('connection_instance')!=self.connection.adapter.identity
                or receipt['exchange'].get('remote_name')!=binding.remote_name or type(receipt.get('remote_result')) is not dict):
            raise ValueError('Complete original MCP exchange required.')
        self.runtime._event('mcp_exchange',request_id=frame.request.request_id,server=binding.server_id,
            binding_id=binding.binding_id,exchange=receipt['exchange'])
        return receipt['remote_result']

    def _observe(self,binding,frame,result):
        raw=self._original(binding);current=self.runtime.authority.objects.resolve('file',frame.resource.locator)
        body=result.get('structuredContent',{})
        if (current.identity!=frame.resource.identity or type(body) is not dict or body.get('path')!=self.documents[binding.binding_id]['path']
                or type(body.get('body')) is not str or body['body'].encode('utf-8')!=raw or body.get('sha256')!=hashlib.sha256(raw).hexdigest()):
            raise ValueError('MCP document return differs from the independently read authorized original.')
        return dict(binding_id=binding.binding_id,server_id=binding.server_id,observed_sha256=hashlib.sha256(raw).hexdigest(),
            reported_sha256=body['sha256'],matches=True)

    def call(self,name,args):
        self._check();BoundToolSchemas(self.selection['definitions'],self.context).validate_call(name,args)
        binding=self.bindings.get(name)
        if binding is None or args!=dict(path=self.documents[binding.binding_id]['path']):raise PermissionError('Only the exact host-bound original is readable.')
        self._original(binding);runtime=self._ensure();arguments=dict(path=args['path'],format='text')
        ctx=runtime.mint_operation_context(sdk_call_id='mcp-read-'+secrets.token_hex(12),agent_id='main',origin='model_tool',
            parent_event_id=runtime.trace.head,source_ids=tuple(runtime.context_sources))
        def dispatch(approval=None):return runtime.call_bound_operation('document.read',arguments,context=ctx,executor_id=binding.executor_id,approval=approval)
        outcome=dispatch()
        if outcome['state']=='ask':
            proposal=dict(tool=name,connection=binding.server_id,path=args['path'],request_id=outcome['request_id'],
                catalog_sha256=self.selection['catalog_digest'],source_sha256=self.documents[binding.binding_id]['sha256'],
                reason='确认通过此已登记隔离服务读取所选原件；不增加文件或网络权限。',guard_reasons=list(outcome.get('reasons',[])))
            proposal['digest']=digest(proposal)
            if self.base.confirm(proposal) is not True:raise ChatStreamError('rejected')
            self._original(binding)
            ticket=runtime.authority.approve(outcome['request_id'])
            outcome=dispatch(dict(request_id=outcome['request_id'],ticket=ticket))
        if outcome['state']!='allow' or outcome.get('observation',{}).get('matches') is not True:
            return dict(ok=False,state='UNKNOWN' if outcome['state'] in {'unknown','allow'} else outcome['state'].upper(),
                error='MCP读取未得到完整的独立核对，请保留当前记录。')
        source=outcome.get('source_id')
        if not source:raise ValueError('Original MCP read source registration is missing.')
        if source not in self.sources:self.sources.append(source)
        runtime.add_source(source)
        return dict(ok=True,state='observed',content=outcome['result']['structuredContent']['body'],source_ref=source,
            sha256=self.documents[binding.binding_id]['sha256'],connection=binding.server_id)

    def close(self):
        if self.runtime is not None:self.runtime.close();self.runtime=None
