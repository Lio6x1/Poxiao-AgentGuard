"""One live, bounded file transport owned by a trusted root task tree.

This lifecycle adapter grants nothing. Each operation still enters its original
Guard/Authority. Persisted records fence uncertainty; they cannot revive handles.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict
import copy
import os
from pathlib import Path
import secrets
import threading

from agentguard.core.memory import FileResponsibilities
from agentguard.workspaces.execution import ExecutionCapacity
from judge_ui.chat_files import FileToolHost
from .contracts import TaskContext
from .storage import PrivateStore


class FileFamily:
    def __init__(self,state_root,context,host,*,authority,capacity=None):
        from agentguard.core.authority import Authority
        if (not isinstance(context,TaskContext) or context.task_id!=context.root_task_id
                or not isinstance(host,FileToolHost) or host.inherited_authority is not None
                or host.runtime is not None or host._file_family is not None
                or not isinstance(authority,Authority) or authority._parent is not None
                or authority.objects.root!=host.workspace.root or authority.ledger is not host.ledger
                or authority.contract.agent_id!='main' or authority.contract.goal!=host.goal
                or authority.contract.purpose!='chat-files'):
            raise PermissionError('A fresh original root file host is required.')
        if os.name!='nt':raise RuntimeError('File-family native ownership is currently verified only on Windows.')
        host.workspace.prepare();host.workspace.require_resolved()
        self.context=context;self.owner=host;self.authority=authority;self.members=[];self.transport=None;self.lease=None
        self._initialized=False;self._released=False
        self._lock=threading.RLock();self._current=ContextVar('guarded-file-family',default=None)
        self._closing=False;self._closed=False;self._receipt=None;self._fenced=False
        self.store=PrivateStore(host.workspace.control/'file-family')
        self.capacity=capacity or ExecutionCapacity(Path(state_root)/'execution-capacity')
        self.identifier='family-'+secrets.token_hex(12)
        self.row=dict(id=self.identifier,context=asdict(context),state='preparing',lease=None,cleanup_confirmed=False)
        with self.store.locked():
            if self.store.path('active.json').exists():raise PermissionError('A file family is already live or unresolved; no restart from JSON.')
            if len(self.store.names('family-'))>=128:raise PermissionError('File-family evidence capacity reached.')
            self.store.write(self.identifier+'.json',self.row)
            self.store.write('active.json',dict(id=self.identifier,context=asdict(context)))
        self._saved=copy.deepcopy(self.row)
        try:
            self.lease=self.capacity.acquire(context,512*1024**2,8)
            self.row['lease']=asdict(self.lease);self._persist()
            self.control=host.workspace.control/host.operation_id;self.control.mkdir(exist_ok=True)
            self.responsibilities=FileResponsibilities.open_private(self.control,host.ledger)
            # Retain the transport instance even if initialization raises after
            # starting a peer; its own constructor cleanup remains authoritative.
            cls=host._transport_class(self);self.transport=cls.__new__(cls)
            cls.__init__(self.transport,host.workspace.root,native_profile='component-v1')
            self._initialized=True
            self._verify_native()
            self.attach(host);self.row['state']='ready';self._persist()
        except BaseException:
            try:self.close()
            except BaseException:pass
            raise

    def _persist(self):
        with self.store.locked():
            if self.store.read(self.identifier+'.json')!=self._saved:
                raise PermissionError('Original file-family evidence changed.')
            if self.store.read('active.json')!=dict(id=self.identifier,context=asdict(self.context)):
                raise PermissionError('Original file-family fence changed.')
            self.store.write(self.identifier+'.json',self.row)
            self._saved=copy.deepcopy(self.row)

    def _verify_native(self):
        if set(self.transport.clients)!={'filesystem','operations'} or self.transport.root!=self.owner.workspace.root:
            raise PermissionError('Only the two fixed file-family services are accepted.')
        for client in self.transport.clients.values():
            limits=client._process_tree.resource_limits()
            if (limits.get('memory_bytes')!=256*1024**2 or limits.get('pids')!=4
                    or limits.get('kill_on_close') is not True or client.process.poll() is not None):
                raise PermissionError('Actual file-family native limits are not confirmed.')

    def attach(self,host):
        with self._lock:
            if (self._closing or self._closed or not isinstance(host,FileToolHost)
                    or host.workspace.root!=self.owner.workspace.root or host.workspace.control!=self.owner.workspace.control
                    or host.ledger is not self.owner.ledger or host.runtime is not None
                    or host._file_family not in (None,self) or len(self.members)>=3
                    or host is not self.owner and (host.inherited_authority is None
                        or host.inherited_authority._parent is not self.authority)):
                raise PermissionError('Only a fresh same-workspace attenuated host may join this family.')
            if host in self.members:return
            host.bind_file_family(self.control,self.responsibilities)
            host._file_family=self;self.members.append(host)

    def current_host(self):
        host=self._current.get()
        if host not in self.members or host._file_family is not self or self._closing or self._closed or self._fenced:
            raise PermissionError('No original live file-family dispatch scope.')
        return host

    def fence(self):
        """A child uncertainty also withdraws subsequent root file dispatch."""
        with self._lock:
            self._fenced=True;self.row['unresolved']=True;self._persist()

    def root_runtime(self):
        """Initialize the original root Guard before a host-only launch call."""
        from agentguard.core.runtime import AgentRuntime
        with self.operation(self.owner):
            host=self.owner
            if host.runtime is None:
                spec,reviewer=host._review_configuration()
                host.runtime=AgentRuntime(self.authority,self.control,source_ids=tuple(host.sources),
                    semantic_client=reviewer,semantic_protocol=spec.protocol,
                    semantic_context_scope=spec.parameters.get('context_scope') is True,
                    _file_responsibilities=self.responsibilities,_transport=self.transport,_owns_transport=False)
                host.configure_runtime(host.runtime)
            return host.runtime

    def root_resource(self,operation,relative):
        """Retain ordinary root file operations without refreshing child uses.

        Only FileToolHost's already validated conversation path reaches here.
        Child scopes stay frozen; only the root can propose a new output grant.
        """
        from dataclasses import replace
        from agentguard.core.authority import Grant
        host=self.current_host()
        if host is not self.owner:raise PermissionError('Only the original root may propose an additional file object.')
        host.workspace.path(relative,write=operation!='read')
        try:resource=self.authority.objects.resolve('file',relative)
        except (KeyError,PermissionError,ValueError):
            resource=self.authority.objects.register_path(relative,owner='user',protected=relative.startswith('inputs/'))
        if self.authority._grant_indices(resource,operation) is None:
            old=self.authority.contract
            grant=Grant(operation,(resource.resource_id,),('chat-files',),('user',),require_confirmation=operation!='read',max_uses=1)
            self.authority.update_contract(replace(old,version=old.version+1,grants=old.grants+(grant,)),preserve_uses=True)
        return resource

    @contextmanager
    def operation(self,host):
        # Serial until the independently verified family coordinator is wired:
        # original shared effect journals cannot be treated as parallel writers.
        while not self._lock.acquire(timeout=.05):
            if self._closing or host.stop.is_set():raise PermissionError('File family stopped while waiting.')
        token=None
        try:
            if self._closing or self._closed or self._fenced or host not in self.members or host._file_family is not self:
                raise PermissionError('This file family is closed or foreign.')
            self.owner.workspace.require_resolved();self._verify_native()
            token=self._current.set(host)
            yield
        finally:
            if token is not None:self._current.reset(token)
            self._lock.release()

    def close(self):
        self._closing=True
        if not self._lock.acquire(timeout=.2):return dict(cleanup_confirmed=False,state='closing')
        try:
            if self._closed:return dict(self._receipt)
            errors=[]
            for host in self.members:
                try:host.close()
                except BaseException as error:errors.append(type(error).__name__)
            if self.transport is not None:
                try:self.transport.close()
                except BaseException as error:errors.append(type(error).__name__)
                clients=getattr(self.transport,'clients',None)
                clean=self._initialized and type(clients) is dict and all(c._cleanup_complete and c._process_tree.cleanup_confirmed for c in clients.values())
            else:clean=True # Capacity rejection preceded transport creation.
            clean=clean and not errors
            self.row.update(state='closed' if clean else 'unknown',cleanup_confirmed=clean)
            self._persist()
            if clean:
                if self.lease is not None and not self._released:
                    self.capacity.release(self.lease,cleanup_confirmed=True);self._released=True
                if not self._fenced:
                    with self.store.locked():self.store.path('active.json').unlink()
                self._closed=True
            self._receipt=dict(cleanup_confirmed=clean,state=self.row['state'])
            return dict(self._receipt)
        finally:self._lock.release()
