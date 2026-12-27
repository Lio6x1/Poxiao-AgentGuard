"""Host recovery decisions and original catalogs, never new effect authority."""
import copy
from dataclasses import asdict
import time

from .contracts import TaskContext
from .storage import PrivateStore,digest
from .tools import BoundToolSchemas,ToolCatalog


class CatalogBinding:
    def __init__(self,directory):self.storage=PrivateStore(directory,max_bytes=256*1024)

    def _read(self,ctx):
        if not isinstance(ctx,TaskContext):raise PermissionError('Authenticated original task required.')
        row=self.storage.read(ctx.task_id+'.json')
        if type(row) is not dict or set(row)!={'schema','context','schemas','sha256'} or row['schema']!='task-catalog-v1':
            raise ValueError('原工具目录记录无法核对，请新建任务。')
        if row['context']!=asdict(ctx):raise PermissionError('Original catalog belongs to a different task scope.')
        if type(row['schemas']) is not list:raise ValueError('Original bounded tool list required.')
        tools=BoundToolSchemas(row['schemas'],ctx).verify()
        if tools.sha256!=row['sha256']:raise ValueError('原工具目录已变化，请保留记录并新建任务。')
        return tools

    def bind(self,ctx,catalog,*,new_task=False):
        if not isinstance(ctx,TaskContext) or not isinstance(catalog,ToolCatalog) or catalog.ctx!=ctx:
            raise PermissionError('Original host catalog context required.')
        if type(new_task) is not bool:raise ValueError('Host task lifecycle required.')
        with self.storage.locked():
            path=self.storage.path(ctx.task_id+'.json')
            if path.exists():tools=self._read(ctx)
            else:
                tools=catalog.schemas(ctx)
                if tools and not new_task:raise PermissionError('旧任务缺少原工具目录，不能自动增加能力；请新建任务。')
                self.storage.write(path.name,dict(schema='task-catalog-v1',context=asdict(ctx),schemas=list(tools),sha256=tools.sha256))
            return catalog.freeze(ctx,list(tools))


class Recovery:
    def __init__(self,engine,root,*,clock=time.time):
        self.engine=engine;self.catalogs=CatalogBinding(root);self.clock=clock

    def inspect(self,host_context,task_id):
        row=self.engine.store.get_general(task_id,host_context)
        ctx=self.engine.context(row,host_context)
        budget=asdict(self.engine.budget.view(ctx)) if not row.get('legacy') else copy.deepcopy(row['used'])
        reasons=[];actions=[]
        try:self.engine.store.get_general(task_id,host_context,validate_scope=True)
        except (ValueError,OSError,PermissionError):reasons.append('scope_changed')
        if row.get('requires_reconciliation') or row.get('pending'):
            reasons.append('unresolved_dispatch');actions=['inspect']
        elif row['state']=='complete':pass
        elif row['state'] in {'paused','interrupted'}:
            if self.clock()>=row['deadline']:reasons.append('deadline')
            if (row['used']['model_requests']>=row['budget']['model_requests'] or
                    row['used']['tool_calls']>=row['budget']['tool_calls'] or
                    not row.get('legacy') and (budget['api_reserved']>=budget['limits']['api_requests'] or
                        budget['tool_used']>=budget['limits']['tool_calls'])):reasons.append('budget')
            if row.get('legacy'):reasons.append('legacy_task')
            if not row.get('legacy') and row['spec']['tool_set_id']!='none':
                try:self.catalogs._read(ctx)
                except (ValueError,OSError,PermissionError):reasons.append('catalog_unavailable')
            actions=['new_task'] if reasons else ['resume']
        return dict(task_id=row['id'],state=row['state'],goal=row['goal'],reasons=reasons,actions=actions,
            deadline=row['deadline'],budget=budget,evidence_refs=[event['id'] for event in row['events'][-32:]])
