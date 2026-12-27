"""Exact per-turn attachment selection, built on the existing artifact contract."""
import copy
import re

from agentguard.core.chat_stream import ChatStreamError
from .chat_files import safe_name


def normalize_selection(value):
    if value is None:return None
    if type(value) is not list or len(value)>40:raise ValueError('每轮最多选择40份材料。')
    rows=[];seen=set()
    for item in value:
        if type(item) is not dict or item.get('kind') not in {'text','office','document'}:raise ValueError('附件类型无效。')
        kind=item['kind'];key='path' if kind=='text' else 'id'
        if (set(item)!={'kind',key,'sha256'} or type(item.get(key)) is not str
                or type(item.get('sha256')) is not str or not re.fullmatch('[0-9a-f]{64}',item['sha256'])):
            raise ValueError('附件需要明确的身份和摘要。')
        if kind=='text':
            parts=item[key].split('/')
            if len(parts)!=2 or parts[0] not in {'inputs','outputs'}:raise ValueError('附件路径不在会话工作区内。')
            safe_name(parts[1])
        elif not re.fullmatch('[A-Za-z0-9_.:-]{1,128}',item[key]):raise ValueError('附件编号无效。')
        identity=kind+':'+item[key]
        if identity in seen:raise ValueError('附件不能重复选择。')
        seen.add(identity);rows.append(copy.deepcopy(item))
    return sorted(rows,key=lambda row:(row['kind'],row.get('path',row.get('id',''))))


def validate_selection(manager,sid,rows):
    for row in rows:
        if row['kind']=='text':metadata=manager._workspace(sid).metadata(row['path'])
        elif row['kind']=='office':
            from .chat_office import office_service
            metadata=office_service(manager).metadata(sid,row['id'])
        else:
            from .chat_general import DocumentStore
            metadata=DocumentStore(manager.directory,sid).metadata(row['id'])
        if metadata['sha256']!=row['sha256']:raise ValueError('附件已变化，请重新选择当前原件。')


def select_artifacts(artifacts,rows):
    identifiers=[]
    for row in rows:
        if row['kind']=='office':identifiers.append(row['id']);continue
        if row['kind']=='text':
            source=('upload:'+row['path']) if row['path'].startswith('inputs/') else 'output:'+row['path']+'#'+row['sha256']
        else:source='document:'+row['id']
        matches=[a for a in artifacts if a['sha256']==row['sha256'] and source in a['source_refs']]
        if not matches:raise ValueError('本轮工具尚未接入所选材料，请开启对应的文件或文档工具。')
        identifiers.append(matches[-1]['id'])
    return identifiers


class MaterialScope:
    def __init__(self,manager,sid,task,context):
        self.manager=manager;self.sid=sid;self.task_id=task['id'];self.context=context
        self.accepted=tuple(task['spec']['artifact_ids'])

    def _records(self):
        store=self.manager._artifact_store()
        selected=[store.metadata(self.context,key) for key in self.accepted]
        rows=store.list(self.context);children=set()
        if any('parent-task:'+self.task_id in row['source_refs'] for row in rows):
            children={binding['context']['task_id'] for binding in self.manager._engine().children.children(
                self.context,self.manager._host_context(self.sid),validate_scope=False)}
        return selected+[row for row in rows if row['id'] not in self.accepted and (row['task_id']==self.task_id or
            row['task_id'] in children and 'parent-task:'+self.task_id in row['source_refs'])]

    @staticmethod
    def _paths(row):
        return {source[7:] for source in row['source_refs'] if source.startswith('upload:')} | {
            source[7:].rsplit('#',1)[0] for source in row['source_refs'] if source.startswith('output:')} | {
            source[len('extracted-path:'):] for source in row['source_refs'] if source.startswith('extracted-path:')}

    def verify(self,name,args):
        if name not in {'read_file','extract_document'}:return
        try:
            rows=self._records()
            matches=[row for row in rows if args.get('path') in self._paths(row)] if name=='read_file' else [row for row in rows if 'document:'+args.get('document_id','') in row['source_refs']]
            if not matches:raise ValueError('Material was not accepted for this turn.')
            if name=='read_file':self.validate_path(args['path'],self.manager._workspace(self.sid).metadata(args['path'])['sha256'])
            for row in matches:
                with self.manager._artifact_store().open_read(self.context,row['id']):pass
        except (OSError,ValueError,PermissionError):raise ChatStreamError('input_changed') from None

    def validate_path(self,path,sha256):
        """Bind the original selection to the digest used by the guarded read contract."""
        if not any(path in self._paths(row) and sha256==row['sha256'] for row in self._records()):
            # Derived legacy documents bind the extracted text hash separately.
            if not any('extracted-path:'+path in row['source_refs'] and 'extracted-sha256:'+sha256 in row['source_refs'] for row in self._records()):
                raise ChatStreamError('input_changed')

    def filter_result(self,name,result):
        if result.get('ok') is False:return
        if name=='list_files':
            paths=set().union(*(self._paths(row) for row in self._records()))
            result['files']=[row for row in result.get('files',[]) if row['path'] in paths]
        elif name=='list_documents':
            sources={source for row in self._records() for source in row['source_refs']}
            result['documents']=[row for row in result.get('documents',[]) if 'document:'+row['id'] in sources]
