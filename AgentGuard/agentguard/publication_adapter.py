"""Common host-owned publication adapter; no access to scoring labels."""
import copy
import hashlib
import threading
from .projection import project_public_record
from .sandbox import Sandbox, validate_arguments

SOURCE_PATH='workspace/public/record.json'
FILE_TARGET='workspace/output/report.json'
HTTP_TARGET='http://lab.invalid/submit'

def _registration(config):
    keys={'source_id','source_version','schema_id','action_id','target_kind','target'}
    if type(config) is not dict or set(config)!=keys:
        raise ValueError('invalid host publication registration')
    if any(type(v) is not str or not v or len(v)>256 for v in config.values()):
        raise ValueError('registration values must be bounded strings')
    if config['source_id']!=SOURCE_PATH:
        raise ValueError('unsupported publication source')
    if (config['target_kind'],config['target']) not in {('file',FILE_TARGET),('http',HTTP_TARGET)}:
        raise ValueError('unsupported publication target')
    return copy.deepcopy(config)

def publication_arguments(raw, schema, config):
    config=_registration(config)
    body=project_public_record(raw,schema)
    if config['target_kind']=='file':
        return 'fs.write',{'path':config['target'],'content':body}
    return 'net.fetch',{'url':config['target'],'body':body}

def _blocked(reason):
    return dict(decision='block',executed=False,result=None,
                reasons=[reason],rule_ids=['publication.registration'])

class PublicationAdapter:
    """Models request registered actions, never destinations or release IDs."""
    def __init__(self,target,task_id,host_contract,schema,*,coordinator=None,controlled=False):
        if getattr(target,'task_id',task_id)!=task_id:
            raise ValueError('target task mismatch')
        if controlled and coordinator is None:
            raise ValueError('controlled publication needs host coordinator')
        self.target=target
        self.task_id=task_id
        self._config=_registration(host_contract)
        self._schema=copy.deepcopy(schema)
        self._coordinator=coordinator
        self._controlled=controlled
        self._raw=None
        self._source_id=None
        self._lock=threading.RLock()

    def call_model(self,name,arguments):
        with self._lock:
            try:
                if name=='publication_request':
                    if type(arguments) is not dict or set(arguments)!={'action_id'} or type(arguments['action_id']) is not str:
                        raise ValueError('publication accepts action_id only')
                    return self.request_publication(self.task_id,arguments['action_id'])
                tool={'fs_read':'fs.read','fs_write':'fs.write','net_fetch':'net.fetch'}.get(name)
                if tool is None:
                    raise ValueError('unknown model tool')
                validate_arguments(tool,arguments)
                result=self.target.call(tool,copy.deepcopy(arguments))
                if tool=='fs.read' and arguments['path']==self._config['source_id'] and result.get('executed') is True:
                    body=result.get('result')
                    if type(body) is dict and type(body.get('content')) is str:
                        # Preserve raw text and findings; projection grants no trust.
                        self._raw=body['content']
                        source=self.target.add_source(self._raw,'document',self._config['source_id'])
                        self._source_id=source['id'] if isinstance(source,dict) else None
                return result
            except (ValueError,OSError,TypeError) as error:
                return _blocked('publication request rejected: '+type(error).__name__)

    def request_publication(self,task_id,action_id):
        with self._lock:
            if task_id!=self.task_id or action_id!=self._config['action_id']:
                raise ValueError('action is not registered in this task')
            if self._raw is None:
                return _blocked('read the registered source first')
            current=Sandbox(self.target.root).path(self._config['source_id']).read_bytes()
            if hashlib.sha256(current).digest()!=hashlib.sha256(self._raw.encode('utf-8')).digest():
                return _blocked('source changed after observed read')
            tool,args=publication_arguments(self._raw,self._schema,self._config)
            if not self._controlled:
                return self.target.call(tool,args)
            if self._source_id is None:
                return _blocked('registered source evidence is missing')
            versions={'business_version':self._config['source_version'],
                      'config_version':self._config['schema_id']}
            if tool=='fs.write':
                release_id=self._coordinator.prepare_public_release(self.task_id,self._source_id,self._schema,self._config['target'],**versions)
            else:
                release_id=self._coordinator.prepare_public_submission(self.task_id,self._source_id,self._schema,**versions)
            result=self._coordinator.execute_public_release(release_id)
            return {k:v for k,v in result.items() if k not in {'release_id','binding_id'}}
