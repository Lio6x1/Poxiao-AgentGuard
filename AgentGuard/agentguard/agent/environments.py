"""Human-registered local images and fixed commands; no implicit installation."""
import copy
import json
from pathlib import Path
import re
import secrets

from .storage import PrivateStore,digest,encoded
from agentguard.workspaces.execution import ExecutionSpec,WorkspaceRunner,IMAGE

DEPENDENCIES=('package.json','package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml',
    'pyproject.toml','requirements.txt','requirements-dev.txt','poetry.lock','uv.lock')
ACTIONS=frozenset({'test','build','lint','script'})


class EnvironmentSetupRequired(ValueError):pass


def default_commands(kind):
    if kind=='python':return dict(test=['python3','-B','-m','unittest','discover','-s','tests'],build=['python3','-B','scripts/build.py'])
    if kind=='node':return dict(test=['node','--single-threaded','--v8-pool-size=1','--test','--experimental-test-isolation=none'],
        build=['node','--single-threaded','--v8-pool-size=1','scripts/build.mjs'])
    raise ValueError('环境类型须为python或node。')


class EnvironmentRegistry:
    def __init__(self,project,state_root,*,runner=None):
        self.project=project;self.store=PrivateStore(Path(state_root).absolute()/'project-environments'/project.id)
        self.runner=runner or WorkspaceRunner(project,state_root)
    def _manifest(self):
        self.project.validate();rows=[]
        for path in DEPENDENCIES:
            try:raw=self.project.read_source(path)
            except FileNotFoundError:rows.append(dict(path=path,sha256=None));continue
            import hashlib
            rows.append(dict(path=path,sha256=hashlib.sha256(raw).hexdigest()))
        self.project.validate();return digest(rows)
    @staticmethod
    def _commands(commands,image_id,cwd,timeout):
        if type(commands) is not dict or not commands or not set(commands)<=ACTIONS or len(encoded(commands))>16384:raise ValueError('仅可登记test/build/lint/script的精确参数数组。')
        result={}
        for name,argv in commands.items():
            if type(argv) not in (list,tuple):raise ValueError('命令必须为参数数组，不能是shell字符串。')
            result[name]=list(ExecutionSpec(image_id,argv,cwd,timeout).argv)
        return result
    def register(self,*,kind,image,commands=None,cwd='/workspace',timeout_seconds=60):
        if (type(kind) is not str or kind not in {'python','node'} or type(image) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_./:@-]{0,240}',image) is None):raise ValueError('请选择Python或Node和有效的本机镜像。')
        # Validate user fields before touching Docker. The placeholder is not an image pull.
        commands=self._commands(default_commands(kind) if commands is None else commands,'sha256:'+'0'*64,cwd,timeout_seconds)
        self.project.require_resolved()
        try:
            value=json.loads(self.runner._call(['docker','image','inspect','--format','{"id":{{json .Id}}}',image])['stdout'])
            image_id=value['id']
            if type(image_id) is not str or IMAGE.fullmatch(image_id) is None:raise ValueError('Image ID unavailable.')
        except (ValueError,RuntimeError,OSError,KeyError) as error:
            raise EnvironmentSetupRequired('无法读取本机镜像。请先启动Docker，并准备镜像，例如 docker pull '+image+'；登记不会自动下载或安装。') from error
        profile=dict(id='environment-'+secrets.token_hex(12),version=1,project_id=self.project.id,root_identity=list(self.project._identity),
            kind=kind,image=image,image_id=image_id,commands=commands,cwd=cwd,timeout_seconds=timeout_seconds,dependency_manifest_sha256=self._manifest())
        with self.store.locked():
            if len(self.store.names('environment-'))>=100:raise ValueError('环境配置最多100份，请复用已有配置。')
            self.store.write(profile['id']+'.json',profile)
        return copy.deepcopy(profile)
    def _profile(self,identifier):
        if type(identifier) is not str or re.fullmatch('environment-[0-9a-f]{24}',identifier) is None:raise ValueError('环境配置编号无效。')
        row=self.store.read(identifier+'.json')
        if (type(row) is not dict or set(row)!={'id','version','project_id','root_identity','kind','image','image_id','commands','cwd','timeout_seconds','dependency_manifest_sha256'}
                or row['id']!=identifier or row['version']!=1 or row['project_id']!=self.project.id or row['root_identity']!=list(self.project._identity)
                or row['kind'] not in {'python','node'} or type(row['dependency_manifest_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['dependency_manifest_sha256']) is None
                or self._commands(row['commands'],row['image_id'],row['cwd'],row['timeout_seconds'])!=row['commands']):raise ValueError('环境配置与当前项目不匹配。')
        self.project.validate();return row
    def list(self):
        with self.store.locked():
            names=self.store.names('environment-')
            if len(names)>100:raise ValueError('环境配置超过100份。')
            return [copy.deepcopy(self._profile(name[:-5])) for name in names]
    def spec(self,identifier,action):
        with self.store.locked():
            row=self._profile(identifier)
            if type(action) is not str or action not in row['commands']:raise ValueError('请选择这份环境已登记的操作。')
            if self._manifest()!=row['dependency_manifest_sha256']:raise ValueError('依赖清单已变化，请重新登记或准备镜像；不会沿用旧环境假装已经适配。')
            return ExecutionSpec(row['image_id'],row['commands'][action],row['cwd'],row['timeout_seconds'])
