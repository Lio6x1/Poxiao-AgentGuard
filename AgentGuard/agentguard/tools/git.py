"""Bounded native Git queries for an explicitly registered local project.

This is a trusted host helper, not a shell or a model capability. Content
queries must be admitted by the project host before any model-facing use.
"""
from contextlib import contextmanager
import configparser
import os
from pathlib import Path
import re
import shutil
import stat

from agentguard.agent.storage import PrivateStore
from agentguard.core.execution import BoundedCLI,BoundedSourceCLI
from agentguard.workspaces.projects import check_path,pinned_file,pinned_directory,_read_bytes
from agentguard.workspaces.files import relative_parts,path_allowed

OID=re.compile('[0-9a-f]{40}')


class GitTools:
    def __init__(self,project,*,executable=None,stop=None,fence_check=None,capacity=None):
        if fence_check is not None and not callable(fence_check):raise ValueError('Trusted Git fence checker required.')
        self.project=project;self.stop=stop;self.fence_check=fence_check
        self.state=PrivateStore(project.registry.state_root/'project-git'/project.id)
        self.hooks=check_path(self.state.directory/'empty-hooks');self.hooks.mkdir(exist_ok=True)
        executable=executable or shutil.which('git')
        if executable is None:raise ValueError('请先安装Git for Windows，再重新启动网页服务。')
        environment={k:v for k,v in os.environ.items() if k.upper() in {'PATH','SYSTEMROOT','WINDIR','TEMP','TMP'}}
        environment.update(GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_SYSTEM=os.devnull,GIT_CONFIG_NOSYSTEM='1',
            GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0',GIT_NO_REPLACE_OBJECTS='1',GIT_NO_LAZY_FETCH='1',
            GIT_LITERAL_PATHSPECS='1',GIT_ALLOW_PROTOCOL='',GIT_ATTR_NOSYSTEM='1')
        if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API')=='1':environment['AGENTGUARD_REGRESSION_NO_PAID_API']='1'
        self.cli=BoundedCLI(executable,environment=environment,memory_mib=512,pids=8)
        from agentguard.workspaces.execution import ExecutionCapacity
        self.capacity_manager=ExecutionCapacity(project.registry.state_root/'execution-capacity',available=capacity)

    @contextmanager
    def _guard(self):
        # On Windows these handles deny concurrent config writes/replacement,
        # so an include/filter cannot be inserted between check and execution.
        # POSIX pathname checks alone do not provide that guarantee.
        if os.name!='nt':raise ValueError('Git入口暂仅开放已验证的Windows文件锁环境；其他平台可下载项目差异记录。')
        if self.fence_check is None:self.project.require_resolved()
        else:self.fence_check()
        root=self.project.root;metadata=check_path(root/'.git')
        if not metadata.is_dir():raise ValueError('请使用项目内部.git目录的完整仓库；外部gitdir/关联工作树尚未开放。')
        forbidden=('commondir','config.worktree','objects/info/alternates','objects/info/http-alternates')
        if any((metadata/p).exists() for p in forbidden):raise ValueError('仓库包含外部或共享配置/对象入口，无法在此安全读取。')
        count=0
        for directory,folders,files in os.walk(metadata,followlinks=False):
            for name in [*folders,*files]:
                count+=1
                if count>20000:raise ValueError('Git元数据超过当前20000项核查范围。')
                path=check_path(Path(directory)/name);info=path.lstat()
                if (stat.S_ISREG(info.st_mode) and info.st_nlink!=1 or name.endswith('.promisor')):
                    raise ValueError('仓库含共享或延迟获取的对象，不能静默访问外部位置。')
        if any(self.hooks.iterdir()):raise ValueError('专用空hooks目录已变化。')
        with pinned_directory(metadata),pinned_file(metadata/'config') as fd:
            if os.fstat(fd).st_size>65536:raise ValueError('Git配置超出核查范围。')
            raw=os.read(fd,65537).decode('utf-8-sig')
            config=configparser.ConfigParser(interpolation=None,strict=True)
            try:config.read_string(raw)
            except configparser.Error:raise ValueError('Git配置格式无法安全核查。') from None
            core={'repositoryformatversion','filemode','bare','logallrefupdates','symlinks','ignorecase',
                  'autocrlf','eol','safecrlf','quotepath','longpaths','precomposeunicode','protectntfs','protecthfs'}
            for section in config.sections():
                category=section.split(' ',1)[0].lower()
                if category=='core':
                    if set(config[section])-core:raise ValueError('仓库存在不受支持的Git执行配置。')
                    if config[section].get('bare','false').lower() not in {'false','no','0'}:raise ValueError('此入口不读取bare仓库。')
                elif category not in {'user','remote','branch','init'}:raise ValueError('仓库包含外部扩展、include、过滤器或执行配置。')
            self.project.validate();yield metadata;self.project.validate()

    def _run(self,args,*,input_bytes=None,private_index=None,private_objects=None,identity=None,source_blob=False,accepted_codes=(0,),return_status=False):
        if accepted_codes not in ((0,),(0,1)) or type(return_status) is not bool:raise ValueError('无效的可信Git退出状态合同。')
        if source_blob and (len(args)!=3 or args[:2]!=['cat-file','blob'] or OID.fullmatch(args[2]) is None or input_bytes is not None):
            raise ValueError('大源读取只接受已校验的Git blob查询。')
        with self._guard() as metadata:
            overrides={'core.hooksPath':str(self.hooks),'core.fsmonitor':'false','core.untrackedCache':'false',
                'core.attributesFile':os.devnull,'core.excludesFile':os.devnull,'core.quotePath':'true',
                'diff.external':'','commit.gpgSign':'false','tag.gpgSign':'false','gc.auto':'0',
                'protocol.allow':'never','maintenance.auto':'false','core.pager':'cat'}
            options=[]
            for key,value in overrides.items():options+=['-c',key+'='+value]
            environment=dict(self.cli._environment)
            for name,path in (('GIT_INDEX_FILE',private_index),('GIT_OBJECT_DIRECTORY',private_objects)):
                if path is None:continue
                path=check_path(Path(path).absolute())
                if not path.is_relative_to(self.state.directory):raise ValueError('Git临时索引/对象必须留在私有控制目录。')
                environment[name]=str(path)
            if private_objects is not None:
                original=str(metadata/'objects')
                if os.pathsep in original:raise ValueError('Git对象路径含不支持的分隔符。')
                environment['GIT_ALTERNATE_OBJECT_DIRECTORIES']=original
            if identity is not None:
                if (type(identity) is not dict or set(identity)!={'name','email','date'}
                        or any(type(v) is not str or not v or '\x00' in v or '\n' in v or '\r' in v for v in identity.values())):
                    raise ValueError('需要固定的提交作者与时间。')
                for who in ('AUTHOR','COMMITTER'):
                    for key in ('name','email','date'):environment['GIT_'+who+'_'+key.upper()]=identity[key]
            transport=self.cli if environment==self.cli._environment and not source_blob else (BoundedSourceCLI if source_blob else BoundedCLI)(self.cli.executable,environment=environment,
                memory_mib=self.cli._memory_mib,pids=self.cli._pids)
            from agentguard.agent.contracts import TaskContext
            from agentguard.agent.storage import digest
            import secrets
            task='task-'+secrets.token_hex(12)
            reservation=TaskContext('native-git',self.project.id,task,task,digest(list(args)))
            lease=self.capacity_manager.acquire(reservation,512*1024**2,8)
            argv=['--no-pager','--no-optional-locks','--git-dir='+str(metadata),
                '--work-tree='+str(self.project.root),*options,*args]
            if source_blob:result=transport.read_source(argv,timeout=10,output_bytes=1024*1024,stop_requested=None if self.stop is None else self.stop.is_set)
            else:result=transport.run(argv,timeout=10,output_bytes=256*1024,
                stop_requested=None if self.stop is None else self.stop.is_set,input_bytes=input_bytes)
            if result.cleanup_confirmed is not True:raise RuntimeError('Git原生进程清理未确认，保留资源预留，请先核对执行记录。')
            self.capacity_manager.release(lease,cleanup_confirmed=True)
            if result.state!='completed' or result.returncode not in accepted_codes:
                error=RuntimeError('Git命令未完整结束；请核对仓库、资源或任务取消状态。')
                error.git_diagnostics=dict(state=result.state,returncode=result.returncode,stderr=result.stderr[:8192].decode('utf-8',errors='replace'))
                raise error
            return (result.returncode,result.stdout) if return_status else result.stdout

    def _is_ancestor(self,ancestor,head):
        if any(type(v) is not str or OID.fullmatch(v) is None for v in (ancestor,head)):raise ValueError('需要明确的Git提交标识。')
        code,output=self._run(['merge-base','--is-ancestor',ancestor,head],accepted_codes=(0,1),return_status=True)
        if output:raise ValueError('Git祖先关系返回了不支持的正文。')
        return code==0

    def _read_source_blob(self,oid,*,private_objects=None):
        if type(oid) is not str or OID.fullmatch(oid) is None:raise ValueError('需要明确的Git blob标识。')
        return self._run(['cat-file','blob',oid],private_objects=private_objects,source_blob=True)

    @staticmethod
    def _path(value):
        if (type(value) is not str or not value or value.startswith('-') or any(ord(c)<32 for c in value)
                or not path_allowed(relative_parts(value))):raise ValueError('请选择项目内允许的明确文件路径。')
        return '/'.join(relative_parts(value))

    def _paths(self,paths):
        if type(paths) not in (list,tuple) or not 1<=len(paths)<=20:raise ValueError('请选择1至20个具体文件。')
        result=list(dict.fromkeys(self._path(p) for p in paths))
        for relative in result:
            candidate=check_path(self.project.root/relative)
            if candidate.exists():self.project.source_path(relative)
        return result

    def status(self):
        # Enumerate names only before selecting safe paths. Never hash a tracked
        # .env merely to hide its name from the final result afterwards.
        raw=self._run(['ls-files','--cached','--others','--exclude-standard','-z'])
        paths=[];omitted=0
        for value in raw.split(b'\0'):
            if not value:continue
            try:path=self._path(value.decode('utf-8'))
            except (ValueError,UnicodeError):continue
            if path not in paths:
                if len(paths)>=100:omitted+=1
                else:paths.append(path)
        entries=[]
        self.selected_paths=tuple(paths)
        for offset in range(0,len(paths),20):
            selected=self._paths(paths[offset:offset+20])
            status=self._run(['status','--porcelain=v1','-z','--no-renames','--untracked-files=all','--ignore-submodules=all','--',*selected])
            for value in status.split(b'\0'):
                if not value:continue
                if len(value)<4 or value[2:3]!=b' ':raise ValueError('Git状态格式不完整。')
                path=self._path(value[3:].decode('utf-8'))
                if path not in selected:raise ValueError('Git返回未选择的路径。')
                entries.append(dict(path=path,status=value[:2].decode('ascii')))
        return dict(entries=entries,scanned_files=len(paths),truncated=bool(omitted),omitted_files=omitted)

    def diff(self,paths,*,staged=False):
        paths=self._paths(paths)
        if type(staged) is not bool:raise ValueError('需要明确选择工作区或暂存区差异。')
        raw=self._run(['diff',*(['--cached'] if staged else []),'--no-ext-diff','--no-textconv','--no-color',
            '--no-renames','--ignore-submodules=all','--',*paths])
        return dict(paths=paths,staged=staged,text=raw.decode('utf-8'),complete=True)

    def log(self,*,limit=10):
        if type(limit) is not int or not 1<=limit<=20:raise ValueError('历史条数需为1至20。')
        raw=self._run(['log','--no-show-signature','--no-notes','--max-count='+str(limit),'--format=%H%x00%s%x00','HEAD'])
        fields=raw.split(b'\0');commits=[]
        for index in range(0,len(fields)-1,2):
            oid=fields[index].strip().decode('ascii');subject=fields[index+1].decode('utf-8')
            if OID.fullmatch(oid) is None or len(subject.encode())>4096:raise ValueError('Git历史记录超出核查范围。')
            commits.append(dict(oid=oid,subject=subject))
        return dict(commits=commits)
