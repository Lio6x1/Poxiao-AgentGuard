"""Owned, quota-limited Docker volumes and all-or-nothing text admission."""
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import tarfile

from .files import relative_parts,path_allowed
from .projects import check_path,pinned_file

WORK_BYTES=128*1024**2
OUTPUT_BYTES=16*1024**2
INODES=20000
KEEPER_MEMORY=16*1024**2
BOOTSTRAP='set -eu\ncp -R /inputs/. /workspace/\ncd "$1"\nshift\nexec "$@"'


def storage_profile():
    return dict(id='owned-tmpfs-volumes-v1',work_bytes=WORK_BYTES,output_bytes=OUTPUT_BYTES,inodes=INODES,
        keeper_memory_bytes=KEEPER_MEMORY,keeper_pids=1,bootstrap_sha256=hashlib.sha256(BOOTSTRAP.encode()).hexdigest(),
        logging='none',archive_work_bytes=72*1024**2,archive_output_bytes=20*1024**2)


class OwnedVolumes:
    def __init__(self,run_id,token,call):
        if re.fullmatch('command-run-[0-9a-f]{24}',run_id) is None or re.fullmatch('[0-9a-f]{48}',token) is None:raise ValueError('Exact owned volume identity required.')
        self.run_id=run_id;self.token=token;self.call=call
    def plans(self):
        return [dict(name='agentguard-'+kind+'-'+self.run_id[-24:],kind=kind,
            options=dict(type='tmpfs',device='tmpfs',o=f'size={size},nr_inodes={INODES},uid=65534,gid=65534,mode=0700'))
            for kind,size in (('work',WORK_BYTES),('outputs',OUTPUT_BYTES))]
    def inspect(self,name,*,absent=False):
        value=self.call(['docker','volume','inspect','--format','{{json .}}',name],check=False)
        if value['returncode']!=0:
            if absent and re.search(r'(?i)\bno such volume\b',value['stderr']):return None
            raise RuntimeError('Cannot independently inspect owned volume.')
        row=json.loads(value['stdout'])
        if type(row) is not dict:raise ValueError('Invalid volume observation.')
        return row
    def validate(self,row,plan):
        if (row.get('Name')!=plan['name'] or row.get('Driver')!='local' or row.get('Scope')!='local'
                or row.get('Options')!=plan['options'] or row.get('Labels')!={'agentguard.owner':self.token,'agentguard.run':self.run_id,'agentguard.volume':plan['kind']}
                or type(row.get('CreatedAt')) is not str or not row['CreatedAt']
                or type(row.get('Mountpoint')) is not str or not row['Mountpoint'].startswith('/')):
            raise PermissionError('Volume identity or quota differs from the approved local profile.')
        return row
    def create(self,*,observe=None):
        rows=[]
        for plan in self.plans():
            if self.inspect(plan['name'],absent=True) is not None:raise PermissionError('Refusing an existing volume with a generated name.')
            argv=['docker','volume','create','--driver','local']
            for key,value in {'agentguard.owner':self.token,'agentguard.run':self.run_id,'agentguard.volume':plan['kind']}.items():argv+=['--label',key+'='+value]
            for key,value in plan['options'].items():argv+=['--opt',key+'='+value]
            self.call([*argv,plan['name']]);row=self.validate(self.inspect(plan['name']),plan);rows.append(row)
            if observe is not None:observe(list(rows))
        return rows
    def remove(self,rows):
        known={row['Name']:row for row in rows}
        for plan in self.plans():
            row=self.inspect(plan['name'],absent=True)
            if row is None:continue
            self.validate(row,plan)
            if plan['name'] not in known or row!=known[plan['name']]:raise PermissionError('Volume creation observation is absent or has changed; not removing it.')
            self.call(['docker','volume','rm',plan['name']])
            if self.inspect(plan['name'],absent=True) is not None:raise RuntimeError('Volume cleanup unconfirmed.')
        return dict(confirmed=True,names=[p['name'] for p in self.plans()])


def validate_output_bytes(data,name,admission_profile='text-v1'):
    """Explicit host output policy; never gives binary bytes text-edit authority."""
    if admission_profile not in ('text-v1','office-v1','download-v1'):
        raise ValueError('Known host archive admission profile required.')
    if admission_profile=='office-v1':return
    suffix=Path(name).suffix.lower()
    if admission_profile=='download-v1' and suffix in {'.png','.pdf','.docx','.xlsx'}:
        header={'.png':b'\x89PNG\r\n\x1a\n','.pdf':b'%PDF-', '.docx':b'PK\x03\x04','.xlsx':b'PK\x03\x04'}[suffix]
        if not data.startswith(header):raise ValueError('Declared download format lacks its original file header.')
        return
    data.decode('utf-8')
    if b'\0' in data:raise ValueError('Only ordinary UTF-8 source/output files are admitted.')


def recover_archive(raw,target,*,max_files,max_bytes,admission_profile='text-v1'):
    """Validate every entry first. Never use extract/extractall on Docker output."""
    if admission_profile not in ('text-v1','office-v1','download-v1'):raise ValueError('Known host archive admission profile required.')
    single=10*1024**2 if admission_profile=='office-v1' else 1024**2
    if type(raw) is not bytes or len(raw)>max_bytes+8*1024**2:raise ValueError('Archive transport exceeded its byte limit.')
    target=Path(target)
    if target.exists():raise PermissionError('Archive destination must be a fresh private directory.')
    files=[];names={};count=0;total=0
    try:
        with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
            for item in archive:
                count+=1
                if count>15001:raise ValueError('Archive metadata exceeds its entry limit.')
                name=item.name
                if name in ('.','./') and item.isdir():continue
                if name.startswith('./'):name=name[2:]
                if item.isdir():name=name.removesuffix('/')
                parts=relative_parts(name)
                if not path_allowed(parts,directory=item.isdir()):raise PermissionError('Archive path is private or excluded.')
                key=name.casefold()
                if key in names or any(key.startswith(old+'/') and kind=='file' or old.startswith(key+'/') and item.isfile() for old,kind in names.items()):raise ValueError('Archive aliases or file/directory conflicts are forbidden.')
                if not (item.isdir() or item.isfile()) or item.issparse() or item.linkname:raise ValueError('Archive links, sparse or special entries are forbidden.')
                if any(k.startswith('GNU.sparse') or k=='linkpath' for k in item.pax_headers):raise ValueError('Archive extended link/sparse metadata is forbidden.')
                names[key]='directory' if item.isdir() else 'file'
                if item.isdir():continue
                if item.size>single or item.size<0 or len(files)>=max_files:raise ValueError('Recovered file limit exceeded.')
                total+=item.size
                if total>max_bytes:raise ValueError('Recovered bytes exceeded their limit.')
                stream=archive.extractfile(item)
                if stream is None:raise ValueError('Missing archive file payload.')
                with stream:data=stream.read(item.size+1)
                if len(data)!=item.size:raise ValueError('Truncated archive file.')
                validate_output_bytes(data,name,admission_profile)
                files.append((name,data))
    except (tarfile.TarError,EOFError,UnicodeError) as error:raise ValueError('Invalid bounded text archive.') from error
    check_path(target);target.mkdir(parents=True)
    result=[]
    for name,data in files:
        path=check_path(target/name);path.parent.mkdir(parents=True,exist_ok=True)
        with pinned_file(path,create=True) as fd:
            import os
            offset=0
            while offset<len(data):
                n=os.write(fd,data[offset:])
                if n<=0:raise OSError('Archive recovery write made no progress.')
                offset+=n
            os.fsync(fd)
        result.append(dict(path=name,size=len(data),sha256=hashlib.sha256(data).hexdigest()))
    return result
