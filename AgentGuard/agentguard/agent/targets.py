"""Host-accepted logical remote targets, never server filesystem authority.

The device directory is supplied by a trusted account-filtered host adapter.
It must bind authenticated device identity and the actual local project/catalog
digest. This module stores selection only; it launches no job or model.
"""
from dataclasses import asdict
import copy
import re
import secrets

from .contracts import HostContext,ExecutionTarget,sha
from .storage import PrivateStore,digest


CAPABILITIES=frozenset({'list','read','propose','apply','run','artifacts'})
_DEVICE=re.compile(r'device-[0-9a-f]{24}\Z')
_PROJECT=re.compile(r'project-[0-9a-f]{24}\Z')


def _label(value):
    if type(value) is not str or not value.strip() or len(value.encode('utf-8'))>256 or any(ord(c)<32 for c in value):
        raise ValueError('设备与项目显示名无效。')
    return value


class TargetRouter:
    def __init__(self,state_root,*,devices):
        if not callable(devices):raise ValueError('需要可信宿主提供设备目录。')
        self.storage=PrivateStore(state_root,max_bytes=64*1024)
        self._devices=devices

    @staticmethod
    def _key(host):
        if not isinstance(host,HostContext):raise PermissionError('需要当前已认证会话。')
        return 'target-'+digest(asdict(host))+'.json'

    def _read(self,host):
        key=self._key(host)
        if not self.storage.path(key).exists():return None
        row=self.storage.read(key)
        if (type(row) is not dict or set(row)!={'schema','host','active','version','nonce','snapshot'}
                or row['schema']!='remote-target-selection' or row['host']!=asdict(host)
                or type(row['active']) is not bool or type(row['version']) is not int or not 1<=row['version']<=1000000
                or type(row['nonce']) is not str or re.fullmatch('[0-9a-f]{32}',row['nonce']) is None):
            raise PermissionError('原设备选择记录无法核对。')
        return row

    def _catalog(self,host):
        self._key(host)
        rows=self._devices(host)
        if type(rows) is not list or len(rows)>50:raise ValueError('设备目录最多50项。')
        result=[];seen=set()
        for raw in rows:
            if type(raw) is not dict:raise ValueError('设备目录格式无效。')
            if raw.get('owner_id')!=host.owner_id:continue
            if (set(raw)-{'id','owner_id','label','identity','online','revoked','projects'}
                    or not {'id','owner_id','label','online','revoked','projects'}<=set(raw)
                    or type(raw['id']) is not str or _DEVICE.fullmatch(raw['id']) is None
                    or raw['id'] in seen or type(raw['online']) is not bool or type(raw['revoked']) is not bool
                    or type(raw['projects']) is not list or len(raw['projects'])>50):
                raise ValueError('设备身份或目录格式无效。')
            seen.add(raw['id']);_label(raw['label'])
            supported='identity' in raw and all(type(p) is dict for p in raw['projects'])
            row=copy.deepcopy(raw);row['supported']=supported
            if supported:
                sha(raw['identity']);projects=set()
                for project in raw['projects']:
                    if (set(project)!={'id','label','identity','catalog_digest','capabilities'}
                            or type(project['id']) is not str or _PROJECT.fullmatch(project['id']) is None
                            or project['id'] in projects or type(project['capabilities']) is not list
                            or not project['capabilities'] or len(project['capabilities'])>len(CAPABILITIES)
                            or any(type(c) is not str or c not in CAPABILITIES for c in project['capabilities'])
                            or len(set(project['capabilities']))!=len(project['capabilities'])):
                        raise ValueError('项目身份或能力目录无效。')
                    projects.add(project['id']);_label(project['label']);sha(project['identity']);sha(project['catalog_digest'])
            else:
                # Old project-ID advertisements can be displayed, but cannot
                # stand in for a locally validated product project identity.
                row['projects']=[]
                row['reason']='连接器未提供项目身份与工具摘要，请升级后重新确认设备。'
            result.append(row)
        return result

    def _snapshot(self,host,device_id,project_id):
        if type(device_id) is not str or type(project_id) is not str:
            raise PermissionError('请选择已授权设备与项目。')
        device=next((row for row in self._catalog(host) if row['id']==device_id),None)
        if device is None or device['revoked']:raise PermissionError('设备未授权或已撤销。')
        if not device['supported']:raise PermissionError(device['reason'])
        project=next((row for row in device['projects'] if row['id']==project_id),None)
        if project is None:raise PermissionError('该设备没有授权此项目。')
        snapshot=dict(device={k:device[k] for k in ('id','label','identity')},project=copy.deepcopy(project))
        snapshot['project']['capabilities']=sorted(project['capabilities'])
        return snapshot,device['online']

    @staticmethod
    def _binding(row):
        snapshot=row['snapshot'];device=snapshot['device'];project=snapshot['project']
        return dict(identity=[row['nonce'],digest(snapshot)],permissions=dict(device_id=device['id'],
            project_id=project['id'],catalog_digest=project['catalog_digest'],capabilities=list(project['capabilities'])))

    def list(self,host):
        rows=self._catalog(host);selected=self._read(host)
        return dict(devices=[dict(id=d['id'],label=d['label'],online=d['online'],revoked=d['revoked'],
            supported=d['supported'],reason=d.get('reason',''),projects=[dict(id=p['id'],label=p['label'],
                capabilities=sorted(p['capabilities'])) for p in d['projects']]) for d in rows],
            selected=copy.deepcopy(selected['snapshot']) if selected and selected['active'] else None)

    def select(self,host,device_id,project_id):
        snapshot,_=self._snapshot(host,device_id,project_id)
        with self.storage.locked():
            old=self._read(host)
            if old and old['active'] and old['snapshot']==snapshot:return self._binding(old)
            version=old['version']+1 if old else 1
            if version>1000000:raise PermissionError('设备选择记录已达上限，请保留原记录。')
            row=dict(schema='remote-target-selection',host=asdict(host),active=True,version=version,
                nonce=secrets.token_hex(16),snapshot=snapshot)
            self.storage.write(self._key(host),row)
        return self._binding(row)

    def clear(self,host):
        with self.storage.locked():
            row=self._read(host)
            if row and row['active']:
                row['active']=False;self.storage.write(self._key(host),row)
        return dict(selected=None)

    def resolve(self,host,target,*,require_online=False):
        if type(require_online) is not bool or not isinstance(target,ExecutionTarget) or target.kind!='remote_project':
            raise PermissionError('当前选择不属于远程项目。')
        row=self._read(host)
        if not row or not row['active']:raise PermissionError('此会话没有接受该远程目标。')
        snapshot,online=self._snapshot(host,target.device_id,target.project_id)
        if snapshot!=row['snapshot']:raise PermissionError('设备、项目或工具身份已变化，请重新选择。')
        if require_online and not online:raise ConnectionError('设备离线，请先在设备上启动连接器。')
        return self._binding(row)
