"""Hard-bounded Docker-owned storage and untrusted archive admission."""
import copy
import io
import json
import tarfile
import pytest


def archive(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w') as out:
        for name,kind,body in entries:
            item=tarfile.TarInfo(name);item.type=kind;item.size=len(body) if kind==tarfile.REGTYPE else 0
            if kind in (tarfile.LNKTYPE,tarfile.SYMTYPE):item.linkname='../../outside'
            out.addfile(item,io.BytesIO(body) if item.size else None)
    return stream.getvalue()


def test_archive_is_admitted_before_creating_any_files(tmp_path):
    from agentguard.workspaces.execution_storage import recover_archive
    raw=archive([('./',tarfile.DIRTYPE,b''),('./a.py',tarfile.REGTYPE,b'print(1)\n')])
    target=tmp_path/'recovered';rows=recover_archive(raw,target,max_files=100,max_bytes=16*1024**2)
    assert (target/'a.py').read_bytes()==b'print(1)\n' and rows[0]['size']==9


@pytest.mark.parametrize('entries',[
    [('a.py',tarfile.REGTYPE,b'valid'),('../outside',tarfile.REGTYPE,b'escape')],
    [('a.py',tarfile.REGTYPE,b'valid'),('link',tarfile.SYMTYPE,b'')],
    [('a.py',tarfile.REGTYPE,b'valid'),('hard',tarfile.LNKTYPE,b'')],
    [('A.py',tarfile.REGTYPE,b'1'),('a.py',tarfile.REGTYPE,b'2')],
    [('file.py',tarfile.REGTYPE,b'1'),('file.py/sub.py',tarfile.REGTYPE,b'2')],
    [('.env',tarfile.REGTYPE,b'synthetic private')],
    [('a.py',tarfile.REGTYPE,b'x'*(1024*1024+1))],
    [('a.py',tarfile.REGTYPE,b'\x00')],
])
def test_archive_rejects_aliases_links_private_paths_and_oversize_without_partial_export(tmp_path,entries):
    from agentguard.workspaces.execution_storage import recover_archive
    target=tmp_path/'recovered'
    with pytest.raises((ValueError,PermissionError)):recover_archive(archive(entries),target,max_files=100,max_bytes=16*1024**2)
    assert not target.exists()


class Volumes:
    def __init__(self):self.rows={};self.calls=[];self.permission_error=False
    def __call__(self,args,**kwargs):
        self.calls.append(args);op=args[2];name=args[-1]
        if op=='inspect':
            if self.permission_error:return dict(returncode=1,stdout='',stderr='permission denied')
            if name not in self.rows:return dict(returncode=1,stdout='',stderr='Error response from daemon: get '+name+': no such volume')
            return dict(returncode=0,stdout=json.dumps(self.rows[name]),stderr='')
        if op=='create':
            labels=dict(args[i+1].split('=',1) for i,v in enumerate(args) if v=='--label')
            opts=dict(args[i+1].split('=',1) for i,v in enumerate(args) if v=='--opt')
            self.rows[name]=dict(Name=name,Driver='local',Scope='local',Options=opts,Labels=labels,CreatedAt='2026-10-25T03:00:00Z',Mountpoint='/var/lib/docker/volumes/'+name+'/_data')
            return dict(returncode=0,stdout=name,stderr='')
        if op=='rm':self.rows.pop(name,None);return dict(returncode=0,stdout=name,stderr='')
        raise AssertionError(args)


def test_named_volumes_have_exact_driver_quota_and_are_removed_explicitly():
    from agentguard.workspaces.execution_storage import OwnedVolumes
    cli=Volumes();storage=OwnedVolumes('command-run-'+'a'*24,'b'*48,cli)
    rows=storage.create();assert len(rows)==2
    assert all('nr_inodes=' in row['Options']['o'] and row['Options']['type']=='tmpfs' for row in rows)
    assert all(row['Labels']['agentguard.owner']=='b'*48 for row in rows)
    storage.remove(rows);assert not cli.rows


def test_replaced_or_foreign_volume_is_not_removed():
    from agentguard.workspaces.execution_storage import OwnedVolumes
    cli=Volumes();storage=OwnedVolumes('command-run-'+'a'*24,'b'*48,cli);rows=storage.create()
    cli.rows[rows[0]['Name']]['CreatedAt']='2026-10-25T03:01:00Z'
    with pytest.raises((RuntimeError,PermissionError)):storage.remove(rows)
    assert rows[0]['Name'] in cli.rows


def test_volume_inspection_permission_error_is_never_absence():
    from agentguard.workspaces.execution_storage import OwnedVolumes
    cli=Volumes();cli.permission_error=True;storage=OwnedVolumes('command-run-'+'a'*24,'b'*48,cli)
    with pytest.raises(RuntimeError):storage.create()
    assert not any(args[2]=='create' for args in cli.calls)
