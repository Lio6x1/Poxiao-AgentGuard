"""New binary recovery profile without widening legacy command admission."""
from io import BytesIO
from pathlib import Path
import tarfile
import pytest


def archive(name,raw):
    output=BytesIO()
    with tarfile.open(fileobj=output,mode='w') as tar:
        item=tarfile.TarInfo(name);item.size=len(raw);tar.addfile(item,BytesIO(raw))
    return output.getvalue()


def test_office_recovery_rejects_unrelated_profile(tmp_path):
    from agentguard.agent.office_generation import OfficeRunner
    with pytest.raises(ValueError, match='Unexpected workspace profile'):
        OfficeRunner._recover_archive(None,archive('output.bin',b'abc'),tmp_path/'out',
            max_files=100,max_bytes=1024,admission_profile='download-v1')
    assert not (tmp_path/'out').exists()


def test_binary_archive_admission_is_explicit_and_legacy_remains_text_one_mib(tmp_path):
    from agentguard.workspaces.execution_storage import recover_archive
    raw=b'\x00\xff'*600000
    for body in (archive('output.bin',b'\x00\xff'),archive('output.bin',raw)):
        with pytest.raises(ValueError):recover_archive(body,tmp_path/'legacy',max_files=100,max_bytes=16*1024**2)
    recover_archive(archive('output.bin',raw),tmp_path/'office',max_files=100,max_bytes=16*1024**2,admission_profile='office-v1')
    assert (tmp_path/'office/output.bin').read_bytes()==raw
    with pytest.raises(ValueError):recover_archive(archive('../bad.bin',raw),tmp_path/'escape',
        max_files=100,max_bytes=16*1024**2,admission_profile='office-v1')
    with pytest.raises(ValueError):recover_archive(archive('output.bin',raw),tmp_path/'unknown',
        max_files=100,max_bytes=16*1024**2,admission_profile='disable-limits')


def test_new_office_scan_accepts_bounded_binary_legacy_scan_does_not(tmp_path):
    from agentguard.workspaces.execution import WorkspaceRunner
    from agentguard.agent.office_generation import OfficeRunner
    raw=b'\x00\xff'*600000;(tmp_path/'output.bin').write_bytes(raw)
    with pytest.raises(ValueError):WorkspaceRunner._scan(tmp_path)
    rows=OfficeRunner._scan(tmp_path)
    assert rows[0]['size']==len(raw) and rows[0]['path']=='output.bin'
    with pytest.raises(ValueError):OfficeRunner._scan(tmp_path,inputs=True)


def test_office_collection_only_accepts_fixed_worker_files(tmp_path):
    from agentguard.agent.office_generation import OfficeRunner
    from agentguard.workspaces.projects import ProjectRegistry
    project=tmp_path/'source';project.mkdir();(project/'spec.json').write_text('{}')
    registry=ProjectRegistry(tmp_path/'registry');entry=registry.register(str(project))
    workspace=registry.get(entry['id'])
    runner=OfficeRunner(workspace,tmp_path/'runtime')
    base=tmp_path/'private';base.mkdir();work=base/'work';work.mkdir();outputs=base/'outputs';outputs.mkdir();(base/'collected').mkdir()
    raw=b'\x00\xff'*600000;(outputs/'output.bin').write_bytes(raw)
    p={'snapshot_dir':str(base/'snapshot'),'work_dir':str(work),'output_dir':str(outputs),'manifest':[]}
    rows=runner._collect(p)
    assert len(rows)==1 and rows[0]['size']==len(raw)
    assert Path(rows[0]['artifact_path']).read_bytes()==raw
    (outputs/'evil.py').write_text('import os')
    with pytest.raises(ValueError):runner._collect(p)


def test_fixed_generation_consumes_exact_spec_and_checks_actual_output_receipt(tmp_path):
    import hashlib,json
    from agentguard.agent.office_generation import OfficeGenerator
    from agentguard.agent.storage import encoded
    from tests.test_command_contracts import CommandDocker,IMAGE
    from tests.test_project_ranges import context
    from tests.test_office_outputs import report_spec
    class Docker(CommandDocker):
        def __init__(self):super().__init__();self.reply=None;self.tamper=False;self.effect=self.produce
        def produce(self,configuration):
            from agentguard.agent.office_render import render_document
            from agentguard.agent.document_quality import inspect_output
            source=self.root_for(configuration,'/workspace')/'inputs/spec.json';spec=source.read_bytes()
            raw=render_document('json',json.loads(spec))['content'];quality=inspect_output('json',raw)
            assert quality.pop('previews')==[];quality['preview_refs']=[];qraw=encoded(quality)
            output=self.root_for(configuration,'/outputs')
            (output/'output.bin').write_bytes(raw if not self.tamper else b'changed');(output/'quality.json').write_bytes(qraw)
            self.reply=dict(ok=True,format='json',spec_sha256=hashlib.sha256(spec).hexdigest(),
                content_sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),mime='application/json',
                quality_sha256=hashlib.sha256(qraw).hexdigest(),previews=[],font_sha256=None)
        def __call__(self,argv,**kwargs):
            result=super().__call__(argv,**kwargs)
            if argv[1]=='start' and '--attach' in argv:result['stdout']=json.dumps(self.reply)
            return result
    cli=Docker();generator=OfficeGenerator(tmp_path/'generator',image_id=IMAGE,cli=cli,capacity=lambda:8*1024**3)
    cli.volume_directory=generator.runner.directory/'fake-volumes'
    result=generator.generate(context(),'json',report_spec())
    assert json.loads(result['content'])['title']=='Quarterly report'
    assert result['receipt']['context']==context().__dict__ and result['receipt']['cleanup_confirmed'] is True
    assert cli.config['network']=='none' and cli.config['pids']==8 and cli.config['memory']==512*1024**2
    assert not cli.containers and not cli.volumes and generator.runner.capacity_manager.active()=={}
    cli.tamper=True
    with pytest.raises(ValueError):generator.generate(context(),'json',report_spec())
    assert not cli.containers and not cli.volumes


def test_private_component_directory_is_not_registered_as_a_user_project(tmp_path):
    from agentguard.agent.office_generation import OfficeGenerator
    from tests.test_command_contracts import IMAGE
    root=tmp_path/'.agentguard-private'/'office'
    generator=OfficeGenerator(root,image_id=IMAGE)
    assert generator.project.root.is_relative_to(root)
    assert not (root/'registry'/'projects.json').exists()


def test_fixed_render_import_does_not_load_host_authority_or_private_storage():
    import subprocess,sys
    root=Path(__file__).resolve().parents[1]
    program=('import sys;sys.path.insert(0,'+repr(str(root))+');'
        'import agentguard.agent.office_render;'
        'assert not set(sys.modules).intersection({"agentguard.agent.storage","agentguard.core.api_model","agentguard.workspaces.tasks"})')
    result=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',program],capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr
