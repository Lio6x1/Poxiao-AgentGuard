"""Operator-only fixed office image preparation; never called by model tools."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import secrets
from urllib.request import urlopen

from agentguard.agent.storage import PrivateStore,digest
from agentguard.workspaces.projects import _read_bytes
from agentguard.workspaces.docker_transport import run_docker

ROOT=Path(__file__).resolve().parents[1]
BASE_IMAGE='python:3.11-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf'
IMAGE='agentguard-office:fixed-renderer'
FONT=dict(url='https://fonts.gstatic.com/s/notosanssc/v41/k3kCo84MPvpLmixcA63oeAL7Iqp5IZJF9bmaG9_FnYw.ttf',
    sha256='450625c8d46ab3df97b7904ded955ec2746d17ec76740cb1e91d1ba63a0f89af',bytes=10540644)
LICENSE=dict(url='https://api.github.com/repos/google/fonts/contents/ofl/notosanssc/OFL.txt',
    sha256='1c05c68c34f9708415aada51f17e1b0092d2cea709bf4a94cd38114f9e73d7d9',bytes=4388)
SOURCES=('agentguard/__init__.py','agentguard/agent/__init__.py','agentguard/agent/serialization.py',
    'agentguard/agent/table_operations.py','agentguard/agent/document_limits.py','agentguard/agent/office_render.py',
    'agentguard/agent/document_quality.py','agentguard/agent/office_render_worker.py')


def _sources():
    result={name:_read_bytes(ROOT/name,1024**2) for name in SOURCES}
    result['Dockerfile']=_read_bytes(ROOT/'deploy/office/Dockerfile',16384)
    result['requirements-agent-office.txt']=_read_bytes(ROOT/'requirements-agent-office.txt',16384)
    return result


def plan():
    return dict(version=1,base_image=BASE_IMAGE,image=IMAGE,font=dict(FONT),font_license=dict(LICENSE),
        context_files={name:hashlib.sha256(raw).hexdigest() for name,raw in _sources().items()},
        registries=['Docker Hub','https://pypi.org/simple','https://fonts.gstatic.com','https://api.github.com'],
        timeout_seconds=1800,runtime_network='none',host_package_execution=False,model_api_calls=0,worker_verified=False)


def _asset(asset,name,folder):
    path=folder/name
    if path.exists():raw=_read_bytes(path,16*1024**2)
    else:
        with urlopen(asset['url'],timeout=60) as response:
            if response.status!=200:raise ValueError('Public office asset download did not complete.')
            raw=response.read(16*1024**2+1)
        if name=='OFL.txt':
            value=json.loads(raw.decode('utf-8'))
            if value.get('encoding')!='base64':raise ValueError('Official font license encoding changed.')
            raw=base64.b64decode(value['content'],validate=False)
        if len(raw)!=asset['bytes'] or hashlib.sha256(raw).hexdigest()!=asset['sha256']:
            raise ValueError('Downloaded public font/license differs from its fixed checksum.')
        with path.open('xb') as stream:stream.write(raw)
    if len(raw)!=asset['bytes'] or hashlib.sha256(raw).hexdigest()!=asset['sha256']:
        raise ValueError('Public font/license differs from the reviewed checksum.')
    return raw


def prepare(proposal,approval,state_root,*,font_root=None,cli=None):
    if type(proposal) is not dict or proposal!=plan():raise ValueError('Office preparation source or plan changed; review a fresh plan.')
    if type(approval) is not str or approval!=digest(proposal):raise PermissionError('Exact operator preparation confirmation required.')
    sources=_sources()
    if {name:hashlib.sha256(raw).hexdigest() for name,raw in sources.items()}!=proposal['context_files']:
        raise ValueError('Office renderer changed after preparation confirmation.')
    store=PrivateStore(Path(state_root).absolute());identifier='preparation-'+secrets.token_hex(12)
    fonts=Path(font_root).absolute() if font_root else store.directory/'font-download'
    fonts.mkdir(parents=True,exist_ok=True)
    font=_asset(FONT,'report.ttf',fonts);license=_asset(LICENSE,'OFL.txt',fonts)
    folder=store.directory/(identifier+'-context');folder.mkdir()
    for name,raw in {**sources,'fonts/report.ttf':font,'fonts/OFL.txt':license}.items():
        target=folder/name;target.parent.mkdir(parents=True,exist_ok=True)
        with target.open('xb') as stream:stream.write(raw)
    config=store.directory/'docker-empty-config';config.mkdir(exist_ok=True)
    call=cli or (lambda args,**kw:run_docker(args,config_dir=config,**kw))
    iidfile=store.directory/(identifier+'-image-id.txt')
    row=dict(id=identifier,plan=proposal,approval_digest=approval,status='running',image_id=None,
        worker_verified=False,font_sha256=FONT['sha256'])
    store.write(identifier+'.json',row)
    try:
        result=call(['docker','build','--pull','--network=default','--iidfile',str(iidfile),
            '--tag',IMAGE,'--file',str(folder/'Dockerfile'),str(folder)],timeout=1800,output_bytes=1024**2)
        if result['returncode']!=0:raise RuntimeError('Office image preparation failed. Check Docker and the fixed public package sources.')
        image_id=_read_bytes(iidfile,128).decode('ascii').strip()
        if re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None:raise ValueError('Complete immutable office image ID required.')
        result=call(['docker','image','inspect',image_id],timeout=20,output_bytes=65536)
        info=json.loads(result['stdout'])
        if result['returncode']!=0 or type(info) is not list or len(info)!=1 or info[0].get('Id')!=image_id or info[0].get('Config',{}).get('User')!='65534:65534':
            raise ValueError('Actual office image identity or non-root user differs.')
        row.update(status='image_prepared',image_id=image_id);store.write(identifier+'.json',row)
        store.write('office-image.json',row)
        return row
    except Exception as error:
        row.update(status='unknown',error_type=type(error).__name__);store.write(identifier+'.json',row);raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--approve');parser.add_argument('--font-root',type=Path)
    parser.add_argument('--state-root',type=Path,default=ROOT/'.agentguard-private'/'office-preparation')
    args=parser.parse_args(argv);proposal=plan()
    if args.approve is None:
        print(json.dumps(dict(plan=proposal,approval_digest=digest(proposal)),ensure_ascii=False,indent=2));return
    print(json.dumps(prepare(proposal,args.approve,args.state_root,font_root=args.font_root),ensure_ascii=False,indent=2))


if __name__=='__main__':main()
