"""Print a fixed browser image plan; only exact operator approval builds it.

The Docker context contains only the approved Dockerfile and dependency lock.
It never uploads the project, invokes host pip or marks the worker verified.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import secrets
from agentguard.agent.storage import PrivateStore,digest
from agentguard.tools.browser import PLAYWRIGHT_VERSION,CHROMIUM_REVISION
from agentguard.workspaces.projects import _read_bytes
from agentguard.workspaces.docker_transport import run_docker

ROOT=Path(__file__).resolve().parents[1]
BASE_IMAGE='mcr.microsoft.com/playwright/python:v1.63.0-noble'
IMAGE='agentguard-browser:playwright-1.63.0'


def _sources():
    return {'Dockerfile':_read_bytes(ROOT/'deploy/browser/Dockerfile',16384),
        'requirements-agent-browser.txt':_read_bytes(ROOT/'requirements-agent-browser.txt',16384)}


def plan():
    sources=_sources()
    return dict(version=1,base_image=BASE_IMAGE,image=IMAGE,playwright_version=PLAYWRIGHT_VERSION,chromium_revision=CHROMIUM_REVISION,
        context_files={name:hashlib.sha256(raw).hexdigest() for name,raw in sources.items()},
        registries=['mcr.microsoft.com','https://pypi.org/simple'],timeout_seconds=900,
        host_package_execution=False,model_api_calls=0,worker_verified=False)


def prepare(proposal,approval,state_root,*,cli=None):
    if type(proposal) is not dict or proposal!=plan():raise ValueError('浏览器准备计划或锁文件已变化，请重新查看。')
    if type(approval) is not str or approval!=digest(proposal):raise PermissionError('请先查看计划，再提供精确确认摘要。')
    sources=_sources()
    if {n:hashlib.sha256(raw).hexdigest() for n,raw in sources.items()}!=proposal['context_files']:raise ValueError('准备文件在确认后变化。')
    store=PrivateStore(Path(state_root).absolute());identifier='preparation-'+secrets.token_hex(12)
    folder=store.directory/(identifier+'-context');folder.mkdir()
    for name,raw in sources.items():
        with (folder/name).open('xb') as stream:stream.write(raw)
    config=store.directory/'docker-empty-config';config.mkdir(exist_ok=True)
    call=cli or (lambda args,**kwargs:run_docker(args,config_dir=config,**kwargs))
    iidfile=store.directory/(identifier+'-image-id.txt')
    row=dict(id=identifier,plan=proposal,approval_digest=approval,status='running',image_id=None,worker_verified=False)
    store.write(identifier+'.json',row)
    try:
        result=call(['docker','build','--pull','--network=default','--iidfile',str(iidfile),
            '--tag',IMAGE,'--file',str(folder/'Dockerfile'),str(folder)],timeout=900,output_bytes=1024*1024)
        if result['returncode']!=0:raise RuntimeError('浏览器镜像未准备完成，请检查Docker与固定镜像/包源访问。')
        image_id=_read_bytes(iidfile,128).decode('ascii').strip()
        if re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None:raise ValueError('没有取得本轮构建的完整镜像ID。')
        observed=call(['docker','image','inspect',image_id],timeout=15,output_bytes=64*1024)
        info=json.loads(observed['stdout'])
        if (observed['returncode']!=0 or type(info) is not list or len(info)!=1 or info[0].get('Id')!=image_id
                or info[0].get('Config',{}).get('User')!='10001:10001'):raise ValueError('实际镜像身份或非root用户不匹配。')
        row.update(status='image_prepared',image_id=image_id);store.write(identifier+'.json',row);return row
    except Exception as error:
        row.update(status='unknown',error_type=type(error).__name__);store.write(identifier+'.json',row);raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--approve',help='Exact digest printed by the inert plan.')
    parser.add_argument('--state-root',type=Path,default=ROOT/'.agentguard-private'/'browser-preparation')
    args=parser.parse_args(argv);proposal=plan()
    if args.approve is None:
        print(json.dumps(dict(plan=proposal,approval_digest=digest(proposal),
            next_step='确认下载与镜像构建后，重复此命令并添加 --approve <approval_digest>。准备镜像不等于浏览器已验收。'),ensure_ascii=False,indent=2));return
    print(json.dumps(prepare(proposal,args.approve,args.state_root),ensure_ascii=False,indent=2))


if __name__=='__main__':main()
