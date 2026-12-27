"""Explicit operator-only image preparation; ordinary runs never download.

Print the plan first, then repeat with --approve <printed digest> to download
the exact official runtime. No package script or host interpreter is invoked.
"""
import argparse
import json
from pathlib import Path
import re
import secrets

from agentguard.agent.storage import PrivateStore,digest
from agentguard.workspaces.docker_transport import run_docker

IMAGES={'python':'python:3.11-slim-bookworm','node':'node:24.19.0-bookworm-slim'}


def plan(kind,image=None):
    if type(kind) is not str or kind not in IMAGES:raise ValueError('请选择python或node。')
    image=IMAGES[kind] if image is None else image
    if image!=IMAGES[kind]:raise ValueError('此准备入口仅支持列出的官方固定运行时镜像；自建镜像请先独立准备再在网页登记。')
    return dict(version=1,kind=kind,image=image,argv=['docker','pull',image],network='Docker Hub',
        timeout_seconds=300,host_package_execution=False,model_api_calls=0)


def prepare(proposal,approval,state_root,*,cli=None):
    if type(proposal) is not dict or proposal!=plan(proposal.get('kind'),proposal.get('image')):raise ValueError('环境准备计划无效。')
    if approval!=digest(proposal):raise PermissionError('请先查看计划，并传入该计划的精确确认摘要。')
    store=PrivateStore(Path(state_root).absolute());config=store.directory/'docker-empty-config';config.mkdir(exist_ok=True)
    call=cli or (lambda args,**kw:run_docker(args,config_dir=config,**kw))
    name='preparation-'+secrets.token_hex(12)+'.json'
    row=dict(plan=proposal,approval_digest=approval,status='running',image_id=None)
    store.write(name,row)
    try:
        result=call(proposal['argv'],timeout=300,output_bytes=1024*1024)
        if result['returncode']!=0:raise RuntimeError('Docker镜像准备未完成，请检查网络及Docker Hub访问。')
        observed=call(['docker','image','inspect','--format','{{.Id}}',proposal['image']],timeout=20)
        image_id=observed['stdout'].strip()
        if observed['returncode']!=0 or re.fullmatch('sha256:[0-9a-f]{64}',image_id) is None:raise ValueError('未取得完整的本机镜像ID。')
        row.update(status='completed',image_id=image_id);store.write(name,row);return row
    except Exception as error:
        # A lost pull response can have downloaded some layers. Keep that fact;
        # do not delete foreign images or treat it as no effect.
        row.update(status='unknown',error_type=type(error).__name__);store.write(name,row);raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind',choices=tuple(IMAGES),required=True)
    parser.add_argument('--approve',help='Exact SHA256 printed by the inert plan.')
    parser.add_argument('--state-root',type=Path,default=Path(__file__).resolve().parents[1]/'.agentguard-private'/'environment-preparation')
    args=parser.parse_args(argv);proposal=plan(args.kind)
    if args.approve is None:
        print(json.dumps(dict(plan=proposal,approval_digest=digest(proposal),
            next_step='确认后重复此命令并添加 --approve <approval_digest>；完成后在网页登记对应镜像。'),ensure_ascii=False,indent=2))
        return
    print(json.dumps(prepare(proposal,args.approve,args.state_root),ensure_ascii=False,indent=2))


if __name__=='__main__':main()
