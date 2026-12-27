"""Operator-only fixed public MCP component download, never a model tool."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets

from agentguard.agent.mcp_container import BASE_IMAGE,base_image_observation
from agentguard.agent.storage import PrivateStore,digest
from agentguard.workspaces.projects import _read_bytes
from agentguard.workspaces.docker_transport import run_docker

ROOT=Path(__file__).resolve().parents[1]


def plan():
    worker=_read_bytes(ROOT/'agentguard/agent/mcp_worker.py',65536)
    value=dict(base_image=BASE_IMAGE,worker_sha256=hashlib.sha256(worker).hexdigest(),registries=['Docker Hub'],
        runtime_network='none',runtime_memory_bytes=512*1024**2,runtime_pids=8,host_native_memory_bytes=256*1024**2,host_native_pids=4,
        model_api_calls=0,worker_verified=False,timeout_seconds=1800)
    return dict(value,approval_digest=digest(value))


def prepare(approval,*,state_root,cli=None):
    proposal=plan()
    if type(approval) is not str or approval!=proposal['approval_digest']:raise PermissionError('Read and accept the exact current MCP component plan first.')
    state=PrivateStore(Path(state_root).absolute());identifier='preparation-'+secrets.token_hex(12)
    config=state.directory/'docker-empty-config';config.mkdir(exist_ok=True)
    if any(config.iterdir()):raise PermissionError('MCP component preparation requires an empty private Docker configuration.')
    call=cli or (lambda args,**kw:run_docker(args,config_dir=config,**kw))
    row=dict(id=identifier,status='preparing',plan=proposal,worker_sha256=proposal['worker_sha256'],worker_verified=False,image_id=None)
    state.write(identifier+'.json',row)
    try:
        result=call(['docker','pull',BASE_IMAGE],timeout=1800,output_bytes=1024**2)
        if result['returncode']!=0:raise RuntimeError('Fixed public Python image download failed. Check Docker Hub access and Linux Docker availability.')
        result=call(['docker','image','inspect',BASE_IMAGE],timeout=15,output_bytes=65536)
        if result['returncode']!=0:raise RuntimeError('Fixed MCP base image could not be inspected.')
        if type(result['stdout']) not in (str,bytes) or len(result['stdout'])>65536:raise ValueError('Bounded image inspection required.')
        actual=base_image_observation(json.loads(result['stdout']))
        if plan()['approval_digest']!=approval:raise PermissionError('MCP worker source changed during preparation; review the new plan.')
        row.update(status='component_prepared',**actual);state.write(identifier+'.json',row);state.write('mcp-image.json',row)
        return row
    except Exception as error:
        row.update(status='failed',error_type=type(error).__name__);state.write(identifier+'.json',row);raise


def main():
    parser=argparse.ArgumentParser(description='Show or explicitly accept the fixed public MCP component plan.')
    parser.add_argument('--approve');args=parser.parse_args()
    value=prepare(args.approve,state_root=ROOT/'.agentguard-private'/'mcp-preparation') if args.approve else plan()
    print(json.dumps(value,ensure_ascii=False,indent=2))


if __name__=='__main__':main()
