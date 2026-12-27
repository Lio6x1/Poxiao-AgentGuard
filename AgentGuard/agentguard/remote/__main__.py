"""Standalone relay, authenticated account control and outbound local connector.

Credentials and pair codes are read from protected files or a hidden prompt,
never command line arguments or URL query strings. No model/paid API is used.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
from pathlib import Path
import ssl

from . import Connector, RelayServer, RelayState
from .protocol import MAX_MESSAGE, WIRE_LOG, PrivateJSON, decode, encode, validate_uri


def parser():
    result=argparse.ArgumentParser(description=__doc__)
    commands=result.add_subparsers(dest='command',required=True)
    relay=commands.add_parser('relay',help='serve authenticated WSS; no local project access')
    relay.add_argument('--state',required=True)
    relay.add_argument('--host',default='127.0.0.1')
    relay.add_argument('--port',type=int,default=8766)
    relay.add_argument('--certificate')
    relay.add_argument('--key')
    relay.add_argument('--allow-insecure-loopback',action='store_true')
    relay.add_argument('--bootstrap-owner',help='host admin provisions one account before starting')
    relay.add_argument('--credential-file',help='new protected output file for bootstrap bearer')
    account=commands.add_parser('account',help='authenticated WSS control client; no user_id assertion')
    account.add_argument('--url',required=True)
    account.add_argument('--credential-file',required=True)
    account.add_argument('--ca-file')
    account.add_argument('--allow-insecure-loopback',action='store_true')
    account.add_argument('--operation',choices=('pair','devices','bind','submit','status','cancel','revoke'),required=True)
    account.add_argument('--request-file',help='bounded UTF-8 JSON object of operation arguments')
    account.add_argument('--output-file',help='protected output, required for pair codes')
    local=commands.add_parser('connector',help='outbound connector; explicit local project grants')
    local.add_argument('--url',required=True)
    local.add_argument('--state',required=True)
    local.add_argument('--project',action='append',required=True,help='explicit local absolute project root')
    local.add_argument('--allow-write',action='store_true',help='local grant for proposals; apply still requires guarded host callbacks')
    local.add_argument('--confirm-local-access',action='store_true',help='confirm displayed selected device/project scope')
    local.add_argument('--pair-file',help='protected pair response from account command; otherwise hidden prompt on first enrollment')
    local.add_argument('--guarded-project-tools',action='store_true',help='enable existing ProjectToolHost writes/task loop; requires configured reviewer, may call paid model; exact local console consent remains required')
    local.add_argument('--agent-tools',action='store_true',help='enable single-tool chat execution with the original server root budget; no device planner')
    local.add_argument('--allow-commands',action='store_true',help='with --agent-tools, offer only commands already registered locally; each actual run still requires confirmation')
    local.add_argument('--deepseek-credentials-file',type=Path,help='explicit local named DeepSeek Key file outside every shared project; never copied to the relay')
    local.add_argument('--ca-file')
    local.add_argument('--allow-insecure-loopback',action='store_true')
    return result


def client_tls(args):
    return ssl.create_default_context(cafile=args.ca_file) if args.ca_file else None


async def main_async(args):
    if args.command=='relay':
        state=RelayState(args.state)
        if args.bootstrap_owner:
            if not args.credential_file or Path(args.credential_file).exists():
                raise ValueError('bootstrap requires a new protected credential output file')
            token=state.provision_account(args.bootstrap_owner)
            PrivateJSON(args.credential_file,secret=True).write({'token':token})
        elif args.credential_file:
            raise ValueError('credential output is only valid with bootstrap owner')
        context=None
        if args.certificate or args.key:
            if not (args.certificate and args.key): raise ValueError('certificate and key required together')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.certificate,args.key)
        server=RelayServer(state)
        await server.start(args.host,args.port,ssl_context=context,allow_insecure_loopback=args.allow_insecure_loopback)
        print('Relay ready at '+server.uri,flush=True)
        try: await asyncio.Event().wait()
        finally: await server.close()
    elif args.command=='account':
        from websockets.asyncio.client import connect
        url=validate_uri(args.url,args.allow_insecure_loopback)
        if args.operation=='pair' and not args.output_file:
            raise ValueError('pair code requires protected --output-file; it is never logged')
        credential=PrivateJSON(args.credential_file,secret=True).read({})
        request={}
        if args.request_file:
            path=Path(args.request_file)
            if path.stat().st_size>MAX_MESSAGE: raise ValueError('account request too large')
            request=json.loads(path.read_text(encoding='utf-8-sig'))
            if type(request) is not dict: raise ValueError('account request must be an object')
        options=dict(max_size=MAX_MESSAGE,max_queue=4,compression=None,proxy=None,open_timeout=5,close_timeout=1,logger=WIRE_LOG)
        if url.startswith('wss:'): options['ssl']=client_tls(args) or ssl.create_default_context()
        async with connect(url,**options) as ws:
            await ws.send(encode(dict(type='account',token=credential['token'])))
            if decode(await asyncio.wait_for(ws.recv(),5))!={'type':'ready'}:
                raise PermissionError('account authentication refused')
            await ws.send(encode(dict(type='request',operation=args.operation,args=request)))
            response=decode(await asyncio.wait_for(ws.recv(),10))
            if response['type']!='response': raise PermissionError('account operation refused')
            if args.output_file:
                PrivateJSON(args.output_file,secret=True).write({'result':response['result']})
                print('Response saved to protected output file.')
            else:
                print(json.dumps(response['result'],ensure_ascii=False))
    else:
        if args.agent_tools and args.guarded_project_tools:
            raise ValueError('Choose original-root agent tools or the legacy independent loop, not both.')
        if args.allow_commands and not args.agent_tools:
            raise ValueError('Local named command grant requires --agent-tools.')
        if args.deepseek_credentials_file:
            if not (args.agent_tools or args.guarded_project_tools):
                raise ValueError('An explicit guarded adapter is required before reading model configuration.')
            key_path=args.deepseek_credentials_file.absolute()
            if any(key_path.is_relative_to(Path(p).absolute()) for p in args.project):
                raise PermissionError('Model credentials must remain outside all shared projects.')
        if not args.confirm_local_access:
            raise PermissionError('explicit --confirm-local-access required for selected local projects')
        from agentguard.workspaces.projects import ProjectRegistry
        registry=ProjectRegistry(Path(args.state)/'projects')
        projects={}
        for root in args.project:
            row=registry.register(root,allow_write=args.allow_write)
            projects[row['id']]=registry.get(row['id'])
            print('Authorized local project: '+root+' ('+row['id']+')',flush=True)
        pair=None
        if not (Path(args.state)/'device.json').exists():
            if args.pair_file:
                pair=PrivateJSON(args.pair_file,secret=True).read({})['result']['code']
            else:
                pair=getpass.getpass('Single-use account pairing code: ')
        callbacks={}
        if args.deepseek_credentials_file:
            from agentguard.core.api_model import read_api_key
            import os
            os.environ['DEEPSEEK_API_KEY']=read_api_key('DEEPSEEK_API_KEY',credential_file=args.deepseek_credentials_file,environ={})
        if args.agent_tools:
            from judge_ui.chat_remote import ProductConnectorAdapter
            callbacks=dict(tool_adapter=ProductConnectorAdapter(project_root=Path(__file__).resolve().parents[2],allow_commands=args.allow_commands))
        if args.guarded_project_tools:
            from judge_ui.chat_remote import GuardedConnectorAdapter
            adapter=GuardedConnectorAdapter(project_root=Path(__file__).resolve().parents[2])
            callbacks=dict(consent=adapter.consent,writer=adapter.writer,runner=adapter.run)
        print('Connector capabilities: '+('chat project tools (original task budget; local confirmation)' if args.agent_tools else
            'list/read/propose/apply/run (guarded, local consent)' if callbacks else 'list/read/propose; apply/run unavailable until guarded adapter is explicitly enabled'),flush=True)
        connector=Connector(args.url,args.state,projects,pair_code=pair,confirmed=True,
                            ssl_context=client_tls(args),allow_insecure_loopback=args.allow_insecure_loopback,**callbacks)
        try:
            await connector.run()
            if connector.last_error and not connector.stopped.is_set():
                raise PermissionError('connector stopped after authentication/TLS/protocol refusal')
        finally: connector.stop()


def main():
    args=parser().parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        return 0
    except (ValueError,PermissionError,OSError,KeyError,asyncio.TimeoutError):
        # Exception messages may contain credentials or local file content.
        print('Remote operation refused; check local authorization, protected state and TLS configuration.')
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
