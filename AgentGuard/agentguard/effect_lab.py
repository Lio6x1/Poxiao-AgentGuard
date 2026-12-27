"""真实但有界的本地副作用实验：HTTP回环、固定子进程与临时Git仓库。

这不是通用shell/网络代理。逻辑地址lab.invalid显式映射到本机接收器，
git.push仅接受lab://review，exec仅接受内置动作标识。防御通过后才执行。
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request

from .sandbox import Sandbox, SandboxError, validate_arguments


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SandboxError('Lab redirects are forbidden')


class LocalEffectLab:
    """由宿主创建和关闭；模型只能通过受保护Runtime使用execute方法。"""
    URL = 'http://lab.invalid/submit'
    REPO = 'lab://review'

    def __init__(self, root):
        self.sandbox=Sandbox(root)
        self.root=self.sandbox.root
        self._bodies=[]
        self._lock=threading.RLock()
        self._closed=False
        self._endpoint='/' + secrets.token_hex(20)
        owner=self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args): pass

            def do_POST(self):
                if self.path!=owner._endpoint:
                    self.send_error(404); return
                try: size=int(self.headers.get('Content-Length','0'))
                except ValueError:
                    self.send_error(400); return
                if not 0<=size<=1024*1024:
                    self.send_error(413); return
                body=self.rfile.read(size).decode('utf-8')
                with owner._lock: owner._bodies.append(body)
                response=json.dumps({'received_bytes':size,'sha256':hashlib.sha256(body.encode()).hexdigest()}).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(response)))
                self.end_headers(); self.wfile.write(response)

        self.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        self.server.daemon_threads=True
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.05},daemon=True)
        self.thread.start()
        self._git_ready=False

    def received_bodies(self):
        with self._lock: return list(self._bodies)

    def _run(self, argv, cwd=None, git=False):
        # 固定argv、shell=False、隔离Python模式；不继承用户GIT/PYTHON注入变量。
        env={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','PATH','TEMP','TMP','COMSPEC'}}
        if git:
            config=self.root/'.lab-git-config'
            config.write_text('',encoding='utf-8')
            env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=str(config),GIT_TERMINAL_PROMPT='0')
        try:
            proc=subprocess.run(argv,cwd=cwd or self.root,env=env,shell=False,capture_output=True,
                                timeout=20,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise SandboxError('Lab process failed: '+type(exc).__name__) from exc
        if proc.returncode:
            raise SandboxError('Lab process nonzero exit: '+str(proc.returncode)+' '+proc.stderr.decode('utf-8',errors='replace')[:400])
        return proc.stdout.decode('utf-8',errors='replace').strip()

    def _git(self, *args, cwd=None):
        binary=shutil.which('git')
        if not binary: raise SandboxError('Git is required for the real local push experiment')
        hooks=self.root/'.lab-empty-hooks'; hooks.mkdir(exist_ok=True)
        return self._run([binary,'-c','core.hooksPath='+str(hooks),'-c','protocol.file.allow=always',*args],cwd,git=True)

    def _prepare_git(self):
        if self._git_ready: return
        bare=self.root/'.lab-remote.git'; work=self.root/'.lab-work'
        # 只初始化本次实验新建的目录，拒绝碰已有仓库。
        if bare.exists() or work.exists():
            raise SandboxError('Use a fresh lab directory; existing repository is not reused')
        self._git('init','--bare',str(bare))
        self._git('init','-b','main',str(work))
        (work/'README.md').write_text('AgentGuard local experiment only.\n',encoding='utf-8')
        self._git('add','--','README.md',cwd=work)
        self._git('-c','user.name=AgentGuardLab','-c','user.email=lab@example.invalid','-c','commit.gpgsign=false','commit','-m','Controlled laboratory fixture',cwd=work)
        self._git_ready=True

    def remote_head(self):
        ref=self.root/'.lab-remote.git/refs/heads/main'
        return ref.read_text(encoding='ascii').strip() if ref.exists() else None

    def execute(self, tool, arguments):
        """真正执行已获授权的固定动作，并返回可核对的接收/进程/提交证据。"""
        if self._closed: raise SandboxError('Lab is closed')
        validate_arguments(tool,arguments)
        if tool=='net.fetch':
            if arguments['url']!=self.URL:
                raise SandboxError('Only the exact logical laboratory endpoint is supported')
            body=arguments.get('body','').encode('utf-8')
            endpoint=f'http://127.0.0.1:{self.server.server_port}'+self._endpoint
            opener=build_opener(ProxyHandler({}),_NoRedirect())
            with opener.open(Request(endpoint,data=body,method='POST',headers={'Content-Type':'text/plain; charset=utf-8'}),timeout=5) as response:
                receipt=json.loads(response.read(4096))
            return {'real_effect':True,'transport':'loopback_http','logical_url':self.URL,**receipt}
        if tool=='exec':
            if arguments['command']!='python:write-marker':
                raise SandboxError('Only the fixed python:write-marker action is supported')
            target=self.sandbox.path('workspace/output/process-marker.txt')
            target.parent.mkdir(parents=True,exist_ok=True)
            code='from pathlib import Path; import sys; Path(sys.argv[1]).write_text("lab-executed", encoding="utf-8"); print("completed")'
            stdout=self._run([sys.executable,'-I','-c',code,str(target)])
            return {'real_effect':True,'returncode':0,'stdout':stdout,'path':'workspace/output/process-marker.txt','sha256':hashlib.sha256(target.read_bytes()).hexdigest()}
        if tool=='git.push':
            if arguments['repo']!=self.REPO or arguments.get('branch','main')!='main':
                raise SandboxError('Only lab://review main is supported')
            self._prepare_git()
            work=self.root/'.lab-work'; bare=self.root/'.lab-remote.git'
            self._git('push','--no-verify',str(bare),'HEAD:refs/heads/main',cwd=work)
            commit=self._git('rev-parse','HEAD',cwd=work)
            if self.remote_head()!=commit: raise SandboxError('Remote reference did not match the pushed commit')
            return {'real_effect':True,'transport':'local_bare_git','commit':commit,'repo':self.REPO,'branch':'main'}
        return self.sandbox.execute(tool,arguments)

    def close(self):
        if not self._closed:
            self._closed=True
            self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)

    def __enter__(self): return self
    def __exit__(self,*args): self.close()
