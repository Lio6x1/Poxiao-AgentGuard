"""Accept a trusted, locally built portable ZIP in a fresh Windows directory."""
import argparse
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from zipfile import ZipFile

from judge_ui.v12_results import public_results

ROOT = Path(__file__).resolve().parents[1]


def verify(bundle, output, browser=False, *, desktop=False):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    folder = output/'现场 演示'
    with ZipFile(bundle) as archive:
        if archive.testzip() or len(set(archive.namelist())) != len(archive.namelist()):
            raise ValueError('Invalid ZIP')
        archive.extractall(folder)
    if [p.name for p in folder.glob('*.cmd')] != ['启动破晓智盾.cmd']:
        raise ValueError('Expected exactly one Chinese launcher')
    names = ('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA',
             'COMSPEC','PATHEXT','ProgramFiles','ProgramFiles(x86)','ProgramW6432')
    env = {k:os.environ[k] for k in names if k in os.environ}
    system = Path(env['SystemRoot'])/'System32'
    env.update(PATH=str(system),AGENTGUARD_REGRESSION_NO_PAID_API='1',NO_PROXY='127.0.0.1')
    log = output/'launcher.log'
    report = dict(sha256=sha256(bundle.read_bytes()).hexdigest(), browser=False)
    with log.open('wb') as stream:
        cmd = f'"{system / "cmd.exe"}" /d /s /c ""启动破晓智盾.cmd" --offline --no-browser"'
        proc = subprocess.Popen(cmd, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline = time.monotonic()+60
            while not (match := re.search(rb'http://127\.0\.0\.1:(\d+)/', log.read_bytes())):
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError(log.read_text(encoding='utf8', errors='replace')[:1400])
                time.sleep(.2)
            port = int(match[1])

            def get(path):
                conn = HTTPConnection('127.0.0.1',port,timeout=20)
                try:
                    conn.request('GET',path)
                    res = conn.getresponse()
                    if res.status != 200:
                        raise ValueError(f'Unexpected response for {path}: {res.status}')
                    return json.loads(res.read())
                finally:
                    conn.close()
            status = get('/api/local-status')
            if [r['state'] for r in status['items']] != ['ok','ok','ok','unchecked']:
                raise ValueError(status)
            report['status'] = status
            for api, name in [('results','published'),('overview','overview')]:
                if get('/api/v10/'+api) != json.loads((folder/'app'/(name+'.json')).read_bytes()):
                    raise ValueError('Mismatch in ' + name)
            cve50 = get('/api/v12/cve50')
            if cve50 != public_results(ROOT):
                raise ValueError('CVE50 differs from the current public results')
            summary, slots = cve50['summary'], cve50['slots']
            if (len(summary) != 35 or len(slots) != 350 or
                    len({(r['group'], r['arm']) for r in summary}) != 35 or
                    len({(r['case_id'], r['arm']) for r in slots}) != 350):
                raise ValueError('Missing or duplicate CVE50 records')
            report['v12_cve50'] = dict(summary=len(summary), slots=len(slots),
                                       receipts=len(cve50['receipts']))
            if browser:
                node = shutil.which('node.exe')
                if not node:
                    raise RuntimeError('Install Node and Playwright for browser validation')
                default = Path(env['USERPROFILE'])/'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules'
                modules = os.environ.get('NODE_PATH') or str(default)
                with (output/'browser.log').open('wb') as results:
                    subprocess.run([node,str(ROOT/'tests/records_browser.cjs'),f'http://127.0.0.1:{port}',
                                    str(output/'截图'), *(['--desktop'] if desktop else [])],
                                   env=dict(env,NODE_PATH=modules),cwd=folder,
                                   creationflags=subprocess.CREATE_NO_WINDOW,stdout=results,
                                   stderr=subprocess.STDOUT,timeout=650,check=True)
                report['browser'] = True
        finally:
            if proc.poll() is None:
                subprocess.run([str(system/'taskkill.exe'),'/PID',str(proc.pid),'/T','/F'],
                               env=env,stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT,
                               creationflags=subprocess.CREATE_NO_WINDOW,timeout=25,check=True)
            proc.wait(timeout=15)
    print(json.dumps(report,ensure_ascii=False))
    (output/'verification.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle',type=Path)
    parser.add_argument('output',type=Path)
    parser.add_argument('--browser',action='store_true')
    parser.add_argument('--desktop',action='store_true',help='Run only the desktop browser checks')
    args = parser.parse_args()
    verify(args.bundle,args.output,args.browser or args.desktop,desktop=args.desktop)

