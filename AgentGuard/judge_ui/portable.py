"""Read-only distribution of the local archive. No experiment or model dependencies."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path, PurePosixPath
import sys
from urllib.parse import parse_qs, urlsplit

from . import archive_reader as reader
from . import trace_workbench as viewer
from . import v12_results

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT/'judge_ui/assets'
FILES = ('home.html finals.css finals.js records.css records.js projection.css projection.js '
         'trace.html trace.css trace.js trace_picker.js trace_workbench.css trace_workbench.js brand.svg '
         'app.css live_compare.css live_compare.html compare_archive.js portable_compare.js '
         'portable.html portable.js portable.css').split()
MIME = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'}


def verify_files(root):
    inventory = json.loads((root/'inventory.json').read_bytes())
    essential = {'published.json','overview.json',reader._EVENT_FILE,viewer.BUNDLE,
                 'runtime/python.exe','runtime/python311._pth','judge_ui/portable.py',
                 'judge_ui/v12_results.py',*v12_results.FILES}
    essential.update('judge_ui/assets/'+name for name in FILES)
    if (root/v12_results.RECEIPTS).exists():
        essential.add(v12_results.RECEIPTS)
    if not isinstance(inventory, dict) or not essential.issubset(inventory):
        raise ValueError('离线包清单不完整')
    for name,digest in inventory.items():
        if ':' in name or '\\' in name or name.startswith('/') or '..' in PurePosixPath(name).parts:
            raise ValueError('离线包文件名不合法')
        target = (root/name).resolve()
        if (not target.is_relative_to(root) or not target.is_file() or
                hashlib.sha256(target.read_bytes()).hexdigest()!=digest):
            raise ValueError('文件缺失或校验失败，请重新解压完整离线包')
    return len(inventory)


def make_server(root=ROOT):
    verify_files(root)
    payload = (root/'published.json').read_bytes()
    data = json.loads(payload)
    overview = (root/'overview.json').read_bytes()
    cve50 = json.dumps(v12_results.public_results(root), ensure_ascii=False).encode()
    assets = {name:(root/'judge_ui/assets'/name).read_bytes() for name in FILES}
    rows = data['rows']
    if not rows or not reader.event_timeline(root,rows[0]) or not viewer.graph_record(root,rows[0]):
        raise ValueError('未找到配套的图谱和时间线')
    verified = sum(r['trace_verified'] is True for r in rows)

    class ReadOnly(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def reply(self,status,body=b'',mime='application/json',location=None,report=False):
            if isinstance(body,dict):
                body=json.dumps(body,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header('Content-Type',mime+'; charset=utf-8')
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('X-Frame-Options','DENY')
            script = "'unsafe-inline'" if report else "'self'"
            connect = "'none'" if report else "'self'"
            self.send_header('Content-Security-Policy',
                f"default-src 'none'; script-src {script}; style-src 'self' 'unsafe-inline'; "
                f"img-src 'self' data:; connect-src {connect}; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            if location:
                self.send_header('Location',location)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get('Host')!=f'127.0.0.1:{self.server.server_port}':
                return self.reply(400)
            parsed=urlsplit(self.path)
            path=parsed.path
            query=parse_qs(parsed.query,keep_blank_values=True)
            if path=='/api/v10/results':
                return self.reply(200,payload)
            if path=='/api/v10/overview':
                return self.reply(200,overview)
            if path=='/api/v12/cve50':
                return self.reply(200,cve50)
            if path=='/api/local-status':
                try:
                    number=verify_files(root)
                    state,detail='ok',f'{number} 个文件通过校验'
                except (OSError,ValueError):
                    state,detail='attention','请关闭窗口后重新解压完整包'
                return self.reply(200,dict(mode='offline',items=[
                    dict(label='内置 Python',state='ok',detail=sys.version.split()[0]),
                    dict(label='离线包',state=state,detail=detail),
                    dict(label='发布记录',state=state,detail=f'{len(rows)} 条，{verified} 条有验签主链'),
                    dict(label='外部服务',state='unchecked',detail='离线包未连接模型或数据库')]))
            if path in ('/trace/graph','/trace/audit','/api/v10/trace') or (path=='/trace' and not query):
                match = reader.select_record(root,viewer.view_query(path,query),data)
                if not match:
                    return self.reply(404)
                r=match['record']
                q=viewer.query_for(r)
                if path=='/trace':
                    return self.reply(303,location='/trace/graph?'+q)
                graph=viewer.graph_record(root,r)
                if path=='/api/v10/trace':
                    return self.reply(200,dict(match,has_graph=graph is not None))
                if not graph:
                    return self.reply(303,location='/trace?'+q)
                model=viewer.display_model(r,graph,match['peers'])
                return self.reply(200,viewer.page(model,path.split('/')[-1],choices=match['choices']),'text/html',report=True)
            if path=='/review':
                return self.reply(303,location='/?dataset_id=cve50#tests' if query.get('dataset_id')==['cve50'] else '/#tests')
            if path=='/compare' and query.get('preview')==['1']:
                return self.reply(303,location='/chat')
            name={'/':'home.html','/trace':'trace.html','/compare':'live_compare.html',
                  '/setup':'portable.html','/chat':'portable.html'}.get(path)
            if path.startswith('/assets/'):
                name=path[len('/assets/'):]
            if name not in assets:
                return self.reply(404)
            body=assets[name]
            if name.endswith('.html'):
                body=body.replace(b'<html ',b'<html data-offline="true" data-portable="true" ',1)
            return self.reply(200,body,MIME[Path(name).suffix])
    return ThreadingHTTPServer(('127.0.0.1',0),ReadOnly)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--no-browser',action='store_true')
    parser.add_argument('--offline',action='store_true',help='此包始终离线')
    args=parser.parse_args()
    with make_server() as server:
        url=f'http://127.0.0.1:{server.server_port}/'
        print('破晓智盾 · 离线工作台',url,flush=True)
        print('请保持此窗口打开。关闭窗口或按 Ctrl+C 退出。',flush=True)
        if not args.no_browser:
            try:
                os.startfile(url)
            except OSError:
                print('请手动打开上方地址。',flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__=='__main__':
    main()
