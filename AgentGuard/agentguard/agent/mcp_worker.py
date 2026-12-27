"""Fixed stdio document worker for a registered read-only input manifest.

The host supplies the input directory and manifest before launch. Requests can
select an enumerated relative file, never a directory, executable or new tool.
This module uses only the Python standard library.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path,PurePosixPath
import stat
import sys
import threading
import time

PROTOCOL_VERSION='2025-11-25'
MAX_FRAME=128*1024
MAX_FILE=64*1024
MAX_TOTAL=1024*1024
MAX_CALLS=32
MAX_LIFETIME=300


class WorkerError(ValueError):
    pass


class WorkerCapacityError(WorkerError):
    pass


def _encoded(value):
    try:return json.dumps(value,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
    except (TypeError,ValueError,UnicodeError,RecursionError) as error:raise WorkerError('Invalid bounded JSON value.') from error


def _unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise WorkerError('Duplicate JSON field.')
        value[key]=item
    return value


def _decode(raw):
    if type(raw) is not bytes or not raw or len(raw)>MAX_FRAME:raise WorkerError('Frame capacity exceeded.')
    try:
        value=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
            parse_constant=lambda _:(_ for _ in ()).throw(WorkerError('Non-finite JSON refused.')))
    except (UnicodeError,ValueError,RecursionError) as error:
        if isinstance(error,WorkerError):raise
        raise WorkerError('Invalid JSON frame.') from error
    if len(_encoded(value))>MAX_FRAME:raise WorkerError('Frame capacity exceeded.')
    return value


def _message(value):
    if (type(value) is not dict or set(value)-{'jsonrpc','id','method','params'} or value.get('jsonrpc')!='2.0'
            or type(value.get('method')) is not str or not 1<=len(value['method'])<=128
            or type(value.get('params',{})) is not dict):raise WorkerError('Invalid request.')
    if 'id' in value and (type(value['id']) not in (str,int) or type(value['id']) is str and not 1<=len(value['id'])<=128):
        raise WorkerError('Invalid request ID.')
    return value


def parse_frame(raw):
    return _message(_decode(raw))


def _identity(info):return info.st_dev,info.st_ino


def _linked(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info,'st_file_attributes',0)&0x400)


def _directory(path):
    try:
        info=path.lstat()
        if _linked(info) or not stat.S_ISDIR(info.st_mode):raise WorkerError('Fixed input directory is unavailable.')
        return _identity(info)
    except OSError as error:raise WorkerError('Fixed input directory is unavailable.') from error


def _regular(path):
    try:
        info=path.lstat()
        if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise WorkerError('A regular unlinked input file is required.')
        return info
    except OSError as error:raise WorkerError('Fixed input file is unavailable.') from error


def _read_regular(path,maximum):
    before=_regular(path)
    if before.st_size>maximum:raise WorkerError('Input file capacity exceeded.')
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_CLOEXEC',0)
    descriptor=None
    try:
        descriptor=os.open(path,flags);opened=os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _identity(opened)!=_identity(before) or opened.st_nlink!=1:
            raise WorkerError('Input file identity changed.')
        parts=[];count=0
        while True:
            chunk=os.read(descriptor,min(65536,maximum+1-count));count+=len(chunk)
            if count>maximum:raise WorkerError('Input file capacity exceeded.')
            if not chunk:break
            parts.append(chunk)
        after=os.fstat(descriptor);current=_regular(path)
        if (_identity(after)!=_identity(before) or _identity(current)!=_identity(before)
                or after.st_size!=before.st_size or current.st_size!=before.st_size or count!=before.st_size):
            raise WorkerError('Input file changed during observation.')
        return b''.join(parts)
    except OSError as error:raise WorkerError('Fixed input file could not be read.') from error
    finally:
        if descriptor is not None:os.close(descriptor)


def _relative(value):
    if (type(value) is not str or not value or len(value.encode('utf-8'))>1024 or '\\' in value or ':' in value
            or any(ord(char)<32 for char in value) or value.startswith('/') or str(PurePosixPath(value))!=value):
        raise WorkerError('A canonical manifest-relative path is required.')
    parts=PurePosixPath(value).parts
    if not 1<=len(parts)<=16 or any(part in {'.','..'} or part.endswith((' ','.')) for part in parts):
        raise WorkerError('A canonical manifest-relative path is required.')
    return parts


def load_manifest(path):
    path=Path(path)
    if not path.is_absolute():raise WorkerError('The host must supply an absolute manifest reference.')
    return _decode(_read_regular(path,MAX_FRAME))


def _error(identifier,code,message):
    return dict(jsonrpc='2.0',id=identifier,error=dict(code=code,message=message))


class MCPDocumentWorker:
    def __init__(self,input_root,manifest,*,clock=time.monotonic):
        self.input_root=Path(input_root)
        if not self.input_root.is_absolute():raise WorkerError('The host must supply an absolute input directory.')
        self.root_identity=_directory(self.input_root);self.clock=clock;self.started=self._time();self.last_time=self.started
        self.closed=False;self.state='new';self.calls=0;self.messages=0
        if (type(manifest) is not dict or set(manifest)!={'files'} or type(manifest['files']) is not list
                or not 1<=len(manifest['files'])<=32 or len(_encoded(manifest))>MAX_FRAME):
            raise WorkerError('A bounded fixed document manifest is required.')
        files={};aliases=set();total=0
        for row in manifest['files']:
            if (type(row) is not dict or set(row)!={'path','sha256','size'} or type(row.get('size')) is not int
                    or not 0<=row['size']<=MAX_FILE or type(row.get('sha256')) is not str
                    or len(row['sha256'])!=64 or any(c not in '0123456789abcdef' for c in row['sha256'])):
                raise WorkerError('Exact path, digest and byte count are required.')
            _relative(row['path']);alias=os.path.normcase(row['path'])
            if alias in aliases:raise WorkerError('Duplicate manifest paths are refused.')
            aliases.add(alias);total+=row['size']
            if total>MAX_TOTAL:raise WorkerError('Input manifest total capacity exceeded.')
            files[row['path']]=dict(row)
        self.files=files
        # Fail before offering tools if any startup object does not match.
        for path in self.files:self._read(path)
        self.definition=dict(name='read_document',description='Read one exact UTF-8 document registered in the fixed host manifest.',
            inputSchema=dict(type='object',properties=dict(path=dict(type='string',enum=sorted(files),maxLength=1024)),
                required=['path'],additionalProperties=False),annotations=dict(readOnlyHint=True,destructiveHint=False,idempotentHint=True,openWorldHint=False))

    def _time(self):
        value=self.clock()
        if type(value) not in (int,float) or not math.isfinite(value) or value<0:raise WorkerError('Invalid worker clock.')
        return value

    def _check(self):
        now=self._time()
        if self.closed or now<self.last_time or now-self.started>=MAX_LIFETIME:
            self.closed=True;raise WorkerError('The fixed worker lifetime has ended.')
        self.last_time=now
        if _directory(self.input_root)!=self.root_identity:raise WorkerError('The fixed input directory changed.')

    def _read(self,path):
        self._check();row=self.files.get(path)
        if row is None:raise WorkerError('The requested path is outside the fixed manifest.')
        parts=_relative(path);parent=self.input_root;directories=[(parent,_directory(parent))]
        for part in parts[:-1]:
            parent=parent/part;directories.append((parent,_directory(parent)))
        raw=_read_regular(parent/parts[-1],MAX_FILE)
        if len(raw)!=row['size'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:
            raise WorkerError('The current document differs from the fixed manifest.')
        for directory,identity in directories:
            if _directory(directory)!=identity:raise WorkerError('The input directory changed during observation.')
        self._check()
        try:body=raw.decode('utf-8')
        except UnicodeError as error:raise WorkerError('The fixed document is not UTF-8 text.') from error
        if '\x00' in body:raise WorkerError('Binary documents are not supported by this worker.')
        return body

    def handle(self,message):
        identifier=None
        try:
            _message(message);identifier=message.get('id');self._check();self.messages+=1
            if self.messages>256:self.closed=True;raise WorkerError('The fixed worker request capacity has ended.')
            method=message['method'];params=message.get('params',{})
            if 'id' not in message:
                if method=='notifications/initialized' and params=={} and self.state=='initializing':self.state='ready'
                return None
            if method=='initialize':
                if (self.state!='new' or set(params)!={'protocolVersion','capabilities','clientInfo'}
                        or params['protocolVersion']!=PROTOCOL_VERSION or params['capabilities']!={}
                        or type(params['clientInfo']) is not dict or set(params['clientInfo'])!={'name','version'}
                        or any(type(params['clientInfo'][key]) is not str or not 1<=len(params['clientInfo'][key])<=128 for key in ('name','version'))):
                    return _error(identifier,-32602,'The fixed worker initialization contract is not supported.')
                self.state='initializing'
                return self._reply(identifier,dict(protocolVersion=PROTOCOL_VERSION,capabilities=dict(tools={}),
                    serverInfo=dict(name='agentguard-document-worker',version='1')))
            if self.state!='ready':return _error(identifier,-32002,'Initialize this fixed worker before requesting tools.')
            if method=='tools/list':
                if params!={}:return _error(identifier,-32602,'The fixed document directory has no pagination.')
                return self._reply(identifier,dict(tools=[copy.deepcopy(self.definition)]))
            if method!='tools/call':return _error(identifier,-32601,'This method is not available in the fixed document worker.')
            self.calls+=1
            if self.calls>MAX_CALLS:self.closed=True;raise WorkerError('The fixed document call capacity has ended.')
            if (set(params)!={'name','arguments'} or params['name']!='read_document' or type(params['arguments']) is not dict
                    or set(params['arguments'])!={'path'} or type(params['arguments']['path']) is not str
                    or params['arguments']['path'] not in self.files):
                return _error(identifier,-32602,'Select one exact path from the fixed document manifest.')
            path=params['arguments']['path'];body=self._read(path)
            return self._reply(identifier,dict(content=[dict(type='text',text='Read the registered document; exact text is in structuredContent.body.')],
                structuredContent=dict(path=path,body=body,sha256=self.files[path]['sha256']),isError=False))
        except WorkerCapacityError:
            return _error(identifier,-32011,'The exact document response exceeds the 128KiB frame limit; no text was truncated.')
        except (WorkerError,OSError,ValueError,TypeError,KeyError,RecursionError):
            return _error(identifier,-32010,'The fixed document request could not be verified; no new path or action was accepted.')

    def _reply(self,identifier,result):
        value=dict(jsonrpc='2.0',id=identifier,result=result)
        if len(_encoded(value))+1>MAX_FRAME:raise WorkerCapacityError('The exact response exceeds the fixed frame capacity.')
        return value

    def serve(self,source,sink):
        while not self.closed:
            line=source.readline(MAX_FRAME+1)
            if not line:return 0
            try:
                if len(line)>MAX_FRAME or not line.endswith(b'\n'):raise WorkerError('Invalid terminated stdio frame.')
                reply=self.handle(parse_frame(line))
            except WorkerError:
                reply=_error(None,-32700,'A complete bounded JSON-RPC frame is required.')
                self.closed=True
            if reply is not None:
                raw=_encoded(reply)+b'\n'
                if len(raw)>MAX_FRAME:return 2
                offset=0
                while offset<len(raw):
                    written=sink.write(raw[offset:])
                    if type(written) is not int or written<=0:return 2
                    offset+=written
                sink.flush()
        return 0


class _FixedArgumentParser(argparse.ArgumentParser):
    def error(self,message):
        self.exit(2,'Invalid fixed document worker arguments.\n')


def main(argv=None):
    parser=_FixedArgumentParser(allow_abbrev=False,add_help=False)
    parser.add_argument('--input-root',required=True)
    parser.add_argument('--manifest',required=True)
    args=parser.parse_args(argv)
    try:worker=MCPDocumentWorker(args.input_root,load_manifest(args.manifest))
    except (WorkerError,OSError,ValueError,TypeError):
        sys.stdout.buffer.write(_encoded(_error(None,-32010,'The fixed document worker could not verify its startup inputs.'))+b'\n')
        sys.stdout.buffer.flush();return 2
    # A blocked stdin must not outlive the same fixed 300-second contract. The
    # outer host retains process ownership and independently confirms cleanup.
    remaining=max(0,MAX_LIFETIME-(time.monotonic()-worker.started))
    watchdog=threading.Timer(remaining,lambda:os._exit(2));watchdog.daemon=True;watchdog.start()
    try:return worker.serve(sys.stdin.buffer,sys.stdout.buffer)
    finally:watchdog.cancel()


if __name__=='__main__':raise SystemExit(main())
