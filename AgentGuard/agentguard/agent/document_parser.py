"""Host-owned native office parser, retaining legacy process ceilings.

The Windows Job is a resource/ownership boundary, not an OS filesystem or
network sandbox. Result files are fixed private names, never model locators.
"""
from pathlib import Path
import hashlib
import importlib.metadata
import json
import os
import secrets
import tempfile
import time

from agentguard.core.documents import DocumentParser,_margin
from agentguard.core.model_process import OwnedProcess,ProcessLimits
from agentguard.core.safety import ExecutionLease,ResourceSafetyError
from agentguard.workspaces.projects import check_path,_read_bytes,_unique
from .document_limits import INPUT_BYTES
from .document_chunks import RESULT_BYTES,build_chunks
from .storage import PrivateStore


class OfficeParseError(ValueError):
    def __init__(self,code,receipt=None):
        self.code=code;self.receipt=receipt or {}
        super().__init__(code)


class OfficeDocumentParser(DocumentParser):
    def __init__(self,python_executable,directory,*,stop_requested=None):
        self.dependencies=tuple(Path(__file__).with_name(name) for name in ('office_extract.py','document_limits.py','spreadsheet_extract.py'))
        if stop_requested is not None and not callable(stop_requested):raise ValueError('Host stop callback required.')
        self.stop_requested=stop_requested or (lambda:False)
        super().__init__(python_executable,directory)
        self.directory=check_path(self.directory);self.worker=Path(__file__).with_name('office_worker.py')
        self.identity=self._runtime_identity();self.state=PrivateStore(self.directory/'office-parser-state')

    def _runtime_identity(self):
        result=super()._runtime_identity()
        result['dependencies']={path.name:hashlib.sha256(path.read_bytes()).hexdigest() for path in self.dependencies}
        try:result['pypdf_version']=importlib.metadata.version('pypdf')
        except importlib.metadata.PackageNotFoundError:result['pypdf_version']='not-installed'
        for dependency in ('openpyxl','defusedxml'):
            try:result[dependency+'_version']=importlib.metadata.version(dependency)
            except importlib.metadata.PackageNotFoundError:result[dependency+'_version']='not-installed'
        return result

    def parse(self,format,content):
        if type(format) is not str or format not in ('docx','pdf','xlsx') or type(content) is not bytes or not 0<len(content)<=INPUT_BYTES:
            raise ValueError('Bounded supported office input required.')
        if os.name!='nt':raise ResourceSafetyError('Current native office parser requires Windows Job ownership.')
        digest=hashlib.sha256(content).hexdigest();limits=ProcessLimits(cpu=1,memory_mib=384,pids=1,lifetime_seconds=8,output_bytes=128*1024)
        receipt=dict(input_sha256=digest,input_bytes=len(content),cleanup_confirmed=False,identity=self.identity)
        result=None;failure=None;attempted=False;process=None;stdout=b'';stderr=b'';folder=None
        with ExecutionLease(),self.state.locked():
            if self.state.path('unresolved.json').exists():raise OfficeParseError('cleanup_unconfirmed',self.state.read('unresolved.json'))
            if len(self.state.names('run-'))>=4000:raise ValueError('Office parser receipt capacity reached.')
            _margin(self.directory);self._identity()
            if self.stop_requested():raise OfficeParseError('cancelled')
            identifier='run-'+secrets.token_hex(12)
            folder=check_path(Path(tempfile.mkdtemp(prefix='office-document-',dir=self.directory)))
            source=folder/'input.bin';target=folder/'result.json'
            try:
                with source.open('xb') as stream:stream.write(content);stream.flush();os.fsync(stream.fileno())
                self.state.write('unresolved.json',dict(receipt,run_id=identifier,state='prepared'))
                environment={key:os.environ[key] for key in ('SystemRoot','WINDIR') if key in os.environ}
                environment.update(TEMP=str(folder),TMP=str(folder))
                # Optional openpyxl imports NumPy when present in this host venv.
                # Keep its BLAS pool single-threaded within the same 384MiB Job.
                environment.update(OPENBLAS_NUM_THREADS='1',OMP_NUM_THREADS='1',MKL_NUM_THREADS='1',NUMEXPR_NUM_THREADS='1')
                if self._venv_launcher is not None:environment['__PYVENV_LAUNCHER__']=str(self._venv_launcher)
                if os.environ.get('AGENTGUARD_REGRESSION_NO_PAID_API')=='1':environment['AGENTGUARD_REGRESSION_NO_PAID_API']='1'
                attempted=True
                try:
                    process=OwnedProcess([str(self.python),'-I','-B','-X','utf8',str(self.worker),format,str(source),digest,str(target)],
                        limits,environment=environment,cwd=folder,stop_requested=lambda:self.stop_requested() or _margin(self.directory))
                    receipt['kernel_limits']=process.resource_limits()
                    deadline=time.monotonic()+limits.lifetime_seconds
                    while process.process.poll() is None and not process.failure and time.monotonic()<deadline:
                        if self.stop_requested():break
                        time.sleep(.01)
                finally:
                    if process is not None:process.close();stdout,stderr=process.output()
                receipt.update(stdout_bytes=len(stdout),stderr_bytes=len(stderr),returncode=process.process.returncode)
                if process.failure or not process.cleanup_confirmed or stderr or process.process.returncode!=0:
                    code='worker_failed'
                    try:
                        reply=json.loads(stdout.decode('utf-8'))
                        if reply.get('error_code') in ('dependency_missing','invalid_document'):code=reply['error_code']
                    except (ValueError,UnicodeError,AttributeError):pass
                    raise OfficeParseError(code)
                reply=json.loads(stdout.decode('utf-8'),object_pairs_hook=_unique)
                if (type(reply) is not dict or set(reply)!={'ok','format','input_sha256','result_sha256','result_bytes'}
                        or reply['ok'] is not True or reply['format']!=format or reply['input_sha256']!=digest
                        or type(reply['result_bytes']) is not int or not 0<reply['result_bytes']<=RESULT_BYTES):
                    raise OfficeParseError('invalid_reply')
                raw=_read_bytes(target,RESULT_BYTES)
                if len(raw)!=reply['result_bytes'] or hashlib.sha256(raw).hexdigest()!=reply['result_sha256']:
                    raise OfficeParseError('invalid_reply')
                if hashlib.sha256(_read_bytes(source,INPUT_BYTES)).hexdigest()!=digest:raise OfficeParseError('input_changed')
                result=json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,
                    parse_constant=lambda _:(_ for _ in ()).throw(ValueError('Invalid result number.')))
                fields={'format','binary_sha256','sections','parser','coverage_complete','coverage_gaps'}|({'workbook'} if format=='xlsx' else set())
                if (type(result) is not dict or set(result)!=fields
                        or result['format']!=format or result['binary_sha256']!=digest or result['coverage_complete'] is not False
                        or type(result['parser']) is not dict or set(result['parser'])!={'name','version'}
                        or any(type(v) is not str or not 0<len(v)<=128 for v in result['parser'].values())
                        or type(result['coverage_gaps']) is not list or len(result['coverage_gaps'])>1024
                        or any(type(v) is not str or len(v)>1024 for v in result['coverage_gaps'])):
                    raise OfficeParseError('invalid_reply')
                build_chunks('artifact-'+'0'*24,result['sections'])
                if format=='xlsx':
                    from .spreadsheet_extract import validate_workbook
                    validate_workbook(result['workbook'])
                receipt.update(result_bytes=len(raw),result_sha256=reply['result_sha256'])
                self._identity()
            except OfficeParseError as error:failure=error
            except (ValueError,OSError,RuntimeError,KeyError,TypeError) as error:
                failure=OfficeParseError('worker_failed');failure.__cause__=error
            finally:
                if process is not None:process.close()
                known_closed=not attempted or process is not None and process.cleanup_confirmed
                files_closed=False
                if known_closed:
                    try:
                        for path in (source,target):
                            if path.exists():check_path(path).unlink()
                        folder.rmdir();files_closed=True
                    except OSError:pass
                receipt['cleanup_confirmed']=bool(known_closed and files_closed)
                receipt['state']='parsed' if failure is None else 'failed'
                if failure is not None:receipt['error_code']=failure.code
                self.state.write(identifier+'.json',receipt)
                if receipt['cleanup_confirmed']:self.state.path('unresolved.json').unlink(missing_ok=True)
                else:self.state.write('unresolved.json',dict(receipt,run_id=identifier,state='unknown'))
            if not receipt['cleanup_confirmed']:raise OfficeParseError('cleanup_unconfirmed',receipt)
            if failure is not None:failure.receipt=receipt;raise failure
            result['receipt']=receipt
            return result
