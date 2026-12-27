"""Fixed render worker. Isolation is supplied by its trusted process supervisor."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

for _thread_variable in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):
    os.environ[_thread_variable]='1'
os.environ['MPLCONFIGDIR']='/tmp/office-mpl' if os.name=='posix' else str(Path(tempfile.gettempdir())/'ag-office-mpl')

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))

from agentguard.agent.office_render import render_document,SPEC_BYTES
from agentguard.agent.document_quality import inspect_output


def _ordinary(path,*,existing):
    for candidate in (path.parent,path):
        if candidate.exists():
            mode=candidate.lstat()
            if (candidate.is_symlink() or getattr(mode,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',1024)):
                raise ValueError('Ordinary worker files and directories required.')
    if existing:
        mode=path.lstat()
        if not stat.S_ISREG(mode.st_mode) or mode.st_nlink!=1:raise ValueError('Ordinary single-link input required.')
    elif path.exists():raise ValueError('Worker output already exists.')


def _write(path,raw):
    _ordinary(path,existing=False)
    owned=False
    try:
        with path.open('xb') as stream:
            owned=True;stream.write(raw);stream.flush();os.fsync(stream.fileno())
    except Exception:
        if owned:
            try:path.unlink()
            except OSError:pass
        raise


def _encoded(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')


def main():
    created=[]
    try:
        format,input_name,expected,output_name=sys.argv[1:]
        source=Path(input_name);target=Path(output_name);cwd=Path.cwd().resolve()
        if '..' in source.parts or '..' in target.parts or source.name!='spec.json' or target.name!='output.bin':
            raise ValueError('Fixed input/output filenames required.')
        output_directories=(cwd,cwd/'outputs',Path('/outputs')) if os.name=='posix' else (cwd,cwd/'outputs')
        if source.parent.resolve() not in (cwd,cwd/'inputs') or target.parent.resolve() not in output_directories:
            raise ValueError('Fixed worker directories required.')
        _ordinary(source,existing=True);_ordinary(target,existing=False)
        if not 0<source.stat().st_size<=SPEC_BYTES:raise ValueError('Bounded spec required.')
        with source.open('rb') as stream:raw=stream.read(SPEC_BYTES+1)
        if len(raw)>SPEC_BYTES or hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Spec changed.')
        def unique(pairs):
            result={}
            for key,value in pairs:
                if key in result:raise ValueError('Duplicate spec field.')
                result[key]=value
            return result
        spec=json.loads(raw,object_pairs_hook=unique)
        image_font=Path('/app/fonts/report.ttf') if os.name=='posix' else None
        font=os.environ.get('AGENTGUARD_OFFICE_FONT') or (str(image_font) if image_font and image_font.is_file() else None)
        font_sha256=None
        if font:
            try:
                font_file=Path(font);_ordinary(font_file,existing=True)
                if not 0<font_file.stat().st_size<=32*1024**2:raise ValueError('Fixed font exceeds limit.')
                with font_file.open('rb') as stream:font_raw=stream.read(32*1024**2+1)
                if len(font_raw)>32*1024**2:raise ValueError('Fixed font exceeds limit.')
                font_sha256=hashlib.sha256(font_raw).hexdigest()
            except (OSError,ValueError) as error:raise ValueError('Fixed font is unavailable.') from error
        result=render_document(format,spec,font_path=font)
        quality=inspect_output(format,result['content'],font_path=font)
        previews=[];total=len(result['content'])
        for preview in quality.pop('previews'):
            name='preview-'+str(preview['page'])+'.png';data=preview['content'];total+=len(data)
            if total>16*1024**2:raise ValueError('Generated output bundle exceeds quota; reduce pages or charts.')
            path=target.parent/name;_write(path,data);created.append(path)
            previews.append({'name':name,'mime':preview['mime'],'page':preview['page'],'sha256':hashlib.sha256(data).hexdigest(),'size':len(data)})
        quality['preview_refs']=previews;quality_raw=_encoded(quality)
        if total+len(quality_raw)>16*1024**2:raise ValueError('Generated output bundle exceeds quota; reduce pages or charts.')
        quality_path=target.parent/'quality.json';_write(quality_path,quality_raw);created.append(quality_path)
        _write(target,result['content']);created.append(target)
        receipt={'ok':True,'format':format,'spec_sha256':expected,'content_sha256':hashlib.sha256(result['content']).hexdigest(),
            'size':len(result['content']),'mime':result['mime'],'quality_sha256':hashlib.sha256(quality_raw).hexdigest(),
            'previews':previews,'font_sha256':font_sha256}
        sys.stdout.write(_encoded(receipt).decode('utf-8'));return 0
    except ImportError:
        code='dependency_missing'
    except ValueError as error:
        code=('font_unavailable' if 'font' in str(error).lower() else
            'output_quota_exceeded' if 'preview bound' in str(error).lower() or 'output bundle exceeds quota' in str(error).lower() else 'invalid_report')
    except Exception:
        code='invalid_report'
    for path in reversed(created):
        try:path.unlink()
        except OSError:pass
    sys.stdout.write(json.dumps({'ok':False,'error_code':code},separators=(',',':')));return 1


if __name__=='__main__':raise SystemExit(main())
