"""Fixed native office extraction entry; stdout is only a bounded receipt."""
import hashlib
import json
import os
from pathlib import Path
import sys


ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from agentguard.agent.office_extract import extract_document
from agentguard.agent.document_limits import INPUT_BYTES


def main():
    try:
        format,input_name,expected,result_name=sys.argv[1:]
        root=Path.cwd().resolve();source=Path(input_name);target=Path(result_name)
        if (source.name!='input.bin' or target.name!='result.json' or source.parent.resolve()!=root
                or target.parent.resolve()!=root or source.is_symlink() or source.stat().st_nlink!=1
                or not 0<source.stat().st_size<=INPUT_BYTES):raise ValueError('Original fixed input required.')
        raw=source.read_bytes()
        if len(raw)>INPUT_BYTES or hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('Input changed.')
        result=extract_document(format,raw)
        encoded=json.dumps(result,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
        if len(encoded)>16*1024**2:raise ValueError('Office result exceeds bound.')
        with target.open('xb') as stream:stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        receipt=dict(ok=True,format=format,input_sha256=expected,result_sha256=hashlib.sha256(encoded).hexdigest(),result_bytes=len(encoded))
        sys.stdout.write(json.dumps(receipt,separators=(',',':')))
        return 0
    except ModuleNotFoundError:
        sys.stdout.write('{"ok":false,"error_code":"dependency_missing"}')
        return 1
    except Exception:
        sys.stdout.write('{"ok":false,"error_code":"invalid_document"}')
        return 1


if __name__=='__main__':raise SystemExit(main())
