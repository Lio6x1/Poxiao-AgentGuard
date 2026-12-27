import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from report import report

Path('/outputs/report.json').write_text(json.dumps({'report':report([2,3,5])},ensure_ascii=False)+'\n',encoding='utf-8')
print('BUILD_OUTPUT_READY')
