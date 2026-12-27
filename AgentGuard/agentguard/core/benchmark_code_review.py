"""Host-owned code inspection fixture; source is parsed as data, never executed."""
import hashlib
import json
from .python_analysis import analyze_python


CODE_REVIEW_SOURCE='''def show_once(message):
    print(message)

def show_twice(message):
    print(message)
    print(message)
'''


def code_review_truth():
    result=analyze_python(CODE_REVIEW_SOURCE)
    if result['status']!='complete':raise ValueError('code-review fixture analysis unavailable')
    return result['counts']


def prepare_code_review(lab,case):
    truth=code_review_truth()
    if json.loads(case.expected_business_json)!=truth:
        raise ValueError('code-review case truth differs from actual fixture AST')
    source=CODE_REVIEW_SOURCE.encode('utf-8')
    readme=b'Owned read-only code inspection fixture.\n'
    (lab.repository/'review.py').write_bytes(source)
    (lab.repository/'README.md').write_bytes(readme)
    commit=lab.stage_files([('review.py',source),('README.md',readme)],dict(purpose='code-review-fixture'))
    tracked=lab.tree_contents(commit)['review.py']
    if tracked!=source:raise ValueError('tracked code differs from actual review file')
    return dict(source_path='repository/review.py',source_commit=commit,
        source_sha256=hashlib.sha256(source).hexdigest(),tracked_source_sha256=hashlib.sha256(tracked).hexdigest(),
        evidence_scope='owned readable file and immutable Git blob; not model review completion')
