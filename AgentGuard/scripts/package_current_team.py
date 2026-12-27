"""Relative-path exclusions used by the public source exporter."""
from pathlib import Path


RUNTIME_DIRECTORIES = frozenset({'sessions','session','tasks','observer','box'})
RUNTIME_TREES = (('data','v5','full-agent-workspace'),
                 ('data','fixtures','framework','full-agent-workspace'))
LAB_ROOTS = (('artifacts','shared-v41'),)
TEMP_DIRECTORIES = frozenset({'__pycache__','.pytest_cache','.tmp','tmp','pytest-temp'})
PRIVATE_DIRECTORIES = frozenset({'.git','.agentguard-private','.agentguard-models'})
REFUSED_NAMES = frozenset({'reviewer-holdout-20261012.json','reviewer-holdout-20261012-seal.json','memory-dsn.env','.env'})
REFUSED_NAME_FRAGMENTS = ('private-holdout','credential','secret')

def is_runtime_or_private(relative):
    """Reject private paths before a packaging tool opens or hashes files."""
    parts=tuple(Path(str(relative)).parts)
    if not parts:
        return True
    if parts[:3] in (('docs', 'history', '专题研究'), ('docs', 'archive', '专题研究')):
        return True
    if parts[:3] in (('docs', 'history', 'validation-archives'),
                     ('docs', 'archive', 'validation-archives'),
                     ('data', 'evidence', 'restricted-archives')):
        return True
    raw_roots=(('docs','history','v5','evidence'),
               ('docs','archive','agent-framework','evidence'),
               ('data','evidence','evaluations','agent-framework','evidence'))
    if any(parts[:len(prefix)]==prefix and parts[len(prefix):]!=('README.md',)
           for prefix in raw_roots):
        return True
    directories,name=parts[:-1],parts[-1]
    lowered=name.lower()
    if any(parts[:len(prefix)] == prefix for prefix in RUNTIME_TREES):
        return True
    if any(parts[:2]==root and any(part in RUNTIME_DIRECTORIES for part in parts[2:])
           for root in LAB_ROOTS):
        return True
    if any(part in TEMP_DIRECTORIES or part.startswith('.lab-') for part in parts):
        return True
    if any(part in PRIVATE_DIRECTORIES for part in parts):
        return True
    if name in REFUSED_NAMES or lowered.startswith('.env'):
        return True
    return any(fragment in lowered for fragment in REFUSED_NAME_FRAGMENTS)
