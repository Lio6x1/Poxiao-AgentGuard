"""Explicit, scoped access to optional local reference-tokenizer dependencies."""
from agentguard.infrastructure.resources import resource_path
from contextlib import contextmanager
import importlib
from pathlib import Path
import sys
import unittest


@contextmanager
def pinned_reference_dependencies(root):
    resources = resource_path(Path(root), 'artifacts/v5/reference-tokenizer-v41-20261010')
    dependencies = resources / 'dependencies'
    if not (resources / 'tokenizer.json').is_file() or not (
            dependencies / 'tokenizers/__init__.py').is_file():
        raise unittest.SkipTest('optional pinned local tokenizer resources absent; no download attempted')
    old_path = sys.path[:]
    old_modules = {name: module for name, module in sys.modules.items()
                   if name == 'tokenizers' or name.startswith('tokenizers.')}
    for name in old_modules:
        del sys.modules[name]
    try:
        sys.path.insert(0, str(dependencies))
        importlib.invalidate_caches()
        yield resources
    finally:
        sys.path[:] = old_path
        for name in list(sys.modules):
            if name == 'tokenizers' or name.startswith('tokenizers.'):
                del sys.modules[name]
        sys.modules.update(old_modules)
        importlib.invalidate_caches()
