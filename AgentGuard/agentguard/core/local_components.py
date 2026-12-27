"""Explicit per-machine locations for the existing, strictly owned resources.

Loading configuration never decrypts a credential, starts Docker or loads a
model. The original runtime remains responsible for live identity/SQL checks.
"""
import json
import os
from pathlib import Path
import stat

CONFIG_ENV = 'AGENTGUARD_COMPONENTS_CONFIG'
FIELDS = {'schema', 'embedding_directory', 'pg_resource_manifest', 'pg_credential_file'}


def plain_path(path, *, directory=False, limit=None):
    path = Path(os.path.abspath(path))
    try:
        for part in (path, *path.parents):
            info = part.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise ValueError('component paths cannot use links or reparse points')
        info = path.stat()
        if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
            raise ValueError('component object has the wrong type')
        if limit is not None and info.st_size > limit:
            raise ValueError('component metadata exceeds its size limit')
    except OSError:
        raise ValueError('a configured component object is unavailable') from None
    return path


def _json(path):
    try:
        return json.loads(plain_path(path, limit=65536).read_text(encoding='utf-8-sig'))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError('invalid component JSON') from None


def load_components(path, *, verify_model=False):
    path = plain_path(path, limit=65536)
    settings = _json(path)
    if (type(settings) is not dict or set(settings) != FIELDS or
            settings.get('schema') != 'agentguard-local-components-v1' or
            any(type(settings.get(k)) is not str or not settings[k] or '\x00' in settings[k]
                for k in FIELDS)):
        raise ValueError('the component configuration must contain exactly the four documented fields')
    result = {'configuration': path}
    for key in FIELDS - {'schema'}:
        selected = path.parent / settings[key]
        result[key] = plain_path(selected, directory=key == 'embedding_directory',
                                 limit=4096 if key == 'pg_credential_file' else
                                 65536 if key == 'pg_resource_manifest' else None)
    manifest = _json(result['pg_resource_manifest'])
    # This is the existing contract, not an alternate destination/permission.
    from .local_pg import manifest_contract
    try:
        expected = manifest_contract(manifest)
    except (AttributeError, TypeError):
        raise ValueError('invalid owned resource identity') from None
    result['container_id'] = expected['container_id']
    if verify_model:
        from agentguard.core.embedding_provider import verify_resource
        verified = verify_resource(result['embedding_directory'])
        if verified.get('resource_id') != 'minilm-multilingual-v1':
            raise ValueError('the selected embedding resource is not the declared one')
    return result


def component_environment(path, *, verify_model=False):
    config = load_components(path, verify_model=verify_model)
    return {CONFIG_ENV: str(config['configuration']),
            'AGENTGUARD_EMBEDDING_MODEL_DIR': str(config['embedding_directory']),
            'AGENTGUARD_PROBE_CONTAINER_ID': config['container_id']}
