"""Host-owned v5 default: an explicit API profile, never a local fallback."""
from agentguard.infrastructure.resources import resource_path
import json
from pathlib import Path


def default_api_profile(root):
    root = Path(root).resolve()
    try:
        with (resource_path(root, 'data/v5_model_selection.json')).open('rb') as stream:
            raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError('selection too large')
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('duplicate selection field')
                result[key] = value
            return result
        config = json.loads(raw, object_pairs_hook=unique)
        if (type(config) is not dict or set(config) != {'backend', 'api_profile', 'local_fallback'}
                or config['backend'] != 'api' or config['local_fallback'] is not False
                or type(config['api_profile']) is not str or len(config['api_profile']) > 256):
            raise ValueError('API-only selection required')
        profile = (resource_path(root, config['api_profile'])).resolve()
        if profile.suffix != '.json' or not profile.is_relative_to((resource_path(root, 'data')).resolve()):
            raise ValueError('repository data profile required')
        return profile
    except (OSError, ValueError, TypeError):
        raise ValueError('valid v5 API selection required; no automatic local fallback') from None
