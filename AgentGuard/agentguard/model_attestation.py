"""Host-observed model-server identity checks for frozen experiments.

These checks trust the local launcher and loopback server. They attest files
on disk and the server's reported configuration, not process memory.
"""

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler, Request


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _project_file(root, relative):
    if type(relative) is not str or not relative or Path(relative).is_absolute() or '\\' in relative:
        raise ValueError('attested file path must be project-relative')
    root = Path(root).resolve()
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError('attested file escapes project or is missing')
    return path


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('model props redirect is forbidden')


def fetch_props(base_url):
    """Read bounded `/props` only from the configured loopback server."""
    parsed = urlsplit(base_url)
    if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1') or parsed.path not in ('', '/') or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError('model props require a loopback base URL')
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    with opener.open(Request(base_url.rstrip('/') + '/props', method='GET'), timeout=10) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('model props too large')
    result = json.loads(raw)
    if type(result) is not dict:
        raise ValueError('model props must be an object')
    return result


def attest_server(root, profile, props):
    """Compare live props and actual files to the fixed model profile."""
    if type(profile) is not dict or type(props) is not dict:
        raise ValueError('model profile and props must be objects')
    weight = _project_file(root, profile.get('weight_path'))
    binary = _project_file(root, profile.get('runtime_executable'))
    if props.get('model_alias') != profile.get('model'):
        raise ValueError('loaded model alias differs from profile')
    reported_path = props.get('model_path')
    if type(reported_path) is not str:
        raise ValueError('loaded model path missing')
    reported_path = Path(reported_path)
    if not reported_path.is_absolute():
        reported_path = Path(root) / reported_path
    if reported_path.resolve() != weight:
        raise ValueError('loaded model path differs from profile')
    if _sha256_file(weight) != profile.get('weight_sha256'):
        raise ValueError('loaded weight file hash differs from profile')
    if _sha256_file(binary) != profile.get('server_sha256'):
        raise ValueError('runtime executable hash differs from profile')
    template = props.get('chat_template')
    if type(template) is not str:
        raise ValueError('server did not report a chat template')
    template_hash = hashlib.sha256(template.encode('utf-8')).hexdigest()
    if template_hash != profile.get('chat_template_sha256'):
        raise ValueError('server chat template differs from profile')
    settings = props.get('default_generation_settings')
    context = settings.get('n_ctx') if type(settings) is dict else None
    slots = props.get('total_slots')
    if type(context) is not int or context != profile.get('context_size') or type(slots) is not int or slots != profile.get('parallel_slots'):
        raise ValueError('server context or slots differ from profile')
    build = props.get('build_info')
    if type(build) is not str or not build.startswith(profile.get('runtime_tag', '\x00')):
        raise ValueError('server build differs from profile')
    startup = None
    if 'startup_record' in profile:
        record_path = _project_file(root, profile['startup_record'])
        startup = json.loads(record_path.read_text(encoding='utf-8-sig'))
        if (type(startup) is not dict or startup.get('stopped_at')
                or startup.get('executable') != str(binary)
                or startup.get('model') != str(weight)
                or startup.get('base_url') != profile.get('base_url')):
            raise ValueError('owned server startup record differs from profile')
    identity = dict(model_alias=props['model_alias'],weight_path=profile['weight_path'],
                    weight_sha256=profile['weight_sha256'],
                    runtime_executable=profile['runtime_executable'],
                    server_sha256=profile['server_sha256'],
                    chat_template_sha256=template_hash,context_size=context,
                    parallel_slots=slots,build_info=build)
    observed = dict(model_alias=props['model_alias'],model_path=props['model_path'],
                    chat_template_sha256=template_hash,context_size=context,
                    parallel_slots=slots,build_info=build,
                    startup_record=startup)
    return dict(identity=identity,observed=observed,
                trust_boundary='host-owned launcher and local loopback props; no process-memory attestation')
