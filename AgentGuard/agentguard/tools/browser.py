"""Optional browser capability projection; importing does not start a driver."""
import importlib.metadata
import importlib.util

PLAYWRIGHT_VERSION='1.63.0'
CHROMIUM_REVISION='1243'


def browser_capability():
    installed=importlib.util.find_spec('playwright') is not None
    try:version=importlib.metadata.version('playwright') if installed else None
    except importlib.metadata.PackageNotFoundError:version=None
    return dict(available=False,state='blocked',error_code='dependency_missing' if version!=PLAYWRIGHT_VERSION else 'worker_unverified',
        installed_version=version,required_version=PLAYWRIGHT_VERSION,chromium_revision=CHROMIUM_REVISION,
        install_action='prepare_agent_browser')
