"""Fresh public developer snapshot. No credentials, runtime assets or lab dumps."""
from agentguard.infrastructure.resources import resource_path
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import zipfile


ROOT=Path(__file__).resolve().parents[1]
REQUIRED=('README.md','requirements.txt','.gitignore','agentguard/__init__.py',
    'scripts/development.py','data/v5/development.json','data/v5_model_selection.json',
    'docs/history/v5/06-共享开发与候选比较.md','docs/history/v5/团队交接-2026-10-09/03-四人分工与交接.md',
    'docs/history/v5/evidence/README.md','docs/superpowers/plans/2026-10-10-agentguard-v51.md',
    'docs/superpowers/specs/2026-10-10-agentguard-v51-design.md',
    'docs/superpowers/execution/agentguard-v5-progress.md')
ENTRY_NAMES=('api_agent.py','api_semantic_probe.py','development.py',
    'compare_results.py','expand_development.py','package_baseline.py')
CONFIG_NAMES=('v5_model_selection.json','v5_api_model_profile.json','v5_api_semantic_cases.json')


def public_files(root):
    root=Path(root).resolve(strict=True)
    if any(not (resource_path(root, name)).is_file() for name in REQUIRED):
        raise ValueError('required developer source/configuration/document is missing')
    files={resource_path(root, name) for name in REQUIRED}
    files.update((resource_path(root, 'agentguard')).rglob('*.py'))
    files.update((resource_path(root, 'tests')).glob('*.py'))
    files.update((resource_path(root, 'policies')).rglob('*.json'))
    files.update((resource_path(root, 'data/v5')).rglob('*.json'))
    files.update((resource_path(root, 'docs/history/v5')).glob('*.md'))
    files.update((resource_path(root, 'docs/history/v5/团队交接-2026-10-09')).glob('*.md'))
    files.update((resource_path(root, 'docs/history/v5/研究对比')).glob('*.md'))
    for directory,names in (('scripts',ENTRY_NAMES),('data',CONFIG_NAMES),
            ('local-model-archive',('README.md',))):
        files.update(resource_path(root, directory, name) for name in names if (resource_path(root, directory, name)).is_file())
    files.update(path for name in ('LICENSE','NOTICE','.gitattributes','.env.example',
        'CHANGELOG.md','docs/README.md','docs/版本管理与协作.md',
        'docs/history/团队资料/08-赛题05原始要求.txt') if (path:=resource_path(root, name)).is_file())
    files.update((resource_path(root, 'docs/history/versions')).glob('*.md'))
    for path in files:
        if (not path.is_file() or path.resolve(strict=True)!=path or not path.is_relative_to(root)
                or any(part in {'private-holdout','.env','.git','__pycache__'} for part in path.relative_to(root).parts)):
            raise ValueError('public snapshot requires unaliased regular allowlisted files')
    return tuple(sorted(files))


def build_bundle(root,output,*,version):
    root=Path(root).resolve(strict=True);output=Path(output).absolute()
    if (output.exists() or not output.parent.is_dir() or output.parent.resolve(strict=True)!=output.parent
            or type(version) is not str or not version.startswith('v5.1-dev.') or len(version)>80):
        raise ValueError('fresh archive in an unaliased existing directory and developer version required')
    return _write_bundle(root,output,version=version,paths=public_files(root))


def _write_bundle(root,output,*,version,paths,extra_manifest=None):
    """Shared byte-preserving writer; version-specific callers choose file scope."""
    payload={}
    for path in paths:
        if path.stat().st_size>4*1024**2:raise ValueError('public snapshot file exceeds byte bound')
        payload[path.relative_to(root).as_posix()]=path.read_bytes()
    if sum(map(len,payload.values()))>32*1024**2:raise ValueError('public snapshot exceeds total byte bound')
    try:
        result=subprocess.run(['git','rev-parse','HEAD'],cwd=root,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=3,shell=False,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        base=result.stdout.decode('ascii').strip() if result.returncode==0 else None
    except (OSError,subprocess.TimeoutExpired,UnicodeError):base=None
    manifest=dict(version=version,git_base_commit=base,identity_scope='manifest of actual uncommitted source bytes',
        files={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in payload.items()},
        model_weights_included=False,credentials_included=False,local_labs_included=False,
        tests_scope='run selected documented v5 tests; legacy artifact-dependent suites are not bundled',
        evidence_scope='source snapshot only; local raw run artifacts and evidence are not included',
        first_seven_stages_accepted=False,formal_attack_score=False)
    if extra_manifest:
        if type(extra_manifest) is not dict or set(extra_manifest)&set(manifest):
            raise ValueError('snapshot metadata cannot override declared identity or acceptance')
        manifest.update(extra_manifest)
    # Recheck every selected file before creating the archive; refuse mixed snapshots.
    if any(path.read_bytes()!=payload[path.relative_to(root).as_posix()] for path in paths):
        raise ValueError('public source changed during snapshot')
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as bundle:
        for name,raw in payload.items():bundle.writestr(name,raw)
        bundle.writestr('MANIFEST.json',json.dumps(manifest,ensure_ascii=False,indent=2).encode('utf-8'))
    digest=hashlib.sha256(output.read_bytes()).hexdigest()
    return dict(archive=str(output),files=len(payload),bytes=output.stat().st_size,sha256=digest,
        version=version,first_seven_stages_accepted=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True);parser.add_argument('--version',required=True)
    args=parser.parse_args();output=Path(args.output).resolve()
    if not output.is_relative_to(ROOT.parent):raise ValueError('workspace output required')
    result=build_bundle(ROOT,output,version=args.version)
    print(json.dumps(result,ensure_ascii=False));return 0


if __name__=='__main__':raise SystemExit(main())
