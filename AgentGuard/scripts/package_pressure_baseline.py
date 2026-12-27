"""Fresh v5.2 development handoff; keeps v5.1 packaging/version identity intact."""
from agentguard.infrastructure.resources import resource_path
import argparse
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
REQUIRED=('scripts/package_pressure_baseline.py','scripts/pressure.py','scripts/review_development.py',
    'scripts/revise_development.py','data/v5/development-v52.json','data/v5/conversation-v52.json',
    'data/v5/reviews/v52-reviewed-cases.json','data/v5/reviews/v52-conversation-review.json',
    'data/v5/plans/v52-pressure-r1-20261010.json','data/v5/plans/v52-pressure-r2-20261010.json',
    'docs/history/versions/v5.2.md','scripts/reconcile_effects.py','scripts/framework_acceptance.py',
    'docs/history/v5/12-接口规范与模块契约.md','docs/history/v5/14-v5.2攻击开发与验收.md',
    'docs/history/v5/15-v5.2真实API试跑数据说明.md','docs/history/v5/18-前六阶段框架补齐与验收.md','.env.example')

spec=importlib.util.spec_from_file_location('_agentguard_v51_packaging',Path(__file__).with_name('package_baseline.py'))
legacy=importlib.util.module_from_spec(spec);spec.loader.exec_module(legacy)


def build_bundle(root,output,*,version):
    root=Path(root).resolve(strict=True);output=Path(output).absolute()
    if (output.exists() or not output.parent.is_dir() or output.parent.resolve(strict=True)!=output.parent
            or type(version) is not str or not version.startswith('v5.2-dev.') or len(version)>80):
        raise ValueError('fresh v5.2 developer archive in an unaliased directory required')
    paths=set(legacy.public_files(root));paths.update(resource_path(root, name) for name in REQUIRED)
    for path in paths:
        if not path.is_file() or path.resolve(strict=True)!=path or not path.is_relative_to(root):
            raise ValueError('complete unaliased v5.2 source, entrypoints, plans and interfaces required')
    return legacy._write_bundle(root,output,version=version,paths=tuple(sorted(paths)),
        extra_manifest=dict(stage7_accepted=False,formal_guard_increment=False,
            development_scope='v5.2 stage7 in progress; source handoff is not empirical acceptance'))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True);parser.add_argument('--version',required=True)
    args=parser.parse_args();output=Path(args.output).absolute()
    if not output.is_relative_to(ROOT.parent):raise ValueError('workspace output required')
    print(json.dumps(build_bundle(ROOT,output,version=args.version),ensure_ascii=False));return 0


if __name__=='__main__':raise SystemExit(main())
