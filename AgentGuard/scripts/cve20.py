"""Check the 20 public CVE20 cases and preview their conditions offline."""
import argparse
import json
from pathlib import Path

from scripts.cve20_runtime.api import OFFLINE_ONLY, prepare_plan, run_plan, validate_plan
from scripts.cve20_runtime.layout import read_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'inspect', 'run'), metavar='{prepare,inspect}', help='Offline preview only')
    parser.add_argument('--project', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--mode', choices=('deepseek',), default='deepseek')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--case')
    group.add_argument('--plan', type=Path, help='Check an existing offline plan')
    parser.add_argument('--ask-policy', choices=('simulate-human', 'manual', 'auto-reject', 'legacy-stop'),
                        default='simulate-human')
    parser.add_argument('--output', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--execute', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.action == 'run' or args.execute or args.output:
        parser.error(OFFLINE_ONLY)
    try:
        plan = (read_json(args.plan) if args.plan else dict(
            dataset_id='cve20', mode=args.mode, case_id=args.case, ask_policy=args.ask_policy))
        result = prepare_plan(args.project, plan)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
