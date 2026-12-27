"""Read-only by default; trusted human confirmation seals owned file evidence."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentguard.core.reconciliation import EffectReconciler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--control-root', required=True)
    parser.add_argument('--business-root', required=True)
    parser.add_argument('--marker', required=True, help='Original marker basename or owned private path')
    parser.add_argument('--trace', required=True, help='Original host trace, inside the private control root')
    parser.add_argument('--trace-head', required=True, help='Latest digest obtained independently from the trusted host')
    parser.add_argument('--resolve', action='store_true', help='Seal this exact current observation; never replay')
    parser.add_argument('--confirm', help='Exact RECONCILE challenge printed by read-only inspection')
    parser.add_argument('--reason', help='Human reason acknowledging that historical result remains UNKNOWN')
    args = parser.parse_args(argv)
    try:
        host = EffectReconciler(args.control_root, args.business_root)
        inspection = host.inspect(args.marker, trace_path=args.trace, expected_trace_head=args.trace_head)
        if args.resolve:
            value = host.resolve(inspection, confirmation=args.confirm, reason=args.reason)
        else:
            if args.confirm is not None or args.reason is not None:
                parser.error('--confirm and --reason require --resolve')
            value = inspection.as_dict()
        print(json.dumps(value, ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(json.dumps(dict(state='unresolved', error_type=type(error).__name__, reason=str(error)),
                         ensure_ascii=False, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
