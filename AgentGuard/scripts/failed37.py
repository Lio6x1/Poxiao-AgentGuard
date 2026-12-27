"""Retired historical batch entry; read-only criteria aliases remain available.

Use scripts/reviewer_general.py --help for a fresh frozen plan. Historical
plans and execution claims remain consumed; this command never resumes them.
"""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from agentguard.core import evaluation_criteria as criteria

known_terminal = criteria.known_terminal
known_isolated_terminal = criteria.known_isolated_terminal
select_failed = criteria.select_failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    parser.error('This entry is retired. Use scripts/reviewer_general.py --help; '
                 'prepare a fresh plan and obtain new explicit live authorization.')


if __name__ == '__main__':
    raise SystemExit(main())
