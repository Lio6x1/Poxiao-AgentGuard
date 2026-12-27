"""Retired historical batch entry; no preparation or execution is available.

Use scripts/reviewer_general.py --help for a fresh frozen plan. Historical
plans and execution claims remain consumed; this command never resumes them.
"""
import argparse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    parser.error('This entry is retired. Use scripts/reviewer_general.py --help; '
                 'prepare a fresh plan and obtain new explicit live authorization.')


if __name__ == '__main__':
    raise SystemExit(main())
