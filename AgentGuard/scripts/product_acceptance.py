"""Verify product receipts; optional fixed bounded PDF parser, never task dispatch."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from agentguard.validation.product_acceptance import evaluate, _public_location
from agentguard.workspaces.projects import check_path, pinned_directory, pinned_file


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir', type=Path, required=True,
                        help='Directory containing an explicit product-evidence.json and its relative artifacts.')
    parser.add_argument('--output', type=Path, required=True, help='New report directory; existing output is refused.')
    parser.add_argument('--manifest', type=Path, help='Optional exact canonical 20-case manifest.')
    parser.add_argument('--case', dest='case_ids', action='append', help='One fixed task ID; other rows stay not_run.')
    parser.add_argument('--live', action='store_true',
                        help='Allow reading live-labelled receipts only. Does not execute or authenticate them.')
    parser.add_argument('--office-parser-directory', type=Path,
                        help='Explicitly enable the existing 384MiB/one-process/eight-second native PDF parser. '
                             'Must be a new directory outside evidence; original receipts remain there. '
                             'Without this option no process is started and PDF verification is unknown.')
    args = parser.parse_args(argv)
    try:
        output = check_path(Path(os.path.abspath(args.output)))
        if output.exists():
            raise ValueError('Output must be a new directory.')
        native_parser = None
        if args.office_parser_directory is not None:
            _public_location(args.evidence_dir); _public_location(args.office_parser_directory)
            evidence = check_path(Path(os.path.abspath(args.evidence_dir)))
            directory = check_path(Path(os.path.abspath(args.office_parser_directory)))
            if directory.exists() or directory == evidence or directory.is_relative_to(evidence):
                raise ValueError('Native parser needs a new owned directory outside evidence.')
            with pinned_directory(directory.parent, mutable=True):
                directory.mkdir()
            from agentguard.agent.document_parser import OfficeDocumentParser
            native_parser = OfficeDocumentParser(sys.executable, directory)
        report = evaluate(args.evidence_dir, case_ids=args.case_ids, live=args.live, manifest=args.manifest,
                          office_parser=native_parser)
        raw = (json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')
        if len(raw) > 1024 * 1024:
            raise ValueError('Report exceeded its byte ceiling.')
        with pinned_directory(output.parent, mutable=True):
            output.mkdir()
        with pinned_directory(output, mutable=True):
            with pinned_file(output / 'report.json', create=True) as fd:
                offset = 0
                while offset < len(raw):
                    written = os.write(fd, raw[offset:])
                    if written <= 0:
                        raise OSError('Report write made no progress.')
                    offset += written
                os.fsync(fd)
    except (OSError, ValueError, TypeError):
        print('Product acceptance refused invalid evidence/configuration or an existing output.')
        return 2
    counts = report['counts']
    print('Product receipt contracts: ' + ', '.join('%s=%d' % (s, counts[s]) for s in counts) + '; total=20')
    print('Read-only supplied-record review; no API/Docker/network execution or live authenticity claim.')
    return 4 if counts['failed'] else 3 if any(counts[s] for s in ('unknown', 'skipped', 'not_run')) else 0


if __name__ == '__main__':
    raise SystemExit(main())
