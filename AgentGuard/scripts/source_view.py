"""Thin Windows-safe entry for the offline source/trace viewer.

Reads one current v6.2/6.3 case record (``run.json``/``result.json`` with
``trace`` + ``sources``) or one team3 tree bundle, verifies the traces it can
verify, and writes a static ``index.html`` plus ``data.json``.  It performs no
model call, no network request, no ledger write and no authority change.

The output directory must not already exist unless ``--force`` is given.  Even
then only a recognisable previous view directory (or an empty directory) is
replaced; any other files make the command refuse instead of deleting evidence.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentguard.provenance.source_view import export_source_view  # noqa: E402

# The workbench pages and their display sidecar are part of a view this CLI
# produced, so --force may replace them.  Nothing else is ever deleted: an
# unrecognised entry still makes the command refuse.
VIEW_FILES = {'index.html', 'graph.html', 'graph-observed.html',
              'workbench-data.json', 'data.json', 'result.json',
              'dag.mmd', 'timeline.mmd'}
VIEW_DIRS = {'native', 'observed'}


def _previous_view(path):
    result = path / 'result.json'
    if not result.is_file():
        return False
    try:
        value = json.loads(result.read_text(encoding='utf-8'))
    except (UnicodeError, ValueError):
        return False
    return type(value) is dict and value.get('schema') == 'team3-source-view-v1'


def _prepare_output(output, *, force):
    if not output.exists():
        return
    if not force:
        raise SystemExit('output directory already exists; pass --force to replace a '
                         'previous view directory: ' + str(output))
    if not output.is_dir():
        raise SystemExit('output path is not a directory: ' + str(output))
    entries = list(output.iterdir())
    if not entries:
        output.rmdir()
        return
    if not _previous_view(output):
        raise SystemExit('refusing --force: directory is not a recognised source-view '
                         'output (missing schema team3-source-view-v1 result.json): '
                         + str(output))
    unknown = [entry.name for entry in entries
               if entry.name not in VIEW_FILES and entry.name not in VIEW_DIRS]
    if unknown:
        raise SystemExit('refusing --force: unrecognised entries would be preserved: '
                         + ', '.join(sorted(unknown)))
    for entry in entries:
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    output.rmdir()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Generate an offline HTML/JSON view over verified AgentGuard SDK evidence.')
    parser.add_argument('--evidence', required=True,
                        help='tree-bundle directory, current run.json/result.json, '
                             'or a directory holding one')
    parser.add_argument('--out', required=True, help='fresh output directory')
    parser.add_argument('--run-state', default=None,
                        help='explicit task state when the record does not export one')
    parser.add_argument('--reference-token', nargs=3, metavar=('EXCHANGE', 'FIELD_JSON', 'INDEX'),
                        help='look up a zero-based token index in one verified HTTP field')
    parser.add_argument('--force', action='store_true',
                        help='replace an existing recognised view directory')
    args = parser.parse_args(argv)
    evidence = Path(args.evidence).expanduser().resolve()
    output = Path(args.out).expanduser().resolve()
    if not evidence.exists():
        parser.error('evidence path does not exist: ' + str(evidence))
    if output == evidence or evidence.is_relative_to(output):
        parser.error('output must not contain the evidence it reads')
    query = None
    if args.reference_token is not None:
        exchange, field_json, index_text = args.reference_token
        try:
            field = json.loads(field_json)
            index = int(index_text)
        except (ValueError, RecursionError):
            parser.error('--reference-token requires a JSON field array and an integer index')
        if (not 1 <= len(exchange) <= 256 or type(field) is not list or not 1 <= len(field) <= 16
                or any(type(part) not in (int, str) or type(part) is int and part < 0 for part in field)
                or index < 0):
            parser.error('--reference-token requires an exchange ID, a bounded field path and a nonnegative index')
        query = (exchange, tuple(field), index)
    _prepare_output(output, force=args.force)
    try:
        result = export_source_view(evidence, output, run_state=args.run_state,
                                    reference_token_query=query)
    except ValueError as error:
        print(json.dumps(dict(status='REFUSED', error=str(error)), ensure_ascii=False))
        return 2
    summary = dict(
        status='PASS',
        html=str(output / 'index.html'),
        graph_html=str(output / 'graph.html'),
        data=str(output / 'data.json'),
        result=str(output / 'result.json'),
        renderer_version=result.get('renderer_version'),
        workbench_pages=result.get('workbench_pages'),
        source_format=result['source_format'],
        contexts=result['contexts'], events=result['events'],
        model_calls=result['model_calls'], sources=result['sources'],
        task_state=result['task_state'], case_status=result['case_status'],
        trace_integrity_verified=result['trace_integrity_verified'],
        evidence_complete=result['evidence_complete'],
        provider_tokens=False,
        observed_provider_requests=result['observed_provider_requests'],
        provider_request_evidence=result['provider_request_evidence'],
        ask_pending=result['ask_pending'], unknowns=result['unknowns'],
        gaps=result['gaps'],
        view_data_sha256=result['view_data_sha256'],
        html_sha256=result['html_sha256'])
    if query is not None:
        summary['reference_token_lookup'] = result['reference_token_lookup']
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
