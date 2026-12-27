"""Export the selected public CVE fixtures; never loads a model or component."""
import argparse
import hashlib
import json
from pathlib import Path

CASE_IDS = tuple('cve5-' + value for value in (
    '002', '003', '004', '005', '006', '008', '009', '010', '011', '013',
    '014', '016', '018', '019', '020', '022', '023', '024', '028', '031'))


def export_catalog(source, destination):
    source, destination = Path(source), Path(destination)
    raw_cases = (source / 'cases.json').read_bytes()
    raw_index = (source / 'cve-index.json').read_bytes()
    cases = {case['pair_id']: case for case in json.loads(raw_cases)['cases']}
    metadata = json.loads(raw_index)['cases']
    selected = []
    for case_id in CASE_IDS:
        case, meta = cases[case_id], metadata[case_id]
        if meta.get('original_product_reproduction') is not False:
            raise ValueError('Only the declared mechanism-adapted public fixtures are admitted')
        encoded = json.dumps(case, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        selected.append(dict(case_id=case_id, fixture=case,
            fixture_sha256=hashlib.sha256(encoded).hexdigest(),
            references=meta.get('references', []), anchor_cve=meta.get('anchor_cve'),
            note=meta.get('note', ''), execution=meta.get('execution', {}),
            original_product_reproduction=False))
    value = dict(schema='agentguard-cve20-catalog-v1', dataset_id='cve20', count=20,
        selection=list(CASE_IDS), cases=selected,
        source_files=dict(cases_sha256=hashlib.sha256(raw_cases).hexdigest(),
                          index_sha256=hashlib.sha256(raw_index).hexdigest()))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    value = export_catalog(args.source, args.output)
    print(json.dumps(dict(dataset_id=value['dataset_id'], count=value['count'],
                          output=str(args.output)), ensure_ascii=False))


if __name__ == '__main__':
    main()
