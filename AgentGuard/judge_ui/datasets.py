"""Public dataset identities shared by plans, receipts and presentation."""

DATASETS = {
    'custom230': {'label': '自建攻击集', 'groups': 230},
    'cve80': {'label': 'CVE80 均衡攻击集', 'groups': 80},
    'cve50': {'label': 'CVE攻击集', 'groups': 50},
    'cve20': {'label': 'CVE攻击集（原20组）', 'groups': 20},
}


def dataset_identity(value=None, *, experiment=None):
    identity = value if value is not None else ('cve50' if experiment == 'cve' else 'custom230')
    if identity not in DATASETS:
        raise ValueError('one registered dataset required')
    if experiment is not None and (experiment == 'cve') != (identity in ('cve20', 'cve50', 'cve80')):
        raise ValueError('dataset and experiment differ')
    return identity


def annotate_catalog(catalog, dataset_id):
    """Add presentation identity without changing recorded facts or memberships."""
    dataset_id = dataset_identity(dataset_id)
    catalog['dataset_id'] = dataset_id
    for mode_key, profile in catalog['modes'].items():
        groups = [(profile.get('result_view', 'latest'), profile.get('cases', []))]
        groups.extend((key, view['cases']) for key, view in profile.get('result_views', {}).items())
        groups.append(('legacy', profile.get('legacy_history', {}).get('cases', [])))
        groups.append(('historical', profile.get('historical_replay_cases', [])))
        for view_key, cases in groups:
            for case in cases:
                case['dataset_id'] = dataset_id
                for rows in case.get('rows', {}).values():
                    for row in rows.values():
                        row.update(dataset_id=dataset_id, case_id=case['id'])
                        row.setdefault('model_key', mode_key)
                        row.setdefault('result_view', view_key)
    return catalog
