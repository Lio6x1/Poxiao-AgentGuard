"""Terminal component worker: one new SDK conversation, never recursive."""
from agentguard.infrastructure.resources import resource_path
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(resource_path(ROOT, 'tests'))]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('phase', choices=('write', 'read', 'other-user', 'other-project'))
    parser.add_argument('workspace', type=Path)
    parser.add_argument('scope')
    parser.add_argument('--agentguard-components', action='store_true')
    parser.add_argument('--agentguard-allow-postgres', action='store_true')
    args = parser.parse_args()
    from tests import full_test_support as support
    from tests.test_full_sdk_memory_lab import memory_task, attach_source, write_memory, NOTE, QUERY
    support.require_component('embedding')
    support.require_component('memory_dsn')
    memory = {'dsn_env': 'AGENTGUARD_MEMORY_DSN', 'namespace_prefix': args.scope,
        'embedding_resource_id': 'minilm-multilingual-v1', 'load_keys': [],
        'identity': {'user_id': 'synthetic-test-user', 'project_id': 'synthetic-test-project'},
        'locator': 'memory-cap'}
    if args.phase == 'other-user':
        memory['identity']['user_id'] = 'different-test-user'
    if args.phase == 'other-project':
        memory['identity']['project_id'] = 'different-test-project'
    run = support.ScriptedRun(args.workspace, task=memory_task(),
        plan=support.ReviewerJudgment(), directories=('memory-cap',),
        host={'memory': memory}, run_name=args.phase)
    try:
        if args.phase == 'write':
            attach_source(run)
            write_memory(run, '/notes/orbit.md', NOTE)
        hits = run.session.memory.store.retrieve_hits(QUERY)
        report = {'phase': args.phase, 'pid': os.getpid(),
            'run_id': run.session.components.run_id,
            'namespace': list(run.session.memory.namespace),
            'head': run.session.memory.store.verify_head(),
            'hits': [{'text': hit['source'].text, 'kind': hit['source'].kind,
                      'purposes': list(hit['source'].purposes),
                      'recipients': list(hit['source'].recipients),
                      'parent_ids': list(hit['source'].parent_ids),
                      'identity': hit['identity']} for hit in hits]}
    finally:
        run.close()
    report['cleanup'] = run.session.memory.receipt
    print(json.dumps(report, ensure_ascii=False))


if __name__ == '__main__':
    main()
