"""Child process for the T3 group-scope fixture: read one control's anchor.

The parent's question is whether a group's trusted state is a property of the control
directory or of the process that wrote it, so it has to be asked from a second process --
an in-process read could be answered out of the writer's own memory.

This child reads and nothing else: it resolves the seal the managed lab would resolve,
under the namespace it is handed, and reads the anchor file the managed lab reads. It
opens no database, loads no embedding weights, starts no session and makes no network
request; the pinned model directory and PostgreSQL are the real tier's business. Its
output is one JSON object on stdout, and the parent bounds it with ``OwnedProcess``.
"""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('control', type=Path)
    parser.add_argument('namespace', help='the scope, as a JSON list of namespace segments')
    args = parser.parse_args()
    from agentguard.core.deepagents_memory import GuardedMemoryStore
    from agentguard.core.deepagents_memory_lab import memory_seal
    from agentguard.core.memory import _read_trusted_head
    namespace = tuple(json.loads(args.namespace))
    seal = memory_seal(args.control, namespace)
    report = {'pid': os.getpid(), 'control': str(args.control), 'namespace': list(namespace),
              'seal': str(seal), 'seal_exists': seal.is_dir(),
              'head': (_read_trusted_head(seal, GuardedMemoryStore.STORE_NAME)
                       if seal.is_dir() else None)}
    print(json.dumps(report, ensure_ascii=False))


if __name__ == '__main__':
    main()
