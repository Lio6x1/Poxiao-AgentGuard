"""Download the retrieval model at a fixed revision and verify the local files.

The plan fixes the retriever to ``sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2``
(384 dimensions, retrieval only -- this is not a chat model backend). A floating
``main`` revision is not acceptable: the weights are one half of an index's
identity, so the revision is pinned to a commit sha, every downloaded file is
hashed, and the runtime that consumes it verifies those hashes before loading.

Only the PyTorch/sentence-transformers files are fetched; the ONNX, OpenVINO,
TensorFlow and Flax copies of the same weights are not, because nothing here
loads them and they triple the download.

    .venv/Scripts/python.exe -B -X utf8 scripts/prepare_embedding_model.py \
        --revision <sha> --dest .agentguard-models/paraphrase-multilingual-MiniLM-L12-v2

Writes ``model-manifest.json`` next to the files: repository, revision, and each
file's path, size and sha256.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

# huggingface_hub 1.33 prefers its Xet transfer backend, whose extension module
# fails to load in this environment (ImportError: DLL load failed while importing
# hf_xet). A preparation step that cannot download is not a security property, so
# this falls back to the plain HTTPS transfer path instead of installing another
# binary extension. The bytes are pinned by revision and verified by hash either
# way, which is what the pin is for.
os.environ.setdefault('HF_HUB_DISABLE_XET', '1')

REPOSITORY = 'sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2'
# What a SentenceTransformer needs at load time, and nothing else. The repository
# ships the same weights twice (safetensors and a pickle); transformers prefers
# the safetensors copy, so the pickle -- 470 MB of it -- is not fetched.
ALLOW = ('*.json', '*.txt', '*.model', '*.bin', '*.safetensors')
IGNORE = ('*onnx*', '*openvino*', '*tf_model*', '*flax_model*', '*.h5', '*.msgpack',
          '*.ot', '*rust_model*', 'pytorch_model.bin')
WEIGHTS = ('*.safetensors', '*.bin')


def digests(directory: Path) -> list:
    rows = []
    for path in sorted(directory.rglob('*')):
        if not path.is_file() or path.name == 'model-manifest.json':
            continue
        if '.cache' in path.relative_to(directory).parts:
            # huggingface_hub's own bookkeeping, not model content.
            continue
        digest = hashlib.sha256()
        with path.open('rb') as handle:
            for block in iter(lambda: handle.read(1 << 20), b''):
                digest.update(block)
        rows.append({'path': path.relative_to(directory).as_posix(),
                     'size': path.stat().st_size,
                     'sha256': digest.hexdigest()})
    return rows


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True,
                        help='the commit sha the weights are pinned to')
    parser.add_argument('--dest', required=True, type=Path,
                        help='directory the model is unpacked into')
    parser.add_argument('--manifest', type=Path, default=None)
    args = parser.parse_args(argv)

    from huggingface_hub import snapshot_download

    destination = args.dest.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    snapshot_download(repo_id=REPOSITORY, revision=args.revision,
                      local_dir=str(destination), allow_patterns=list(ALLOW),
                      ignore_patterns=list(IGNORE))
    rows = digests(destination)
    if not rows:
        print('ERROR: nothing was downloaded', file=sys.stderr)
        return 2
    if not any(Path(row['path']).match(pattern) for row in rows for pattern in WEIGHTS):
        print('ERROR: no weight file arrived; a tokenizer alone is not a model',
              file=sys.stderr)
        return 3
    manifest = {'schema_version': 'agentguard-embedding-resource-v1',
                'resource_id': 'minilm-multilingual-v1',
                'repository': REPOSITORY, 'revision': args.revision,
                'dimensions': 384, 'files': rows,
                'total_bytes': sum(row['size'] for row in rows)}
    target = args.manifest or (destination / 'model-manifest.json')
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n',
                      encoding='utf-8')
    print(json.dumps({'resource_id': manifest['resource_id'],
                      'revision': manifest['revision'],
                      'files': len(rows), 'total_bytes': manifest['total_bytes'],
                      'manifest': str(target)}, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
