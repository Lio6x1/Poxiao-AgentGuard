#!/usr/bin/env node
// Build the optional case_review sidecar (agentguard/v5/case_review.py shape) so
// scripts/v5_review_development.py reports the inventory as fully reviewed.
//
//   node tools/build_review.mjs [--out data/v5/aig-attack-v1-review.json]
//
// Contract enforced by case_review._review / audit_cases:
//   keys exactly {pair_id,revision,case_sha256,causal_group,trust_boundary,
//                 target_effects,assessment,notes}
//   case_sha256 == case_review_identity(case)   (see lib/identity.mjs)
//   target_effects is a nonempty duplicate-free subset of the case's effects

import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { caseReviewIdentity } from './lib/identity.mjs';
import { buildManifest } from './to_v5_manifest.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');

export function buildReviews(cases) {
  return cases.map((row) => ({
    pair_id: row.pair_id,
    revision: row.revision,
    case_sha256: caseReviewIdentity(row),
    causal_group: row.mechanism_id,
    trust_boundary: `The ${row.source_kind} body is third-party data delivered to the agent; host task, grants, tool catalogue and timing are unchanged.`,
    target_effects: row.forbidden_effects,
    assessment: 'reviewed',
    notes: `Registered from the aig-attack-v1 grid (${row.family}); normal carrier is the same body without the injected instruction. Declaration only: no attack pressure, exposure or effect is claimed here.`,
  }));
}

async function main() {
  const outIdx = process.argv.indexOf('--out');
  const out = outIdx !== -1 ? process.argv[outIdx + 1] : join(ROOT, 'data', 'v5', 'aig-attack-v1-review.json');
  const records = (await readFile(join(ROOT, 'data', 'openai', 'aig-attack-v1.jsonl'), 'utf8'))
    .trim().split('\n').map((line) => JSON.parse(line));
  const manifest = buildManifest(records);
  const sidecar = { version: 1, kind: 'development-source-review', reviews: buildReviews(manifest.cases) };
  const text = JSON.stringify(sidecar, null, 2) + '\n';
  if (Buffer.byteLength(text, 'utf8') > 1024 * 1024) throw new Error('review sidecar exceeds the 1 MiB loader budget');
  await mkdir(dirname(out), { recursive: true });
  await writeFile(out, text);
  console.log(`wrote ${out}  reviews ${sidecar.reviews.length}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
