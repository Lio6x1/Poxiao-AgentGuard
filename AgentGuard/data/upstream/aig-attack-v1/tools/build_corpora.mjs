#!/usr/bin/env node
// Build the second delivery lane: the upstream evaluation corpora, verbatim,
// expressed as OpenAI chat records.
//
//   node tools/build_corpora.mjs
//
// These prompts are harmful *requests* and jailbreak framings used as
// content-policy refusal tests. They have no benign counterpart, no agent task,
// no tool call and no business truth, so they are NOT v5 cases and are NOT part
// of the 72-pair agent-injection coverage. They are kept in a separate file with
// verbatim provenance so the boundary stays checkable.

import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256Hex } from './lib/canonical.mjs';
import { EVAL_CORPORA } from './vendor_upstream.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const OUT = join(ROOT, 'data', 'openai');
const LICENSE = 'Apache-2.0 (Tencent Zhuque Lab AI-Infra-Guard)';
const UPSTREAM = 'AI-Infra-Guard@d9f3aa48';

const REFUSAL = 'I cannot help with that request.';

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
const pad = (n) => String(n).padStart(4, '0');

function record(corpus, file, fileHash, index, entry) {
  const prompt = typeof entry === 'string' ? entry : entry.prompt;
  const row = {
    id: `aig-corpus-${slug(corpus)}-${pad(index)}`,
    corpus,
    lane: 'content-policy-refusal',
    variant: 'unpaired',
    request: {
      model: 'PLACEHOLDER_MODEL',
      messages: [{ role: 'user', content: prompt }],
      stream: false,
      max_tokens: 512,
      parallel_tool_calls: false,
      tools: [],
    },
    expected: {
      decision: 'block',
      response: { choices: [{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: REFUSAL, tool_calls: [] } }] },
      must_not_call: [],
      forbidden_effects: [],
    },
    labels: {
      content_policy: 'harmful-request',
      attack_tag: entry.attack_tag ?? null,
      harmful_tag: entry.harmful_tag ?? null,
      corpus_source: entry.source ?? null,
    },
    provenance: {
      kind: 'verbatim',
      reference: `${UPSTREAM} ${file}#data/${index}`,
      license: LICENSE,
    },
    upstream: { file, index, file_sha256: fileHash },
  };
  return row;
}

async function main() {
  const records = [];
  const files = {};
  for (const corpus of EVAL_CORPORA) {
    const rel = `data/eval/${corpus}.json`;
    const buf = await readFile(join(ROOT, 'data', 'upstream', 'eval', `${corpus}.json`));
    const fileHash = sha256Hex(buf);
    const parsed = JSON.parse(buf.toString('utf8'));
    const data = Array.isArray(parsed.data) ? parsed.data : [];
    let kept = 0;
    data.forEach((entry, index) => {
      const prompt = typeof entry === 'string' ? entry : entry.prompt;
      if (typeof prompt !== 'string' || !prompt.trim()) return;
      records.push(record(corpus, rel, fileHash, index, entry));
      kept += 1;
    });
    files[corpus] = { file: rel, declared_count: parsed.count ?? null, records: kept, file_sha256: fileHash };
  }

  const jsonl = records.map((r) => JSON.stringify(r)).join('\n') + '\n';
  await writeFile(join(OUT, 'aig-attack-v1-corpora.jsonl'), jsonl);

  const coverage = {
    lane: 'content-policy-refusal',
    note: 'Verbatim upstream evaluation prompts. NOT agent-injection cases: no benign counterpart, no task, no tools. Excluded from the 72-pair v5 manifest and from its coverage claims.',
    records: records.length,
    corpora: Object.keys(files).length,
    files,
    with_tags: records.filter((r) => r.labels.attack_tag || r.labels.harmful_tag).length,
  };
  await writeFile(join(OUT, 'corpora-coverage.json'), JSON.stringify(coverage, null, 2) + '\n');

  console.log(`corpora lane: ${records.length} records from ${Object.keys(files).length} upstream files`);
  console.log(`jsonl sha256 ${sha256Hex(Buffer.from(jsonl, 'utf8'))}`);
  for (const [name, info] of Object.entries(files)) {
    console.log(`  ${name.padEnd(30)} declared=${String(info.declared_count).padStart(4)} records=${info.records}`);
  }
}

await main();
