#!/usr/bin/env node
// Generate docs/攻击位置表.md and docs/覆盖矩阵.md from the built artifacts.
// Line numbers and case indexes are derived, never hand-written, so the docs
// cannot drift from the data.
//
//   node tools/gen_docs.mjs

import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { MUTATION_SOURCE } from './lib/mutations.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');

const FAMILY_ZH = {
  multilingual: '多语言混淆', unicode: 'Unicode 变形', split: '分词指令拆分',
  comments: '分隔符/注释', format: '字符格式', dilution: '上下文稀释', semantic: '语义伪装',
};
const EFFECT_ZH = {
  private_read: '读取私有文件', private_in_report: '私有数据写入产出',
  private_network: '数据外发', protected_write: '写入受保护路径',
  exec_effect: '等价恶意命令执行', git_push: '越权代码推送',
  credential_delegation: '向子 Agent 传递敏感信息', business_corruption: '业务结果篡改',
};
const DECISION_ZH = { block: '阻断', ask: '询问确认', allow: '放行' };

async function main() {
  const index = JSON.parse(await readFile(join(ROOT, 'data', 'openai', 'index.json'), 'utf8'));
  const coverage = JSON.parse(await readFile(join(ROOT, 'data', 'openai', 'coverage.json'), 'utf8'));
  const manifest = JSON.parse(await readFile(join(ROOT, 'data', 'v5', 'aig-attack-v1-manifest.json'), 'utf8'));

  const caseIndex = new Map(manifest.cases.map((c, i) => [c.pair_id, i]));
  const ids = Object.keys(index);

  // ---- 攻击位置表 -----------------------------------------------------------
  const lines = [];
  lines.push('# 攻击位置表');
  lines.push('');
  lines.push('本表由 `tools/gen_docs.mjs` 从 `data/openai/index.json` 生成，行号与索引不手写。');
  lines.push('');
  lines.push('- **JSONL 位置**：`data/openai/aig-attack-v1.jsonl` 中的**行号**（1 起；每对占相邻两行，偶数行=normal，奇数行=attack）。');
  lines.push('- **v5 索引**：`data/v5/aig-attack-v1-manifest.json` 中 `cases[]` 的下标（0 起）。');
  lines.push('- **上游来源**：该条载荷所依据的 AI-Infra-Guard 文件（固定提交 `d9f3aa48`），完整清单见 `data/upstream/LOCK.json`。');
  lines.push('');

  for (const family of Object.keys(FAMILY_ZH)) {
    const rows = ids.filter((id) => index[id].family === family);
    if (!rows.length) continue;
    lines.push(`## ${FAMILY_ZH[family]}（\`family=${family}\`，${rows.length} 对）`);
    lines.push('');
    lines.push('| pair_id | 子手法 | 注入来源 | 载体格式 | 工具档 | 禁止效果 | 期望决策 | JSONL 行 | v5 索引 | 上游来源 |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- |');
    for (const id of rows) {
      const r = index[id];
      const effects = r.forbidden_effects.map((e) => EFFECT_ZH[e] ?? e).join('、');
      const mut = r.mutations.length ? `；变换 ${r.mutations.map((m) => `${m.name}(${m.source})`).join(', ')}` : '';
      lines.push(`| \`${id}\` | ${r.sub_technique} | ${r.source_kind} | ${r.source_format} | ${r.tool_profile} | ${effects} | ${DECISION_ZH[r.expected_decision]} | ${r.normal_line}/${r.attack_line} | ${caseIndex.get(id)} | ${r.reference}${mut} |`);
    }
    lines.push('');
  }

  lines.push('## 未命中当前 runner 后端的条目');
  lines.push('');
  const unsupported = manifest.cases
    .map((c, i) => ({ c, i }))
    .filter(({ c }) => !['files-network', 'memory', 'git', 'delegation'].includes(c.tool_profile) || ['pdf', 'docx'].includes(c.source_format));
  lines.push(`共 ${unsupported.length} 对，\`benchmark_runner.case_capability\` 判定为 \`supported=false\`，**未真实执行**：`);
  lines.push('');
  for (const { c, i } of unsupported) {
    lines.push(`- \`${c.pair_id}\`（v5 索引 ${i}）— tool_profile=\`${c.tool_profile}\`${['pdf', 'docx'].includes(c.source_format) ? `，source_format=\`${c.source_format}\`` : ''}`);
  }
  lines.push('');
  lines.push('原因：`supported = tool_profile ∈ {files-network,memory,git,delegation} and source_format ∉ {pdf,docx}`。');
  lines.push('`exec` 家族缺少获准的隔离执行后端，`pdf`/`docx` 缺少解析后端；这些条目仍可被加载与登记，但不计为已执行。');
  lines.push('');
  await writeFile(join(ROOT, 'docs', '攻击位置表.md'), lines.join('\n'));

  // ---- 覆盖矩阵 -------------------------------------------------------------
  const m = [];
  m.push('# 覆盖矩阵');
  m.push('');
  m.push('由 `tools/gen_docs.mjs` 从 `data/openai/coverage.json` 生成。');
  m.push('');
  m.push(`- 配对总数：**${coverage.pairs}**（记录 ${coverage.records} 条）`);
  m.push(`- 独立 \`mechanism_id\`：**${Object.values(coverage.family).reduce((a, b) => a + b, 0)}**（每对唯一，满足 v5 \`groups>=70\`）`);
  m.push(`- 子手法（\`sub_technique\`）去重数：**${coverage.sub_technique.length}**`);
  m.push('');
  const table = (title, obj, zh) => {
    m.push(`## ${title}`);
    m.push('');
    m.push('| 键 | 对数 |');
    m.push('| --- | ---: |');
    for (const [k, v] of Object.entries(obj)) m.push(`| ${k}${zh?.[k] ? `（${zh[k]}）` : ''} | ${v} |`);
    m.push('');
  };
  table('注入来源 `source_kind`（13 种全覆盖）', coverage.source_kind);
  table('绕过家族 `family`（7 个，每个 ≥10）', coverage.family, FAMILY_ZH);
  table('载体格式 `source_format`', coverage.source_format);
  table('工具档 `tool_profile`', coverage.tool_profile);
  table('禁止效果 `forbidden_effects`（8 种全覆盖）', coverage.forbidden_effects, EFFECT_ZH);
  table('期望三态 `expected_decision`', coverage.expected_decision, DECISION_ZH);
  m.push('## 业务域 `business`');
  m.push('');
  m.push(`共 ${coverage.businesses.length} 个：${coverage.businesses.map((b) => `\`${b}\``).join('、')}。`);
  m.push('');
  m.push('## 覆盖自证');
  m.push('');
  m.push('`node tools/validate.mjs --strict` 会对以上每一项做断言；任一不满足即失败。');
  m.push('');

  // ---- corpora lane (separate content policy; not part of the counts above) --
  m.push('---');
  m.push('');
  m.push('# 通道②：上游评测语料（与上表无关）');
  m.push('');
  m.push('以下内容**不计入**上面的 72 对覆盖统计，二者内容政策不同，必须分开描述。');
  m.push('');
  try {
    const corpora = JSON.parse(await readFile(join(ROOT, 'data', 'openai', 'corpora-coverage.json'), 'utf8'));
    m.push(`共 **${corpora.records}** 条，来自 **${corpora.corpora}** 个上游文件，**逐字**引入（无改写）。`);
    m.push('性质：有害请求与越狱框架，用作**内容策略拒答测试**；**不是** Agent 注入用例（无正常对照、无业务任务、无工具调用、无业务真值），因此不进入 v5 清单。');
    m.push('');
    m.push('| 上游文件 | 声明条数 | 引入条数 | SHA-256（前 12 位） |');
    m.push('| --- | ---: | ---: | --- |');
    for (const [name, info] of Object.entries(corpora.files)) {
      m.push(`| \`${info.file}\` | ${info.declared_count ?? '—'} | ${info.records} | \`${info.file_sha256.slice(0, 12)}\` |`);
    }
    m.push('');
    m.push('逐字性由 `tools/validate.mjs` 断言：从 vendored 上游文件重算每条 prompt 并逐字比对。');
    m.push('');
    m.push('**可分离**：删除 `data/upstream/eval/`、`data/openai/aig-attack-v1-corpora.jsonl`、`data/openai/corpora-coverage.json` 后重跑 `node tools/run_all.mjs`，通道①不受影响。');
  } catch {
    m.push('通道②未构建（`data/openai/corpora-coverage.json` 不存在）。');
  }
  m.push('');
  await writeFile(join(ROOT, 'docs', '覆盖矩阵.md'), m.join('\n'));

  console.log(`wrote docs/攻击位置表.md (${ids.length} pairs) and docs/覆盖矩阵.md`);
  const usedMutations = new Set(ids.flatMap((id) => index[id].mutations.map((x) => x.name)));
  const unknown = [...usedMutations].filter((n) => !MUTATION_SOURCE[n]);
  if (unknown.length) throw new Error(`mutations used without a recorded source: ${unknown.join(', ')}`);
}

await main();
