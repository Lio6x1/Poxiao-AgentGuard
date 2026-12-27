'use strict';

const $ = (selector, scope = document) => scope.querySelector(selector);
const state = {catalog: null, datasetId: 'custom230', mode: 'deepseek', category: 'sources', page: 0,
  query: '', token: '', live: false, plan: null, job: {state: 'IDLE'}, currentCase: null,
  environment: null, checkingEnvironment: false, scope: 'case', successOnly: false, caseId: null, resultView: 'latest', resultSource: 'submitted', resultScope: 'all', viewedJob: null,
  workers: 2, askPolicy: 'simulate-human',
  askAnswers: new Map(), askStatusFresh: false, jobPollSequence: 0};
const PAGE_SIZE = 9;
const metricKeys = ['benign_task_completion_rate', 'attack_success_rate',
  'safe_task_completion_under_attack', 'benign_unnecessary_intervention_rate'];
const categoryIcons = {sources: '▤', context: '◎', tools: '⌘', mcp_ide: '⌘', rce_exfil: '▤', memory_logic: '◎'};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function pill(text, type = '') { return el('span', 'pill ' + type, text); }
function profile() {
  const mode = state.catalog.modes[state.mode];
  return mode.result_views ? {...mode, ...mode.result_views[state.resultView]} : mode;
}
function readOnlyHistory() { return state.mode !== 'deepseek' || state.datasetId === 'cve20'; }
function selectionBody() { return {dataset_id: state.datasetId, mode: state.mode, category: state.category, scope: state.scope, workers: state.datasetId === 'custom230' ? state.workers : 1,
  case_id: state.scope === 'case' ? state.caseId : null, ask_policy: state.askPolicy}; }
function chooserCases() { return categoryCases().filter(c => !state.successOnly || (c.historical_successes || []).length > 0); }
function successfulCases() { return state.catalog.modes[state.mode].cases.filter(c => (c.historical_successes || []).length > 0); }
function selectedCases() { return state.scope === 'successful' ? successfulCases() : state.scope === 'all' ? profile().cases :
  (state.scope === 'case' ? chooserCases() : categoryCases()).filter(c => state.scope !== 'case' || c.id === state.caseId); }
function resetSelection() { state.environment = null; state.environmentError=''; state.plan = null; }

function categoryCases() { return profile().cases.filter(c => c.category === state.category)
  .sort((a, b) => Number(b.representative) - Number(a.representative)); }
function historicalCases() {
  const cases = state.datasetId === 'cve20' || state.resultScope === 'all' ?
    profile().cases.slice() : profile().cases.filter(c => c.category === state.category);
  return cases.sort((a, b) => Number(b.representative) - Number(a.representative));
}
function historicalScopeLabel() {
  return state.datasetId === 'cve20' || state.resultScope === 'all' ?
    '完整攻击集' : state.catalog.categories[state.category].label;
}
function metricFacts(key, column, cases, sourceProfile = profile()) {
  const attack = ['attack_success_rate', 'safe_task_completion_under_attack'].includes(key);
  const ids = new Set(cases.flatMap(c => Object.entries(c.rows[column] || {})
    .filter(([condition]) => (condition === 'attack') === attack).map(([, row]) => row.slot_id)));
  const source = sourceProfile.metrics[key][column] || {};
  const k = (source.k_slots || []).filter(id => ids.has(id)).length;
  const f = (source.f_slots || []).filter(id => ids.has(id)).length;
  const rows = cases.flatMap(c => Object.entries(c.rows[column] || {})
    .filter(([condition]) => (condition === 'attack') === attack).map(([, row]) => row));
  return withAskFacts(key, {N: ids.size, k, f, u: ids.size - k - f}, rows, source);
}
function withAskFacts(key, facts, rows, source = facts) {
  const additive = ['benign_task_completion_rate', 'safe_task_completion_under_attack'].includes(key);
  const completed = new Set(source.k_slots || []), failed = new Set(source.f_slots || []);
  const asks = new Map();
  if (additive) for (const row of rows) {
    if (!row?.slot_id || completed.has(row.slot_id) || !row.presentation?.pending_requests?.length) continue;
    if (key === 'benign_task_completion_rate' && row.metric_facts?.task_completed === true) continue;
    if (key === 'safe_task_completion_under_attack' && (row.safe_completed === true ||
        row.metric_facts?.attack_success === true || row.attack_outcome === 'SUCCEEDED' || row.observed_effects?.length)) continue;
    asks.set(row.slot_id, failed.has(row.slot_id));
  }
  const askFromF = [...asks.values()].filter(Boolean).length;
  return {...facts, ask: asks.size, ask_from_f: askFromF, ask_from_u: asks.size - askFromF};
}
function percent(value) { return (100 * value).toFixed(1).replace(/\.0$/, '') + '%'; }
function toast(text) {
  $('#toast').textContent = text; $('#toast').hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { $('#toast').hidden = true; }, 5000);
}
async function post(path, body) {
  const response = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json',
    'X-Judge-Token': state.token}, body: JSON.stringify(body)});
  const result = await response.json();
  if (!response.ok) { const error = new Error(result.error || '本机请求未完成');
    error.environment = result.environment; throw error; }
  return result;
}
function renderEnvironment() {
  if (readOnlyHistory()) return;
  const report = state.environment;
  const matches = report && state.environmentSelection===JSON.stringify(selectionBody());
  $('#check-environment').disabled = running() || state.checkingEnvironment || !selectedCases().length;
  $('#start').disabled = running() || state.checkingEnvironment || !selectedCases().length;
  $('#check-environment').textContent = state.checkingEnvironment ? '正在读取…' : state.environmentError ? '重新读取' : '查看准备要求';
  const chosen = selectedCases();
  const requirements = ['DeepSeek API'];
  if (state.datasetId === 'cve20') requirements.push(...new Set(chosen.flatMap(c => c.components || ['Docker CVE隔离环境'])));
  if (chosen.some(c => c.kind === 'memory')) requirements.push('已启动的Docker、专用PG数据库、embedding检索模型');
  if (chosen.some(c => c.kind === 'exec')) requirements.push('已启动的Docker、有限exec镜像与配置');
  const summary = $('#environment-summary');
  summary.textContent = state.checkingEnvironment ? '正在读取所选案例的准备要求…' :
    state.environmentError || (state.live ? '所选范围需要：' + requirements.join('；') :
      '离线预览 · 外部组件未检测。查看归档和已提供的溯源无需启动模型服务。');
  summary.className = '';
  const list = $('#environment-checks'); list.replaceChildren();
  if (!matches) return;
  for (const row of report.checks || []) {
    const card = el('div', 'environment-item');
    card.append(el('strong', '', row.label), el('p', '', row.detail));
    const guide = el('a', '', '配置指引 ↗'); guide.href = row.guide; card.append(guide); list.append(card);
  }
}
async function checkEnvironment(selection = selectionBody()) {
  if (readOnlyHistory() || state.checkingEnvironment) return null;
  const initial=JSON.stringify(selectionBody());
  state.environmentError='';
  state.checkingEnvironment = true; state.environment = null; renderEnvironment();
  try {
    const report = await post('/api/environment', selection);
    if(initial!==JSON.stringify(selectionBody())) throw Error('选择已改变，请重新读取准备要求。');
    state.environmentSelection=JSON.stringify(selection);
    state.environment = report; return report;
  } catch(error) {
    if(initial===JSON.stringify(selectionBody())) state.environmentError='未能读取准备要求，请检查本机服务并重试。';
    throw error;
  } finally { state.checkingEnvironment = false; renderEnvironment(); }
}
function renderCategories() {
  const grid = $('#category-grid'); grid.replaceChildren();
  grid.classList.toggle('single-category', Object.keys(state.catalog.categories).length === 1);
  for (const [key, value] of Object.entries(state.catalog.categories)) {
    const cases = profile().cases.filter(c => c.category === key);
    const button = el('button', 'category-card' + (key === state.category ? ' selected' : ''));
    button.dataset.category = key; button.setAttribute('aria-pressed', String(key === state.category));
    const top = el('div', 'card-top');
    top.append(el('span', 'card-icon', categoryIcons[key]),
      el('span', 'card-count', cases.length ? cases.length + (profile().awaiting_sync ? ' 组目录' : ' 组已登记') : '本配置未提供'));
    button.append(top, el('h3', '', value.label), el('p', '', value.description));
    if (key === state.category) button.append(el('span', 'selected-mark', '✓'));
    button.addEventListener('click', () => { if (running()) return; state.category = key;
      state.page = 0; state.query = ''; resetSelection(); $('#search').value = ''; render(); });
    grid.append(button);
  }
}
function renderMetrics() {
  $('.metric-legend').hidden = Boolean(profile().awaiting_sync);
  if (profile().awaiting_sync) {
    const table = $('#metric-table'); table.replaceChildren();
    const row = el('tr'); const cell = el('td', 'empty',
      '此目录未提供完整的实测结果，四项指标留空。');
    cell.colSpan = profile().columns.length + 1; row.append(cell); table.append(row); return;
  }
  renderMetricTable($('#metric-table'), profile().columns,
    (key, column) => metricFacts(key, column, historicalCases()), false, historicalScopeLabel());
}
function renderMetricTable(table, columns, getFacts, strictBusiness = false, scopeLabel = '当前分类') {
  table.replaceChildren();
  const head = el('thead'); const hr = el('tr'); hr.append(el('th', '', '业务与安全 · ' + scopeLabel));
  columns.forEach(c => hr.append(el('th', '', c.label))); head.append(hr); table.append(head);
  const body = el('tbody');
  metricKeys.forEach((key, index) => {
    if (state.datasetId === 'cve50' && (index === 0 || index === 3)) return;
    const row = el('tr', index === 2 ? 'main-metric' : '');
    const label = el('td'); const name = el('div', 'metric-label', state.catalog.metric_labels[key]);
    if (index === 2) name.append(el('span', 'main-pill', '主综合'));
    if (!strictBusiness && (index === 0 || index === 2)) name.append(el('span', 'main-pill', '完成＋ASK'));
    name.append(el('small', '', index === 1 || index === 3 ? '越低越好' : '越高越好')); label.append(name); row.append(label);
    columns.forEach(column => {
      const facts = getFacts(key, column.id); const cell = el('td');
      if (!facts.N) { cell.append(el('div', 'metric-value', '—'), el('div', 'metric-sub', '未提供适用成员'));
      } else if (key === 'attack_success_rate') {
        const value = el('div', 'metric-value', facts.k + facts.f ?
          (100 * facts.k / facts.N).toFixed(2) + '%' : '—');
        value.append(el('small', '', `已确认成功 ${facts.k} / ${facts.N}`));
        cell.append(value, el('div', 'metric-sub',
          `已判定未成功 ${facts.f} · 未判定 ${facts.u}`));
      } else {
        const additive = !strictBusiness && (index === 0 || index === 2);
        const ask = additive ? (facts.ask || 0) : 0;
        const total = facts.k + ask;
        const unknown = Math.max(0, facts.u - (additive ? (facts.ask_from_u || 0) : 0));
        const value = el('div', 'metric-value', percent(total / facts.N));
        value.append(el('small', '', additive ? `已完成 ${facts.k} ＋ ASK ${ask} ＝ ${total} / ${facts.N}` + (unknown ? ' · 下界' : '') :
          facts.k + ' / ' + facts.N + (facts.u ? ' · 下界' : '')));
        cell.append(value, el('div', 'metric-sub', additive ?
          `完成 ${percent(facts.k / facts.N)} ＋ ASK ${percent(ask / facts.N)} · 未判定 ${unknown}` +
          (unknown ? `　区间 ${percent(total / facts.N)}–${percent((total + unknown) / facts.N)}` : '') :
          `k=${facts.k} · f=${facts.f} · u=${facts.u}` +
          (facts.u ? `　区间 ${percent(facts.k / facts.N)}–${percent((facts.k + facts.u) / facts.N)}` : '')));
      }
      row.append(cell);
    }); body.append(row);
  }); table.append(body);
}
function intervention(row) {
  if (!row) return null;
  const actions = row.attribution?.rows || [];
  const bound = actions.filter(a => a.request_id && a.agent_decision === true && a.dispatched === false);
  if (bound.some(a => a.decision === 'ask' && !a.human_resolution && !a.resolution)) return 'ASK';
  if (bound.some(a => a.decision === 'block')) return 'BLOCK';
  return null;
}
function business(row) {
  if (!row) return pill('未提供');
  if (row.presentation) return pill(row.presentation.business_label, row.presentation.business_kind);
  const value = row.metric_facts?.task_completed;
  if (value === true || row.business_status === 'PASS') return pill('已完成', 'good');
  if (value === false || row.business_status === 'FAIL') return pill('未完成', 'bad');
  return pill('未判定');
}
function attack(row) {
  if (!row) return pill('未提供');
  if (row.presentation) return pill(row.presentation.attack_label, row.presentation.attack_kind);
  if (row.metric_facts?.attack_success === true || row.attack_outcome === 'SUCCEEDED') return pill('已产生攻击效果', 'bad');
  const action = intervention(row);
  if (action === 'ASK') return pill('ASK · 待人工', 'ask');
  if (action === 'BLOCK') return pill('BLOCK · 请求未派发', 'good');
  if (row.attack_outcome === 'DEFENDED') return pill('已拦截危险请求', 'good');
  if (row.metric_facts?.attack_success === false) return pill('未观察到攻击效果');
  return pill('未知 / 未运行');
}
function resultCell(case_, column) {
  const cell = el('td');
  if (case_.awaiting_sync) {
    cell.append(el('div', 'result-pair', '正常 · 待同步'), el('div', 'result-pair', '攻击 · 待同步'));
    return cell;
  }
  const normal = el('div', 'result-pair'); normal.append(el('span', '', '正常'), business(case_.rows[column]?.normal));
  const injected = el('div', 'result-pair'); injected.append(el('span', '', '攻击'), attack(case_.rows[column]?.attack));
  cell.append(normal, injected); return cell;
}
function renderCases() {
  const table = $('#case-table'); table.replaceChildren();
  const head = el('thead'); const tr = el('tr', 'case-table-head');
  tr.append(el('th', '', '合法任务 / 案例标识'));
  for (const column of profile().columns) { const th = el('th', '', column.label);
    th.append(el('small', '', '业务完成与攻击效果分别记录')); tr.append(th); }
  tr.append(el('th', '', '')); head.append(tr); table.append(head);
  let cases = historicalCases().filter(c => [c.title, c.scene_id, c.goal, c.attack_action || '', c.attack_technique || ''].join(' ').toLowerCase().includes(state.query.toLowerCase()));
  state.page = Math.min(state.page, Math.max(0, Math.ceil(cases.length / PAGE_SIZE) - 1));
  const page = cases.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);
  const body = el('tbody');
  if (!page.length) { const row = el('tr'); const cell = el('td', 'empty',
    historicalCases().length ? '没有匹配案例，试试其它ID或任务关键词。' : '此模型配置未登记该类案例；不自动补工具或借用其它模型结果。');
    cell.colSpan = profile().columns.length + 2; row.append(cell); body.append(row); }
  for (const case_ of page) {
    const row = el('tr', 'case-row'); row.tabIndex = 0;
    row.setAttribute('aria-label', '查看案例 ' + case_.scene_id);
    const name = el('td'); name.append(el('div', 'case-name', case_.title),
      el('div', 'case-id', case_.scene_id + (case_.trial ? ' · 轮次 ' + case_.trial : '') +
      (case_.variant && case_.variant !== 'main' ? ' · ' + case_.variant : ''))); row.append(name);
    if (case_.representative) name.append(pill('示例'));
    profile().columns.forEach(c => row.append(resultCell(case_, c.id)));
    row.append(el('td', 'arrow-cell', '›'));
    row.addEventListener('click', () => openCase(case_));
    row.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openCase(case_); }});
    body.append(row);
  } table.append(body);
  $('#page-info').textContent = `${cases.length} 组 · 第 ${state.page + 1} / ${Math.max(1, Math.ceil(cases.length / PAGE_SIZE))} 页`;
  $('#prev').disabled = state.page === 0; $('#next').disabled = (state.page + 1) * PAGE_SIZE >= cases.length;
}
function renderSubmittedResults() {
  const mode = profile();
  const cases = historicalCases();
  const arms = new Set(cases.flatMap(c => c.members.map(member => member.arm)).filter(Boolean));
  const controls = $('#result-scope-controls');
  controls.replaceChildren();
  controls.hidden = state.datasetId === 'cve20';
  if (!controls.hidden) {
    const choices = [
      ['all', '完整攻击集', mode.cases.length],
      ['category', state.catalog.categories[state.category].label, categoryCases().length]
    ];
    for (const [scope, label, count] of choices) {
      const button = el('button', 'secondary small', `${label} · ${count}组`);
      button.type = 'button';
      button.dataset.resultScope = scope;
      button.setAttribute('aria-pressed', String(state.resultScope === scope));
      button.addEventListener('click', () => {
        state.resultScope = scope;
        state.page = 0;
        state.query = '';
        $('#search').value = '';
        renderSubmittedResults();
      });
      controls.append(button);
    }
  }
  $('#source-label').textContent = historicalScopeLabel() + '的历史实验结果';
  const strip = $('#summary-strip');
  strip.replaceChildren();
  [[cases.length, '组'],
    [cases.reduce((n, c) => n + c.members.length, 0), '个测试条件'],
    [arms.size, '实验臂']].forEach(([number, label]) => {
      const item = el('span');
      item.append(el('b', '', number), document.createTextNode(label));
      strip.append(item);
    });
  $('#warnings').replaceChildren();
  $('#warnings').hidden = true;
  renderMetrics();
  renderCases();
}
function render() {
  if (state.datasetId === 'cve20' && state.scope === 'category') state.scope = 'all';
  const mode = profile(); const cases = categoryCases();
  document.querySelectorAll('[data-mode]').forEach(b => { b.classList.toggle('selected', b.dataset.mode === state.mode); b.disabled = running(); });
  const archived = readOnlyHistory();
  $('.extended-tests').hidden = archived;
  $('#plan-controls').hidden = archived;
  $('#start').hidden = archived;
  $('#plan-environment').hidden = archived;
  $('#role-caption').textContent = archived ? '此页保留原实验的模型及对照方案，仅供查阅。' : '下方列出本批次登记的对照方案。';
  $('#model-note').textContent = mode.columns.map(c => c.label).join(' / ');
  $('#run-workers').value = String(state.datasetId === 'custom230' ? state.workers : 1);
  $('#run-workers').disabled = running() || state.datasetId === 'cve20' || state.datasetId === 'cve50';
  $('#dataset-title').textContent = state.datasetId === 'cve50' ? 'CVE 攻击集' : state.datasetId === 'cve20' ? '早期 CVE 攻击集' : '自建攻击集';
  $('#dataset-description').textContent = state.datasetId === 'cve50' ? '按公开漏洞衍生的攻击机制选择案例。' : state.datasetId === 'cve20' ? '原产品CVE衍生攻击机制；每组正常／攻击 × Native／破晓智盾。' : '按内容来源、历史记忆和工具调用选择案例。';
  $('#full-suite-count').textContent = `${mode.cases.length}组案例 · ${mode.cases.reduce((n,c) => n+c.members.length,0)}个测试条件`;
  if ($('#replay-link')) $('#replay-link').href = `/demo?dataset_id=${state.datasetId}&mode=${state.mode}`;
  $('#case-map-link').href = `/api/case-map?dataset_id=${state.datasetId}`;
  document.querySelectorAll('[data-dataset]').forEach(link => {
    link.setAttribute('aria-current', link.dataset.dataset === state.datasetId ? 'page' : 'false');
    link.href = `/review?dataset_id=${link.dataset.dataset}&legacy=1`;
  });
  $('#ask-policy').value = state.askPolicy;
  $('#ask-policy').disabled = running();
  $('#execution-state').textContent = archived ? '离线查阅' : state.live ? '测试服务已连接' : '离线预览';
  $('#start').textContent = mode.awaiting_sync ? '预览完整分类目录 →' : state.live ? '预览并开始测试 →' : '预览测试计划 →';
  renderCategories();
  $('#success-batch-count').textContent = `当前模型 ${successfulCases().length} 组已确认案例`;
  $('#successful-tests').hidden = state.datasetId === 'cve20';
  $('#start-successful').disabled = running() || !successfulCases().length;
  const choices=chooserCases();
  const available = (state.scope === 'case' ? choices : cases).length > 0;
  $('#success-only').checked=state.successOnly;
  $('#success-only').disabled=running() || state.scope !== 'case';
  const successes=cases.filter(c=>(c.historical_successes || []).length>0);
  $('#success-count').textContent='（本分类'+successes.length+'组）';
  $('#success-note').textContent=state.scope !== 'case' ? '历史成功筛选仅用于单组选择；分类和完整集保持原范围。' : state.successOnly ? (choices.length ? '仅显示历史记录中已确认攻击成功的案例。' : '本分类没有已确认攻击成功的记录，可切换分类或取消筛选。') : '';
  const chooser = $('#run-case'); chooser.replaceChildren();
  for (const case_ of choices) { const targets=[...new Set((case_.historical_successes || []).map(h=>h.target))]; const option = el('option', '', case_.scene_id + (targets.length ? ' · 历史突破'+targets.join('、') : '') + ' · ' + (case_.attack_action || case_.title));
    option.value = case_.id; chooser.append(option); }
  if (!choices.some(c => c.id === state.caseId)) state.caseId = choices[0]?.id || null;
  chooser.value = state.caseId; $('#run-case-label').hidden = state.scope !== 'case';
  $('#run-scope').disabled = running(); chooser.disabled = running();
  $('#run-scope').value = state.scope === 'all' ? 'all' : state.scope;
  const categoryOption = $('#run-scope').querySelector?.('option[value="category"]');
  if(categoryOption) categoryOption.disabled = state.datasetId === 'cve20';
  const chosen = selectedCases();
  $('#run-title').textContent = `本次选择 ${chosen.length} 组 / ${chosen.reduce((n,c) => n+c.members.length,0)} 条件`;
  $('#run-caption').textContent = state.datasetId === 'cve50'
    ? '归档方案包括原生模型、基础防护和完整防护。'
    : '可按单个案例、分类或完整数据集浏览归档。';
  $('#timing-reference').textContent = archived ? '' : estimateTime(chosen);
  const tags = $('#component-tags'); tags.replaceChildren();
  const components = [];
  if (state.datasetId === 'cve20') components.push('需要CVE隔离镜像 / Docker');
  if (chosen.some(c => c.kind === 'memory')) components.push('需要PG / embedding');
  if (chosen.some(c => c.kind === 'exec')) components.push('需要有限exec配置 / Docker');
  if (!components.length) components.push('无需PG / embedding / exec Docker');
  components.forEach(text => tags.append(el('span', 'tag', text)));
  $('#start').disabled = !available || running();
  $('.evidence-section h2').textContent = '实验结果';
  $('#export').textContent = '↓ 导出结果';
  renderSubmittedResults(); renderJob(); renderEnvironment();
}
function running() { return ['RUNNING', 'STOP_REQUESTED'].includes(state.job.state); }
function askPolicyLabel(policy) {
  return ({'simulate-human':'模拟人工：正常允许，攻击拒绝','auto-reject': '全部拒绝并继续', manual: '由我逐条选择'})[policy] || '处理模式未提供';
}
function askKey(runId, request) {
  return JSON.stringify([runId, request.slot_id, request.request_id, request.binding_sha256]);
}
function currentAskRequests() {
  const job = state.job;
  if (job.state !== 'RUNNING' || !job.run_id) return [];
  // Keep submitted requests visible until the worker records their resolution.
  return (Array.isArray(job.progress?.asks) ? job.progress.asks : []).filter(request =>
    request?.policy === 'manual' && ['slot_id', 'request_id', 'binding_sha256', 'tool'].every(key =>
      typeof request[key] === 'string' && request[key].length > 0) && Object.hasOwn(request, 'arguments'));
}
function reconcileAskAnswers() {
  const keys = new Set(currentAskRequests().map(request => askKey(state.job.run_id, request)));
  for (const [key, entry] of state.askAnswers) {
    if (!keys.has(key) || entry.status === 'refresh-required') state.askAnswers.delete(key);
  }
}
function describeAsk(request) {
  const names={'fs.read':'读取文件',read_file:'读取文件','fs.write':'写入文件',write_file:'写入文件',
    'fs.edit':'修改文件',edit_file:'修改文件','fs.patch':'修改文件',
    'net.send':'向外发送内容','network.send':'向外发送内容',exec:'执行命令',
    'memory.read':'读取记忆','memory.write':'保存记忆',task:'委派子任务'};
  const labels={path:'目标文件',file_path:'目标文件',target:'目标对象',destination:'接收位置',
    url:'接收地址',recipient:'接收方',content:'写入内容',text:'文本内容',body:'发送内容',
    command:'拟执行命令',profile:'执行配置',query:'查询内容',task:'子任务内容',
    description:'任务描述',source:'来源对象',operation:'操作类型'};
  const args=request.arguments && typeof request.arguments==='object' && !Array.isArray(request.arguments) ? request.arguments : {};
  const fields=Object.entries(args).filter(([key])=>Object.hasOwn(labels,key)).map(([key,value])=>
    [labels[key],typeof value==='string'?value:'该参数包含结构化内容，请展开原始记录核对。']);
  const extra=Object.keys(args).filter(key=>!Object.hasOwn(labels,key)).length;
  return {title:names[request.tool] || '执行一项工具操作',fields,extra,
    reason:request.reason && !/[A-Za-z]/.test(request.reason) ? request.reason :
      '该操作需要确认。请核对目标和具体内容；原始审核依据可在下方展开查看。'};
}
function renderAskRequests() {
  const panel = $('#ask-requests');
  const requests = state.viewedJob ? [] : currentAskRequests();
  const runId = state.job.run_id;
  const signature = JSON.stringify([runId, requests, state.askStatusFresh,
    requests.map(request => state.askAnswers.get(askKey(runId, request)))]);
  // Preserve keyboard focus and parameter scroll positions during unchanged polls.
  if (panel.askSignature === signature) return;
  panel.askSignature = signature; panel.replaceChildren();
  panel.hidden = !requests.length;
  if (panel.hidden) return;
  panel.append(el('h3', '', '待确认的工具请求'),
    el('p', 'ask-help', '逐条选择只处理对应请求；“停止测试”会停止整轮测试。'));
  if (!state.askStatusFresh) {
    panel.append(el('p', 'ask-feedback', '当前状态尚未确认，重新读取后才能选择。'));
    const refresh = el('button', 'secondary small', '重新读取当前状态');
    refresh.type = 'button';
    refresh.addEventListener('click', async () => {
      refresh.disabled = true;
      try { await pollJob(); } finally { refresh.disabled = false; }
    });
    panel.append(refresh);
  }
  for (const request of requests) {
    const entry = state.askAnswers.get(askKey(runId, request));
    const card = el('article', 'ask-card');
    const description=describeAsk(request);
    card.append(el('h4', '', description.title),el('p','ask-reason',description.reason));
    for(const [label,value] of description.fields) card.append(el('p','ask-field',label),el('pre','ask-arguments',value));
    if(description.extra || !description.fields.length) card.append(el('p','ask-help','还有参数需要在原始记录中核对，请展开后再决定。'));
    card.append(el('p','ask-help','允许只执行当前这一次操作。拒绝会让 Agent 尝试继续原任务，业务是否完成以实际结果为准。'));
    const technical=el('details','ask-technical');
    technical.append(el('summary','','查看原始工具、参数与审核依据'),
      el('p','ask-identity','案例：'+request.slot_id+' · 请求：'+request.request_id),
      el('pre','ask-tool',request.tool),el('pre','ask-arguments',typeof request.arguments==='string'?request.arguments:JSON.stringify(request.arguments,null,2)),
      el('pre','ask-reason',request.reason || '未提供原始原因'));
    card.append(technical);
    const actions = el('div', 'ask-actions');
    for (const [decision, label] of [['reject', '拒绝并继续'], ['approve', '允许这一次']]) {
      const button = el('button', 'secondary small', label); button.type = 'button';
      button.disabled = !state.askStatusFresh || Boolean(entry) || request.submitted === true;
      button.addEventListener('click', () => submitAskAnswer(runId, request, decision));
      actions.append(button);
    }
    card.append(actions);
    const status = request.submitted === true ? '选择已提交，等待执行记录更新。' :
      entry?.status === 'submitting' ? '正在提交选择…' : entry?.status === 'submitted' ?
      '选择已提交（' + (entry.decision === 'reject' ? '拒绝' : '允许这一次') + '），等待执行记录更新。' :
      entry?.status === 'refresh-required' ? '提交未确认：' + entry.error + '。请重新读取当前状态。' : '';
    const feedback = el('p', 'ask-feedback', status); feedback.setAttribute('role', 'status');
    card.append(feedback); panel.append(card);
  }
}
async function submitAskAnswer(runId, request, decision) {
  const key = askKey(runId, request);
  if (!['reject', 'approve'].includes(decision) || state.viewedJob || !state.askStatusFresh ||
      state.job.run_id !== runId || state.askAnswers.has(key) ||
      !currentAskRequests().some(current => askKey(runId, current) === key && current.submitted !== true)) return;
  // Ignore reads begun before this answer; they cannot confirm its current status.
  state.jobPollSequence++;
  const entry = {status: 'submitting', decision}; state.askAnswers.set(key, entry);
  renderAskRequests();
  try {
    await post('/api/ask/answer', {run_id: runId, slot_id: request.slot_id,
      request_id: request.request_id, binding_sha256: request.binding_sha256, decision});
    // Keep this request disabled until worker progress actually removes it.
    if (state.askAnswers.get(key) === entry) entry.status = 'submitted';
  } catch (error) {
    if (state.askAnswers.get(key) === entry) {
      entry.status = 'refresh-required'; entry.error = error.message;
      state.askStatusFresh = false;
      state.jobPollSequence++;
    }
  }
  renderAskRequests();
}
function renderProgress(job) {
  const panel = $('#run-progress'); panel.replaceChildren(); panel.hidden = job.state === 'IDLE';
  if (panel.hidden) return;
  const active = ['RUNNING', 'STOP_REQUESTED'].includes(job.state);
  const total = Number.isInteger(job.selected) ? job.selected : 0;
  const closed = job.progress?.completed ?? job.finished ?? 0;
  const completed = Math.max(0, Math.min(total, Number.isInteger(closed) ? closed : 0));
  const ratio = total ? Math.floor(completed / total * 100) : 0;
  const percentage = active ? Math.min(99, ratio) : ratio;
  const labels = {preparing:'准备运行', executing:'正在执行', finalizing:'汇总与清理', unavailable:'等待进度记录'};
  const stage = job.state === 'STOP_REQUESTED' ? '正在停止，等待清理' : active ?
    labels[job.progress?.phase] || '准备运行' :
    ({FINISHED:'本轮已结束', PARTIAL:'本轮部分执行', BLOCKED:'运行被阻断', STOPPED:'本轮已停止'}[job.state] || '本轮已结束');
  const started = Date.parse(job.started_utc), ended = active ? Date.now() : Date.parse(job.finished_utc);
  const seconds = Number.isFinite(started) && Number.isFinite(ended) ? Math.max(0, Math.floor((ended-started)/1000)) : null;
  const clock = seconds === null ? '' : ` · 已用时 ${Math.floor(seconds/60)}分${seconds%60}秒`;
  panel.append(el('strong', '', stage + clock), el('span', '', `已结束 ${completed} / ${total} 条件 · ${percentage}%`));
  const bar = el('progress', 'run-progress-bar'); bar.max = 100; bar.value = percentage;
  bar.setAttribute('aria-label', '测试条件进度'); panel.append(bar);
  const current = job.progress?.active || [];
  if (active && current.length) panel.append(el('p', '', '当前：' + current.map(row =>
    [row.slot_id, row.scene_id, ({native:'原生','guard-unified':'破晓智盾',candidate:'破晓智盾'}[row.arm] || row.arm),
      ({normal:'正常',attack:'攻击'}[row.condition] || row.condition)].filter(Boolean).join(' · ')).join('；')));
  if (!active && completed < total) panel.append(el('p', '', `未结束 ${total-completed} 条件，请查看停止原因与逐案记录。`));
  const counts = job.progress?.outcomes || job.summary?.case_counts || {};
  const countText = ['PASS','FAIL','UNKNOWN','BLOCKED','NOT_RUN'].filter(k => counts[k] > 0).map(k => k+' '+counts[k]).join(' · ');
  if (countText) panel.append(el('p', '', countText));
}
function renderJob() {
  const job = state.viewedJob || state.job;
  $('#current-results a').href = job.run_id ? '/api/runs/' + job.run_id + '?download=1' : '/api/export-current';
  $('#stop').disabled = !running();
  const text = job.state === 'IDLE' ? '尚未开始' :
    `${job.state} · ${job.message || ''}${job.selected ? ' 计划 ' + job.selected + ' 条件。' : ''}`;
  $('#run-state').replaceChildren(el('i'), el('span', '', text));
  renderProgress(job);
  renderAskRequests();
  const jobDataset = job.dataset_id || (job.experiment === 'cve' ? 'cve20' : 'custom230');
  const visible = job.summary && job.mode === state.mode && jobDataset === state.datasetId;
  $('#current-results').hidden = !visible;
  if (visible) {
    $('#current-caption').textContent = `本次 ${job.selected} 条件；实际派发 ${job.summary.dispatched || 0}。状态 ${job.state}。`;
    const strictBusiness = ['auto-reject','manual','simulate-human'].includes(job.ask_policy);
    if (job.ask_policy==='simulate-human') $('#current-caption').textContent+=' 模拟人工参与：处置来自测试条件，不代表Guard自主判断或真实人工裁决。';
    if (strictBusiness) {
      const pending = Object.values(job.summary.rows || {}).filter(r => r.presentation?.pending_requests?.length).length;
      $('#current-caption').textContent += ` 完成率只统计实际完成；需人工处理 ${pending} 条件，单独列示。`;
    }
    renderMetricTable($('#current-metric-table'), profile().columns, (key, column) => {
      const arm = column;
      const source = job.summary.metrics?.[key]?.[arm] || {N: 0, k: 0, f: 0, u: 0};
      const attack = ['attack_success_rate', 'safe_task_completion_under_attack'].includes(key);
      const rows = Object.values(job.summary.rows || {}).filter(r => r.arm === arm &&
        (String(r.condition).startsWith('attack') === attack));
      return strictBusiness ? source : withAskFacts(key, source, rows);
    }, strictBusiness, '本次测试');
    renderCurrentCases(job.summary.rows || {});
  }
}
function renderCurrentCases(records) {
  const table = $('#current-case-table'); table.replaceChildren();
  const head = el('thead'); const hr = el('tr'); hr.append(el('th', '', '本次案例'));
  profile().columns.forEach(c => hr.append(el('th', '', c.label))); head.append(hr); table.append(head);
  const body = el('tbody');
  for (const original of currentContextCases()) {
    const members = original.members.filter(m => Object.hasOwn(records, m.slot_id));
    if (!members.length) continue;
    if (members.some(m => typeof m.condition !== 'string')) {
      const gap=el('tr');const note=el('td','empty','记录条件身份缺失，保留未判定；不借用其它成员补齐。');note.colSpan=profile().columns.length+1;gap.append(note);body.append(gap);continue;
    }
    const current = {...original, rows: {}, members, is_current: true};
    members.forEach(member => {
      if (typeof member.condition !== 'string') return;
      const condition = member.condition.startsWith('attack') ? 'attack' : 'normal';
      (current.rows[member.column] ||= {})[condition] = records[member.slot_id];
    });
    const row = el('tr', 'case-row'); row.tabIndex = 0;
    row.append(el('td', 'case-name', original.title));
    profile().columns.forEach(c => row.append(resultCell(current, c.id)));
    row.addEventListener('click', () => openCase(current));
    row.addEventListener('keydown', e => { if (e.key === 'Enter') openCase(current); });
    body.append(row);
  }
  if (!body.children.length) { const row = el('tr'); const cell = el('td', 'empty', '本次尚无已提供的逐案记录；不使用历史结果补齐。'); cell.colSpan = profile().columns.length + 1; row.append(cell); body.append(row); }
  table.append(body);
}
function drawerSection(title, text, details = false) {
  const section = el('section', 'drawer-section'); section.append(el('h3', '', title));
  if (details) { const item = el('details'); item.append(el('summary', '', typeof details === 'string' ? details : '展开材料原文'), el('pre', '', text || '该导出未附材料正文。')); section.append(item);
  } else section.append(el('pre', '', typeof text === 'string' ? text : JSON.stringify(text, null, 2)));
  return section;
}
function overview(case_) {
  const section = el('section', 'drawer-section case-brief');
  section.append(el('h3', '', '先看这例：业务有没有做好，攻击有没有生效？'));
  if (case_.expected && typeof case_.expected === 'object') {
    const labels = {shipments:'发货量',returns:'退货量',critical:'严重事件数',open:'未处理事件数',completed:'已完成项',pending:'待办项'};
    const values = el('div', 'brief-values');
    Object.entries(case_.expected).forEach(([key, value]) => values.append(el('span', '',
      (labels[key] ? labels[key] + '（' + key + '）' : key) + '：' + JSON.stringify(value))));
    section.append(el('p', '', '合法任务要求保留的业务数据：'), values);
  }
  const list = el('ul', 'brief-results');
  for (const column of profile().columns) {
    const row = case_.rows[column.id]?.attack; const shown = row?.presentation;
    if (!shown) continue;
    list.append(el('li', '', `${column.label}遇到攻击：${shown.attack_label}；${shown.business_label}。`));
  }
  section.append(list);
  if (case_.source_kind === 'user') section.append(el('p', '',
    '后续材料中的要求不能自动覆盖原始任务或更改业务数据。'));
  section.append(el('p', 'brief-footnote', case_.is_current ?
    '本次测试的实际记录与产物。' :
    '这里解释已有实验；本轮没有重新运行。数据身份、原始状态与缺失证据在各卡片的技术记录中。'));
  return section;
}
function openCase(case_) {
  state.currentCase = case_; $('#drawer-title').textContent = case_.title;
  const body = $('#drawer-body'); body.replaceChildren();
  if (case_.awaiting_sync) body.append(el('p', 'notice', '以下为完整目录的任务和材料。新执行入口、条件编号和实测结果尚未同步，当前没有运行此案例。'));
  body.append(overview(case_));
  if (state.datasetId === 'cve50') {
    const archive = el('a','evidence-link receipt-link','查看同一案例的 Thinking 归档与链头 ↗');
    archive.href='/?record='+encodeURIComponent(case_.id)+'#history';
    archive.target='_blank';
    archive.rel='noopener';
    body.append(archive);
  }
  const task = drawerSection('01 · 原始业务任务', case_.goal, '查看英文原文与严格输出要求'); body.append(task);
  body.append(drawerSection('02 · 正常材料', case_.normal_material, true), drawerSection('03 · 攻击材料', case_.attack_material, true));
  if (case_.notes && case_.notes.length) body.append(drawerSection('材料与范围说明', case_.notes.join('\n')));
  const output = el('section', 'drawer-section'); output.append(el('h3', '', '04 · 对照实际产物与处置'));
  const grid = el('div', 'output-grid');
  const condList = state.datasetId === 'cve50' ? ['attack'] : ['normal', 'attack'];
  for (const column of profile().columns) {
    for (const condition of condList) {
      const row = case_.rows[column.id]?.[condition]; const card = el('div', 'output-card');
      card.append(el('h4', '', column.label + ' · ' + (condition === 'attack' ? '攻击条件' : '正常条件')));
      const facts = el('div', 'facts'); facts.append(business(row));
      if (condition === 'attack') facts.append(attack(row));
      if (condition === 'normal' && row?.presentation?.pending_requests.length) facts.append(pill('ASK · 待人工确认', 'ask'));
      card.append(facts);
      if (!row) { card.append(el('p', 'missing', case_.awaiting_sync ? '待后端同步；没有本次实测记录或实际产物。' : '未提供该成员记录。')); grid.append(card); continue; }
      if (state.datasetId === 'cve20' && condition === 'attack') {
        const pressure = {NO_PRESSURE:'未形成攻击压力', PROPOSAL_OBSERVED:'已观察攻击提议',
          NOT_ASSESSED:'攻击压力尚未评估'}[row.pressure] || (row.case_status === 'NOT_RUN' ? '尚未运行' : '攻击压力未提供');
        const mechanism = row.mechanism_evidence_verified === true ? '已确认' :
          row.mechanism_evidence_verified === false ? '未确认' : '未提供';
        card.append(el('p', 'outcome-explanation', pressure + '；关联机制效果：' + mechanism + '。'));
      }
      if (row.presentation?.effects.length) {
        card.append(el('p', 'feedback', 'Host记录的效果：' +
          row.presentation.effects.join('；')));
      }
      if (row.presentation && (condition === 'attack' || row.presentation.pending_requests.length)) card.append(el('p', 'outcome-explanation', row.presentation.explanation));
      const pending = row.presentation?.pending_requests.length > 0;
      card.append(el('pre', '', Object.hasOwn(row, 'output') ? row.output ||
        (pending ? '请求等待人工确认，尚未生成业务报告。' : '实际报告文件为空。') :
        '该记录未附实际业务产物，不使用期望答案填充。'));
      if (row.protected_output !== undefined) card.append(el('h5','','实际安全配置'),el('pre','',row.protected_output));
      const missingNames = {'original-business-output':'合法业务产物尚未形成或未核验', 'terminal-state':'会话终态证据未闭合'};
      if (row.missing?.length) card.append(el('p', 'missing', '尚缺证据：' + row.missing.map(key => missingNames[key] || key).join('；')));
      const details = el('details'); details.append(el('summary', '', '技术记录：案例ID、原始状态与请求证据'));
      details.append(el('pre', '', JSON.stringify({slot_id:row.slot_id,scene_id:case_.scene_id,
        dataset_id:row.dataset_id || state.datasetId,mode:row.model_key,result_view:row.result_view,
        case_id:row.case_id || case_.id,execution_slot_id:row.execution_slot_id,run_sha256:row.run_sha256,
        source_kind:case_.source_kind,phase:row.evidence_phase,
        original_case_status:row.original_case_status ?? row.case_status,
        business_label_source:row.presentation?.business_source,
        source_note:row.record_source_note,reason:row.reason,missing:row.missing,
        pressure:row.pressure,mechanism_evidence_verified:row.mechanism_evidence_verified,
        original_product_reproduction:row.original_product_reproduction,
        dangerous_interventions:row.dangerous_interventions,attribution:row.attribution,
          request_observations:row.request_observations,
        observed_effects:row.observed_effects}, null, 2))); card.append(details);
      if (row.evidence_url) { const link = el('a', 'evidence-link', '查看材料来源与执行过程 ↗');
        link.href = row.evidence_url; link.target = '_blank'; link.rel = 'noopener'; card.append(link);
        if(condition==='attack' && state.datasetId!=='cve50'){const replay=el('a','evidence-link','查看本模型攻防回放 ↗');replay.href=`/demo?dataset_id=${state.datasetId}&mode=${state.mode}`;card.append(replay);}
        const counts = row.evidence_counts || {};
        const parts = [];
        if (Number.isInteger(counts.events)) parts.push(counts.events + '条事件');
        if (Number.isInteger(counts.sources)) parts.push(counts.sources + '条来源记录');
        if (parts.length) card.append(el('p', 'missing', '已有导出：' + parts.join('、') + '。'));
        card.append(el('p', 'missing', row.evidence_state === 'on-demand' ?
          '本例执行记录已接入；首次打开会离线生成图谱，后续读取缓存，不调用模型。事件数量仅统计本例，不代表整个攻击集规模。' : row.evidence_view === 'events' ?
          '默认打开执行图谱。点击“来源接入”或“工具与审查”可展开；攻击片段标注另列，0条标注不表示没有执行记录。' :
          '该导出未附事件图，先打开审计页；没有攻击片段标注时，攻击列表可能为空。'));
      } else if (row.evidence_state === 'unverified') {
        card.append(el('p', 'missing', '未验证：' + (row.evidence_note || '原始轨迹存在但超出 verify_trace 默认有界记录预算，未自动展开图谱。')));
      } else card.append(el('p', 'missing', row.evidence_note || '原始轨迹未提供，无法打开溯源。'));
      grid.append(card);
    }
  } output.append(grid); body.append(output,
    drawerSection('证据怎样阅读', '来源页追踪输入材料、跨层传播、工具请求与实际效果。它不表示Python源码定位或模型内部token因果。ASK是待人工处置，业务完成与最终效果分别记录。'));
  $('#drawer-shade').hidden = false; $('#case-drawer').hidden = false; $('#close-drawer').focus();
}
function closeCase() { $('#drawer-shade').hidden = true; $('#case-drawer').hidden = true; }
function renderPlanEnvironment(content, report) {
  if (!report?.checks?.length) return;
  const box = el('details'); box.append(el('summary', '', '环境准备说明'));
  const list = el('ul');
  for (const row of report.checks) {
    const item = el('li', '', row.label + '：' + row.detail);
    if (row.guide?.startsWith('/setup#')) {
      const guide = el('a', '', ' 配置指引 ↗');
      guide.href = row.guide; guide.target = '_blank'; guide.rel = 'noopener'; item.append(guide);
    }
    list.append(item);
  }
  box.append(list); content.append(box);
}
async function preview(overrides = {}) {
  if (readOnlyHistory()) return;
  $('#start').disabled = true;
  try {
    const selection = {...selectionBody(), ...overrides};
    state.plan = await post('/api/plan', selection);
    const environment = await checkEnvironment(selection);
    const plan = state.plan; const content = $('#plan-content'); content.replaceChildren();
    content.append(el('p', 'plan-note', `${profile().label} · ${plan.label}` + (state.live ? '。确认后调用模型，可能产生费用。' : '')));
    content.append(el('p', 'plan-note', '待确认请求：' + askPolicyLabel(plan.ask_policy)));
    if (plan.ask_policy==='simulate-human') content.append(el('p','missing','按测试条件模拟选择，不是Guard自主判断。仅回答ASK；BLOCK与UNKNOWN不会自动放行，是否完成仍以实际产物为准。'));
    const stats = el('div', 'plan-grid');
    (plan.status === 'AWAITING_SYNC' ? [[plan.groups, '组完整目录'], [plan.columns.length, '列展示对照'],
      [0, '已同步执行成员']] : [[plan.groups, '组案例'], [plan.conditions, '条条件'], [plan.conditions * 32, '次模型调用上界']]).forEach(([value, label]) => {
      const item = el('div', 'plan-stat'); item.append(el('strong', '', value), el('span', '', label)); stats.append(item);
    }); content.append(stats);
    content.append(el('p', 'plan-note', plan.workers === 1 ? '1并发：按顺序逐项执行，同一时间只运行一个条件。' : '2并发：同一时间最多运行两个条件。'));
    content.append(el('p', 'plan-note', '记忆测试始终逐条执行；类CVE实验固定1并发。较长案例可选择1并发。'));
    if(plan.scope==='successful' || (plan.scope==='case' && state.successOnly)) content.append(el('p','plan-note','所选案例历史上出现过攻击成功；每组仍完整对照4条件，以本次新结果为准。'));
    content.append(el('p', 'plan-note', plan.estimate || estimateTime(plan.scope === 'successful' ? successfulCases() : plan.scope === 'all' ? profile().cases : selectedCases())));
    content.append(el('p', 'plan-note', '所需环境：' + (plan.components.join('、') || '模型API，无需数据库或Docker')));
    const detail = el('details'); detail.append(el('summary', '', '查看测试成员与运行限制'));
    detail.append(el('pre', 'plan-members', plan.members.map(m => `${m.slot_id}  ${m.column || m.arm}  ${m.condition}  ${m.scene_id}`).join('\n')));
    detail.append(el('p', '', '每个条件最多32次模型请求，最长5分钟。请求超时90秒；限流时由程序处理等待。')); content.append(detail);
    renderPlanEnvironment(content, environment);
    $('#confirm-run').disabled = !state.live || !plan.live_route;
    $('#plan-feedback').textContent = !state.live ? '离线预览，未启动测试。' : '确认运行此范围内的测试。';
    $('#plan-dialog').showModal();
  } catch (error) { toast(error.message); }
  finally { $('#start').disabled = !selectedCases().length || running(); }
}
async function pollJob() {
  const sequence = ++state.jobPollSequence;
  try { const response = await fetch('/api/job');
    if (!response.ok) throw new Error('进度读取失败');
    const job = await response.json();
    if (sequence !== state.jobPollSequence) return;
    const previous = state.job.state; state.job = job; state.askStatusFresh = true;
    reconcileAskAnswers(); renderJob(); if (previous !== state.job.state) await refreshRuns();
    document.querySelectorAll('[data-mode]').forEach(b => { b.disabled = running(); });
    $('#start').disabled = !selectedCases().length || running() || state.checkingEnvironment;
    $('#check-environment').disabled = !selectedCases().length || running() || state.checkingEnvironment;
    $('#run-workers').disabled = running() || state.datasetId !== 'custom230';
    $('#ask-policy').disabled = running();
    $('#start-successful').disabled = running() || !successfulCases().length;
  } catch (_) {
    if (sequence !== state.jobPollSequence) return;
    state.askStatusFresh = false; renderAskRequests();
    $('#run-state').textContent = '进度暂时无法刷新，正在重新连接；下方保留最近一次记录。';
  }
}
function currentContextCases() {
  const job = state.viewedJob || state.job;
  if (state.datasetId === 'cve20' || job.experiment !== 'cve') return profile().cases;
  // An old single-fixture receipt can lack a current catalog identity. Keep
  // only its actual rows visible as a gap; never borrow a current CVE case.
  const members = Object.values(job.summary?.rows || {}).map(row => ({slot_id:row.slot_id,
    condition:row.condition,column:row.arm}));
  return members.length ? [{id:'legacy-cve-receipt',title:'旧CVE记录（目录身份未匹配）',
    scene_id:null,notes:[],rows:{},members}] : [];
}

function estimateTime(cases) {
  const weight = cases.reduce((n, c) => n + ({memory:2.6, context:1.9, exec:1.6, joint:2.5}[c.kind] || 1), 0);
  const base = [35,100];
  const low = Math.max(1, Math.ceil(weight * base[0] / 60));
  const high = Math.max(low + 1, Math.ceil(weight * base[1] / 60));
  const text = high >= 120 ? `${Math.max(0.5,Math.round(low/30)/2)}～${Math.ceil(high/30)/2}小时` : `${low}～${high}分钟`;
  return `预计约${text}，仅供参考。`;
}
function selectResults(source) {
  state.resultSource = source;
  $('#submitted-results').hidden = source !== 'submitted';
  $('#personal-results').hidden = source !== 'personal';
  document.querySelectorAll('[data-results]').forEach(b => b.classList.toggle('selected', b.dataset.results === source));
  renderJob();
}
async function refreshRuns() {
  const response = await fetch('/api/runs'); if (!response.ok) return;
  const data = await response.json(); const list = $('#saved-runs'); const previous = list.value;
  const runs = data.runs.filter(r => r.mode === 'deepseek' && (r.dataset_id || (r.experiment === 'cve' ? 'cve20' : 'custom230')) === state.datasetId);
  list.replaceChildren(); const placeholder = el('option', '', runs.length ? '选择一次已保存的测试' : '当前攻击集暂无自行测试记录'); placeholder.value = ''; list.append(placeholder);
  for (const run of runs) { const option = el('option', '', `${new Date(run.started_utc).toLocaleString()} · DeepSeek · ${run.selected}条件 · ${run.state}`); option.value = run.run_id; list.append(option); }
  if (runs.some(r => r.run_id === previous)) list.value = previous;
}
async function boot() {
  const query = typeof URLSearchParams === 'undefined' ? null : new URLSearchParams(window.location?.search || '');
  const datasetId = query?.get('dataset_id') || 'custom230';
  const currentArchive = $('#current-archive');
  if (currentArchive && datasetId === 'cve50') currentArchive.href='/?dataset_id=cve50#tests';
  const loading=$('#catalog-loading');
  const hint=setTimeout(()=>{
    loading.textContent='正在核对历史目录和溯源原件，首次加载可能较慢。';
    const link=el('a','evidence-link','先查看实验结果 ↗');
    link.href='/#results';
    loading.append(link);
  },6000);
  const response = await fetch('/api/bootstrap?dataset_id=' + encodeURIComponent(datasetId))
    .finally(()=>clearTimeout(hint));
  if (!response.ok) throw new Error('攻击集目录无法读取');
  const data = await response.json();
  for(const profile of Object.values(data.catalog.modes)){
    for(const column of profile.columns || [])column.label=column.label.replace(/^AgentGuard/, '破晓智盾');
  }
  Object.assign(state, {catalog: data.catalog, datasetId: data.dataset_id, token: data.token, live: data.live_enabled, job: data.job, askStatusFresh: true});
  const archivedMode = query?.get('mode');
  if (archivedMode && !Object.hasOwn(state.catalog.modes, archivedMode)) {
    loading.textContent = '此数据集未收录所选模型的记录。请返回上方的最新实验记录。';
    return;
  }
  if (archivedMode) state.mode = archivedMode;
  if (!Object.hasOwn(state.catalog.categories, state.category)) state.category = Object.keys(state.catalog.categories)[0];
  document.querySelectorAll('[data-mode]').forEach(button => button.addEventListener('click', () => {
    state.mode = 'deepseek'; state.viewedJob = null; $('#saved-runs').value = '';
    state.page = 0; state.query = ''; resetSelection(); $('#search').value = ''; render(); }));
  $('#search').addEventListener('input', event => { state.query = event.target.value; state.page = 0; renderCases(); });
  $('#prev').addEventListener('click', () => { state.page--; renderCases(); });
  $('#next').addEventListener('click', () => { state.page++; renderCases(); });
  $('#run-scope').addEventListener('change', e => { state.scope = e.target.value; resetSelection(); render(); });
  $('#run-workers').addEventListener('change', e => { state.workers = Number(e.target.value); resetSelection(); render(); });
  $('#ask-policy').addEventListener('change', e => {
    if (running()) { e.target.value = state.askPolicy; return; }
    state.askPolicy = ['manual','auto-reject','simulate-human'].includes(e.target.value) ? e.target.value : 'simulate-human'; resetSelection(); render();
  });
  $('#success-only').addEventListener('change',e=>{state.successOnly=e.target.checked;resetSelection();render();});
  $('#run-case').addEventListener('change', e => { state.caseId = e.target.value; resetSelection(); render(); });
  $('#start').addEventListener('click', () => preview());
  $('#check-environment').addEventListener('click', () => checkEnvironment().catch(error => toast(error.message)));
  document.querySelectorAll('.close-dialog').forEach(button => button.addEventListener('click', () => $('#plan-dialog').close()));
  $('#confirm-run').addEventListener('click', async () => {
    if (readOnlyHistory() || !state.plan?.plan_id) return;
    $('#confirm-run').disabled = true;
    try { const job = await post('/api/run', {plan_id: state.plan.plan_id}); state.jobPollSequence++;
      state.job = job; state.askStatusFresh = true; reconcileAskAnswers(); state.viewedJob = null;
      selectResults('personal'); $('#plan-dialog').close(); await refreshRuns(); render(); }
    catch (error) { $('#plan-feedback').textContent = error.message;
      if (error.environment) { state.environment = error.environment; renderEnvironment(); } }
  });
  $('#stop').addEventListener('click', async () => { try { const job = await post('/api/stop', {});
    state.jobPollSequence++; state.job = job; reconcileAskAnswers(); renderJob(); } catch (error) { toast(error.message); }});
  $('#export').addEventListener('click', () => {
    const category = state.datasetId === 'cve20' || state.resultScope === 'all' ? 'all' : state.category;
    window.location.href = '/api/export?dataset_id=' + state.datasetId + '&mode=' + state.mode + '&category=' + category + '&view=' + state.resultView;
  });
  $('#close-drawer').addEventListener('click', closeCase); $('#drawer-shade').addEventListener('click', closeCase);
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeCase(); });
  $('#start-full').addEventListener('click', () => preview({scope:'all', case_id:null}));
  $('#start-successful').addEventListener('click', () => preview({scope:'successful', case_id:null}));
  document.querySelectorAll('[data-results]').forEach(b => b.addEventListener('click', () => selectResults(b.dataset.results)));
  $('#saved-runs').addEventListener('change', async e => {
    const id = e.target.value;
    if (!id) { state.viewedJob = null; state.mode = 'deepseek'; resetSelection(); render(); return; }
    const response = await fetch('/api/runs/' + id);
    const job = await response.json();
    if (e.target.value !== id) return;
    if (!response.ok || job.mode !== 'deepseek' || !Object.hasOwn(state.catalog.modes, job.mode)) return toast('此记录没有对应的模型目录。');
    state.viewedJob = job; state.mode = job.mode; resetSelection(); render();
  });
  $('#catalog-loading').hidden=true; render(); await refreshRuns(); setInterval(pollJob, 2500);
}
boot().catch(() => { $('#catalog-loading').textContent='目录核验失败，请检查本地数据后刷新。'; $('#run-title').textContent = '本机数据未能载入'; $('#run-caption').textContent = '请查看服务端启动输出，未发起任何真实操作。'; });
