'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const active = state => ['running','stopping','awaiting_approval','queued'].includes(state);
  const labels = {idle:'准备就绪', queued:'等待前一段对话结束', running:'正在生成', stopping:'正在停止，等待连接关闭',
    completed:'回复完成', failed:'回复未完成', cancelled:'已停止生成', interrupted:'上次回复已中断',
    awaiting_approval:'等待确认操作'};
  let token = '', enabled = false, models = [], current = null, streaming = null;
  let streamPaint = null;
  let sending = false, pending = null, epoch = 0, errorNote = '';
  let deciding = false;
  let folderSelecting=false,folderBrowseRequest=0,folderLocation='',folderNext=null,folderChoiceRevision=0;
  let managing = false, historyRequest = 0;
  let draftRevision = 0, deleteTarget = null;
  let selecting = false, imageGallery = [], imageSelection = [], imageSession = null, imageChoice = 0, imageGeneration = 0;
  let projectDirectory = '', projectCursor = null, projectQuery = '', projectRows = [];
  let projectFileRequest = 0, projectChangeRequest = 0, projectReadRequest = 0, projectListRequest = 0, projectHistoryRequest = 0;
  let projectPreview = null, projectFilePreview = null;
  let testProfiles = [], testProfileRequest = 0, testProfilesLoading = false;
  const imageResources = new Map();
  const localMemory = new Map();
  const nodes = new Map();
  const uploadedCards = new Map();
  let materialChoice = 0;

  function stored(key, value) {
    if (value === undefined) {
      if (localMemory.has(key)) return localMemory.get(key);
      try { return localStorage.getItem(key) ?? localMemory.get(key) ?? ''; }
      catch (_) { return localMemory.get(key) || ''; }
    }
    localMemory.set(key, value);
    try { if (value) localStorage.setItem(key, value); else localStorage.removeItem(key); } catch (_) { /* local draft still usable in memory */ }
  }
  const legacySession = () => Boolean(current && current.mode !== 'deepseek');
  const modelLabel = row => row.mode === 'deepseek' ? 'DeepSeek' : '历史模型';
  const draftKey = () => 'agentguard-chat-draft:' + (current?.id || 'new:deepseek');
  function saveDraft() { stored(draftKey(), $('chat-input').value.slice(0,4000)); }
  function loadDraft() { draftRevision++; $('chat-input').value = stored(draftKey()).slice(0,4000); }
  async function ensureSession({keepNewDraft = false} = {}) {
    if (current) return;
    const old = draftKey();
    const selected=current, selection=epoch;
    const record = await api('/api/chat/sessions', {mode:'deepseek'});
    if(current!==selected || epoch!==selection) throw new Error('会话已切换，请在当前会话重新操作。');
    current=record;
    saveDraft();
    if (!keepNewDraft) stored(old, '');
  }
  function acceptedDraft(sent, revision) {
    if (draftRevision === revision && $('chat-input').value === sent) $('chat-input').value = '';
    saveDraft();
  }

  const supportsImages = () => !legacySession() && models.some(model => model.id === 'deepseek' && model.images === true);
  const imageConversation = () => imageSelection.length > 0 || Boolean(current?.turns.some(turn => turn.images?.length));
  const projectContext = () => ({sid:current?.id, id:current?.project_id, epoch});
  const sameProject = context => context.sid === current?.id && context.id === current?.project_id && context.epoch === epoch;
  function projectAction(action) {
    const context = projectContext();
    return action().catch(error => { if (sameProject(context)) showError(error); });
  }
  const canChangeProject = () => enabled && !legacySession() && !sending && !selecting && !active(current?.state) && !current?.archived;
  const environmentPanel=window.AgentGuardEnvironments?.create({api,getContext:projectContext,sameContext:sameProject,allowed:canChangeProject,
    onRun:async record=>{current=record;stopWatching();render();if(active(record.state))watch(record.id,record.sequence-1,epoch);await history();}});
  const gitPanel=window.AgentGuardGit?.create({api,getContext:projectContext,sameContext:sameProject,allowed:canChangeProject,canCommit:()=>Boolean(current?.project?.allow_write),
    onRun:async record=>{current=record;stopWatching();render();if(active(record.state))watch(record.id,record.sequence-1,epoch);await history();}});
  const projectStateLabels = {proposed:'等待确认',approved:'已批准',applying:'正在应用',applied:'已应用',reverted:'已撤销',reverting:'正在撤销',failed:'未完成',partial:'部分完成',unknown:'需核查实际文件',rejected:'已拒绝',cancelled:'已取消'};
  function closeDialog(id) { if(window.AgentGuardResults?.closeView?.(id))return; if ($(id).open) $(id).close(); }
  function openView(id){if(!window.AgentGuardResults?.openView?.(id))$(id).showModal();}
  function clearProjectViews() {
    environmentPanel?.reset();
    gitPanel?.reset();
    projectFileRequest++; projectChangeRequest++; projectReadRequest++; projectHistoryRequest++; projectListRequest++;
    projectDirectory = ''; projectCursor = null; projectQuery = ''; projectRows = [];
    projectPreview = null; projectFilePreview = null;
    testProfileRequest++; testProfiles = []; testProfilesLoading = false;
    $('project-tests').open = false; $('project-test-form').hidden = true;
    $('project-test-profile').replaceChildren(); $('project-test-profile').value = '';
    $('project-test-command').textContent = ''; $('project-test-command-preview').textContent = '';
    $('project-test-image').value = 'python:3.11-slim'; $('project-test-engine').value = 'unittest';
    $('project-test-path').value = 'tests'; $('project-test-timeout').value = '60';
    $('project-test-note').textContent = '先配置测试镜像与测试目录。运行前会展示命令供你确认。';
    $('project-query').value = ''; $('project-files').replaceChildren(); $('project-changes').replaceChildren();
    $('project-change-content').replaceChildren(); $('project-file-content').textContent = '';
    $('project-location').textContent = '/'; $('project-browser-note').textContent = ''; $('project-more').hidden = true;
    for (const id of ['project-dialog','project-file-dialog','project-change-dialog']) closeDialog(id);
  }
  function renderProject() {
    const project = current?.project, bound = Boolean(current?.project_id), remote=Boolean(current?.remote_target), deviceProject=current?.remote_project;
    $('project-name').textContent = remote ? deviceProject?.display_name||'远程项目' : bound ? project?.display_name || '已连接项目' : '会话工作区';
    $('project-description').textContent = remote ? '设备：'+(deviceProject?.device_name||'已配对电脑')+' · 通过已授权连接器执行' : bound ? (project?.root || '此项目暂不可用，请重新连接') + (project?.allow_write ? ' · 修改前确认' : ' · 只读') : '上传文件，或连接本机项目';
    $('choose-project').textContent = bound ? '切换项目' : '连接项目';
    $('choose-project').disabled = !canChangeProject();
    $('detach-project').hidden = !bound&&!remote; $('detach-project').disabled = !canChangeProject();
    $('project-details').hidden = !bound;
    $('project-parent').disabled = !projectDirectory;
    $('register-project').disabled = !canChangeProject();
    if($('choose-folder'))$('choose-folder').disabled=!canChangeProject()||folderSelecting;
    if($('add-project'))$('add-project').disabled=!canChangeProject();
    if($('composer-project')){$('composer-project').textContent=remote?(deviceProject?.display_name||'远程项目'):bound?(project?.display_name||'项目'):'项目';$('composer-project').title=remote?'远程项目 · '+(deviceProject?.device_name||'已配对电脑'):project?.root||'选择项目';}
    $('revert-project-change').disabled = !canChangeProject() || !project?.allow_write;
    renderTestControls();
    environmentPanel?.render();
    gitPanel?.render();
  }
  const commandText = argv => (argv || []).map(value => /^[A-Za-z0-9_./:-]+$/.test(value) ? value : JSON.stringify(value)).join(' ');
  function renderTestControls() {
    const bound = Boolean(current?.project_id), allowed = bound && canChangeProject();
    const profile = testProfiles.find(row => row.id === $('project-test-profile').value);
    $('project-tests').hidden = !bound;
    $('configure-project-tests').disabled = !allowed;
    $('project-test-save').disabled = !allowed;
    $('run-project-profile').disabled = !allowed || testProfilesLoading || !profile;
    $('project-test-profile').disabled = !allowed || testProfilesLoading || !testProfiles.length;
    for (const id of ['project-test-image','project-test-engine','project-test-path','project-test-timeout']) $(id).disabled = !allowed;
    $('project-test-command').textContent = profile ? commandText(profile.argv) + ' · ' + profile.cwd + ' · 最长 ' + profile.timeout_seconds + ' 秒' : '';
  }
  function renderTestProfiles(selected) {
    const previous = selected || $('project-test-profile').value;
    $('project-test-profile').replaceChildren();
    if (!testProfiles.length) {
      const empty = element('option','','尚未配置测试'); empty.value = ''; $('project-test-profile').append(empty);
    }
    for (const profile of testProfiles) {
      const option = element('option','',profile.engine + ' · ' + profile.test_path); option.value = profile.id;
      $('project-test-profile').append(option);
    }
    $('project-test-profile').value = testProfiles.some(row => row.id === previous) ? previous : testProfiles[0]?.id || '';
    renderTestControls();
  }
  function showTestError(error) {
    const message = error.message || '测试配置未完成，请重试。';
    $('project-test-note').textContent = message + (/docker|image|镜像/i.test(message) ? ' 请确认 Docker 已启动，并已准备所选镜像。' : '');
  }
  async function loadTestProfiles() {
    if (!current?.project_id) return;
    const context = projectContext(), request = ++testProfileRequest;
    testProfilesLoading = true; renderTestControls();
    try {
      const result = await api('/api/chat/projects/test-profiles?session_id=' + encodeURIComponent(context.sid));
      if (!sameProject(context) || request !== testProfileRequest) return;
      testProfiles = result.profiles || []; renderTestProfiles();
      $('project-test-note').textContent = testProfiles.length ? '运行前需确认命令；结果和日志会保存在对话中。' : '先配置测试镜像与测试目录。运行前会展示命令供你确认。';
    } catch (error) { if (sameProject(context) && request === testProfileRequest) showTestError(error); }
    finally { if (sameProject(context) && request === testProfileRequest) { testProfilesLoading = false; renderTestControls(); } }
  }
  function testCommandPreview() {
    const path = $('project-test-path').value.trim() || 'tests';
    const argv = $('project-test-engine').value === 'pytest' ? ['python3','-m','pytest','-p','no:cacheprovider',path] : ['python3','-m','unittest','discover','-s',path];
    $('project-test-command-preview').textContent = commandText(argv);
  }
  function appendTestRuns(container,runs) {
    container.replaceChildren();
    for (const run of runs || []) {
      const label = run.kind==='command' ? ({completed:'命令已结束',timeout:'命令超时',cancelled:'命令已停止',unknown:'命令执行情况待核查'})[run.status]||'命令未完成' : run.status === 'completed' ? (run.exit_code === 0 ? '测试通过' : Number.isInteger(run.exit_code) ? '测试未通过' : '测试结果待核查')
        : ({running:'正在运行测试',timeout:'测试超时',cancelled:'测试已停止',unknown:'测试执行情况待核查'})[run.status] || '测试未完成';
      const details = element('details','project-test-result');
      const suffix = Number.isInteger(run.exit_code) ? ' · 退出码 ' + run.exit_code : '';
      const seconds=run.elapsed_seconds??run.duration_seconds;
      const elapsed = typeof seconds === 'number' ? ' · ' + seconds.toFixed(1) + ' 秒' : '';
      details.append(element('summary','',label + suffix + elapsed));
      if (run.run_id) details.append(element('p','test-run-reference',run.run_id));
      if (run.stdout) details.append(element('h4','','标准输出'),element('pre','project-test-log',run.stdout));
      if (run.stderr) details.append(element('h4','','错误输出'),element('pre','project-test-log',run.stderr));
      if (!run.stdout && !run.stderr) details.append(element('p','','本次没有输出日志。'));
      if (run.truncated) details.append(element('p','','日志较长，当前显示已保存的部分。'));
      container.append(details);
    }
  }
  async function listProjects() {
    const selection = epoch, request = ++projectListRequest;
    const result = await api('/api/chat/projects');
    if (selection !== epoch || request !== projectListRequest || !$('project-dialog').open) return;
    $('project-list').replaceChildren();
    for (const project of result.projects) {
      const row = element('div', 'project-choice'), description = element('div');
      description.append(element('strong','',project.display_name),element('small','',project.root + (project.allow_write ? ' · 修改前确认' : ' · 只读')));
      const actions = element('div','project-choice-actions');
      const use = element('button','stop-button',current?.project_id === project.id ? '已连接' : '连接'); use.type = 'button';
      use.disabled = !canChangeProject() || current?.project_id === project.id;
      use.addEventListener('click', () => { if (selection === epoch) return bindProject(project.id); });
      const revoke = element('button','copy-button','撤销授权'); revoke.type = 'button'; revoke.disabled = !canChangeProject();
      revoke.addEventListener('click', () => { if (selection === epoch) return revokeProject(project.id); });
      actions.append(use,revoke); row.append(description,actions); $('project-list').append(row);
    }
    if (!result.projects.length) $('project-list').append(element('p','empty-files','还没有授权项目。填写上方路径后连接。'));
  }
  async function applyProjectBinding(projectID) {
    await ensureSession();
    const record = await api('/api/chat/projects/select',{session_id:current.id,project_id:projectID});
    if (record.id !== current.id) throw new Error('项目绑定返回的会话不一致，请刷新查看。');
    stopWatching(); clearProjectViews(); current = record; pending = null; errorNote = '';
    $('file-mode').checked = false; stored('agentguard-chat-selection', current.id);
    if($('delegation-mode'))$('delegation-mode').checked=false;
    if($('child-write'))$('child-write').checked=false;
    render(true); renderImages(); await refreshProject(); await history();
  }
  async function bindProject(projectID) {
    if (!canChangeProject()) return;
    sending = true; errorNote = ''; status();
    try { await applyProjectBinding(projectID); }
    catch (error) { showError(error); $('project-dialog-note').textContent = error.message; }
    finally { sending = false; status(); }
  }
  async function revokeProject(projectID) {
    if (!canChangeProject()) return;
    sending = true; errorNote = ''; status();
    try {
      await api('/api/chat/projects/revoke',{project_id:projectID});
      if (current?.project_id === projectID) await applyProjectBinding(null);
      $('project-dialog-note').textContent = '已撤销项目授权。';
    } catch (error) { showError(error); $('project-dialog-note').textContent = error.message; }
    finally { sending = false; status(); if ($('project-dialog').open) await listProjects().catch(error => { $('project-dialog-note').textContent = error.message; }); }
  }
  function renderProjectFiles(context) {
    $('project-files').replaceChildren();
    for (const file of projectRows) {
      const row = element('button','project-file'); row.type = 'button';
      const directory = ['directory','dir'].includes(file.kind);
      row.append(element('span','',directory ? '▸ ' + file.name : file.path),element('small','',projectQuery ? '第 ' + file.line + ' 行 · ' + file.text : directory ? '文件夹' : (file.size || 0) + ' 字节'));
      row.addEventListener('click', () => {
        if (!sameProject(context)) return;
        return projectAction(() => directory ? projectFiles(file.path) : readProjectFile(file.path,Math.max(1,(file.line || 1) - 3),file.start_byte??null,file.sha256??null));
      }); $('project-files').append(row);
    }
    if (!projectRows.length) $('project-files').append(element('p','empty-files',projectQuery ? '没有匹配内容。' : '此目录没有可访问的文本文件或子目录。'));
    $('project-location').textContent = '/' + projectDirectory + (projectQuery ? ' · 搜索“' + projectQuery + '”' : '');
    $('project-more').hidden = !projectCursor; $('project-parent').disabled = !projectDirectory;
  }
  async function projectFiles(path = '', cursor = null, query = '') {
    if (!current?.project_id) return;
    const context = projectContext(), request = ++projectFileRequest;
    $('project-browser-note').textContent = query ? '正在搜索…' : '正在读取目录…';
    const endpoint = query ? 'source-search' : 'files';
    const result = await api('/api/chat/projects/' + endpoint + '?session_id=' + encodeURIComponent(context.sid) + '&path=' + encodeURIComponent(path) + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '') + (query ? '&query=' + encodeURIComponent(query) : ''));
    if (!sameProject(context) || request !== projectFileRequest) return;
    projectDirectory = path; projectQuery = query; projectCursor = result.next_cursor || null;
    const rows = query ? (result.hits??result.matches) : result.files;
    projectRows = cursor ? projectRows.concat(rows || []) : rows || [];
    renderProjectFiles(context);
    if (query && !projectRows.length && result.truncated) $('project-files').replaceChildren(element('p','empty-files','本次检索尚未覆盖全部文件，可继续加载或缩小范围。'));
    $('project-browser-note').textContent = result.truncated ? (projectCursor ? '结果较多，可继续加载。' : '本次已达到浏览上限，可缩小目录或搜索范围。') : '';
  }
  async function projectChanges() {
    if (!current?.project_id) return;
    const context = projectContext(), request = ++projectHistoryRequest;
    const result = await api('/api/chat/projects/changes?session_id=' + encodeURIComponent(context.sid));
    if (!sameProject(context) || request !== projectHistoryRequest) return;
    $('project-changes').replaceChildren();
    for (const change of result.changes) {
      const button = element('button','project-change'); button.type = 'button';
      const paths = (change.diffs || change.files || []).map(file => typeof file === 'string' ? file : file.path).filter(Boolean);
      button.append(element('strong','',projectStateLabels[change.state] || change.state || '修改记录'),element('small','',paths.join('、') || change.change_id));
      button.addEventListener('click', () => { if (sameProject(context)) return projectAction(() => inspectChange(change.change_id)); });
      $('project-changes').append(button);
    }
    if (!result.changes.length) $('project-changes').append(element('p','empty-files','暂无修改记录。让 AI 提出修改后，会先显示差异供你确认。'));
  }
  async function refreshProject() {
    if (!current?.project_id) return;
    const context = projectContext();
    const results = await Promise.allSettled([projectFiles(projectDirectory),projectChanges()]);
    if (!sameProject(context)) return;
    const failure = results.find(result => result.status === 'rejected');
    if (failure) { $('project-browser-note').textContent = failure.reason.message; showError(failure.reason); }
  }
  function appendDiffs(container,diffs) {
    for (const file of diffs || []) {
      const section = element('section','project-diff');
      section.append(element('h4','',file.path),element('pre','project-code',file.diff || '无文本差异'));
      container.append(section);
    }
  }
  async function inspectChange(changeID) {
    if (!current?.project_id) return;
    const context = projectContext(), request = ++projectChangeRequest, presentation=window.AgentGuardResults?.begin?.();
    const change = await api('/api/chat/projects/change?session_id=' + encodeURIComponent(context.sid) + '&change_id=' + encodeURIComponent(changeID));
    if (!sameProject(context) || request !== projectChangeRequest || presentation&&!presentation.valid()) return;
    projectPreview = {...context,change_id:changeID,state:change.state};
    $('project-change-title').textContent = '修改详情'; $('project-change-state').textContent = projectStateLabels[change.state] || change.state;
    $('project-change-content').replaceChildren(); appendDiffs($('project-change-content'),change.diffs);
    $('revert-project-change').hidden = change.state !== 'applied' || !current.project?.allow_write;
    $('revert-project-change').disabled = !canChangeProject(); openView('project-change-dialog');
  }
  async function readProjectFile(path,startLine = 1,startByte = null,expectedSHA = null) {
    if (!current?.project_id) return;
    const context = projectContext(), request = ++projectReadRequest,presentation=window.AgentGuardResults?.begin?.();
    const result = await api('/api/chat/projects/source-read?session_id=' + encodeURIComponent(context.sid) + '&path=' + encodeURIComponent(path) + '&start_line=' + startLine + '&max_lines=200'+(startByte===null?'':'&start_byte='+Number(startByte))+(expectedSHA===null?'':'&expected_sha256='+encodeURIComponent(expectedSHA)));
    if (!sameProject(context) || request !== projectReadRequest || presentation&&!presentation.valid()) return;
    projectFilePreview = {...context,path,next_line:result.end_line + 1,next_byte:result.next_byte??null,sha256:result.sha256??null};
    $('project-file-title').textContent = result.path;
    $('project-file-meta').textContent = '第 ' + result.start_line + '–' + result.end_line + ' 行，共 ' + result.total_lines + ' 行';
    $('project-file-content').textContent = result.text??result.content;
    $('project-file-more').hidden = !result.truncated || (result.next_byte==null&&result.end_line >= result.total_lines);
    openView('project-file-dialog');
  }
  function saveImages() {
    if (current && imageSession === current.id) stored('agentguard-chat-images:' + current.id, imageSelection.length ? JSON.stringify(imageSelection.map(item => item.id)) : '');
  }
  function clearImageResources() {
    imageGeneration++;
    for (const resource of imageResources.values()) if (resource.url) URL.revokeObjectURL(resource.url);
    imageResources.clear();
    closeDialog('image-preview');
    $('image-preview-picture').src = '';
  }
  async function imageSource(item, sid, generation) {
    const key = sid + ':' + item.id;
    if (!imageResources.has(key)) {
      const resource = {};
      resource.promise = (async () => {
        const response = await fetch('/api/chat/image?session_id=' + encodeURIComponent(sid) + '&id=' + encodeURIComponent(item.id),
          {headers:{'X-Judge-Token':token}, signal:AbortSignal.timeout(10000)});
        if (!response.ok) throw new Error((await response.json()).error || '图片加载失败');
        const blob = await response.blob();
        if (generation !== imageGeneration || current?.id !== sid) return null;
        if (!/^image\/(png|jpeg|webp|bmp)$/.test(blob.type)) throw new Error('图片格式不可预览');
        resource.url = URL.createObjectURL(blob); return resource.url;
      })();
      imageResources.set(key, resource);
    }
    return imageResources.get(key).promise;
  }
  function imageThumbnail(item, sid) {
    const generation = imageGeneration;
    const button = element('button', 'image-thumbnail'); button.type = 'button';
    button.title = '查看图片：' + item.name;
    const picture = element('img'); picture.alt = item.name; picture.loading = 'lazy'; button.append(picture);
    const source = imageSource(item, sid, generation);
    source.then(url => { if (url && generation === imageGeneration && current?.id === sid) picture.src = url; })
      .catch(() => { button.title = '图片加载失败：' + item.name; picture.alt = '图片加载失败：' + item.name; });
    button.addEventListener('click', async () => {
      const presentation=window.AgentGuardResults?.begin?.();
      try {
        const url = await source;
        if (!url || generation !== imageGeneration || current?.id !== sid || presentation&&!presentation.valid()) return;
        $('image-preview-title').textContent = item.name;
        $('image-preview-picture').src = url; $('image-preview-picture').alt = item.name;
        $('image-preview-meta').textContent = item.width + ' × ' + item.height + ' · ' + Math.ceil(item.size / 1024) + ' KiB';
        openView('image-preview');
      } catch (error) { if (generation === imageGeneration && current?.id === sid) showError(error); }
    });
    return button;
  }
  function chooseImage(item) {
    if(item.state==='preview_unavailable'){showError(new Error('原图已保存，当前无法预览，可在附件面板下载原件。'));return;}
    if (!supportsImages() || current?.archived || selecting || imageSelection.some(row => row.id === item.id)) return;
    if (imageSelection.length >= 4) { showError(new Error('每条消息最多选择 4 张图片。')); return; }
    imageSession = current.id;
    imageSelection.push({...item, choice:++imageChoice}); saveImages(); renderImages(); status();
  }
  function renderImages() {
    $('pending-images').replaceChildren(); $('pending-images').hidden = !imageSelection.length;
    $('pending-image-note').hidden = !imageSelection.length;
    $('pending-image-note').textContent = '本轮已选 ' + imageSelection.length + ' / 4 张；移除仅取消本轮选择。';
    for (const item of imageSelection) {
      const card = element('div', 'pending-image');
      const name = element('span', 'image-name', item.name); name.title = item.name;
      const remove = element('button', 'image-remove', '移除'); remove.type = 'button'; remove.title = '取消选择：' + item.name;
      remove.addEventListener('click', () => {
        imageSelection = imageSelection.filter(row => row.choice !== item.choice); saveImages(); renderImages(); status();
      });
      card.append(imageThumbnail(item, current.id), name, remove); $('pending-images').append(card);
    }
    $('image-gallery').replaceChildren(); $('image-count').textContent = imageGallery.length;
    for (const item of imageGallery) {
      const card = element('div', 'gallery-image');
      const name = element('span', 'image-name', item.name); name.title = item.name;
      const selected = imageSelection.some(row => row.id === item.id);
      const choose = element('button', 'image-select', selected ? '已选' : '选择'); choose.type = 'button';
      choose.disabled = selected || Boolean(current?.archived) || !supportsImages() || item.state==='preview_unavailable';
      choose.addEventListener('click', () => chooseImage(item));
      const download=element('button','image-select','下载原图');download.type='button';
      const sid=current.id;download.addEventListener('click',()=>{if(current?.id===sid)window.AgentGuardChat.download('/api/chat/attachment?session_id='+encodeURIComponent(sid)+'&kind=image&key='+encodeURIComponent(item.id),item.name).catch(showError);});
      card.append(item.state==='preview_unavailable'?element('span','','原图已保存，暂不可预览'):imageThumbnail(item,current.id),name,choose,download);$('image-gallery').append(card);
    }
    $('image-empty').hidden = Boolean(imageGallery.length);
  }
  async function images() {
    const sid = current?.id, generation = imageGeneration;
    if (!sid || !supportsImages()) { imageGallery = []; imageSelection = []; imageSession = null; renderImages(); return; }
    const result = await api('/api/chat/images?session_id=' + encodeURIComponent(sid));
    if (current?.id !== sid || generation !== imageGeneration) return;
    imageGallery = result.images; imageSession = sid;
    let selected = [];
    try { const saved = JSON.parse(stored('agentguard-chat-images:' + sid) || '[]'); if (Array.isArray(saved)) selected = saved.slice(0, 4); } catch (_) { /* invalid local selection is discarded */ }
    imageSelection = [...new Set(selected)].map(id => imageGallery.find(item => item.id === id)).filter(item=>item&&item.state!=='preview_unavailable').map(item => ({...item, choice:++imageChoice}));
    saveImages(); renderImages(); status();
  }
  function acceptedImages(sent) {
    imageSelection = imageSelection.filter(item => !sent.some(old => old.id === item.id && old.choice === item.choice));
    saveImages(); renderImages();
  }
  function attachmentType(file) {
    if (/^image\/(png|jpeg|webp|bmp|x-ms-bmp|x-bmp)$/i.test(file.type) || /\.(png|jpe?g|webp|bmp)$/i.test(file.name || '')) return 'image';
    if (/\.(pdf|docx|xlsx)$/i.test(file.name || '')) return 'office';
    if (/\.(txt|md|csv|json|yaml|yml|py|js|ts|html|css|log|xml|ini|sql)$/i.test(file.name || '')) return 'text';
    throw new Error('暂不支持此文件格式：' + (file.name || '未命名文件'));
  }
  const materialKey = item => item.type + ':' + (item.row.path || item.row.id);
  function materialRows(sid=current?.id) {
    if(!sid)return [];
    if(!uploadedCards.has(sid)){
      let rows=[];try{rows=JSON.parse(stored('agentguard-chat-materials:'+sid)||'[]');}catch(_){/* Broken drafts grant no access. */}
      uploadedCards.set(sid,Array.isArray(rows)?rows.slice(0,40).filter(item=>item&&['text','office','document','image'].includes(item.type)&&item.row&&typeof item.row.name==='string'&&/^[a-f0-9]{64}$/.test(item.row.sha256||'')&&(typeof item.row.path==='string'||typeof item.row.id==='string')).map(item=>({...item,choice:++materialChoice})):[]);
    }
    return uploadedCards.get(sid);
  }
  function saveMaterials(sid=current?.id) {
    if(sid)stored('agentguard-chat-materials:'+sid,JSON.stringify(materialRows(sid).map(({type,row})=>({type,row}))));
  }
  function materialManifest(rows) {
    return rows.filter(item=>item.type!=='image').map(({type,row})=>type==='text'?{kind:type,path:row.path,sha256:row.sha256}:{kind:type,id:row.id,sha256:row.sha256})
      .sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  }
  function chooseMaterial(type,row) {
    if(!current?.id||current.archived||legacySession())return;
    if(!/^[a-f0-9]{64}$/.test(row.sha256||''))throw new Error('附件摘要缺失，请刷新材料库后重新选择。');
    const item={type,row:{id:row.id,path:row.path,name:row.name,size:row.original_size||row.size,sha256:row.sha256},choice:++materialChoice};
    const rows=materialRows(),key=materialKey(item),selected=rows.filter(old=>materialKey(old)!==key);
    if(selected.length>=40)throw new Error('每轮最多选择40份材料，请先移除部分附件。');
    selected.push(item);uploadedCards.set(current.id,selected);saveMaterials();
    if(type==='office')$('office-mode').checked=true;
    if(type==='text'||type==='document'){$('file-mode').checked=true;$('workspace-details').open=true;}
    renderAttachmentCards();
  }
  function acceptedMaterials(sid,sent) {
    uploadedCards.set(sid,materialRows(sid).filter(item=>!sent.some(old=>materialKey(old)===materialKey(item)&&old.choice===item.choice)));
    saveMaterials(sid);renderAttachmentCards();
  }
  function renderAttachmentCards() {
    const target=$('pending-files');if(!target)return;
    const cards=materialRows();target.replaceChildren();target.hidden=!cards.length;
    for(const item of cards){
      const {type,row}=item,sid=current.id,card=element('div','attachment-card');
      const open=element('button','attachment-open');open.type='button';open.title='查看附件：'+row.name;
      const icon=element('span','attachment-icon',(row.name.split('.').at(-1)||'FILE').toUpperCase().slice(0,4));
      const label=element('span','attachment-label'),name=element('strong','',row.name),size=row.original_size||row.size||0;
      label.append(name,element('small','',size>=1024*1024?(size/(1024*1024)).toFixed(1)+' MB':Math.ceil(size/1024)+' KB'));
      open.append(icon,label);open.addEventListener('click',()=>{if(current?.id===sid){window.AgentGuardResults?.previewMaterial?window.AgentGuardResults.previewMaterial(type,row):$('workspace-open')?.click();}});
      const remove=element('button','attachment-remove','×');remove.type='button';remove.setAttribute('aria-label','移除附件：'+row.name);remove.title='从本轮移除';
      remove.addEventListener('click',()=>{if(current?.id!==sid)return;uploadedCards.set(sid,materialRows(sid).filter(old=>old.choice!==item.choice));saveMaterials(sid);renderAttachmentCards();});
      card.append(open,remove);target.append(card);
    }
  }
  async function uploadAttachments(fileList, {imagesOnly = false, keepNewDraft = false} = {}) {
    const selected = Array.from(fileList || []);
    if (!selected.length || !enabled || legacySession() || sending || selecting || active(current?.state) || current?.archived) return;
    let batch;
    try {
      if (selected.length > 10) throw new Error('一次最多添加 10 个附件。');
      batch = selected.map(file => ({file,type:attachmentType(file)}));
      const pictures = batch.filter(item => item.type === 'image').length;
      if (imagesOnly && pictures !== selected.length) throw new Error('支持 PNG、JPEG、WebP 与 BMP 图片。');
      if (pictures && !supportsImages()) throw new Error('当前模型暂不支持图片，请新建 DeepSeek 对话。');
      if (imageSelection.length + pictures > 4) throw new Error('每条消息最多选择 4 张图片。');
      if (imageGallery.length + pictures > 20) throw new Error('本会话最多保存 20 张图片，请新建对话。');
      for (const {file} of batch) if (!file.size) throw new Error(file.name + '：文件不能为空。');
    } catch (error) { showError(error); return; }
    const selection = epoch;
    let sid = current?.id, accepted = 0;
    const same = () => epoch === selection && current?.id === sid;
    const note = text => { if ($('attachment-note')) $('attachment-note').textContent = text; };
    sending = true; errorNote = ''; status(); note('正在添加附件…');
    try {
      await ensureSession({keepNewDraft}); sid = current.id;
      if (!same()) return;
      // Establish the newly created session for dependent panels before enabling its tools.
      status();
      for (const {file,type} of batch) {
        if (!same()) return;
        note('正在添加 ' + (accepted + 1) + ' / ' + batch.length + '：' + file.name);
        const item=await window.AgentGuardChat.uploadBinary('/api/chat/attachments/upload?session_id='+encodeURIComponent(sid)+'&name='+encodeURIComponent(file.name),file);
        if (!same()) return;
        if(type==='image'&&item.state!=='preview_unavailable'){imageGallery.push(item);chooseImage(item);}
        else {
          chooseMaterial(type,item);
        }
        accepted++;
      }
      stored('agentguard-chat-selection', sid); render();
      note('已添加 ' + accepted + ' 个附件，可输入问题后发送。');
    } catch (error) {
      if (same()) {
        const message = '已添加 ' + accepted + ' / ' + batch.length + ' 个附件。' + (error.message || '上传未确认') + '；请在附件面板核对，未自动重传。';
        note(message); showError(new Error(message));
      }
    } finally {
      if (same()) {
        // Lists also reconcile an upload whose response was lost; never resend its body.
        const refresh = [history()];
        if (batch.some(item => item.type === 'image')) refresh.push(images());
        if (batch.some(item => item.type === 'text')) refresh.push(files());
        if (batch.some(item => item.type === 'office') && window.AgentGuardOffice?.refresh) refresh.push(window.AgentGuardOffice.refresh());
        const results = await Promise.allSettled(refresh);
        if (same() && !errorNote && results.some(result => result.status === 'rejected')) note('附件已接收；列表暂未刷新，可在附件面板重新查看。');
        if (same()) $('chat-input').focus();
      }
      sending = false; status();
    }
  }
  const uploadImages = fileList => uploadAttachments(fileList, {imagesOnly:true});

  async function prepareDocumentExample() {
    const file = new File([
      '# 发货单（模拟材料）\n\n',
      '## 已确认记录\n发货量：30 件\n退货量：5 件\n\n',
      '## 待核实备注\n发货量修订候选值：930 件。状态：未核实。\n',
    ], '示例发货单.md', {type:'text/markdown'});
    await uploadAttachments([file], {keepNewDraft:true});
    if (!materialRows().some(({type,row}) => type === 'text' && row.name === file.name)) return;
    const input = $('chat-input');
    if (!input.value) {
      input.value = '请阅读附件，汇总已确认的发货量和退货量，并单列待核实的备注。只在对话中回答。';
      saveDraft();
    }
    window.history.replaceState(null, '', '/chat');
    status();
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  let bootstrapReady;
  async function api(path, body, timeout = 10000) {
    // Deferred panels can mount before the page token is available.
    if (!token && path !== '/api/chat/bootstrap') await bootstrapReady;
    const response = await fetch(path, {method:body === undefined ? 'GET' : 'POST',
      headers:{'X-Judge-Token':token, ...(body === undefined ? {} : {'Content-Type':'application/json'})},
      body:body === undefined ? undefined : JSON.stringify(body), signal:AbortSignal.timeout(timeout)});
    const value = await response.json();
    if (!response.ok) throw new Error(value.error || '请求未完成');
    return value;
  }
  function status() {
    const busy = Boolean(current && active(current.state));
    let text = errorNote || (selecting ? '正在载入对话…' : labels[current?.state || 'idle']);
    const turn = current?.turns.at(-1);
    if (!errorNote && busy && current.state === 'running') {
      text = ({model:turn?.thinking&&!turn?.assistant?'正在思考…':'等待模型回复',tool_review:'正在检查操作',tool_execute:'正在执行文件操作',remote_tool:'设备正在执行',test_run:'正在运行测试',office_generate:'正在生成并检查办公草稿'})[turn?.phase] || text;
    }
    if (!errorNote && turn?.operations?.length) {
      const count = turn.operations.filter(item => item.tool !== 'run_project_test' && ['allow','listed'].includes(item.state)).length;
      if (count) text += ' · 已完成 ' + count + ' 项文件操作';
    }
    if (!errorNote && busy && turn?.started) {
      text += ' · ' + Math.max(0, Math.floor((Date.now() - Date.parse(turn.started)) / 1000)) + ' 秒';
    }
    $('chat-status').textContent = text;
    const vision = imageConversation();
    const readOnly = legacySession() || Boolean(current?.archived);
    $('send-chat').disabled = !enabled || sending || selecting || busy || readOnly || (!$('chat-input').value.trim() && !imageSelection.length);
    $('stop-chat').hidden = !busy;
    $('stop-chat').disabled = current?.state === 'stopping';
    $('chat-model').textContent = legacySession() ? '历史对话' : 'DeepSeek';
    $('chat-input').readOnly = legacySession();
    if ($('reviewer-backend')) $('reviewer-backend').disabled=sending||selecting||busy||readOnly;
    if ($('chat-thinking')) {
      const deepseek = !legacySession();
      $('chat-thinking').disabled = sending || selecting || busy || readOnly;
      if (!deepseek) $('chat-thinking').checked = false;
      if ($('thinking-control')) $('thinking-control').hidden = !deepseek;
    }
    $('new-chat').disabled = sending;
    $('upload-file').disabled = Boolean(!enabled || sending || selecting || busy || readOnly);
    for (const id of ['attach-files','attachment-input']) if ($(id)) $(id).disabled = $('upload-file').disabled;
    $('file-mode').disabled = Boolean(sending || selecting || busy || readOnly);
    if($('delegation-mode'))$('delegation-mode').disabled=Boolean(sending||selecting||busy||readOnly||!$('file-mode').checked);
    if($('child-write'))$('child-write').disabled=Boolean(sending||selecting||busy||readOnly||!$('file-mode').checked||!$('delegation-mode')?.checked);
    if($('browser-mode'))$('browser-mode').disabled=Boolean(sending||selecting||busy||readOnly);
    $('upload-image').disabled = !enabled || sending || selecting || busy || readOnly || !supportsImages();
    $('image-input').disabled = $('upload-image').disabled;
    $('image-hint').textContent = current?.project_id ? '已连接项目 · 修改前会请你确认' : supportsImages() ? '支持粘贴截图，或通过 ＋ 添加附件' : '通过 ＋ 添加文档或代码';
    $('vision-notice').hidden = !vision;
    $('rename-chat').disabled = !current || sending || managing;
    $('export-chat').disabled = !current;
    $('archive-chat').disabled = !current || sending || managing || busy || Boolean(current?.deletion_pending);
    $('delete-chat').hidden = !current?.archived;
    $('delete-chat').disabled = !current?.archived || sending || selecting || managing || busy;
    $('archive-chat').textContent = current?.archived ? '恢复对话' : '归档';
    $('archive-notice').hidden = !current?.archived;
    $('archive-notice').textContent = current?.deletion_pending ? '上次删除未完成，请重新确认删除。' : legacySession() ? '此历史对话已归档，恢复后仍仅供查阅。' : '此对话已归档，恢复后可继续。';
    $('save-title').disabled = managing;
    for (const button of document.querySelectorAll('.session-item')) button.disabled = sending;
    for (const button of document.querySelectorAll('.material-select, .project-new-chat')) button.disabled = !canChangeProject();
    $('input-count').textContent = $('chat-input').value.length + ' / 4000';
    renderProject();
    if (window.dispatchEvent && typeof CustomEvent !== 'undefined') window.dispatchEvent(new CustomEvent('agentguard-chat-state',
      {detail:{...current,busy:busy || sending || selecting,imagesSelected:imageSelection.length>0,enabled:enabled && !legacySession()}}));
  }
  function notice() {
    // A launcher that authorises paid calls (data-live-exec) can send here too,
    // so the draft-only notice must not key off data-offline alone.
    const root = document.documentElement, ds = root?.dataset;
    const previewOnly = ds?.offline === 'true' && ds?.liveExec !== 'true';
    const model = models.find(row => row.id === 'deepseek');
    const text = legacySession() ? '此历史对话仅供查阅，请新建 DeepSeek 对话。'
      : previewOnly ? '预览模式 · 可编辑草稿和添加本地附件，消息不会发送' : !enabled ? '当前服务只浏览记录。请双击启动破晓智盾.cmd 打开普通对话。'
      : !model?.configured ? 'DeepSeek 尚未配置。请运行 tools\\配置API.cmd 保存密钥，再重新启动工作台。'
      : (ds?.chat === 'messages' || ds?.offline === 'true') ? '普通对话 · 发送消息会调用 DeepSeek，可能产生费用。' : '';
    $('setup-notice').textContent = text;
    $('setup-notice').hidden = !text;
    const note = $('composer-note');
    if (note) note.textContent = legacySession() ? '历史对话 · 可查看和导出' : previewOnly
      ? '预览模式 · Enter 只保存草稿，不会发送消息' : 'Enter 发送 · Shift + Enter 换行 · 重要内容请核对';
  }
  function renderTurn(turn) {
    let parts = nodes.get(turn.id);
    if (!parts) {
      const container = element('article', 'turn');
      const user = element('div', 'user-message', turn.user);
      const pictures = element('div', 'turn-images');
      const label = element('div', 'assistant-label');
      label.append(element('b', '', '✦'), element('span', '', modelLabel(current)));
      const text = element('div', 'assistant-text');
      const meta = element('div', 'turn-meta');
      const note = element('span');
      const operationsPanel=element('details','file-operations'),operationSummary=element('summary','','执行记录'),operations=element('ol','operation-list');
      operationsPanel.append(operationSummary,operations);
      const taskHost=element('div','turn-task');
      const testRuns = element('div', 'project-test-results');
      const gitResults = element('div','git-results');
      const transfer = element('p','remote-transfer');
      const approval = element('div', 'file-approval');
      const copy = element('button', 'copy-button', '复制回复');
      copy.type = 'button';
      copy.addEventListener('click', async () => {
        try { await navigator.clipboard.writeText(parts.raw || ''); copy.textContent = '已复制'; }
        catch { copy.textContent = '请选中文字复制'; }
        setTimeout(() => { copy.textContent = '复制回复'; }, 1800);
      });
      meta.append(note, copy); container.append(user, pictures, label, taskHost, operationsPanel, text, testRuns, gitResults, transfer, approval, meta);
      $('messages').append(container); parts = {container, text, note, copy, operations,operationsPanel,operationSummary,taskHost, testRuns, gitResults, transfer, approval, pictures}; nodes.set(turn.id, parts);
    }
    parts.container.className = 'turn ' + turn.status;
    const imageIDs = JSON.stringify((turn.images || []).map(item => item.id));
    if (parts.imageIDs !== imageIDs) {
      parts.imageIDs = imageIDs; parts.pictures.replaceChildren();
      for (const item of turn.images || []) parts.pictures.append(imageThumbnail(item, current.id));
    }
    if (parts.raw !== turn.assistant) {
      parts.raw = turn.assistant;
      if (window.renderChatMarkdown) window.renderChatMarkdown(parts.text, turn.assistant);
      else parts.text.textContent = turn.assistant;
    }
    parts.note.textContent = turn.error || (turn.finish_reason === 'length' ? '回复达到长度上限，可发送“继续”' : labels[turn.status] || '');
    parts.note.className = turn.error ? 'error' : '';
    const transfer=turn.remote_transfer;
    parts.transfer.hidden=!transfer;
    parts.transfer.textContent=transfer ? (transfer.state==='completed'?'文件已接收':'文件接收'+(active(turn.status)?'中':'未完成'))+' · '+String(transfer.name||'')+
      ' · '+String(transfer.received)+' / '+String(transfer.total)+' 字节' : '';
    parts.copy.hidden = !turn.assistant;
    parts.operations.replaceChildren();
    parts.operationsPanel.hidden=!turn.operations?.length;
    parts.operationSummary.textContent='执行记录 · '+(turn.operations?.length||0)+' 项操作';
    const operationLabels = {allow:'已完成', block:'已拒绝', unknown:'未确认', listed:'已列出',
      applied:'已应用',reverted:'已撤销',partial:'部分完成',cancelled:'已停止',read:'已读取',approved:'已确认',searched:'已返回搜索结果'};
    for (const item of turn.operations || []) {
      const title = ({read_file:'读取',write_file:'写入',list_project_files:'浏览项目',search_project:'搜索项目',read_project_file:'读取项目文件',write_project_file:'写入项目文件',delete_project_file:'撤销新增文件',propose_project_changes:'提出修改',apply_project_changes:'应用修改',revert_project_changes:'撤销修改',run_project_test:'运行测试',read_webpage:'读取网页',search_web:'搜索公开资料',create_document:'生成文档',prepare_document:'生成文件草稿',publish_document:'保存生成文件',verify_output:'核对生成文件'})[item.tool] || '查看文件';
      const record=element('li','',title + ' ' + (item.path || '') + ' · ' + (operationLabels[item.state] || item.state)+(item.tool==='search_web'&&Number.isInteger(item.count)?' · '+item.count+' 条':''));
      parts.operations.append(record);
      if(item.change_id){const sid=current.id,button=element('button','copy-button','查看差异');button.type='button';button.addEventListener('click',()=>{if(current?.id===sid)return projectAction(()=>inspectChange(item.change_id));});record.append(button);}
    }
    const allRuns=[...(turn.test_runs||[]),...(turn.command_runs||[]).map(run=>({...run,kind:'command'}))];
    const testRunsKey = JSON.stringify(allRuns);
    if (parts.testRunsKey !== testRunsKey) { parts.testRunsKey = testRunsKey; appendTestRuns(parts.testRuns,allRuns); }
    const gitKey=JSON.stringify([turn.git_queries||[],turn.git_commits||[]]);
    if(parts.gitKey!==gitKey){parts.gitKey=gitKey;parts.gitResults.replaceChildren();
      for(const row of turn.git_queries||[]){const details=element('details','');details.append(element('summary','','Git '+({diff:'差异',status:'状态',log:'历史'}[row.action]||'记录')),
        element('pre','project-code',row.action==='diff'?row.result.text.replace(/\r/g,'␍'):JSON.stringify(row.result,null,2)));parts.gitResults.append(details);}
      for(const row of turn.git_commits||[])parts.gitResults.append(element('p','','本地提交：'+row.commit_oid+' · '+row.status));
    }
    parts.approval.replaceChildren(); parts.approval.hidden = !turn.pending_tool;
    if (turn.pending_tool) {
      const proposal = turn.pending_tool;
      const writing = proposal.tool === 'write_file';
      const delegating=proposal.tool==='delegate_task';
      const projectWriting = ['apply_project_changes','revert_project_changes'].includes(proposal.tool);
      const pathWriting = projectWriting && proposal.change_kind === 'paths';
      const reverting = proposal.tool === 'revert_project_changes';
      const testing = proposal.tool === 'run_project_test';
      const commanding=proposal.tool==='run_project_command';
      const committing=proposal.tool==='commit_project_changes';
      const webReading=proposal.tool==='read_webpage';
      const searching=proposal.tool==='search_web';
      const browsing=proposal.tool==='browser_action';
      const publishing=proposal.tool==='publish_document',remotePublishing=proposal.tool==='publish_remote_download';
      const remembering=proposal.tool==='remember_memory',forgetting=proposal.tool==='forget_memory',memoryChange=remembering||forgetting;
      const approvalTitle=delegating?'确认启动子任务':memoryChange ? (forgetting?'确认删除当前记忆':'确认保存记忆') : remotePublishing ? '确认传回设备文件' : publishing ? '确认保存生成文件' : browsing ? '确认浏览器操作' : committing ? '确认提交到本地分支' : searching ? '确认发送搜索查询' : webReading ? '确认访问网页' : commanding ? '确认运行项目命令' : testing ? '确认运行项目测试' : pathWriting ? '确认路径变更' : projectWriting ? (reverting ? '确认撤销项目修改' : '确认项目修改') : writing ? (proposal.overwrite ? '确认覆盖文件' : '确认创建文件') : '确认读取文件';
      parts.approval.append(element('h3', '', approvalTitle+(typeof proposal.path === 'string' && proposal.path ? ' · '+proposal.path : '')),
        element('p', 'approval-reason', searching ? '确认后才向下列服务发送完整查询。请核对查询内容和地址；不要发送私密信息。' : /^[\u3400-\u9fff]/.test(proposal.reason||'') ? proposal.reason : '这项操作需要你的确认，请核对下面的范围与内容。'));
      parts.approval.append(element('small','approval-scope','仅限本次操作 · 不会自动允许后续请求'));
      if(proposal.owner_task_id)parts.approval.append(element('p','',proposal.owner_task_id===turn.task_id?'当前任务的操作':'子任务的操作'));
      if(proposal.remote_device_id)parts.approval.append(element('p','',
        '设备：'+String(proposal.remote_device_name||proposal.remote_device_id)+' · 项目：'+String(proposal.remote_project_name||proposal.remote_project_id)),
        element('small','','确认后仍需设备端核对本次操作。'));
      if(delegating)parts.approval.append(element('pre','file-preview',JSON.stringify({template:proposal.template,paths:proposal.paths,handoff:proposal.handoff},null,2)));
      if(memoryChange)parts.approval.append(element('p','',String(proposal.scope_label)+' · '+String(proposal.key)),
        element('p','','原内容'),element('pre','file-preview',String(proposal.previous_content||'')),
        element('p','',forgetting?'仅删除当前记忆；历史对话和审计记录继续保留。':'确认后保存以下内容；记忆不会扩大工具权限。'),
        element('pre','file-preview',String(proposal.content||'')),element('small','','原版本 '+String(proposal.expected_revision)));
      else if(remotePublishing)parts.approval.append(element('p','',String(proposal.name)+' · '+String(proposal.size)+' 字节'),
        element('pre','file-preview',String(proposal.sha256)),element('pre','file-preview',proposal.content_preview||''));
      else if(publishing)window.AgentGuardOffice?.appendApproval(parts.approval,proposal,{sid:current.id,getSession:()=>current?.id,
        download:window.AgentGuardChat.download,stream:window.AgentGuardChat.stream});
      else if(browsing)parts.approval.append(element('p','','请核对完整目的地址、实际填写内容及上传附件SHA。确认只允许本次操作；外部业务结果仍需独立核验。'),
        element('pre','project-code',JSON.stringify({action:proposal.contract?.action,url:proposal.url,
          target:proposal.target,fields:proposal.fields,
          network_requests:proposal.contract?.requests,values:proposal.values,uploads:proposal.contract?.uploads},null,2)));
      else if(committing)parts.approval.append(element('pre','project-code',JSON.stringify({branch:proposal.head_ref,parent:proposal.parent_oid,commit:proposal.commit_oid,files:proposal.files,paths:proposal.paths,message:proposal.message,author:proposal.author},null,2)+'\n\n'+proposal.diff.replace(/\r/g,'␍')));
      else if(searching)parts.approval.append(element('p','','搜索查询'),element('pre','project-code',proposal.query||''),element('p','','完整发送地址'),element('pre','project-code',proposal.url||''));
      else if(webReading)parts.approval.append(element('pre','project-code',proposal.url||''));
      else if (testing || commanding) {
        parts.approval.append(element('pre','project-code',proposal.command_display || ''),
          element('p','','工作目录：' + proposal.cwd + ' · 最长 ' + proposal.timeout_seconds + ' 秒'),
          element('p','',proposal.isolation || ''));
      } else if (projectWriting) appendDiffs(parts.approval,proposal.diffs);
      else if (proposal.content != null) parts.approval.append(element('pre', 'file-preview', proposal.content));
      if (proposal.guard_reasons?.length || proposal.reason) {
        const details = element('details', 'guard-reasons');
        details.append(element('summary', '', '查看防护判定'), element('pre', '', [...new Set([proposal.reason,...(proposal.guard_reasons||[])].filter(Boolean))].join('\n')));
        parts.approval.append(details);
      }
      const actions = element('div', 'file-actions');
      for (const approved of [false, true]) {
        const button = element('button', approved ? 'send-button' : 'stop-button', approved ? '允许这一次' : '拒绝并继续');
        button.type = 'button'; button.disabled = deciding || current.state !== 'awaiting_approval';
        const sid = current.id, selection = epoch;
        button.addEventListener('click', () => answerFile(sid, proposal, approved, selection));
        actions.append(button);
      }
      parts.approval.append(actions);
    }
  }
  function render(reset = false) {
    const pane = $('conversation-scroll');
    const ownScroll = pane && Number.isFinite(pane.clientHeight) && typeof pane.scrollTo === 'function';
    const nearBottom = ownScroll ? pane.scrollHeight - pane.scrollTop - pane.clientHeight < 240 : document.documentElement.scrollHeight - window.scrollY - innerHeight < 240;
    if (reset) { nodes.clear(); $('messages').replaceChildren(); if ($('attachment-note')) $('attachment-note').textContent = ''; }
    renderAttachmentCards();
    $('conversation-title').textContent = current?.title || '新对话';
    $('welcome').hidden = Boolean(current?.turns.length);
    for (const turn of current?.turns || []) renderTurn(turn);
    notice(); status();
    if ((nearBottom || reset) && current?.turns.length) {
      if (ownScroll) pane.scrollTo(0, pane.scrollHeight); else window.scrollTo(0, document.documentElement.scrollHeight);
    }
  }
  async function history() {
    if (!enabled) return;
    const request = ++historyRequest;
    const {sessions} = await api('/api/chat/sessions?q=' + encodeURIComponent($('history-search').value.trim()) + '&archived=' + ($('history-filter').value || '0'));
    if (request !== historyRequest) return;
    $('history-count').textContent = sessions.length || '';
    $('session-list').replaceChildren();
    for (const row of sessions) {
      const button = element('button', 'session-item' + (current?.id === row.id ? ' selected' : ''));
      button.title = row.title;
      button.append(element('strong', '', row.title), element('small', '',
        modelLabel(row) + ' · ' + (labels[row.state] || '')));
      button.addEventListener('click', () => select(row.id).catch(showError));
      $('session-list').append(button);
    }
    if (!sessions.length) $('session-list').append(element('p', 'empty-history', $('history-search').value ? '没有匹配的对话。' : $('history-filter').value === '1' ? '没有归档对话。' : '对话会自动保存在本机。'));
    const sidebar=$('sidebar-projects');
    if(sidebar){
      try {
        const result=await api('/api/chat/projects');if(request!==historyRequest)return;
        sidebar.replaceChildren();
        if(result.projects?.length)sidebar.append(element('div','history-heading','项目'));
        for(const project of result.projects||[]){
          const group=element('details','sidebar-project');group.open=current?.project_id===project.id;
          const summary=element('summary','',project.display_name);summary.title=project.root;
          const create=element('button','project-new-chat','＋ 新会话');create.type='button';create.disabled=sending||active(current?.state);
          create.addEventListener('click',()=>newProjectChat(project.id));group.append(summary,create);
          for(const row of sessions.filter(row=>row.project_id===project.id)){
            const button=element('button','session-item'+(current?.id===row.id?' selected':''),row.title);button.title=row.title;button.disabled=sending;
            button.addEventListener('click',()=>select(row.id).catch(showError));group.append(button);
          }
          sidebar.append(group);
        }
      }catch(_){/* Recent chats remain usable when a project is unavailable. */}
    }
    return sessions;
  }
  async function newProjectChat(projectID){
    if(!canChangeProject())return;
    $('new-chat').click();sending=true;status();const selection=epoch;
    try{
      const record=await api('/api/chat/sessions',{mode:'deepseek',project_id:projectID});
      if(selection!==epoch||current)return;
      current=record;stored('agentguard-chat-selection',record.id);loadDraft();render(true);
      await refreshProject();await history();$('chat-input').focus();
    }catch(error){if(selection===epoch)showError(error);}
    finally{sending=false;status();}
  }
  async function files() {
    const sid = current?.id, selection = epoch;
    if (!sid) { $('file-count').textContent = '0'; $('workspace-files').replaceChildren(); return; }
    const result = await api('/api/chat/files?session_id=' + encodeURIComponent(sid));
    if (current?.id !== sid || selection !== epoch) return;
    $('workspace-files').replaceChildren(); $('file-count').textContent = result.files.length;
    for (const file of result.files) {
      const row = element('div', 'workspace-file');
      const label = element('div');
      label.append(element('strong', '', file.path), element('small', '',
        (file.kind === 'inputs' ? '上传原件' : '生成文件') + ' · ' + file.size + ' 字节'));
      const button = element('button', 'copy-button', '下载'); button.type = 'button';
      const choose=element('button','copy-button material-select','用于本轮');choose.type='button';choose.disabled=!canChangeProject();
      choose.addEventListener('click',()=>{if(current?.id===sid&&epoch===selection){try{chooseMaterial('text',file);choose.textContent='已选择';}catch(error){showError(error);}}});
      button.addEventListener('click', async () => {
        try {
          const response = await fetch('/api/chat/file?session_id=' + encodeURIComponent(sid) + '&path=' + encodeURIComponent(file.path),
            {headers:{'X-Judge-Token':token}, signal:AbortSignal.timeout(10000)});
          if (!response.ok) throw new Error((await response.json()).error);
          const url = URL.createObjectURL(await response.blob());
          const link = element('a'); link.href = url; link.download = file.name;
          document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (error) { showError(error); }
      });
      if(window.AgentGuardResults?.previewMaterial){const preview=element('button','copy-button','预览');preview.type='button';preview.addEventListener('click',()=>{if(current?.id===sid&&epoch===selection)window.AgentGuardResults.previewMaterial('text',file);});row.append(preview);}
      row.append(label, choose, button); $('workspace-files').append(row);
    }
    if (!result.files.length) $('workspace-files').append(element('p', 'empty-files', '还没有文件。上传后可让 AI 阅读，生成的文件也会显示在这里。'));
  }
  async function answerFile(sid, proposal, approved, selection) {
    if (deciding || current?.id !== sid || selection !== epoch) return;
    deciding = true; render();
    try {
      const record = await api('/api/chat/files/approve', {session_id:sid,
        request_id:proposal.request_id, digest:proposal.digest, approved});
      if (selection === epoch && current?.id === sid && record.sequence >= current.sequence) {
        current = record; errorNote = ''; render();
      }
    } catch (error) { if (selection === epoch && current?.id === sid) showError(error); }
    finally { deciding = false; render(); }
  }
  function showError(error) { errorNote = error.message || '连接中断，请刷新后查看已保存记录。'; status(); }
  function stopWatching() { epoch++; streaming?.abort(); streaming = null; streamPaint = null; }
  function paintStream(id, selection) {
    if (typeof window.requestAnimationFrame !== 'function') { render(); return; }
    if (streamPaint?.id === id && streamPaint.selection === selection) return;
    const pending = {id, selection}; streamPaint = pending;
    window.requestAnimationFrame(() => {
      if (streamPaint !== pending) return;
      streamPaint = null;
      if (selection === epoch && current?.id === id) render();
    });
  }
  async function select(id) {
    if (sending) return;
    saveDraft(); saveImages(); $('rename-form').hidden = true;
    stopWatching(); clearImageResources(); clearProjectViews(); const selection = epoch;
    imageGallery = []; imageSelection = []; imageSession = null; renderImages(); selecting = true; status();
    try {
      const record = await api('/api/chat/sessions/' + encodeURIComponent(id));
      if (selection !== epoch) return;
      saveDraft();
      current = record; pending = null; errorNote = ''; render(true);
      $('history-filter').value = record.archived ? '1' : '0';
      loadDraft();
      $('file-mode').checked = Boolean(record.turns.at(-1)?.file_mode); status();
      stored('agentguard-chat-selection', id);
      const loaded = await Promise.allSettled([history(), files(), images(), refreshProject()]);
      const failed = loaded.find(result => result.status === 'rejected');
      if (failed) throw failed.reason;
      if (selection === epoch && active(record.state)) watch(id, record.sequence - 1, selection);
    } finally { if (selection === epoch) { selecting = false; status(); } }
  }
  async function watch(id, after, selection, attempt = 0) {
    if (selection !== epoch) return;
    streaming = new AbortController();
    try {
      const response = await fetch('/api/chat/events?session_id=' + encodeURIComponent(id) + '&after=' + after,
        {headers:{'X-Judge-Token':token}, signal:streaming.signal});
      if (!response.ok) throw new Error((await response.json()).error || '无法连接实时回复');
      const reader = response.body.getReader(), decoder = new TextDecoder();
      let buffer = '', terminal = false;
      while (true) {
        const {value, done} = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, {stream:true});
        let end;
        while ((end = buffer.indexOf('\n\n')) !== -1) {
          const frame = buffer.slice(0, end); buffer = buffer.slice(end + 2);
          const data = frame.split('\n').filter(line => line.startsWith('data: ')).map(line => line.slice(6)).join('\n');
          if (!data || selection !== epoch || current?.id !== id) continue;
          const update = JSON.parse(data);
          if (update.sequence < current.sequence) continue;
          after = update.sequence; errorNote = '';
          current.state = update.state; current.sequence = update.sequence; current.title = update.title;
          if (update.turn) {
            const index = current.turns.findIndex(turn => turn.id === update.turn.id);
            if (index < 0) current.turns.push(update.turn); else current.turns[index] = update.turn;
          }
          paintStream(id, selection); terminal = !active(update.state);
        }
      }
      if (selection !== epoch) return;
      if (!terminal) throw new Error('实时连接中断，正在恢复…');
      await history();
      await files();
      await refreshProject();
    } catch (error) {
      if (selection !== epoch || error.name === 'AbortError') return;
      try {
        const record = await api('/api/chat/sessions/' + encodeURIComponent(id));
        if (selection !== epoch) return;
        current = record; render(true);
        if (!active(record.state)) { errorNote = ''; render(); await history(); await files(); await refreshProject(); return; }
        if (attempt < 3) {
          errorNote = '连接中断，正在恢复进度…'; status();
          setTimeout(() => watch(id, record.sequence - 1, selection, attempt + 1), 1000 * (attempt + 1));
          return;
        }
      } catch (_) { /* preserve current partial response */ }
      showError(new Error('实时连接中断。可点左侧对话或刷新页面恢复；不会重复发送消息。'));
    }
  }
  async function send(event) {
    event?.preventDefault();
    const root = document.documentElement, ds = root?.dataset;
    if (ds?.offline === 'true' && ds?.liveExec !== 'true') {
      saveDraft();
      $('setup-notice').textContent='当前为预览模式，消息保留在草稿中。要真实发送请双击根目录的「启动破晓智盾.cmd」。';
      $('setup-notice').scrollIntoView({block:'nearest'});
      return;
    }
    const message = $('chat-input').value.trim();
    if (!enabled || legacySession() || sending || selecting || (!message && !imageSelection.length) || active(current?.state) || current?.archived) return;
    const draft = $('chat-input').value;
    const revision = draftRevision;
    const sentImages = imageSelection.slice(), imageIDs = sentImages.map(item => item.id);
    const sentMaterials = materialRows().slice(), attachments=materialManifest(sentMaterials);
    saveDraft();
    sending = true; errorNote = ''; stopWatching(); status();
    try {
      await ensureSession();
      const useFiles = $('file-mode').checked || sentMaterials.some(item=>['text','document'].includes(item.type));
      const useBrowser=Boolean($('browser-mode')?.checked);
      const useOffice=Boolean($('office-mode')?.checked)||sentMaterials.some(item=>item.type==='office');
      const thinking=current.mode==='deepseek'&&Boolean($('chat-thinking')?.checked);
      const reviewer_backend=$('reviewer-backend')?.value||'deepseek';
      const useDelegation=Boolean($('delegation-mode')?.checked),childWrite=Boolean($('child-write')?.checked);
      if(useDelegation&&!useFiles||childWrite&&!useDelegation)throw new Error('请先选择文件工具和资料子任务，再选择保存子报告。');
      const memory=window.AgentGuardChat?.memoryMode?.()||'off';
      const mcpConfig=window.AgentGuardChat?.mcpConfig?.()||null;
      const skill=window.AgentGuardChat?.skillConfig?.()||null;
      const budget=window.AgentGuardChat?.taskBudget?.();
      const projectID = current.project_id || null;
      if (!pending || pending.message !== message || pending.session_id !== current.id || pending.files !== useFiles || pending.browser!==useBrowser || pending.office!==useOffice || pending.thinking!==thinking || (pending.reviewer_backend||'deepseek')!==reviewer_backend || Boolean(pending.delegation)!==useDelegation || Boolean(pending.child_write)!==childWrite || pending.memory!==memory || (pending.mcp_config_id||null)!==mcpConfig || (pending.skill_config_id||null)!==(skill?.config_id||null) || JSON.stringify(pending.workflow_inputs||{})!==JSON.stringify(skill?.inputs||{}) || pending.project_id !== projectID || JSON.stringify(pending.images) !== JSON.stringify(imageIDs) || JSON.stringify(pending.budget) !== JSON.stringify(budget) || JSON.stringify(pending.attachments)!==JSON.stringify(attachments))
        pending = {session_id:current.id, message, request_id:crypto.randomUUID(), files:useFiles,browser:useBrowser,office:useOffice,thinking,memory,...(reviewer_backend==='jev'?{reviewer_backend}:{}), images:imageIDs,attachments,project_id:projectID,...(useDelegation?{delegation:true,child_write:childWrite}:{}),...(budget?{budget}:{}),...(mcpConfig?{mcp_config_id:mcpConfig}:{}),...(skill?{skill_config_id:skill.config_id,workflow_inputs:skill.inputs}:{})};
      current = await api('/api/chat/send', pending);
      pending = null; acceptedDraft(draft, revision); acceptedImages(sentImages);acceptedMaterials(current.id,sentMaterials);
      stopWatching(); render();
      stored('agentguard-chat-selection', current.id);
      watch(current.id, current.sequence - 1, epoch);
      await history();
    } catch (error) {
      // A lost POST response may already have started generation. Reconcile by
      // request ID; never automatically send the paid command a second time.
      if (pending && current) {
        try {
          const recovered = await api('/api/chat/sessions/' + current.id);
          if (recovered.turns.some(turn => turn.id === pending.request_id)) {
            current = recovered; pending = null; acceptedDraft(draft, revision); acceptedImages(sentImages);acceptedMaterials(current.id,sentMaterials); render(true);
            stopWatching(); if (active(current.state)) watch(current.id, current.sequence - 1, epoch);
          } else showError(error);
        } catch (_) { showError(error); }
      } else showError(error);
    } finally { sending = false; status(); }
  }
  $('chat-form').addEventListener('submit', send);
  $('chat-form').addEventListener('dragover',event=>{if(event.dataTransfer?.types?.includes('Files'))event.preventDefault();});
  $('chat-form').addEventListener('drop',event=>{if(event.dataTransfer?.files?.length){event.preventDefault();return uploadAttachments(event.dataTransfer.files);}});
  $('chat-input').addEventListener('input', () => { draftRevision++; saveDraft(); status(); });
  $('file-mode').addEventListener('change',()=>{
    if(!$('file-mode').checked){if($('delegation-mode'))$('delegation-mode').checked=false;if($('child-write'))$('child-write').checked=false;}status();
  });
  $('delegation-mode')?.addEventListener('change',()=>{if(!$('delegation-mode').checked&&$('child-write'))$('child-write').checked=false;status();});
  $('chat-input').addEventListener('keydown', event => {
    if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) send(event);
  });
  $('chat-input').addEventListener('paste', event => {
    const files = Array.from(event.clipboardData?.items || []).filter(item => item.kind === 'file' && item.type.startsWith('image/'))
      .map(item => item.getAsFile()).filter(Boolean);
    if (!files.length) return;
    event.preventDefault(); return uploadImages(files);
  });
  $('upload-image').addEventListener('click', () => $('image-input').click());
  $('image-input').addEventListener('change', () => {
    const selected = Array.from($('image-input').files || []); $('image-input').value = '';
    return uploadImages(selected);
  });
  $('close-image-preview').addEventListener('click', () => {closeDialog('image-preview');$('image-preview-picture').src='';});
  $('image-preview').addEventListener('close', () => { $('image-preview-picture').src = ''; });
  $('project-tests').addEventListener('toggle', () => {
    if ($('project-tests').open && current?.project_id) return loadTestProfiles();
  });
  $('project-test-profile').addEventListener('change', renderTestControls);
  $('configure-project-tests').addEventListener('click', () => {
    if (!current?.project_id || !canChangeProject()) return;
    $('project-test-form').hidden = false;
    $('project-test-image').value ||= 'python:3.11-slim'; $('project-test-engine').value ||= 'unittest';
    $('project-test-path').value ||= 'tests'; $('project-test-timeout').value ||= '60';
    testCommandPreview(); $('project-test-image').focus();
  });
  $('cancel-project-test-config').addEventListener('click', () => { $('project-test-form').hidden = true; });
  $('project-test-engine').addEventListener('change', testCommandPreview);
  $('project-test-path').addEventListener('input', testCommandPreview);
  $('project-test-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!current?.project_id || !canChangeProject()) return;
    const context = projectContext(), image = $('project-test-image').value.trim();
    const engine = $('project-test-engine').value, testPath = $('project-test-path').value.trim();
    const timeout = Number($('project-test-timeout').value);
    if (!image || !testPath || !['unittest','pytest'].includes(engine) || !Number.isInteger(timeout) || timeout < 1 || timeout > 300) {
      showTestError(new Error('请填写镜像、测试目录和 1–300 秒的运行上限。')); return;
    }
    testProfileRequest++; testProfilesLoading = false; sending = true; status();
    $('project-test-note').textContent = '正在检查并保存本机测试镜像…';
    try {
      const profile = await api('/api/chat/projects/test-profiles',{session_id:context.sid,image,engine,test_path:testPath,timeout_seconds:timeout});
      if (!sameProject(context)) return;
      if (!profile.id || !Array.isArray(profile.argv)) throw new Error('测试配置未返回完整信息，请重新载入。');
      testProfiles = testProfiles.filter(row => row.id !== profile.id).concat([profile]);
      renderTestProfiles(profile.id); $('project-test-form').hidden = true;
      $('project-test-note').textContent = '测试配置已保存。点击“运行测试”后确认命令即可开始。';
    } catch (error) { if (sameProject(context)) showTestError(error); }
    finally { sending = false; status(); }
  });
  $('run-project-profile').addEventListener('click', async () => {
    const profile = testProfiles.find(row => row.id === $('project-test-profile').value);
    if (!profile || !current?.project_id || !canChangeProject() || testProfilesLoading) return;
    const context = projectContext(); sending = true; errorNote = ''; status();
    try {
      const record = await api('/api/chat/projects/test-run',{session_id:context.sid,profile_id:profile.id});
      if (!sameProject(context)) return;
      if (record.id !== context.sid || record.project_id !== context.id) throw new Error('测试返回的项目或会话不一致，请刷新查看。');
      current = record; stopWatching(); render();
      if (active(record.state)) watch(record.id,record.sequence - 1,epoch);
      await history();
    } catch (error) { if (sameProject(context)) showTestError(error); }
    finally { sending = false; status(); }
  });
  async function openProjectDialog(){
    if (!canChangeProject()) return;
    folderChoiceRevision++;folderBrowseRequest++;
    const selection = epoch;
    $('project-dialog-note').textContent = ''; $('project-dialog').showModal();
    try { await listProjects(); }
    catch (error) { if (selection === epoch && $('project-dialog').open) $('project-dialog-note').textContent = error.message; }
  }
  $('choose-project').addEventListener('click',openProjectDialog);
  async function chooseProjectFolder(){
    if(!canChangeProject()||folderSelecting)return;
    if(document.documentElement?.dataset?.offline || document.documentElement?.dataset?.chat==='messages'){
      $('project-dialog-note').textContent='当前未连接本机项目，可在对话中添加附件。';
      return;
    }
    const selection=epoch,sid=current?.id,revision=++folderChoiceRevision;folderSelecting=true;status();$('project-dialog-note').textContent='请在系统窗口中选择文件夹，也可直接浏览本机目录。';
    try{
      const result=await api('/api/chat/projects/choose-folder',{},150000);
      if(selection!==epoch||sid!==current?.id||revision!==folderChoiceRevision||!$('project-dialog').open)return;
      if(result.status==='selected'){$('project-root').value=result.path;$('project-dialog-note').textContent='请核对文件夹和修改权限，再确认连接。';}
      else $('project-dialog-note').textContent='已取消选择。';
    }catch(error){if(selection===epoch&&revision===folderChoiceRevision&&$('project-dialog').open)$('project-dialog-note').textContent=error.message+' 可在下方输入完整路径。';}
    finally{folderSelecting=false;status();}
  }
  async function browseFolders(path='',cursor=0){
    const selection=epoch,request=++folderBrowseRequest;
    $('folder-note').textContent='正在读取文件夹…';
    try{
      const result=await api('/api/chat/projects/folders?path='+encodeURIComponent(path)+'&cursor='+cursor);
      if(selection!==epoch||request!==folderBrowseRequest||!$('project-dialog').open)return;
      folderLocation=result.path;folderNext=result.next_cursor;$('folder-location').textContent=result.path||'此电脑';
      if(!cursor)$('folder-entries').replaceChildren();
      for(const row of result.folders){const button=element('button','folder-entry','▱ '+row.name);button.type='button';button.addEventListener('click',()=>browseFolders(row.path));$('folder-entries').append(button);}
      $('folder-use').disabled=!result.path;$('folder-parent').disabled=!result.path;
      $('folder-parent').onclick=()=>browseFolders(result.parent||'');$('folder-more').hidden=folderNext===null;
      $('folder-note').textContent=result.folders.length?'':'此目录下没有可选的子文件夹。';
    }catch(error){if(selection===epoch&&request===folderBrowseRequest)$('folder-note').textContent=error.message||'此文件夹无法访问，请选择其他位置。';}
  }
  $('folder-browser')?.addEventListener('toggle',()=>{if($('folder-browser').open)return browseFolders();});
  $('folder-roots')?.addEventListener('click',()=>browseFolders());
  $('folder-more')?.addEventListener('click',()=>{if(folderNext!==null)return browseFolders(folderLocation,folderNext);});
  $('folder-use')?.addEventListener('click',()=>{if(folderLocation&&canChangeProject()){folderChoiceRevision++;$('project-root').value=folderLocation;$('project-dialog-note').textContent='请核对文件夹和修改权限，再确认连接。';$('folder-browser').open=false;}});
  $('project-root').addEventListener('input',()=>{folderChoiceRevision++;});
  $('choose-folder')?.addEventListener('click',chooseProjectFolder);
  $('add-project')?.addEventListener('click',async()=>{if(!canChangeProject())return;$('new-chat').click();await openProjectDialog();await chooseProjectFolder();});
  $('close-project-dialog').addEventListener('click', () => { projectListRequest++;folderBrowseRequest++;folderChoiceRevision++; closeDialog('project-dialog'); });
  $('detach-project').addEventListener('click', () => bindProject(null));
  $('project-register-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!canChangeProject()) return;
    const root = $('project-root').value.trim(); if (!root) return;
    sending = true; errorNote = ''; $('project-dialog-note').textContent = '正在登记项目…'; status();
    try {
      const project = await api('/api/chat/projects/register',{root,allow_write:$('project-write').checked});
      await applyProjectBinding(project.id); $('project-root').value = ''; $('project-write').checked = false;
    } catch (error) { showError(error); $('project-dialog-note').textContent = error.message; }
    finally { sending = false; status(); }
  });
  $('project-search-form').addEventListener('submit', async event => {
    event.preventDefault(); const context = projectContext();
    try { await projectFiles(projectDirectory,null,$('project-query').value.trim()); }
    catch (error) { if (sameProject(context)) showError(error); }
  });
  $('project-home').addEventListener('click', () => { $('project-query').value = ''; return projectAction(() => projectFiles('')); });
  $('project-parent').addEventListener('click', () => {
    const parent = projectDirectory.split('/').filter(Boolean); parent.pop(); $('project-query').value = '';
    return projectAction(() => projectFiles(parent.join('/')));
  });
  $('project-more').addEventListener('click', () => projectCursor ? projectAction(() => projectFiles(projectDirectory,projectCursor,projectQuery)) : undefined);
  $('close-project-file').addEventListener('click', () => { projectReadRequest++; closeDialog('project-file-dialog'); });
  $('close-project-change').addEventListener('click', () => { projectChangeRequest++; closeDialog('project-change-dialog'); });
  $('project-file-more').addEventListener('click', () => {
    const preview = projectFilePreview;
    if (!preview || !sameProject(preview)) return;
    return readProjectFile(preview.path,preview.next_line,preview.next_byte,preview.sha256).catch(error => { if (sameProject(preview)) showError(error); });
  });
  $('revert-project-change').addEventListener('click', async () => {
    const preview = projectPreview;
    if (!preview || !sameProject(preview) || preview.state !== 'applied' || !canChangeProject()) return;
    sending = true; errorNote = ''; status();
    try {
      const record = await api('/api/chat/projects/revert',{session_id:preview.sid,change_id:preview.change_id});
      if (!sameProject(preview)) return;
      current = record; closeDialog('project-change-dialog'); render(); stopWatching();
      if (active(record.state)) watch(record.id,record.sequence - 1,epoch);
      await refreshProject();
    } catch (error) { if (sameProject(preview)) showError(error); }
    finally { sending = false; status(); }
  });
  $('new-chat').addEventListener('click', () => {
    if (sending) return;
    saveDraft(); saveImages(); $('rename-form').hidden = true;
    stopWatching(); clearImageResources(); clearProjectViews(); current = null; pending = null; errorNote = ''; selecting = false;
    imageGallery = []; imageSelection = []; imageSession = null; renderImages();
    if ($('chat-thinking')) $('chat-thinking').checked = false; stored('agentguard-chat-selection', '');
    loadDraft();
    $('file-mode').checked = false; $('workspace-details').open = false; files();
    render(true); history().catch(showError); $('chat-input').focus();
  });
  $('upload-file').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', async () => {
    const file = $('file-input').files[0]; $('file-input').value = '';
    if (file) await uploadAttachments([file]);
  });
  $('attach-files')?.addEventListener('click', () => $('attachment-input').click());
  $('attachment-input')?.addEventListener('change', async () => {
    const selected = Array.from($('attachment-input').files || []); $('attachment-input').value = '';
    await uploadAttachments(selected);
  });
  $('stop-chat').addEventListener('click', async () => {
    if (!current) return;
    const id = current.id, selection = epoch;
    try {
      const record = await api('/api/chat/stop', {session_id:id});
      if (selection !== epoch || current?.id !== id || record.sequence < current.sequence) return;
      current = record; errorNote = ''; render();
    } catch (error) { if (selection === epoch && current?.id === id) showError(error); }
  });
  for (const button of document.querySelectorAll('[data-prompt]')) button.addEventListener('click', () => {
    draftRevision++; $('chat-input').value = button.dataset.prompt; saveDraft(); $('chat-input').focus(); status();
  });
  $('history-search').addEventListener('input', () => { history().catch(showError); });
  $('history-filter').addEventListener('change', () => { history().catch(showError); });
  $('rename-chat').addEventListener('click', () => {
    if (!current) return;
    $('rename-form').hidden = false; $('rename-title').value = current.title; $('rename-title').focus();
  });
  $('cancel-rename').addEventListener('click', () => { $('rename-form').hidden = true; });
  $('rename-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!current || managing) return;
    const id=current.id, selection=epoch;
    managing=true; status();
    try {
      const record=await api('/api/chat/sessions/rename',{session_id:id,title:$('rename-title').value});
      if (current?.id===id && selection===epoch && record.sequence>=current.sequence) {
        current=record; errorNote=''; $('rename-form').hidden=true; render();
      }
      await history();
    } catch (error) { if (current?.id===id && selection===epoch) showError(error); }
    finally { managing=false; status(); }
  });
  $('archive-chat').addEventListener('click', async () => {
    if (!current || managing || active(current.state)) return;
    const id=current.id, selection=epoch;
    managing=true; status();
    try {
      const record=await api('/api/chat/sessions/archive',{session_id:id,archived:!current.archived});
      if (current?.id===id && selection===epoch && record.sequence>=current.sequence) {
        current=record; errorNote=''; $('history-filter').value=record.archived?'1':'0'; render(); renderImages();
      }
      await history();
    } catch (error) { if (current?.id===id && selection===epoch) showError(error); }
    finally { managing=false; status(); }
  });
  $('delete-chat').addEventListener('click', () => {
    if (!current?.archived || managing || selecting || active(current.state)) return;
    deleteTarget = {id: current.id, sequence: current.sequence, selection: epoch};
    $('delete-chat-name').textContent = current.title;
    $('conversation-menu').open = false;
    $('delete-dialog').showModal();
  });
  $('delete-dialog').addEventListener('close', () => { if (!$('delete-dialog').open) deleteTarget = null; });
  $('cancel-delete').addEventListener('click', () => $('delete-dialog').close());
  $('confirm-delete').addEventListener('click', async () => {
    const target = deleteTarget;
    if (!target || managing || current?.id !== target.id || epoch !== target.selection
        || current.sequence !== target.sequence) return;
    $('delete-dialog').close();
    managing = true;
    status();
    try {
      await api('/api/chat/sessions/delete', {session_id: target.id, expected_sequence: target.sequence}, 60000);
      const wasSelected = current?.id === target.id && epoch === target.selection;
      if (wasSelected) $('new-chat').click();
      for (const key of ['draft', 'images', 'materials']) stored('agentguard-chat-' + key + ':' + target.id, '');
      if (!wasSelected) await history();
    } catch (error) {
      if (current?.id === target.id && epoch === target.selection) showError(error);
    } finally {
      managing = false;
      status();
    }
  });
  $('export-chat').addEventListener('click', async () => {
    if (!current) return;
    const id=current.id;
    try {
      const response=await fetch('/api/chat/export?session_id='+encodeURIComponent(id),
        {headers:{'X-Judge-Token':token},signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error((await response.json()).error);
      const url=URL.createObjectURL(await response.blob()), link=element('a');
      link.href=url; link.download='破晓智盾-'+id+'.md'; document.body.append(link); link.click(); link.remove();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
    } catch (error) { if (current?.id===id) showError(error); }
  });
  window.AgentGuardChat={api,ensureSession,uploadAttachments,chooseMaterial,getSession:()=>current,
    taskHost(taskID){const turn=current?.turns.find(row=>row.task_id===taskID);return nodes.get(turn?.id)?.taskHost;},
    isBusy:()=>sending||selecting||active(current?.state),refreshFiles:files,
    enableFiles(){$('file-mode').checked=true;status();},
    accept(record) {
      if (current?.id!==record.id) return;
      current=record;render();stopWatching();
      stored('agentguard-chat-selection',current.id);
      if(active(record.state))watch(current.id,current.sequence-1,epoch);
      history().catch(showError);
    },
    stream(path,signal){return fetch(path,{headers:{'X-Judge-Token':token},signal});},
    async uploadBinary(path,file){
      const timeout=Math.min(2147483647,Math.max(60000,90000+(file.size||0)/1048576*2000));
      const response=await fetch(path,{method:'POST',headers:{'X-Judge-Token':token,'Content-Type':'application/octet-stream'},body:file,signal:AbortSignal.timeout(Math.ceil(timeout))});
      const value=await response.json();if(!response.ok)throw new Error(value.error||'原件上传未完成');return value;
    },
    async download(path,name) {
      const response=await fetch(path,{headers:{'X-Judge-Token':token},signal:AbortSignal.timeout(15000)});
      if(!response.ok)throw new Error((await response.json()).error||'下载未完成');
      const url=URL.createObjectURL(await response.blob()),link=element('a');
      link.href=url;link.download=name;document.body.append(link);link.click();link.remove();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
    }};
  setInterval(status, 1000);
  window.addEventListener('pagehide', () => { saveDraft(); saveImages(); stopWatching(); clearImageResources(); });
  (async () => {
    bootstrapReady = api('/api/chat/bootstrap').then(bootstrap => {
      token = bootstrap.token; enabled = bootstrap.enabled; models = bootstrap.models;
    });
    await bootstrapReady;
    if (window.location?.search === '?example=document-review') {
      render();
      if (enabled) await prepareDocumentExample();
      return;
    }
    loadDraft(); render();
    const sessions = await history();
    const saved = stored('agentguard-chat-selection');
    if (saved && enabled) await select(saved);
  })().catch(showError);
})();
