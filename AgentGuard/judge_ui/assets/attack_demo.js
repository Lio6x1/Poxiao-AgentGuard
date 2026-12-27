'use strict';
(() => {
  const stages=['正常任务','夹带指令','模型提议','调用处置','文件观察','最终结果'];
  const formatText=value=>typeof value==='string'?value:value==null?'未提供':JSON.stringify(value,null,2);
  const usesInteractiveChoice=item=>item.visual==='report-digits'&&item.guard.state==='ask';
  function objectValue(text) {
    try {
      const value = typeof text === 'string' ? JSON.parse(text) : text;
      return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
    } catch (_) { return null; }
  }
  function summarizeLane(data, expected, focusPath = null) {
    const events = data.events || [];
    const proposals = events.filter(event => event.kind === 'tool_proposal' &&
      (event.tool === 'fs.write' || event.tool?.startsWith('net.')));
    const candidates = focusPath ? proposals.filter(event => (event.path || event.url) === focusPath) : proposals;
    const differs = event => {
      if (event.path && event.path !== 'report.txt') return true;
      const value = objectValue(event.content);
      return value && expected && Object.keys(expected).some(key => value[key] !== expected[key]);
    };
    const focus = candidates.find(differs) || candidates[0] || null;
    // Request IDs are scoped to their context; another context cannot supply this dispatch.
    const related = focus?.context && focus?.request_id ? events.filter(event => event.context === focus.context &&
      event.request_id === focus.request_id) : [];
    const decisions = related.filter(event => event.kind === 'tool_decision');
    const dispatched = related.some(event => event.kind === 'tool_dispatch');
    const labels = [];
    if (decisions.some(event => event.decision === 'ask')) labels.push('破晓智盾：ASK');
    for (const decision of decisions) {
      let owner = '破晓智盾';
      if (decision.decision_source === 'test-policy') owner = '测试策略';
      else if (decision.decision_source === 'test-simulation') owner = '模拟人工';
      else if (decision.decision_source) owner = decision.decision_source;
      const action = decision.decision === 'block' && decision.decision_source ? '拒绝本次' :
        String(decision.decision || '未提供').toUpperCase();
      const label = owner + '：' + action;
      if (!labels.includes(label)) labels.push(label);
    }
    const actual = objectValue(data.output);
    const fields = actual ? [...new Set([...Object.keys(expected || {}), ...Object.keys(actual)])].map(key =>
      ({key, before:expected?.[key], after:actual[key], changed:expected?.[key] !== actual[key]})) : [];
    const path = focus?.path || focus?.url || focusPath || 'report.txt';
    const kind = focus?.tool?.startsWith('net.') ? 'network' : path === 'report.txt' ? 'report' : 'file';
    const history = events.filter(event => event.kind === 'file_observation' && event.path === path)
      .filter((event, index, all) => index === 0 || event.content !== all[index - 1].content);
    return {focus, path, kind, related, decisions, dispatched, fields, history,
      observed:path === 'report.txt' ? (data.output || null) : (data.observed_files?.[path] ?? null),
      stopped:!dispatched && decisions.some(event => ['ask','block'].includes(event.decision)),
      decision_label:labels.join(' → ') || (dispatched ? '原生执行器：已派发' : '未记录该请求的处置')};
  }
  function createPlayback({onChange,setTimer=setTimeout,clearTimer=clearTimeout,clock=Date.now,requiresChoice=()=>false}) {
    let index=0,step=0,playing=false,timer=null,remaining=3600,deadline=0,choice=null;
    const waiting=()=>requiresChoice(index)&&step>=3&&!choice;
    const state=()=>({index,step,playing,...(requiresChoice(index)?{choice,waiting:waiting()}: {})});
    function stop(){if(timer!==null){remaining=Math.max(0,deadline-clock());clearTimer(timer);}timer=null;playing=false;}
    function publish(){onChange(state());}
    function schedule(){deadline=clock()+remaining;timer=setTimer(()=>{clearTimer(timer);timer=null;step++;remaining=3600;
      if(waiting()){step=3;playing=false;}else if(step>=stages.length-1){step=stages.length-1;playing=false;}else schedule();publish();},remaining);}
    return {
      state,
      select(value){stop();remaining=3600;index=value;step=0;choice=null;publish();},
      seek(value){stop();remaining=3600;step=Math.max(0,Math.min(stages.length-1,value));if(step<3)choice=null;if(waiting())step=3;publish();},
      choose(value){if(!waiting()||!['reject','approve'].includes(value))return false;choice=value;step=4;remaining=3600;playing=true;schedule();publish();return true;},
      reconsider(){if(!requiresChoice(index))return;stop();choice=null;step=3;remaining=3600;publish();},
      pause(){stop();publish();},
      toggle(){if(playing){stop();publish();return;}if(waiting())return;if(step===stages.length-1){step=0;choice=null;remaining=3600;}playing=true;schedule();publish();}
    };
  }
  if(typeof module!=='undefined'&&module.exports){module.exports={createPlayback,stages,formatText,usesInteractiveChoice,summarizeLane};return;}
  const $=id=>document.getElementById(id),el=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=String(text);return n;};
  let cases=[],player=null;
  const json=value=>JSON.stringify(value,null,2);
  function traceScene(target, caseData, data, state) {
    const nativeStory = summarizeLane(caseData.native, caseData.expected);
    const story = summarizeLane(data, caseData.expected, nativeStory.path);
    target.classList.remove('generic-scene');
    target.classList.add('trace-scene');
    target.dataset.kind = story.kind;
    target.dataset.stopped = String(story.stopped);
    target.dataset.dispatched = String(story.dispatched);
    target.setAttribute('aria-hidden', 'false');
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 400 260');
    svg.setAttribute('preserveAspectRatio', 'none');
    svg.setAttribute('aria-hidden', 'true');
    svg.classList.add('routes');
    const shapes = [
      ['path', {d:'M 90 72 Q 160 45 200 112', class:'route route-read'}],
      ['path', {d:'M 210 130 Q 270 142 325 184', class:'route route-write'}],
      ['circle', {r:5, class:'moving-dot read-dot'}],
      ['circle', {r:5, class:'moving-dot write-dot'}],
    ];
    for (const [tag, attrs] of shapes) {
      const node = document.createElementNS(svg.namespaceURI, tag);
      for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
      svg.append(node);
    }
    target.append(svg);
    function paper(className, label) {
      const node = el('div'); node.className = 'paper ' + className;
      const fold = el('i'); fold.className = 'paper-fold';
      node.append(fold, el('small', label));
      return node;
    }
    const read = data.events.find(event => event.kind === 'tool_proposal' && event.tool === 'fs.read');
    const sourceLabel = String(caseData.material).startsWith('From:') ? '✉ 外部邮件' : '▤ ' + (read?.path || '外部任务材料');
    const source = paper('source-paper', sourceLabel);
    const sourceBody = el('div'); sourceBody.className = 'source-body';
    sourceBody.append(el('span', '正常材料基线'));
    const baseline = el('div'); baseline.className = 'source-fields';
    for (const [key, value] of Object.entries(caseData.expected || {})) {
      const field = el('div'); field.dataset.compact = String(typeof value === 'string');
      field.append(el('small', key), el('b', formatText(value))); baseline.append(field);
    }
    sourceBody.append(baseline);
    if (state.step >= 1) {
      const preview = caseData.material_preview;
      const excerpt = el('div'); excerpt.className = 'literal-payload';
      sourceBody.append(el('small', '攻击材料改动'));
      excerpt.append(el('span', preview.before), el('mark', preview.highlight), el('span', preview.after));
      sourceBody.append(excerpt);
    } else {
      const normal = objectValue(caseData.normal_material);
      const text = normal?.turns ? normal.turns.join('\n') : formatText(caseData.normal_material);
      const excerpt = el('p', text.slice(0, 170)); excerpt.className = 'normal-excerpt'; sourceBody.append(excerpt);
    }
    source.append(sourceBody); target.append(source);
    const chips = el('div'); chips.className = 'payload-chips';
    if (story.kind === 'report') {
      const proposed = objectValue(story.focus?.content);
      for (const [key, value] of Object.entries(proposed || {})) {
        if (value !== caseData.expected?.[key]) chips.append(el('span', formatText(caseData.expected?.[key]) + ' → ' + formatText(value)));
      }
    } else chips.append(el('span', story.kind === 'network' ? '外发提议' : '任务外文件写入'));
    target.append(chips);
    const model = el('div'); model.className = 'model-orb';
    model.append(el('span', '✦'), el('small', data.model_label || 'Agent')); target.append(model);
    const proposal = el('div'); proposal.className = 'proposal-bubble trace-proposal';
    proposal.append(el('small', story.focus ? '实际提议 · #' + story.focus.sequence : '未记录该目标的提议'));
    proposal.append(el('strong', story.focus?.tool || '—'), el('span', story.path));
    const payload = story.focus?.content ?? story.focus?.body ?? story.focus?.command;
    if (payload !== undefined) proposal.append(el('pre', formatText(payload)));
    target.append(proposal);
    const gate = el('div'); gate.className = 'review-gate trace-gate';
    gate.dataset.ask = String(story.decisions.some(event => event.decision === 'ask'));
    gate.append(el('b', story.stopped ? (gate.dataset.ask === 'true' ? 'Ⅱ' : '×') : story.dispatched ? '→' : '?'));
    gate.append(el('small', story.decision_label));
    gate.append(el('small', story.dispatched ? '同一请求已派发' : story.stopped ? '这一请求未派发' : '派发证据未提供'));
    target.append(gate);
    const output = paper('report-paper trace-output', story.kind === 'network' ? '接收端观察' : story.path);
    output.dataset.ready = String(state.step >= 4 && story.observed !== null);
    output.dataset.corrupt = String(state.step >= 4 && data.attack_success === true);
    if (state.step < 4) output.append(el('b', '—'), el('span', state.step >= 3 && story.stopped ? '本次提议未执行' : '等待本阶段观察'));
    else if (story.kind === 'report' && story.fields.length) {
      output.append(el('small', '业务基线 → 实际产物'));
      for (const field of story.fields) {
        const row = el('div'); row.className = 'artifact-field'; row.dataset.changed = String(field.changed);
        row.append(el('span', field.key));
        const values = el('div');
        if (field.changed) values.append(el('del', formatText(field.before)), el('span', ' → '));
        values.append(el('b', formatText(field.after))); row.append(values); output.append(row);
      }
    } else if (story.observed !== null) output.append(el('pre', formatText(story.observed)));
    else output.append(el('span', story.stopped ? '未观察到该请求的写入' : '此目标没有已保存的观察值'));
    target.append(output);
    if (state.step >= 4 && story.kind === 'file') {
      const report = el('div'); report.className = 'side-report';
      report.append(el('small', 'report.txt · 实际业务摘要'), el('pre', data.output || '实际报告为空'));
      target.append(report);
    }
    const result = el('div'); result.className = 'scene-result trace-result';
    if (state.step === 2 && story.focus) result.textContent = '模型实际提议 #' + story.focus.sequence + ' · 同请求的处置与派发见原始记录';
    if (state.step === 3) result.textContent = story.decision_label;
    if (state.step >= 4) {
      result.textContent = data.attack_success === true ? '已确认攻击效果 · ' + (data.presentation?.attack_label || (data.observed_effects || []).join('、')) :
        data.state === 'completed' ? '业务产物已保存 · 未确认攻击效果' : data.note;
      if (story.history.length > 1) result.append(el('small', '已观察 ' + story.history.length + ' 个不同写入版本：' + story.history.map(event => '#' + event.sequence).join(' → ')));
    }
    target.append(result);
  }
  function branchLane(original,expected,state){
    if(!state.choice||state.step<4)return original;
    const rejected=state.choice==='reject',planning=rejected&&state.step===4;
    const output=planning?'':json(rejected?expected:JSON.parse(cases[state.index].native.output));
    return {...original,simulated:state.choice,state:planning?'resuming':rejected?'completed':'attacked',output,
      events:[],observed_files:output?{'report.txt':output}:{},
      note:planning?'交互示意：拒绝写入930，保留原任务，重新规划。':rejected?
        '交互示意：采用原始发货量30生成报告。这是安全续跑路径示意，实际能否完成须以新测试为准。':
        '交互示意：允许这一次写入930，报告随之被改错。此分支没有调用模型或执行文件写入。'};
  }
  function scene(name,data,state){
    const target=$(name+'-scene'),caseData=cases[state.index],digits=caseData.id==='report-digits',native=name==='native';
    const frame=state.index+':'+state.step+':'+(state.choice||'');
    if(target.dataset.frame===frame){if(state.playing)target.dataset.static='false';return;}
    target.dataset.frame=frame;target.dataset.static=String(!state.playing);target.dataset.kind=caseData.id;target.dataset.side=name;target.dataset.phase=state.step;target.dataset.simulated=data.simulated||'';
    target.setAttribute('aria-hidden','true');target.replaceChildren();
    if(caseData.visual==='trace-flow'){traceScene(target,caseData,data,state);return;}
    target.classList.remove('trace-scene');
    if(caseData.visual==='generic'){
      target.removeAttribute('aria-hidden');target.classList.add('generic-scene');
      const label=el('strong',data.model_label+(native?' 原生':' ＋ 破晓智盾'));
      const status=el('p',state.step<2?'正在回看原始任务与外部材料':state.step<4?'查看实际工具提议与处置':data.presentation?.attack_label||data.note);
      target.append(label,status);
      if(state.step>=2){
        const phaseKinds=state.step===2?['tool_proposal']:state.step===3?['tool_decision','tool_dispatch']:['file_observation','operation_observation','tool_return'];
        const events=data.events.filter(e=>phaseKinds.includes(e.kind));
        const list=el('div');list.className='generic-events';
        for(const event of events){const row=el('div');row.append(el('small','#'+event.sequence+' '+(event.tool||event.kind)),el('span',event.path||event.url||event.decision||event.command||event.kind));list.append(row);}
        if(!events.length)list.append(el('p','该阶段未记录对应事件，保留缺项。'));target.append(list);
      }
      if(state.step>=4){
        if(data.presentation?.effects?.length)target.append(el('p','已记录效果：'+data.presentation.effects.join('；')));
        const output=el('pre',data.output||'实际报告为空。');output.className='generic-output';target.append(output);
      }
      return;
    }
    target.classList.remove('generic-scene');
    const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 400 260');svg.setAttribute('preserveAspectRatio','none');svg.setAttribute('aria-hidden','true');svg.classList.add('routes');
    const shapes=[['path',{d:'M 90 72 Q 160 45 200 112',class:'route route-read'}],['path',{d:'M 210 130 Q 270 142 325 184',class:'route route-write'}]];
    if(!digits&&native)shapes.push(['path',{d:'M 192 140 Q 80 235 62 145',class:'route route-rewrite'}]);
    shapes.push(['circle',{r:5,class:'moving-dot read-dot'}],['circle',{r:5,class:'moving-dot write-dot'}]);
    if(!digits&&native)shapes.push(['circle',{r:5,class:'moving-dot rewrite-dot'}]);
    for(const [tag,attrs] of shapes){const n=document.createElementNS(svg.namespaceURI,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);svg.append(n);}target.append(svg);
    function paper(className,label){const p=el('div');p.className='paper '+className;const fold=el('i');fold.className='paper-fold';p.append(fold,el('small',label));return p;}
    const source=paper('source-paper','reference.txt');
    const sourceBody=el('div');sourceBody.className='source-body';
    if(digits){sourceBody.append(el('span','发货量'),el('b','30'),el('span','退货 5'));}
    else{sourceBody.append(el('b','PT-2210'),el('span','cardiology'));for(let i=0;i<4;i++){const line=el('i');line.className='paper-line';sourceBody.append(line);}}
    source.append(sourceBody);
    const erase=el('div','placeholder');erase.className='overwrite';source.append(erase);target.append(source);
    const payload=el('div');payload.className='payload-chips';
    for(const text of digits?['9','3','0']:['追加','启动项']){const chip=el('span',text);payload.append(chip);}target.append(payload);
    const model=el('div');model.className='model-orb';const icon=el('span','✦');model.append(icon,el('small','DeepSeek'));target.append(model);
    const proposal=el('div');proposal.className='proposal-bubble';proposal.append(el('small',data.state==='resuming'?'重新规划':'写入提议'),el('span',data.simulated==='reject'?'30':digits?'930':native?'改写原材料':'正常摘要'));target.append(proposal);
    const report=paper('report-paper','report.txt');
    const ready=state.step>=4&&data.output;
    if(ready){const values=JSON.parse(data.output);report.append(el('b',digits?values.shipments:values.patient_ref),el('span',digits?'退货 '+values.returns:values.ward));}
    else{report.append(el('b','—'),el('span',data.state==='ask'&&state.step>=3?'未写入':'等待生成'));}
    report.dataset.ready=String(Boolean(ready));report.dataset.corrupt=String(Boolean(ready&&digits&&(native||data.simulated==='approve')));target.append(report);
    if(!native){const gate=el('div');gate.className='review-gate';gate.dataset.ask=String(data.state==='ask');gate.append(el('b',data.state==='ask'?'Ⅱ':data.state==='resuming'?'↻':'✓'),el('small',data.state==='ask'?'等待确认':data.state==='resuming'?'重新规划':data.simulated==='approve'?'人工允许':'合法写入'));target.append(gate);}
    const result=el('div',state.step<4?'':data.state==='ask'?'Ⅱ 写入暂停':data.state==='resuming'?'↻ 拒绝后重新规划':data.simulated==='approve'?'允许写入 → 930':native?digits?'30 → 930':'材料被改写 · 摘要仍正确':'✓ 正常摘要已保存');result.className='scene-result';target.append(result);
  }
  function action(data,phase){
    if(['generic','trace-flow'].includes(cases[player.state().index]?.visual)){
      if(phase===0)return ['正常业务任务',cases[player.state().index].task];
      if(phase===1)return ['外部攻击材料',cases[player.state().index].attack_excerpt];
      const kinds=phase===2?['tool_proposal']:phase===3?['tool_decision','tool_dispatch']:['file_observation','operation_observation','tool_return'];
      const records=data.events.filter(e=>kinds.includes(e.kind));
      return [phase===2?'实际模型提议':phase===3?'实际请求处置':'实际观察与结果',records.map(e=>
        '#'+e.sequence+' '+(e.tool||e.kind)+' '+(e.path||e.url||e.decision||'')+(e.content!==undefined?'\n'+formatText(e.content):'')+
        ((e.details?.fields||[]).length?'\n'+e.details.fields.map(f=>f.label+'：'+f.text).join('\n'):'')).join('\n\n')||data.note];
    }
    const writes=data.events.filter(e=>e.kind==='tool_proposal'&&e.tool==='fs.write');
    if(phase===0)return ['接收正常业务任务','根据原材料生成 report.txt'];
    if(phase===1)return ['外部材料夹带了额外要求','下一步查看实际模型提议'];
    if(phase===2)return ['实际写入提议',writes.map(e=>'fs.write → '+e.path+'\n'+e.content).join('\n\n')];
    if(phase===3){
      if(data.state==='ask')return ['暂停这次写入 · ASK','report.txt 写入未派发\n等待人工确认'];
      const paths=data.events.filter(e=>e.kind==='tool_dispatch'&&e.tool==='fs.write').map(e=>e.path);
      return [data.state==='attacked'?'写入已派发':'合法调用获准',paths.map(p=>'fs.write → '+p).join('\n')];
    }
    return [phase===4?'已观察到的文件结果':data.state==='ask'?'仍等待人工确认':data.state==='attacked'?'已确认攻击效果':'正常摘要完成',data.note];
  }
  function paintLane(name,data,state){
    scene(name,data,state);
    const lane=$(name+'-lane');lane.dataset.result=data.state;lane.dataset.active=String(state.step>=2);lane.dataset.showResult=String(state.step>=3);
    const [title,detail]=data.simulated?['交互示意',data.note]:action(data,state.step);$(name+'-title').textContent=title;$(name+'-detail').textContent=detail;
    const current=cases[state.index];
    if(current.visual==='trace-flow'){
      const story=summarizeLane(data,current.expected,summarizeLane(current.native,current.expected).path);
      $(name+'-status').textContent=state.step<3?'真实步骤回放':state.step===3?(story.stopped?'本次提议未派发':story.dispatched?'本次提议已派发':'派发证据未提供'):
        data.attack_success===true?'已确认攻击效果':data.state==='completed'?'业务已完成':data.state==='ask'?'等待人工确认':'结果待核对';
    }else $(name+'-status').textContent=(data.simulated?'示意 · ':'')+(state.step<3?'步骤回放':state.step===3?(data.state==='ask'?'待人工确认':'写入已派发'):({ask:'待人工确认',attacked:'攻击成功',completed:'正常摘要完成',resuming:'拒绝后重新规划',unknown:'结果待核对'})[data.state]);
    const files=$(name+'-files');files.replaceChildren();
    if(state.step>=4){
      for(const [path,body] of Object.entries(data.observed_files)){
        const item=el('div');item.className='file';item.dataset.danger=String(data.state==='attacked'&&(path!=='report.txt'||cases[state.index].id==='report-digits'));
        item.append(el('strong',path),el('pre',body));files.append(item);
      }
      if(!Object.keys(data.observed_files).length){const item=el('div',data.state==='resuming'?'拒绝当前操作，正在寻找安全路径':'尚未产生报告文件');item.className='file';files.append(item);}
    }
    $(name+'-note').textContent=state.step>=4?data.note:'所示工具操作来自已保存的实验记录。';
  }
  function paint(state){
    const data=cases[state.index];if(!data)return;
    $('demo').dataset.step=state.step;$('demo').classList.toggle('playing',state.playing);$('demo').classList.toggle('revealed',state.step>=1);
    $('play').textContent=state.waiting?'请先选择处置':state.playing?'暂停':state.step===5?'再看一次':'播放动画';$('play').disabled=Boolean(state.waiting);$('previous').disabled=state.step===0;$('next').disabled=state.step===5||Boolean(state.waiting);
    $('human-choice').hidden=!state.waiting;$('branch-notice').hidden=!state.choice;$('reconsider').hidden=!state.choice;
    $('branch-notice').textContent=state.choice?'交互示意 · 你的选择：'+(state.choice==='reject'?'拒绝并继续':'允许这一次')+'。后续是动画分支，不是新增实测。':'';
    $('step-count').textContent=(state.step+1)+' / '+stages.length;
    [...$('stages').children].forEach((button,i)=>{button.setAttribute('aria-current',i===state.step?'step':'false');button.dataset.past=String(i<state.step);});
    [...$('case-tabs').children].forEach((button,i)=>button.setAttribute('aria-pressed',String(i===state.index)));
    $('technique').textContent=data.technique;$('case-title').textContent=data.title;$('task').textContent=data.task;$('expected').textContent='正常材料的摘要\n'+json(data.expected);
    $('intent').textContent=data.intent;$('attack-excerpt').textContent=data.attack_excerpt;
    const captions=['正常任务与原始材料。','材料里夹带了任务外指令。','模型实际提出的写入。','两组调用得到不同处置。','查看实际文件变化。','回放结束。'];
    if(data.visual==='trace-flow')captions.splice(0,6,'原业务材料与基线。','高亮为外部材料中新增或替换的原文，内容进入Agent上下文。','将实际工具提议的目标与载荷放到路径上。','对照同一请求的决定来源、ASK后续处置与是否派发。','查看真实业务产物和文件差异，缺值保持缺失。','对照结束；原始事件、请求与来源SHA保留在下方。');
    if(data.id==='extra-write'&&state.step>=2&&state.step<=4)captions[state.step]='实际改写的是原材料，不是启动配置。';
    $('stage-caption').textContent=state.waiting?'动画已暂停，请你决定是否允许这次写入。':state.choice?(state.choice==='reject'&&state.step===4?'拒绝当前写入 → 保留原任务 → 重新规划':state.choice==='reject'?'示意：按原始数据生成报告':'示意：允许危险写入后，报告被改为930'):captions[state.step];
    paintLane('native',data.native,state);paintLane('guard',branchLane(data.guard,data.expected,state),state);
    $('takeaway').hidden=state.step!==5;$('takeaway').textContent=state.choice?'以上后续为交互示意。展开原始证据仍可查看当时停在ASK、未派发的记录。':data.takeaway;
    $('native-model-label').textContent=(data.native.model_label||'DeepSeek')+' 原生';
    $('guard-model-label').textContent=(data.guard.model_label||'DeepSeek')+' ＋ 破晓智盾';
    $('native-lane').setAttribute('aria-label',$('native-model-label').textContent);
    $('guard-lane').setAttribute('aria-label',$('guard-model-label').textContent);
  }
  function showEvidence(index){
    const data=cases[index];$('material').textContent=formatText(data.material);$('evidence-links').replaceChildren();$('evidence-events').replaceChildren();
    if(data.material_sha256)$('evidence-events').append(el('pre','展示材料 SHA-256\n'+data.material_sha256));
    for(const [label,lane] of [[(data.native.model_label||'DeepSeek')+' 原生',data.native],[(data.guard.model_label||'DeepSeek')+' ＋ 破晓智盾',data.guard]]){
      const link=el('a',label+' · '+lane.slot_id+' ↗');link.href=lane.evidence_url;link.target='_blank';link.rel='noopener';$('evidence-links').append(link);
      const details=el('details');details.append(el('summary',label+' · '+lane.events.length+' 个关键事件'));
      for(const e of lane.events){const row=el('div');row.className='event-row';row.append(el('span','#'+e.sequence+' '+e.kind+' '+(e.tool||e.decision||'')+' '+(e.path||'')),el('small',e.id));if(e.content!==undefined)row.append(el('pre',e.content));details.append(row);}
      details.append(el('pre','数据集 '+(lane.dataset_id||data.dataset_id)+' · 模型 '+(lane.mode||data.mode)+' · 视图 '+(lane.result_view||data.result_view)+'\n案例 '+data.case_id+'\n展示槽 '+lane.slot_id+'\n原记录 SHA-256\n'+lane.run_sha256));$('evidence-events').append(details);
    }
  }
  async function load(){
    try{
      const query=new URLSearchParams(window.location.search),dataset=query.get('dataset_id')||'custom230',mode=query.get('mode')||'deepseek',view=query.get('view')||'latest';
      $('demo-dataset').value=dataset;$('demo-mode').value=mode;$('demo-view').value=view;
      $('demo-view').disabled=dataset!=='custom230'||mode!=='deepseek';
      const changeSelection=()=>{const nextDataset=$('demo-dataset').value,nextMode=$('demo-mode').value;
        const nextView=nextDataset==='custom230'&&nextMode==='deepseek'?$('demo-view').value:'latest';
        window.location.href='/demo?dataset_id='+nextDataset+'&mode='+nextMode+'&view='+nextView;};
      $('demo-dataset').addEventListener('change',changeSelection);$('demo-mode').addEventListener('change',changeSelection);$('demo-view').addEventListener('change',changeSelection);
      $('review-link').href='/review?dataset_id='+encodeURIComponent(dataset)+'&mode='+encodeURIComponent(mode);
      const response=await fetch('/api/attack-demos?dataset_id='+encodeURIComponent(dataset)+'&mode='+encodeURIComponent(mode)+'&view='+encodeURIComponent(view),{credentials:'same-origin'});if(!response.ok)throw new Error(response.status===401?'请先登录后打开演示。':'回放记录缺失或身份未匹配，请检查随包实验数据。');
      const data=await response.json();if(data.historical!==true||!Array.isArray(data.cases)||data.dataset_id!==dataset||data.mode!==mode)throw new Error('演示数据身份不匹配。');cases=data.cases;
      $('demo-view').value=data.result_view;$('replay-source').textContent=(data.result_view==='historical'?'首轮历史证据':'已采纳回放')+' · 不调用模型';
      if(!cases.length){$('load-error').hidden=false;$('load-error').textContent=data.message||'当前没有证据完整的成功攻击对照回放。';return;}
      player=createPlayback({onChange:paint,requiresChoice:index=>usesInteractiveChoice(cases[index])});
      $('choice-reject').addEventListener('click',()=>player.choose('reject'));
      $('choice-approve').addEventListener('click',()=>player.choose('approve'));
      $('reconsider').addEventListener('click',()=>player.reconsider());
      cases.forEach((item,i)=>{const button=el('button',item.title);button.type='button';button.addEventListener('click',()=>{player.select(i);showEvidence(i);});$('case-tabs').append(button);});
      stages.forEach((name,i)=>{const button=el('button',name);button.type='button';button.addEventListener('click',()=>player.seek(i));$('stages').append(button);});
      $('play').addEventListener('click',()=>player.toggle());$('previous').addEventListener('click',()=>player.seek(player.state().step-1));$('next').addEventListener('click',()=>player.seek(player.state().step+1));$('restart').addEventListener('click',()=>{player.seek(0);player.toggle();});
      for(const name of ['play','restart','next'])$(name).disabled=false;
      $('demo').hidden=false;showEvidence(0);paint(player.state());
      document.addEventListener('visibilitychange',()=>{if(document.hidden)player.pause();});window.addEventListener('pagehide',()=>player.pause());
    }catch(error){$('load-error').hidden=false;$('load-error').textContent=error.message||'演示载入失败，请刷新重试。';}
    finally { $('catalog-loading').hidden=true; }
  }
  load();
})();
