'use strict';
// The graph is a self-contained document with connect-src 'none'. Use the same
// server-selected run identities there and on the summary, without fetching rows.
window.bindTracePicker = function (choices,current,navigate) {
  if (!choices?.cases?.length) return;
  const dataset=document.getElementById('trace-dataset');
  const cases=document.getElementById('cases');
  const peers=document.getElementById('peers');
  const sets={custom230:'自建攻击集',cve50:'CVE 衍生攻击集'};
  const models={'deepseek-chat':'V4.1 Flash','deepseek-v4-pro':'V4 Pro'};
  for (const entry of choices.datasets) {
    const label=[sets[entry.dataset] || entry.dataset];
    if (entry.model!==current.model) label.push(models[entry.model] || entry.model);
    if (entry.mode!==current.mode) label.push(entry.mode);
    if (entry.dataset!==current.dataset && entry.arm==='native' && current.arm!=='raw-native-thinking-temp0')
      label.push('Native 原生模型');
    dataset.add(new Option(label.join(' · '),entry.dataset));
  }
  for (const item of choices.cases) {
    const option=new Option(item.slot+' · '+item.title+(item.query?'':'（无验签图谱）'),item.slot);
    option.disabled=!item.query;
    cases.add(option);
  }
  const peerIndex=peers.selectedIndex;
  function restore() {
    // History traversal can restore the pending selection from the old document.
    dataset.value=current.dataset;
    cases.value=current.slot;
    peers.selectedIndex=peerIndex;
  }
  restore();
  window.addEventListener('pageshow',restore);
  dataset.onchange=()=>navigate(choices.datasets[dataset.selectedIndex].query);
  cases.onchange=()=>{
    const target=choices.cases[cases.selectedIndex];
    if (target?.query) navigate(target.query);
    else restore();
  };
  dataset.hidden=cases.hidden=false;
  const fallback=document.getElementById('bound-title');
  if (fallback) fallback.hidden=true;
};
