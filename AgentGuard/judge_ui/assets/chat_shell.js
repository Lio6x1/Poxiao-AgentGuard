'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const drawer = $('workspace-drawer'), sidebar = $('chat-sidebar');
  if (!drawer || !sidebar) return;
  const tabs = Array.from(drawer.querySelectorAll('[data-workspace-tab]'));
  const narrow = window.matchMedia('(max-width: 720px)');
  const wide = window.matchMedia('(min-width: 1240px)');
  let drawerOpener = null, previousState = '', previousSession = window.AgentGuardChat?.getSession()?.id||'',reflowClosures=0;

  function sidebarOpen(open, restoreFocus = false) {
    const visible = narrow.matches && open;
    document.body.classList.toggle('sidebar-open', visible);
    $('sidebar-toggle').setAttribute('aria-expanded', String(visible));
    $('sidebar-toggle').setAttribute('aria-label', visible ? '关闭对话列表' : '打开对话列表');
    $('sidebar-dismiss').hidden = !visible;
    sidebar.inert = narrow.matches && !visible;
    document.querySelector('.chat-main').inert = visible;
    if (visible) $('new-chat').focus();
    else if (restoreFocus) $('sidebar-toggle').focus();
  }
  function selectTab(name, focus = false) {
    for (const tab of tabs) {
      const selected = tab.dataset.workspaceTab === name;
      tab.setAttribute('aria-selected', String(selected));
      tab.tabIndex = selected ? 0 : -1;
      $(tab.getAttribute('aria-controls')).hidden = !selected;
      if (selected && focus) tab.focus();
    }
  }
  function openDrawer(name, opener) {
    if(opener)drawerOpener = opener;
    selectTab(name);
    sidebarOpen(false);
    $('conversation-menu').open = false;
    if (!drawer.open){if(wide.matches)drawer.show();else drawer.showModal();}
    document.body.classList.toggle('results-open',wide.matches&&drawer.open);
    $('tab-' + name).focus();
  }
  if(window.AgentGuardResults?.create)Object.assign(window.AgentGuardResults,window.AgentGuardResults.create({
    bridge:window.AgentGuardChat,content:$('result-preview'),title:$('result-preview-title'),
    open:name=>openDrawer(name,document.activeElement),close:()=>drawer.close()}));
  for (const [id, tab] of [['workspace-open', 'attachments'], ['composer-project', 'project'], ['composer-tools', 'tools']]) {
    $(id).addEventListener('click', () => openDrawer(tab, $(id)));
  }
  $('workspace-close').addEventListener('click', () => drawer.close());
  drawer.addEventListener('close', () => {
    if(reflowClosures){reflowClosures--;return;}
    document.body.classList.toggle('results-open',false);
    window.AgentGuardResults?.reset?.();
    if (drawerOpener?.isConnected&&!drawer.contains(drawerOpener)&&(!drawerOpener.getClientRects||drawerOpener.getClientRects().length)) drawerOpener.focus();
    else $('workspace-open').focus();
    drawerOpener = null;
  });
  wide.addEventListener('change',()=>{
    if(!drawer.open)return;
    reflowClosures++;drawer.close();
    if(wide.matches)drawer.show();else drawer.showModal();
    document.body.classList.toggle('results-open',wide.matches);
  });
  $('reuse-materials')?.addEventListener('click',()=>{$('composer-add-menu').open=false;openDrawer('attachments',$('reuse-materials'));});
  $('menu-open-folder')?.addEventListener('click',()=>{$('composer-add-menu').open=false;if(drawer.open)drawer.close();$('add-project').click();});
  $('composer-add-menu')?.addEventListener('click',event=>{if(event.target.closest('button'))$('composer-add-menu').open=false;});
  drawer.addEventListener('click', event => {
    if (event.target !== drawer) return;
    const rect = drawer.getBoundingClientRect();
    if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) drawer.close();
  });
  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener('click', () => selectTab(tab.dataset.workspaceTab));
    tab.addEventListener('keydown', event => {
      let next;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      else return;
      event.preventDefault();
      selectTab(tabs[next].dataset.workspaceTab, true);
    });
  }
  $('sidebar-toggle').addEventListener('click', () => sidebarOpen(!document.body.classList.contains('sidebar-open')));
  $('sidebar-dismiss').addEventListener('click', () => sidebarOpen(false, true));
  sidebar.addEventListener('click', event => {
    if (event.target.closest('#new-chat, .session-item') && !event.target.closest('button:disabled')) {
      const wasNarrow = narrow.matches;
      sidebarOpen(false);
      if (wasNarrow) $('chat-input').focus();
    }
  });
  narrow.addEventListener('change', () => sidebarOpen(false));
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    if(document.querySelector('dialog:modal:not(#workspace-drawer)'))return;
    if(drawer.open){event.preventDefault();drawer.close();return;}
    if (document.body.classList.contains('sidebar-open')) sidebarOpen(false, true);
    $('conversation-menu').open = false;
    $('composer-add-menu').open=false;
  });
  document.addEventListener('click', event => {
    if (!$('conversation-menu').contains(event.target)) $('conversation-menu').open = false;
    if (!$('composer-add-menu').contains(event.target)) $('composer-add-menu').open = false;
  });
  window.addEventListener('agentguard-chat-state', event => {
    const session = event.detail?.id || '', state = event.detail?.state || '';
    if(previousSession!==session){if(drawer.open)drawer.close();else window.AgentGuardResults?.reset?.();}
    if (state === 'awaiting_approval' && (previousState !== state || previousSession !== session)) {
      if (drawer.open) drawer.close();
      sidebarOpen(false);
    }
    previousState = state;
    previousSession = session;
  });
  sidebarOpen(false);
})();
