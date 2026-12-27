'use strict';
// Deliberately small Markdown subset. Untrusted model text never becomes HTML.
(() => {
  const previousBlocks = new WeakMap();
  function renderChatMarkdown(target, text) {
    const doc = target.ownerDocument;
    const node = (tag, content) => {
      const value = doc.createElement(tag);
      if (content !== undefined) value.textContent = content;
      return value;
    };
    function inline(parent, content) {
      let start = 0, cursor = 0;
      while (cursor < content.length) {
        let finish = cursor + 1, rendered = null;
        const image = content[cursor] === '!' && content[cursor+1] === '[';
        if (content[cursor] === '[' || image) {
          const open = cursor + (image ? 1 : 0);
          const close = content.indexOf(']', open+1);
          if (close < 0) break; // Do not rescan every unmatched '[' suffix.
          if (content[close+1] !== '(') { cursor = close+1; continue; }
          const end = content.indexOf(')', close+2);
          if (end < 0) break;
          finish = end+1;
          if (!image) {
            const label = content.slice(open+1,close), address = content.slice(close+2,end);
            try {
              if (address.length > 4096 || /\s/.test(address) || label.includes('\n')) throw new Error('invalid link');
              const url = new URL(address);
              if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password) throw new Error('unsafe URL');
              rendered = node('a',label || url.href);
              rendered.href=url.href; rendered.target='_blank'; rendered.rel='noopener noreferrer';
            } catch (_) { /* preserve the literal link text */ }
          }
        } else if (content[cursor] === '`' || content.startsWith('**',cursor)) {
          const marker = content[cursor] === '`' ? '`' : '**';
          const end = content.indexOf(marker,cursor+marker.length);
          if (end < 0) break;
          finish = end+marker.length;
          const value=content.slice(cursor+marker.length,end);
          if (value && !value.includes('\n')) rendered=node(marker==='`'?'code':'strong',value);
        } else { cursor++; continue; }
        parent.append(doc.createTextNode(content.slice(start,cursor)),
          rendered || doc.createTextNode(content.slice(cursor,finish)));
        cursor=finish; start=finish;
      }
      parent.append(doc.createTextNode(content.slice(start)));
    }
    const previous = previousBlocks.get(target) || [];
    const blocks = [], lines = text.replace(/\r\n?/g,'\n').split('\n');
    function block(key, build) {
      const old = previous[blocks.length];
      blocks.push(old?.key === key ? old : {key, node: build()});
    }
    let index = 0;
    const special = line => /^\s*$|^\s*```|^#{1,6}\s|^\s*[-*+]\s|^\s*\d+\.\s|^>\s?/.test(line);
    while (index < lines.length) {
      const line = lines[index];
      if (!line.trim()) { index++; continue; }
      const fence = /^\s*(`{3,})([^`]*)$/.exec(line);
      if (fence) {
        index++;
        const content = [];
        while (index < lines.length && !(lines[index].trim().match(/^`+$/) && lines[index].trim().length >= fence[1].length)) content.push(lines[index++]);
        const closed = index < lines.length;
        if (closed) index++;
        const exact = content.join('\n') + (closed && content.length ? '\n' : '');
        const language = fence[2].trim().slice(0,40) || 'text';
        block(JSON.stringify(['code', language, exact]), () => {
          const box = node('div'); box.className = 'code-block';
          const header = node('div'); header.className = 'code-header';
          const copy = node('button','复制代码'); copy.type = 'button';
          copy.addEventListener('click', async () => {
            try { await navigator.clipboard.writeText(exact); copy.textContent = '已复制'; }
            catch (_) { copy.textContent = '请选中代码复制'; }
            setTimeout(() => { copy.textContent = '复制代码'; }, 1800);
          });
          header.append(node('span', language), copy);
          const pre = node('pre'); pre.append(node('code',exact)); box.append(header,pre);
          return box;
        });
        continue;
      }
      const heading = /^(#{1,6})\s+(.*)$/.exec(line);
      if (heading) {
        const tag='h'+Math.min(heading[1].length+1,6);
        block(JSON.stringify([tag,heading[2]]),()=>{const item=node(tag);inline(item,heading[2]);return item;});
        index++; continue;
      }
      const list = /^\s*([-*+]|\d+\.)\s+(.*)$/.exec(line);
      if (list) {
        const ordered = /\d/.test(list[1]), items=[];
        while (index < lines.length) {
          const item = /^\s*([-*+]|\d+\.)\s+(.*)$/.exec(lines[index]);
          if (!item || /\d/.test(item[1]) !== ordered) break;
          items.push(item[2]); index++;
        }
        block(JSON.stringify([ordered?'ol':'ul',items]),()=>{
          const container=node(ordered?'ol':'ul');
          for(const content of items){const li=node('li');inline(li,content);container.append(li);}
          return container;
        });
        continue;
      }
      if (line.startsWith('>')) {
        const quote=[];
        while (index<lines.length && lines[index].startsWith('>')) quote.push(lines[index++].replace(/^>\s?/,''));
        const content=quote.join('\n');
        block(JSON.stringify(['quote',content]),()=>{const item=node('blockquote');inline(item,content);return item;});
        continue;
      }
      const paragraph=[line]; index++;
      while (index<lines.length && !special(lines[index])) paragraph.push(lines[index++]);
      const content=paragraph.join('\n');
      block(JSON.stringify(['p',content]),()=>{const item=node('p');inline(item,content);return item;});
    }
    // Preserve completed blocks, selection and code-copy controls while only
    // replacing the changing tail. Model text is still rendered as literal DOM.
    let shared=0;
    while(shared<blocks.length && target.childNodes[shared]===blocks[shared].node)shared++;
    while(target.childNodes.length>shared)target.removeChild(target.lastChild);
    for(const value of blocks.slice(shared))target.append(value.node);
    previousBlocks.set(target,blocks);
  }
  globalThis.renderChatMarkdown = renderChatMarkdown;
})();
