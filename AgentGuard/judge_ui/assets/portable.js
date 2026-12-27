'use strict';
if(location.pathname==='/chat'){
  const $=id=>document.getElementById(id);
  const nav=document.querySelector('.settings-header');
  nav.className='topbar tools';
  nav.innerHTML='<a href="/">返回首页</a>';
  const title=new URLSearchParams(location.search).get('example')==='document-review'?'文档阅读':'对话草稿';
  document.querySelector('h1').textContent=title;
  document.title='破晓智盾 · '+title;
  $('draft').hidden=false;
  const editor=$('editor'),max=1048576;
  const size=text=>new Blob([text]).size;
  function refresh(){
    const text=editor.value;
    $('stats').textContent=Array.from(text).length+' 字符 · '+(text?text.split('\n').length:0)+' 行';
    $('save').disabled=$('clear').disabled=!text;
  }
  $('doc').onchange=async e=>{
    const file=e.target.files[0];
    if(!file) return;
    e.target.value='';
    try{
      if(!/\.(txt|md|csv)$/i.test(file.name) || file.size>max) throw Error();
      const text=new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
      const combined=[editor.value,text].filter(Boolean).join('\n');
      if(size(combined)>max || text.includes('\0')) throw Error();
      editor.value=combined;
      $('hint').textContent='已添加 '+file.name;
      refresh();
    }catch{
      $('hint').textContent='无法添加。请检查文件格式、UTF-8 编码及合计大小（1 MiB 以内）。';
    }
  };
  editor.oninput=refresh;
  $('clear').onclick=()=>{
    if(!confirm('清空当前草稿？'))return;
    editor.value='';
    $('hint').textContent='草稿已清空';
    refresh();
  };
  $('save').onclick=()=>{
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([editor.value],{type:'text/plain;charset=utf-8'}));
    a.download='破晓智盾草稿.txt';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),3000);
  };
  refresh();
}
