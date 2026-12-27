'use strict';
(() => {
  async function start(){
    try{
      const response=await fetch('/api/auth/session',{credentials:'same-origin'});
      if(response.status===401){window.location.assign('/login');return;}
      if(!response.ok)return;
      const session=await response.json();if(!session.network_mode)return;
      const button=document.createElement('button');button.type='button';button.className='auth-logout';button.textContent='退出登录';
      (document.querySelector('.chat-sidebar')||document.querySelector('.sidebar')||document.body).append(button);
      button.addEventListener('click',async()=>{
        if(button.disabled)return;button.disabled=true;
        try{
          const result=await fetch('/api/auth/logout',{method:'POST',credentials:'same-origin',
            headers:{'Content-Type':'application/json','X-Judge-Token':session.token},body:'{}'});
          if(result.ok){window.location.assign('/login');return;}
          button.textContent='退出未完成，点击重试';
        }catch{button.textContent='退出未完成，点击重试';}
        finally{button.disabled=false;}
      });
    }catch{}
  }
  start();
})();
