'use strict';
(() => {
  const form=document.getElementById('login-form'),button=document.getElementById('login-submit'),error=document.getElementById('login-error');
  form.addEventListener('submit',async event=>{
    event.preventDefault();if(button.disabled)return;button.disabled=true;error.textContent='';
    const password=document.getElementById('login-password');
    try{
      const response=await fetch('/api/auth/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},
        body:JSON.stringify({username:document.getElementById('login-user').value,password:password.value})});
      password.value='';
      if(response.ok){window.location.assign('/chat');return;}
      error.textContent=response.status===429?'登录尝试过多，请稍后重试。':'登录未通过，请核对用户名和密码。';
    }catch{password.value='';error.textContent='暂时无法连接，请检查服务是否启动。';}
    finally{button.disabled=false;}
  });
})();
