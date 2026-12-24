// Loaded only from the local FastAPI wrapper. No remote URLs or credentials.
window.bastion=(()=>{
  async function request(url,body){
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),30000);
    try {
      const r=await fetch(url,{
        method:body===undefined?'GET':'POST',
        ...(body===undefined?{}:{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}),
        cache:'no-store',credentials:'same-origin',mode:'same-origin',signal:controller.signal
      });
      const data=await r.json().catch(()=>null);
      if(!r.ok){
        const reason=Array.isArray(data?.detail)?data.detail.map(item=>item.msg).join('. '):data?.detail;
        throw new Error(reason||'Ошибка API · HTTP '+r.status)
      }
      if(data===null)throw new Error('Сервер не вернул данные.');
      return data
    } catch(error) {
      if(error.name==='AbortError')throw new Error('Нет ответа от API. Обновите данные перед повтором.');
      if(error.name==='TypeError')throw new Error('Не удалось подключиться к локальному API.');
      throw error
    } finally {clearTimeout(timer)}
  }
  const grant=(id,action,body)=>request('/grants/'+encodeURIComponent(id)+'/'+action,body);
  return {
    demo:false,
    async load(){
      const [users,servers,grants,health]=await Promise.all(['/users','/servers','/grants','/health'].map(u=>request(u)));
      const [events,alerts]=await Promise.all([request('/events?limit=1000'),request('/alerts?limit=500')]);
      return {
        users:users.map((u,i)=>({...u,avatar:i%8,name:u.name.split(' (')[0],title:u.name.match(/\((.*)\)$/)?.[1]?.split(' — ')[0]||u.role})),
        servers,events,alerts,health,
        grants:grants.map(g=>g.status==='active'?{...g,expires_at:new Date(Date.now()+g.remaining_seconds*1000).toISOString()}:g)
      }
    },
    create:fields=>request('/requests',fields),
    change:(id,action,body)=>grant(id,action,body),
    record:id=>request('/sessions/'+encodeURIComponent(id)+'/recording'),
    credentials:id=>grant(id,'credentials'),
    report:id=>grant(id,'report'),
    execute:(id,command)=>grant(id,'exec',{command}),
    verify:()=>request('/audit/verify'),
    tamper:(mode,seq_no,new_command_text='ls -la')=>request('/demo/tamper',{mode,seq_no,new_command_text}),
    restore:()=>request('/demo/restore',{})
  }
})();
