/* Browser-only, isolated demonstration. No network or host commands. */
window.bastion=(()=>{
 const hour=3600000, day=24*hour, now=Date.now(), iso=t=>new Date(t).toISOString();
 const users=[
 ['admin_ivan','Иван Петров','Системный администратор'],
 ['admin_askar','Аскар Нурланов','DevOps-инженер'],
 ['admin_alina','Алина Ким','Инженер данных'],
 ['admin_denis','Денис Волков','Разработчик'],
 ['admin_maria','Мария Соколова','Инженер инфраструктуры'],
 ['admin_ilyas','Ильяс Омаров','Инженер платформы'],
 ['sec_dana','Дана Серикова','Офицер ИБ'],
 ['lead_timur','Тимур Алиев','Руководитель ИТ']
 ].map(([id,name,title],i)=>({id,name,title,role:i<6?'admin':'approver',avatar:i}));
 const servers=[
 ['srv-web-01','Веб-сервер приложений'],['srv-db-01','База данных и резервные копии'],
 ['srv-api-02','Сервер API'],['srv-cache-01','Кэш приложений'],['srv-ci-01','Сборка и тесты']
 ].map(([id,description],i)=>({id,description,online:true,host:'localhost',ssh_user:'jitadmin',ssh_port:2221+i}));
 const goals=['Проверка конфигурации','Резервное копирование','Обновление сервиса','Анализ логов','Диагностика задержек','Проверка метрик','Настройка мониторинга','Ротация логов','Обновление зависимостей','Тестирование сборки'];
 const requests=[],events=[],recordings=new Map();
 let n=0,seed=8659;
 const rand=()=>((seed=(seed*16807)%2147483647)/2147483647);
 function addEvent(g,event_type,command_text='',at=Date.now(),alert_reason=''){
  const e={grant_id:g.id,admin_user:g.admin_user,server_id:g.server_id,ts:iso(at),event_type,command_text,alert_reason,severity:alert_reason?'warning':'info',is_dangerous:!!alert_reason,details:{}};
  events.push(e);return e
 }
 function build(at,u,s,purpose,status,ttl,remaining=0){
  let g={id:'JIT-'+(++n+2000),server_id:servers[s].id,admin_user:users[u].id,ttl_seconds:ttl,
    purpose,created_at:iso(at),status,risk:{risk_score:ttl>1800?44:18,risk_level:ttl>1800?'medium':'low',reasons:[ttl>1800?'Доступ запрошен более чем на 30 минут':'Ограниченное время доступа']}};
  if(status!=='pending')g.approved_by=users[6+n%2].id;
  if(status==='active')g.expires_at=iso(now+remaining*1000);
  if(['active','completed','expired','revoked'].includes(status)){
   g.valid_from=status==='active'?iso(now-(ttl-remaining)*1000):iso(at+30000);
   g.expires_at=g.expires_at||iso(at+30000+ttl*1000);
  }
  requests.push(g);return g
 }
 // A reproducible training workload. The chart, totals and queue all derive from the same rows.
 const profile=[2,3,2,4,3,4,5,4,3,2,2,1,2,1,2,1,2,3,2,4,6,5,8,6,9,7,6,5,7,4,5,3,2,4,3,5,7,6,9,12,10,7,8,5,6,4,5,7];
 for(let d=59;d>=0;d--){
  let scale=d===0?1:d===1?.82:.23+.48*rand();
  for(let i=0;i<48;i++){
   let count=d?Math.max(0,Math.round((profile[(i+2*d)%48]+rand()*4-1.6)*scale)):profile[i];
   if(d===0&&i>45)continue;
   for(let j=0;j<count;j++){
    let t=now-(d+1)*day+(i+.1+.8*(j+.2)/count)*hour/2;
    let g=build(t,Math.floor(rand()*6),Math.floor(rand()*5),goals[Math.floor(rand()*goals.length)],rand()<.11?'denied':rand()<.29?'expired':'completed',[300,600,900,1800][Math.floor(rand()*4)]);
    if(d===0&&i>=25){
     addEvent(g,'grant_requested','',t);
     addEvent(g,g.status==='denied'?'grant_denied':'grant_approved','',t+30000);
     if(g.status!=='denied')addEvent(g,'grant_'+g.status,'',t+g.ttl_seconds*800)
    }
   }
  }
 }
 const examples=[
 [59,3,1,1,'completed',600],[53,5,4,9,'expired',900],[50,0,2,2,'denied',300],[44,2,1,5,'completed',900],
 [41,4,3,4,'pending',1800],[33,1,2,3,'completed',600],[29,0,0,0,'active',3600,2826],
 [24,5,3,4,'denied',1800],[19,2,1,1,'pending',900],[14,3,2,2,'active',1800,1045],
 [10,4,4,9,'completed',300],[7,1,1,3,'active',600,231],[2,2,0,0,'pending',1800]];
 for(const [age,u,s,k,status,ttl,left] of examples){
  let at=now-age*60000,g=build(at,u,s,goals[k],status,ttl,left);
  addEvent(g,'grant_requested','',at);
  if(status==='pending')continue;
  if(status==='denied'){g.closed_reason='Требуется уточнение цели доступа';addEvent(g,'grant_denied','',at+40000,g.closed_reason);continue}
  let start=Date.parse(g.valid_from);
  addEvent(g,'grant_approved','',start);addEvent(g,'session_start','',start+5000);
  addEvent(g,'command','hostname',start+12000);addEvent(g,'command','uptime',start+25000);
  recordings.set(g.id,[{t:0,data:'$ hostname'},{t:.7,data:g.server_id},{t:1.7,data:'$ uptime'},{t:2.3,data:'up 18 days, 2 users, load average: 0.23, 0.31, 0.28'}]);
  if(status!=='active')addEvent(g,'grant_'+status,'',start+(ttl-1)*1000)
 }
 requests.reverse();events.sort((a,b)=>a.ts.localeCompare(b.ts));
 let seq=0,backupEvents=null;
 for(const e of events)e.seq_no=++seq;
 const lookup=id=>requests.find(g=>g.id===id);
 function log(g,type,cmd=''){
  let e=addEvent(g,type,cmd);e.seq_no=++seq;
 }
 function expire(){
   for(let g of requests)if(g.status==='active'&&Date.parse(g.expires_at)<=Date.now()){g.status='expired';log(g,'grant_expired')}
 }
 const active=id=>{expire();let g=lookup(id);if(g?.status!=='active')throw Error('Срок доступа истёк или доступ закрыт.');return g};
 async function verify(){
   if(!window.crypto?.subtle)throw Error('Для проверки журнала откройте панель по HTTPS или на localhost.');
   const encoder=new TextEncoder();
   let last='0'.repeat(64),errors=[];
   const snapshot=events.slice();
   for(const e of snapshot){
    const {entry_hash,prev_hash,...rest}=e;
    let data=encoder.encode(last+JSON.stringify(rest));
    let sum=await crypto.subtle.digest('SHA-256',data);
    let hash=Array.from(new Uint8Array(sum),v=>v.toString(16).padStart(2,'0')).join('');
    if(entry_hash&&(entry_hash!==hash||prev_hash!==last))errors.push({seq_no:e.seq_no,message:'Запись изменена'});
    if(!entry_hash){e.entry_hash=hash;e.prev_hash=last}
    last=e.entry_hash;
   }
   return {valid:!errors.length,errors,total_records:snapshot.length,last_hash:last}
 }
 return {
  demo:true,
  async load(){expire();return {users,servers,grants:requests,events:events.slice().reverse(),alerts:events.filter(e=>e.alert_reason).reverse(),health:{ca_ready:true,llm_mode:'mock'}}},
  async create(fields){
   const u=users.findIndex(x=>x.id===fields.admin_user),s=servers.findIndex(x=>x.id===fields.server_id);
   const g=build(Date.now(),u,s,fields.purpose,'pending',+fields.ttl_seconds);
   requests.pop();requests.unshift(g);log(g,'grant_requested');return g
  },
  async change(id,action,b){
   expire();let g=lookup(id);
   if(['approve','deny'].includes(action)){
    if(g.status!=='pending')throw Error('Запрос уже обработан.');
    if(b.approver_user===g.admin_user||!users.some(u=>u.id===b.approver_user&&u.role==='approver'))throw Error('Нужен другой согласующий.');
    g.approved_by=b.approver_user;
    if(action==='approve'){g.valid_from=iso(Date.now());g.expires_at=iso(Date.now()+1000*g.ttl_seconds)}
   }else active(id);
   g.status=({approve:'active',deny:'denied',revoke:'revoked',complete:'completed'})[action];
   if(b.reason)g.closed_reason=b.reason;
   log(g,'grant_'+(action==='approve'?'approved':g.status),b.comment||b.reason||'');return g
  },
  async record(id){return {frames:recordings.get(id)||[]}},
  async report(id){
   const g=lookup(id);
   return {report_markdown:['# Аудит '+id+' · демо',g.admin_user+' @ '+g.server_id,g.purpose,...events.filter(e=>e.grant_id===id).map(e=>'- '+e.ts+'  '+e.event_type+'  '+e.command_text)].join('\n\n')}
  },
  async credentials(id){const g=active(id);return {cert_details:'Демонстрационный сертификат\n'+g.id+' · '+g.server_id+'\nДействует до '+new Date(g.expires_at).toLocaleString('ru-RU')}},
  async execute(id,command){
   const g=active(id),samples={hostname:g.server_id,whoami:'jitadmin',uptime:'up 18 days, 2 users, load average: 0.23, 0.31, 0.28','uname -a':'Linux '+g.server_id+' 6.8.0 x86_64 GNU/Linux',pwd:'/home/jitadmin',date:new Date().toISOString(),'cat /etc/app/app.conf':'APP_ENV=production\nPORT=8080\nLOG_LEVEL=info','echo "# tuned" >> /tmp/jit_demo.conf':'[file_change] /tmp/jit_demo.conf обновлен','chmod 640 /tmp/jit_demo.conf':'[perm_change] /tmp/jit_demo.conf: 0644 -> 0640','sudo id':'uid=0(root) gid=0(root) groups=0(root)','chmod 777 /etc/app/app.conf':'[perm_change] /etc/app/app.conf: 0644 -> 0777','cat /etc/shadow':'root:$6$DEMO_MASKED::0:99999:7:::'};
   let out=Object.hasOwn(samples,command)?samples[command]:'Демостенд поддерживает команды: '+Object.keys(samples).join(', ')+'.';
   const danger=/chmod\s+777|\/etc\/shadow|rm\s+-rf|iptables\s+-F/.test(command);
   const analysis=danger?{is_dangerous:true,severity:'critical',category:'rule_match',matches_purpose:false,reason:'Опасная команда обнаружена правилами ИБ',recommend_revoke:true,source:'rules'}:{is_dangerous:false,severity:'info',category:'normal',matches_purpose:true,reason:'Команда в рамках заявленной цели',recommend_revoke:false,source:'mock'};
   const frames=recordings.get(id)||[],t=(frames.at(-1)?.t??-1)+1;
   frames.push({t,data:'$ '+command},{t:t+.5,data:out});recordings.set(id,frames);
   const ev=addEvent(g,command.includes('chmod ')?'perm_change':command.startsWith('sudo ')?'priv_esc':'command',command,Date.now(),danger?analysis.reason:'');ev.seq_no=++seq;
   if(danger)ev.severity='critical';
   return {stdout:out,exit_code:Object.hasOwn(samples,command)?0:1,analysis}
  },
  async tamper(mode,seq_no,new_command_text='ls -la'){
   await verify();
   if(!backupEvents)backupEvents=events.map(e=>({...e}));
   const idx=events.findIndex(e=>e.seq_no===Number(seq_no));
   if(idx<0)throw Error('Запись № '+seq_no+' не найдена.');
   if(mode==='delete')events.splice(idx,1);
   else events[idx].command_text=new_command_text;
   return {ok:true,mode,tampered_seq_no:Number(seq_no)}
  },
  async restore(){
   if(!backupEvents)throw Error('Нет резервной копии журнала.');
   events.length=0;for(const e of backupEvents)events.push({...e});backupEvents=null;
   return {ok:true,restored_records:events.length}
  },verify
 };
})();
