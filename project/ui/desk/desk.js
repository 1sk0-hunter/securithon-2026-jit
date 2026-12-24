'use strict';
const api=window.bastion,$=(s,r=document)=>r.querySelector(s),all=(s,r=document)=>[...r.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tags={pending:'Ожидает',active:'Активен',denied:'Отклонён',revoked:'Отозван',completed:'Завершён',expired:'Истёк'};
const areas={overview:'Обзор',requests:'Запросы',sessions:'Сессии',servers:'Серверы',terminal:'SSH-консоль',audit:'Журнал аудита',alert:'Оповещения'};
const eventNames={command:'Команда',process_exec:'Запуск процесса',file_change:'Изменение файла',perm_change:'Изменение прав',priv_esc:'Повышение прав',dangerous_alert:'Оповещение',session_start:'Начало сессии',session_end:'Конец сессии',session_killed:'Сессия прервана',ssh_login_denied:'Отказ во входе',grant_requested:'Запрос создан',grant_approved:'Доступ одобрен',grant_denied:'Запрос отклонён',grant_revoked:'Доступ отозван',grant_expired:'Срок истёк',grant_completed:'Доступ завершён'};
const view={
 page:'overview',period:1,filter:'',query:'',server:'',admin:'',newest:true,offset:0,
 category:'',from:'',to:'',onlyRisk:false,session:'',reviewer:'',report:null,showFilters:false
};
try{document.documentElement.dataset.theme=localStorage.getItem("ck-theme")==="light"?"light":"dark"}catch{}
let db,clockAnchor,focusBack,selection='',toastTimer,chartObserver,playerTimer,refreshing=false;
const element=$('#layer'),menu=$('#popup'),shell=$('#shell'),page=$('#page');
const pad=n=>String(n).padStart(2,'0');
const left=g=>Math.max(0,Math.ceil((Date.parse(g.expires_at)-Date.now())/1000))||0;
const countdown=n=>n>=3600?'1:00:00':pad(Math.floor(n/60))+':'+pad(n%60);
function duration(n){return n===3600?'1 ч':n%60===0?n/60+' мин':n<60?n+' сек':Math.floor(n/60)+' мин '+n%60+' сек'}
const date=t=>new Date(t).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'});
function relative(t){
 const n=Math.floor((Date.now()-Date.parse(t))/60000);
 if(n<1)return 'Только что';
 if(n<60)return n+' мин назад';
 if(n<1440)return Math.floor(n/60)+' ч назад';
 return date(t).split(',')[0]
}
const getGrant=id=>db.grants.find(g=>g.id===id);
const person=id=>db.users.find(u=>u.id===id)||{id,name:id||'—',avatar:6};
const active=()=>db.grants.filter(g=>g.status==='active').sort((a,b)=>left(a)-left(b));
const pending=()=>db.grants.filter(g=>g.status==='pending');
const personName=id=>esc(person(id).name);
const firstLetters=u=>u.name.split(/\s+/).slice(0,2).map(n=>n[0]).join('');
const avatar=id=>'<span aria-hidden="true" class="avatar a'+(person(id).avatar%8)+'">'+esc(firstLetters(person(id)))+'</span>';
const status=g=>'<span class="state '+esc(g.status)+'">'+ico(g.status==='completed'?'approved':g.status,16)+esc(tags[g.status]||g.status)+'</span>';
const opt=(v,label,chosen)=>'<option value="'+esc(v)+'"'+(v===chosen?' selected':'')+'>'+esc(label)+'</option>';
const select=(name,options,attrs='')=>'<span class="select"><select name="'+name+'" '+attrs+'>'+options+'</select>'+ico('down',15)+'</span>';
const empty=(title,detail='')=>'<div class="empty">'+esc(title)+(detail?'<small>'+esc(detail)+'</small>':'')+'</div>';
const action=(cmd,icon,title,more='',id='')=>'<button class="iconbtn '+more+'" data-cmd="'+cmd+'" data-id="'+esc(id)+'" title="'+esc(title)+'" aria-label="'+esc(title)+'">'+ico(icon)+'</button>';
const btn=(cmd,label,icon='',cls='',id='')=>'<button class="btn '+cls+'" data-cmd="'+cmd+'" data-id="'+esc(id)+'">'+(icon?ico(icon,17):'')+esc(label)+'</button>';
const newRequest=()=>btn('new','Новый запрос','plus','primary');
const badgeCount=n=>n?'<span class="count">'+n+'</span>':'';
const detailsButton=(g,cls='')=>action('more','more','Действия с запросом '+g.id,cls,g.id);
function notify(message,error=false){
 const el=$('#feedback');el.innerHTML=ico(error?'alert':'approved')+'<span>'+esc(message)+'</span>';el.className='visible'+(error?' error':'');
 clearTimeout(toastTimer);toastTimer=setTimeout(()=>el.className='',3500)
}
function errorMessage(err){
 if(element.open){let box=$('.formError',element);if(box){box.textContent=err.message;box.hidden=false;return}}
 notify(err.message||'Произошла ошибка',true)
}
function setScreen(area,filter=''){
 if(!areas[area])return;
 closeUI();shell.classList.remove('mobile');
 Object.assign(view,{page:area,filter,query:'',server:'',admin:'',category:'',offset:0,from:'',to:'',onlyRisk:false,newest:true,showFilters:!!filter&&area==='requests'});
 render();window.scrollTo({top:0,behavior:'instant'})
}
function renderSide(){
 const user=person(view.reviewer);
 const link=k=>'<button class="navbtn" data-cmd="nav" data-id="'+k+'" '+(view.page===k?'aria-current="page"':'')+' title="'+areas[k]+'">'+ico(k,19)+'<span>'+areas[k]+'</span>'+(k==='requests'?badgeCount(pending().length):k==='alert'?badgeCount(db.alerts.length):'')+'</button>';
 $('#side').innerHTML='<div class="brand"><button data-cmd="nav" data-id="overview" aria-label="CyberKorme"><img src="./mark.svg" width="28" height="28" alt=""><span>CyberKorme</span></button>'+action('sidebar','panel','Свернуть меню','shrink')+'</div>'+
 '<button class="searchbox" data-cmd="find" title="Поиск">'+ico('search',17)+'<span>Поиск</span><kbd>'+(navigator.platform.includes('Mac')?'⌘ K':'Ctrl K')+'</kbd></button>'+
 '<nav><div class="navgroup">'+['overview','requests','sessions','servers','terminal'].map(link).join('')+'</div>'+
 '<div class="navlabel">Безопасность</div><div class="navgroup">'+['audit','alert'].map(link).join('')+'</div></nav>'+
 '<div class="sidetail"><button class="navbtn" data-cmd="settings" title="Настройки">'+ico('settings',19)+'<span>Настройки</span></button><button class="navbtn" data-cmd="help" title="Справка">'+ico('help',19)+'<span>Справка</span></button></div>'+
 '<button class="account" data-cmd="account" title="Согласующий">'+avatar(user.id)+'<span class="who"><b>'+esc(user.name)+'</b><small>'+esc(user.title)+'</small></span>'+ico('switch',17)+'</button>';
 $('#bar').innerHTML=action('sidebar','menu','Открыть меню','expand')+'<button class="wordmark" data-cmd="nav" data-id="overview" aria-label="CyberKorme"><img src="./mark.svg" alt="" width="23" height="23">CyberKorme</button><div class="crumb"><span>Контроль доступа</span>'+ico('right',14)+'<strong>'+areas[view.page]+'</strong></div>'+
 '<div class="tools">'+action('refresh','refresh','Обновить данные')+action('alerts','bell','Оповещения','bell'+(db.alerts.length?' unread':''))+'</div>';
}
function heading(title,right=''){return '<div class="heading"><h1>'+title+'</h1><div class="heading-actions">'+right+'</div></div>'}
function render(){
 chartObserver?.disconnect();renderSide();
 document.title=areas[view.page]+' — CyberKorme';
 if(view.page==='overview'){
  page.innerHTML=heading('Обзор доступа',newRequest())+
   '<div class="overview-grid"><section class="surface chart"><div class="between"><h2>Запросы доступа</h2><div class="period" role="group" aria-label="Период графика">'+[1,7,30].map(p=>'<button data-cmd="range" data-id="'+p+'" aria-pressed="'+(view.period===p)+'">'+(p===1?'24 ч':p===7?'7 дн':'30 дн')+'</button>').join('')+'</div></div><div id="total"></div><div id="plot" tabindex="0" role="group" aria-label="График запросов по времени"></div></section>'+
   liveCard()+'</div>'+
   '<section class="surface recent"><div class="section-head"><h2>Последние запросы</h2><button class="link" data-cmd="nav" data-id="requests">Все запросы '+ico('right',15)+'</button></div>'+requestTable(db.grants.slice(0,7))+'</section>';
  chartObserver=new ResizeObserver(plot);chartObserver.observe($('#plot'));plot()
 }else if(['sessions','requests','audit','alert'].includes(view.page)){renderList()}
 else if(view.page==='servers'){renderServers()}
 else if(view.page==='terminal'){renderTerminal()}
 updateClocks()
}
function liveCard(){
 let list=active();
 return '<section class="surface live"><div class="between"><h2>Активные сессии '+badgeCount(list.length)+'</h2>'+action('session-list','more','Все сессии')+'</div><div class="nowlist">'+
 (list.length?list.slice(0,3).map(g=>'<button class="running" data-cmd="detail" data-id="'+esc(g.id)+'"><span class="hostlogo">'+ico('terminal',20)+'</span><span class="session-info"><b>'+esc(g.server_id)+'</b><small>'+personName(g.admin_user)+'</small></span><span class="timeleft" title="Осталось времени" data-timer="'+esc(g.id)+'">'+countdown(left(g))+'</span><span class="ticks"><i data-progress="'+esc(g.id)+'" style="width:'+Math.min(100,100*left(g)/g.ttl_seconds)+'%"></i></span></button>').join(''):empty('Активных сессий нет','Здесь появится одобренный доступ.'))+
 '</div></section>'
}
function requestTable(rows){
 if(!rows.length)return empty('Запросы не найдены',view.page==='overview'?'Отправьте первый запрос на доступ.':'Попробуйте изменить условия поиска.');
 return '<div class="records"><table><thead><tr><th>Администратор</th><th>Сервер</th><th>Цель доступа</th><th>Срок</th><th>Статус</th><th>'+(view.page==='overview'?'Создан':'<button class="sort" data-cmd="sort">Создан '+(view.newest?'↓':'↑')+'</button>')+'</th><th aria-label="Действия"></th></tr></thead><tbody>'+
 rows.map(g=>'<tr data-cmd="detail" data-id="'+esc(g.id)+'"><td data-col="who"><button class="identity" data-cmd="detail" data-id="'+esc(g.id)+'">'+avatar(g.admin_user)+'<span>'+personName(g.admin_user)+'</span></button></td><td data-col="server"><div class="host">'+ico('server',16)+esc(g.server_id)+'</div></td><td data-col="purpose"><span class="clamp" title="'+esc(g.purpose)+'">'+esc(g.purpose)+'</span></td><td data-col="ttl">'+duration(g.ttl_seconds)+'</td><td data-col="status">'+status(g)+'</td><td data-col="time" title="'+date(g.created_at)+'">'+relative(g.created_at)+'</td><td data-col="tools">'+detailsButton(g)+'</td></tr>').join('')+
 '</tbody></table></div>'
}
function updateClocks(){
 for(const z of all('[data-timer]')){
  const g=getGrant(z.dataset.timer);if(!g)continue;
  const t=left(g);z.textContent=countdown(t);z.classList.toggle('urgent',t<90)
 }
 for(const z of all('[data-progress]')){
  const g=getGrant(z.dataset.progress);if(g)z.style.width=Math.min(100,100*left(g)/g.ttl_seconds)+'%'
 }
}
async function loadData(){
 db=await api.load();clockAnchor=Date.now();
 if(!view.reviewer||!db.users.some(u=>u.id===view.reviewer))view.reviewer=db.users.find(u=>u.role==='approver')?.id;
 render()
}

// Chart uses equal-length observation windows, with an optional previous period.
function plot(){
 const el=$('#plot');if(!el)return;
 const w=el.clientWidth,h=el.clientHeight;if(w<50||h<50)return;
 const days=view.period,end=clockAnchor,interval=days*86400000,len=days===1?48:days===7?42:60,step=interval/len;
 const current=Array(len).fill(0),before=Array(len).fill(0);
 for(const g of db.grants){
  const age=end-Date.parse(g.created_at);
  const idx=Math.max(0,Math.ceil(age/step)-1);
  if(idx<2*len)(idx>=len?before:current)[len-1-idx%len]++
 }
 const sum=arr=>arr.reduce((a,b)=>a+b,0),num=sum(current),old=sum(before),pct=old?Math.round((num-old)*1000/old)/10:null;
 $('#total').innerHTML='<div class="totalnum">'+num.toLocaleString('ru-RU')+'</div>'+(pct===null?'':'<span title="Изменение относительно прошлого периода" class="delta '+(pct<0?'down':'')+'">'+(pct>0?'+':'')+pct.toLocaleString('ru-RU')+'%</span>')+'<span class="compare">'+(days===1?'за 24 часа':days===7?'за 7 дней':'за 30 дней')+'</span>'+(old?'<small class="dashlabel">Прошлый период</small>':'');
 const peak=Math.max(...current,...before,1),top=Math.ceil(peak/4)*4;
 const x0=28,x1=w-10,y0=10,y1=h-28,xx=i=>x0+(x1-x0)*i/(len-1),yy=n=>y1-(y1-y0)*n/top;
 const fmt=(n,d=false)=>new Date(n).toLocaleString('ru-RU',days===1&&!d?{hour:'2-digit',minute:'2-digit'}:{day:'2-digit',month:'short',...(d?{hour:'2-digit',minute:'2-digit'}:{})}).replace('.','');
 const path=v=>v.map((n,i)=>(i?'L':'M')+xx(i).toFixed(2)+' '+yy(n).toFixed(2)).join(' ');
 let grid='';
 for(let i=0;i<=4;i++){
   let y=yy(i*top/4);
   grid+='<text x="0" y="'+(y+4)+'">'+(top*i/4)+'</text><path d="M'+x0+' '+y+' H'+x1+'" stroke="var(--grid)" stroke-dasharray="3 4"/>';
 }
 let segments=w<420?3:w<600?4:days===7?7:6;
 for(let i=0;i<=segments;i++){
  let x=x0+(x1-x0)*i/segments;
  grid+='<text x="'+x+'" y="'+(h-4)+'" text-anchor="'+(i===0?'start':i===segments?'end':'middle')+'">'+fmt(end-interval+i*interval/segments)+'</text>';
 }
 el.innerHTML='<svg width="100%" height="100%" role="img" aria-label="Запросы за период: '+num+'. За предыдущий период: '+old+'"><defs><linearGradient id="wash" x1="0" y1="0" x2="0" y2="1"><stop stop-color="var(--accent)" stop-opacity=".25"/><stop offset="1" stop-color="var(--accent)" stop-opacity=".012"/></linearGradient></defs>'+grid+
 '<path d="'+path(current)+' L'+x1+' '+y1+' H'+x0+' Z" fill="url(#wash)"/>'+
 '<path d="'+path(before)+'" vector-effect="non-scaling-stroke" fill="none" stroke="var(--ref)" stroke-width="1.4" stroke-dasharray="4 5" stroke-linecap="round" stroke-linejoin="round"/>'+
 '<path d="'+path(current)+'" vector-effect="non-scaling-stroke" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>'+
 '<circle cx="'+x1+'" cy="'+yy(current.at(-1))+'" r="4" fill="var(--accent)" stroke="var(--surface)" stroke-width="1.8"/><g id="focusline"></g></svg><div class="charttip" hidden></div>';
 const tip=$('.charttip',el),focus=$('#focusline',el);let i=len-1;
 function show(k){
   i=Math.min(len-1,Math.max(0,k));let x=xx(i);
   focus.innerHTML='<path stroke="var(--muted)" stroke-dasharray="3 3" d="M'+x+' '+y0+'V'+y1+'"/><circle cx="'+x+'" cy="'+yy(current[i])+'" r="4" fill="var(--accent)" stroke="var(--surface)" stroke-width="1.5"/>';
   tip.hidden=false;tip.innerHTML='<small>'+fmt(end-interval+i*step,true)+'</small><div><span>Запросы</span><b>'+current[i]+'</b></div><div><span>Прошлый период</span><b>'+before[i]+'</b></div>';
   tip.style.left=Math.max(0,Math.min(w-tip.offsetWidth,x>w*.55?x-tip.offsetWidth-10:x+10))+'px'
 }
 el.onpointermove=e=>show(Math.round((e.clientX-el.getBoundingClientRect().left-x0)/(x1-x0)*(len-1)));
 el.onpointerleave=el.onblur=()=>{tip.hidden=true;focus.innerHTML=''};
 el.onkeydown=e=>{if(['ArrowRight','ArrowLeft'].includes(e.key)){e.preventDefault();show(i+(e.key==='ArrowRight'?1:-1))}else if(e.key==='Escape')el.onblur()}
}

function fatal(err){page.innerHTML='<div class="empty"><h2>Не удалось загрузить панель</h2><p>'+esc(err.message)+'</p>'+btn('retry','Попробовать снова','refresh')+'</div>'}

const matches=(item,query)=>[item.admin_user,person(item.admin_user).name,item.server_id,item.grant_id||item.id,item.purpose,item.command_text,item.alert_reason,eventNames[item.event_type]].filter(Boolean).join(' ').toLowerCase().includes(query.trim().toLowerCase());
function listRows(){
 const isSession=view.page==='sessions',isAudit=view.page==='audit',isAlert=view.page==='alert';
 let src=isAudit?db.events:isAlert?db.alerts:db.grants;
 let rows=src.filter(item=>{
  if(isSession&&!['active','completed','expired','revoked'].includes(item.status))return false;
  if(view.filter&&view.filter!==item.status)return false;
  if(view.admin&&view.admin!==item.admin_user||view.server&&view.server!==item.server_id)return false;
  if(view.onlyRisk&&!item.is_dangerous)return false;
  if(view.from&&Date.parse(item.ts)<Date.parse(view.from)||view.to&&Date.parse(item.ts)>Date.parse(view.to)+59999)return false;
  if(view.category&&view.category!==item.event_type)return false;
  return !view.query||matches(item,view.query)
 });
 return view.newest?rows:rows.reverse()
}
function searchForm(){
 const isAudit=['audit','alert'].includes(view.page);
 const filters=!!(view.filter||view.category||view.server||view.from||view.to||view.admin||view.onlyRisk);
 const statusOptions=Object.keys(tags).filter(k=>view.page!=='sessions'||!['pending','denied'].includes(k));
 return '<div class="search-row"><label class="query">'+ico('search',17)+'<input type="search" id="query" autocomplete="off" placeholder="'+(isAudit?'Поиск по журналу':'Имя, сервер, цель или ID')+'" aria-label="Поиск в списке" value="'+esc(view.query)+'"></label>'+
 (!isAudit?select('filter',opt('','Все статусы',view.filter)+statusOptions.map(k=>opt(k,tags[k],view.filter)).join(''),'aria-label="Статус"'):'')+
 btn('filters','Фильтры','filter',view.showFilters?'chosen':'')+((filters||view.query)?btn('clear','Сбросить','','plain'):'')+'</div>'+
 (view.showFilters?'<div class="filter-fields"><label>Сервер'+select('server',opt('','Все серверы',view.server)+db.servers.map(s=>opt(s.id,s.id,view.server)).join(''))+'</label><label>Администратор'+select('admin',opt('','Все администраторы',view.admin)+db.users.filter(u=>u.role==='admin').map(u=>opt(u.id,u.name,view.admin)).join(''))+'</label>'+
 (isAudit?'<label>Событие'+select('category',opt('','Все события',view.category)+Object.entries(eventNames).map(([k,n])=>opt(k,n,view.category)).join(''))+'</label><label>С <input type="datetime-local" name="from" value="'+esc(view.from)+'"></label><label>По <input type="datetime-local" name="to" value="'+esc(view.to)+'"></label><label class="checkfield"><input type="checkbox" name="onlyRisk" '+(view.onlyRisk?'checked':'')+'>Только опасные</label>':'')+'</div>':'')
}
function renderList(){
 const actions={audit:btn('verify','Проверить SHA-256','shield'),requests:newRequest(),sessions:btn('nav','SSH-консоль','terminal','','terminal'),alert:btn('nav','Журнал аудита','audit','','audit')};
 const notices=[];
 if(view.page==='audit'&&!api.demo)notices.push('В списке до 1 000 последних событий. Проверка целостности охватывает весь журнал.');
 if(view.page==='alert'&&!api.demo)notices.push('В списке до 500 последних оповещений.');
 page.innerHTML=heading(areas[view.page],actions[view.page])+
 (notices.length?'<p class="notice">'+esc(notices[0])+'</p>':'')+
 '<section id="controls">'+searchForm()+'</section><section id="results" class="surface"></section>';
 fillRows()
}
function fillRows(){
 const rows=listRows(),isEvents=['audit','alert'].includes(view.page),chunk=12;
 if(view.offset>=rows.length)view.offset=0;
 const sub=rows.slice(view.offset,view.offset+chunk);
 let html='';
 if(isEvents){
  if(!sub.length)html=empty('Событий нет','Измените фильтры или обновите данные.');
  else html='<div class="eventlist">'+sub.map(e=>'<button class="logrow" data-cmd="event" data-id="'+esc(e.seq_no)+'"><span class="logtype '+(e.is_dangerous?'warning':'')+'">'+ico(e.is_dangerous?'alert':'audit',17)+esc(eventNames[e.event_type]||e.event_type)+'</span><div><strong>'+personName(e.admin_user)+'</strong> <span class="mono">'+esc(e.server_id)+'</span><small class="clamp">'+esc(e.alert_reason||e.command_text||e.grant_id)+'</small></div><small>'+esc(date(e.ts))+'</small>'+ico('right',16)+'</button>').join('')+'</div>'
 }else if(view.page==='sessions'){
  html='<div class="sessions">'+sub.map(g=>'<div class="session-row"><button class="identity" data-cmd="detail" data-id="'+esc(g.id)+'">'+avatar(g.admin_user)+'<span>'+personName(g.admin_user)+'</span></button><span class="host">'+ico('terminal',16)+esc(g.server_id)+'</span>'+status(g)+(g.status==='active'?'<span class="timeleft" data-timer="'+esc(g.id)+'">'+countdown(left(g))+'</span>':'<small>'+esc(date(g.created_at))+'</small>')+'<div class="row">'+(g.status==='active'?btn('ssh','Консоль','terminal','',g.id):btn('replay','Запись','play','',g.id))+detailsButton(g)+'</div></div>').join('')+'</div>';
  if(!sub.length)html=empty('Сессий нет','Одобренные запросы появятся здесь.')
 }else html=requestTable(sub);
 if(rows.length)html+='<div class="pagebar"><small>'+(view.offset+1)+'–'+(view.offset+sub.length)+' из '+rows.length.toLocaleString('ru-RU')+'</small><div class="row"><button class="iconbtn" aria-label="Предыдущая страница" data-cmd="prev" '+(!view.offset?'disabled':'')+'>'+ico('left')+'</button><button class="iconbtn" aria-label="Следующая страница" data-cmd="next" '+(view.offset+chunk>=rows.length?'disabled':'')+'>'+ico('right')+'</button></div></div>';
 $('#results').innerHTML=html
}
function renderServers(){
 page.innerHTML=heading('Серверы',newRequest())+'<section class="surface">'+(db.servers.map(s=>{
  const n=active().filter(g=>g.server_id===s.id).length;
  return '<div class="server-row"><div class="server-name"><span class="hostlogo">'+ico('servers')+'</span><div><h3 class="mono">'+esc(s.id)+'</h3><small>'+esc(s.description)+'</small></div></div><div class="endpoint mono">'+esc(s.host)+':'+esc(s.ssh_port)+'</div><div class="state '+(s.online?'active':'expired')+'">'+ico(s.online?'approved':'revoked',16)+(s.online?'В сети':'Вне сети')+'</div><button data-cmd="host-sessions" data-id="'+esc(s.id)+'" class="link">Сессии · '+n+'</button>'+btn('new','Запросить доступ','plus','',s.id)+'</div>'
 }).join('')||empty('Нет зарегистрированных серверов'))+'</section>'
}
const commandLog=new Map();
function renderTerminal(){
 const available=active();
 let g=available.find(x=>x.id===view.session);
 if(view.session&&!g){
  page.innerHTML=heading('SSH-консоль')+'<section class="surface"><div class="empty"><h2>Сессия закрыта</h2><p>Доступ по запросу '+esc(view.session)+' больше не активен.</p>'+btn('session-list','Выбрать другую сессию','sessions','primary')+'</div></section>';
  return
 }
 if(!g&&!api.demo&&available.length){
  page.innerHTML=heading('SSH-консоль')+'<section class="surface"><div class="empty"><h2>Выберите активный доступ</h2>'+btn('session-list','Открыть сессии','sessions','primary')+'</div></section>';return
 }
 g=g||available[0];view.session=g?.id||'';
 const actions=g?btn('detail','Детали доступа','key','',g.id):newRequest();
 page.innerHTML=heading('SSH-консоль',actions);
 if(!g){page.innerHTML+='<section class="surface">'+empty('Нет активного доступа','Создайте запрос и дождитесь одобрения.')+'</section>';return}
 let id=esc(g.id);
 page.innerHTML+='<div class="console-bar">'+select('session',available.map(x=>opt(x.id,person(x.admin_user).name+' · '+x.server_id+' · '+x.id,g.id)).join(''),'aria-label="Сессия"')+'<div class="row">'+ico('timer',16)+'<span data-timer="'+id+'" class="timeleft">'+countdown(left(g))+'</span>'+btn('complete','Завершить','','',g.id)+'</div></div>'+
 '<section class="terminal"><div class="term-title">'+ico('terminal',18)+esc(g.server_id)+'<span>'+(api.demo?'Симуляция SSH':'SSH')+'</span></div>'+
 '<pre id="output" role="log"></pre><form id="command"><label for="line">$</label><input id="line" name="command" required maxlength="2000" placeholder="Введите команду" autocapitalize="off" autocomplete="off" spellcheck="false"><button class="btn primary">Выполнить</button></form></section>'+
 '<div class="row samples">'+['cat /etc/app/app.conf','echo "# tuned" >> /tmp/jit_demo.conf','chmod 640 /tmp/jit_demo.conf','sudo id','chmod 777 /etc/app/app.conf','cat /etc/shadow','hostname','whoami'].map(c=>btn('sample',c,'','mono'+(c.includes('777')||c.includes('shadow')?' danger':''),c)).join('')+'</div><p class="notice">Цель доступа — '+esc(g.purpose)+'</p>';
 showLog();
}
function showLog(){
 let out=$('#output');if(!out)return;
 out.textContent=(commandLog.get(view.session)||[]).join('\n')||'Сессия '+view.session+' · '+(api.demo?'Выберите пример или введите одну из команд ниже.':'Готово к выполнению команд.');
 out.scrollTop=out.scrollHeight
}
function closeUI(){
 stopPlayer();menu.hidden=true;selection='';
 if(element.open)element.close();
 document.body.classList.remove('blocked');
 if(focusBack?.isConnected)focusBack.focus({preventScroll:true})
}
function show(title,html,mode='drawer',id=''){
 stopPlayer();menu.hidden=true;selection=id;
 if(!element.open)focusBack=document.activeElement;
 element.className=mode;
 element.setAttribute('aria-labelledby','dialog-title');
 element.innerHTML='<div class="modal-head"><h2 id="dialog-title">'+esc(title)+'</h2>'+action('close','close','Закрыть')+'</div><div class="modal-body">'+html+'<div class="formError" role="alert" hidden></div></div>';
 if(!element.open)element.showModal();
 document.body.classList.add('blocked');element.scrollTop=0;
 ($('[autofocus]',element)||$('.modal-head button',element)).focus({preventScroll:true})
}
function newForm(id){
 const choices=db.users.filter(u=>u.role==='admin'),defaultServer=id||db.servers.find(s=>s.online)?.id;
 const html='<form id="requestForm" class="stack"><label>Администратор'+select('admin_user',choices.map(u=>opt(u.id,u.name)).join(''),'required')+'</label>'+
 '<label>Сервер'+select('server_id',db.servers.map(s=>opt(s.id,s.id+(s.online?'':' · вне сети'),defaultServer)).join(''),'required')+'</label>'+
 '<fieldset><legend>Срок доступа</legend><div class="duration">'+[60,300,900,1800,'custom'].map(t=>'<label><input type="radio" name="ttl" value="'+t+'" '+(t===900?'checked':'')+'><span>'+(t==='custom'?'Другой':duration(t))+'</span></label>').join('')+'</div>'+
 '<label id="customTTL" hidden>От 30 до 3 600 секунд<input type="number" name="seconds" value="120" min="30" max="3600" step="1" disabled></label></fieldset>'+
 '<div class="purpose"><label>Цель доступа<textarea name="purpose" maxlength="1000" placeholder="Например, проверить конфигурацию по заявке INC-204" rows="4" required minlength="3"></textarea></label>'+
 '<div class="row samples">'+['Проверка конфигурации','Анализ логов','Резервное копирование'].map(x=>btn('fill',x,'','',x).replace('<button ','<button type="button" ')).join('')+'</div></div>'+
 '<div class="line-actions"><button type="button" class="btn plain" data-cmd="close">Отмена</button><button type="submit" class="btn primary">Отправить на согласование</button></div></form>';
 show('Новый запрос',html)
}
function info(pairs){
 return '<dl>'+pairs.filter(p=>p[1]!==undefined&&p[1]!=='').map(([key,val])=>'<div><dt>'+esc(key)+'</dt><dd>'+val+'</dd></div>').join('')+'</dl>'
}
function grantDetail(id){
 const g=getGrant(id);if(!g)throw Error('Запрос не найден.');
 const risk=g.risk||{},s=g.status;
 const riskLabel=({low:'Низкий',medium:'Средний',high:'Высокий',critical:'Критический'})[risk.risk_level]||'Оценка';
 let pairs=[['Администратор',personName(g.admin_user)],['Сервер','<code>'+esc(g.server_id)+'</code>'],['Срок',duration(g.ttl_seconds)],['Создан',date(g.created_at)]];
 if(g.approved_by)pairs.push(['Согласующий',personName(g.approved_by)]);
 if(s==='active')pairs.push(['Осталось','<span class="timeleft" data-timer="'+esc(g.id)+'">'+countdown(left(g))+'</span>']);
 if(g.closed_reason)pairs.push(['Причина',esc(g.closed_reason)]);
 let html='<div class="stack"><div class="between"><span class="mono subtle">'+esc(g.id)+'</span>'+status(g)+'</div><h3 class="purpose-title">'+esc(g.purpose)+'</h3>'+info(pairs);
 if(risk.risk_score!=null)html+='<div class="risk"><div class="between"><h3>Риск доступа</h3><span class="'+(risk.risk_score>=70?'danger':risk.risk_score>=35?'warning':'ok')+'">'+riskLabel+' · '+esc(risk.risk_score)+'/100</span></div><small>'+esc((risk.reasons||[]).join('. '))+'</small></div>';
 if(s==='pending')html+='<label>Согласующий'+select('reviewer',db.users.filter(u=>u.role==='approver'&&u.id!==g.admin_user).map(u=>opt(u.id,u.name,view.reviewer)).join(''))+'</label><label>Комментарий<textarea id="comment" maxlength="700" rows="2" placeholder="Необязательно"></textarea></label><div class="line-actions">'+btn('self-approve','Тест 4 глаз (403)','shield','plain',id)+btn('deny','Отклонить','denied','danger',id)+btn('approve','Одобрить','check','primary',id)+'</div>';
 if(s==='active')html+='<div class="row wrap">'+btn('ssh','Открыть консоль','terminal','primary',id)+btn('certificate','Сертификат','key','',id)+'</div><div class="row wrap">'+btn('complete','Завершить','','plain',id)+btn('revoke','Отозвать доступ','','danger plain',id)+'</div>';
 if(!['pending','denied'].includes(s))html+='<div class="line-actions">'+btn('replay','Запись','play','',id)+btn('report','Отчёт','audit','',id)+'</div>';
 show('Запрос доступа',html+'</div>','drawer',id);
}
function confirmEnd(action,id){
 const g=getGrant(id),revoke=action==='revoke';
 show(revoke?'Отозвать доступ?':'Завершить сессию?','<div class="stack"><p>'+personName(g.admin_user)+' потеряет доступ к <code>'+esc(g.server_id)+'</code>.</p>'+(revoke?'<label>Причина отзыва<textarea id="comment" rows="2" maxlength="500" placeholder="Причина для журнала"></textarea></label>':'')+'<div class="line-actions">'+btn('close','Отмена')+btn('confirm-'+action,revoke?'Отозвать':'Завершить','','destructive',id)+'</div></div>','modal',id)
}
function eventDetail(id){
 const e=[...db.alerts,...db.events].find(x=>String(x.seq_no)===id);
 if(!e)return;
 const pairs=[['Событие',esc(eventNames[e.event_type]||e.event_type)],['Время',date(e.ts)],['Администратор',personName(e.admin_user)],['Сервер',esc(e.server_id)],['ID запроса',esc(e.grant_id)]];
 if(e.alert_reason)pairs.push(['Причина',esc(e.alert_reason)]);
 if(e.command_text)pairs.push(['Текст',esc(e.command_text)]);
 if(e.entry_hash)pairs.push(['SHA-256','<code>'+esc(e.entry_hash)+'</code>']);
 const obj=e.details&&Object.keys(e.details).length?'<pre class="data">'+esc(JSON.stringify(e.details,null,2))+'</pre>':'';
 show('Событие № '+id,'<div class="stack">'+info(pairs)+obj+(getGrant(e.grant_id)?btn('detail','Открыть запрос','requests','',e.grant_id):'')+'</div>')
}


function settings(){
 const reviewerOptions=db.users.filter(u=>u.role==='approver').map(u=>opt(u.id,u.name,view.reviewer)).join('');
 show('Настройки','<div class="stack"><label>Оформление'+select('theme',opt('dark','Тёмное',document.documentElement.dataset.theme)+opt('light','Светлое',document.documentElement.dataset.theme))+'</label><label>Согласующий по умолчанию'+select('defaultReviewer',reviewerOptions)+'</label>'+info([['Источник',api.demo?'Демонстрационные данные':'Локальный FastAPI'],['Серверы',db.servers.filter(s=>s.online).length+' из '+db.servers.length+' в сети'],...(api.demo?[]:[['OpenSSH CA',db.health.ca_ready?'Готов':'Недоступен'],['Анализ',esc(db.health.llm_mode)]])])+(api.demo?'<p class="notice">Все действия происходят в этой вкладке. При перезагрузке создаётся новый набор примеров. Подключений к SSH нет.</p>':'<p class="notice">Выбор лица задаёт параметр запроса в тестовом API. Отдельного входа в учётную запись нет.</p>')+btn('close','Готово','','primary')+'</div>','modal')
}
function help(){
 show('Справка','<div class="stack guide"><h3>Временный доступ</h3><p>В новом запросе выберите администратора, сервер и срок. Укажите цель. Чтобы согласовать доступ, откройте строку в разделе «Запросы» и выберите другого сотрудника.</p><h3>Сессии и журнал</h3><p>Откройте активную сессию, чтобы увидеть оставшееся время, перейти в консоль или отозвать доступ. Запись и отчёт привязаны к запросу.</p><h3>Горячие клавиши</h3>'+info([['Поиск','⌘ K / Ctrl K'],['Новый запрос','N'],['Закрыть окно','Esc']])+(api.demo?'<small>Демо-режим. Данные вымышлены и сбрасываются при перезагрузке страницы.</small>':'')+'</div>','modal')
}
function openSearch(){
 show('Быстрый поиск','<label class="query">'+ico('search')+'<input id="finder" type="search" placeholder="Раздел, ID, администратор или сервер" aria-label="Поиск по панели" autofocus autocomplete="off"></label><div id="matches"></div>','modal finder');
 searchResults('')
}
function searchResults(q){
 const query=q.toLowerCase().trim();
 let pages=Object.keys(areas).filter(k=>areas[k].toLowerCase().includes(query));
 const rows=query?db.grants.filter(g=>matches(g,query)).slice(0,7):db.grants.slice(0,3);
 $('#matches').innerHTML=pages.map(k=>'<button class="rowbtn" data-cmd="nav" data-id="'+k+'">'+ico(k)+'<span>'+areas[k]+'</span></button>').join('')+
 (rows.length?'<small>'+(query?'Запросы':'Недавние запросы')+'</small>':'')+rows.map(g=>'<button class="rowbtn" data-cmd="detail" data-id="'+esc(g.id)+'">'+avatar(g.admin_user)+'<span>'+personName(g.admin_user)+'<small>'+esc(g.server_id)+'</small></span><small>'+esc(g.id)+'</small></button>').join('')||empty('Совпадений нет')
}
function popup(target,items){
 menu.innerHTML=items.map(([cmd,label,ic,id,cls])=>'<button class="rowbtn '+(cls||'')+'" data-cmd="'+cmd+'" data-id="'+esc(id)+'">'+ico(ic,16)+esc(label)+'</button>').join('');
 menu.hidden=false;let r=target.getBoundingClientRect();
 menu.style.left=Math.max(9,Math.min(innerWidth-menu.offsetWidth-9,r.right-menu.offsetWidth))+'px';
 menu.style.top=(r.bottom+6+menu.offsetHeight>innerHeight?Math.max(9,r.top-menu.offsetHeight-6):r.bottom+6)+'px';
 menu.querySelector('button')?.focus({preventScroll:true})
}
function rowMenu(target,id){
 let g=getGrant(id),items=[['detail','Открыть запрос','requests',id]];
 if(g.status==='active')items.push(['ssh','SSH-консоль','terminal',id],['certificate','Сертификат','key',id]);
 if(!['pending','denied'].includes(g.status))items.push(['replay','Запись сессии','play',id]);
 items.push(['report','Отчёт','audit',id]);
 if(g.status==='active')items.push(['revoke','Отозвать доступ','revoked',id,'danger']);
 popup(target,items)
}
let recordData=[],savedReport='',dialogVersion=0;
async function readDetail(title,id,fn){
 const version=++dialogVersion;
 show(title,empty('Загрузка…'),'drawer',id);
 const result=await fn();
 return element.open&&selection===id&&version===dialogVersion?result:null
}
function playerFrame(){
 const t=$('#frame');if(!t)return;
 const index=+t.value;
 $('#framecount').textContent=(index+1)+' / '+recordData.length;
 const out=$('#playback');
 out.textContent=recordData.slice(0,index+1).map(f=>f.data).join(api.demo?'\n':'').replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g,'');
 out.scrollTop=out.scrollHeight
}
function stopPlayer(){
 clearInterval(playerTimer);playerTimer=null;
 let b=$('[data-cmd="play"]',element);if(b)b.innerHTML=ico('play',16)+'Воспроизвести'
}
function play(){
 if(playerTimer)return stopPlayer();
 let t=$('#frame');if(+t.value>=recordData.length-1)t.value=0;
 playerFrame();$('[data-cmd="play"]',element).innerHTML=ico('pause',16)+'Пауза';
 playerTimer=setInterval(()=>{t.value=+t.value+1;playerFrame();if(+t.value>=recordData.length-1)stopPlayer()},450)
}
async function replay(id){
 let data=await readDetail('Запись сессии',id,()=>api.record(id));if(!data)return;
 recordData=data.frames||[];
 show('Запись сессии','<div class="stack"><div class="between"><code>'+esc(id)+'</code>'+btn('detail','К запросу','','plain',id)+'</div>'+
 (recordData.length?'<pre class="terminal" id="playback"></pre><div class="row"><input id="frame" type="range" min="0" max="'+(recordData.length-1)+'" value="'+(recordData.length-1)+'" aria-label="Кадр записи"><small id="framecount"></small></div>':empty('Записанных кадров пока нет.'))+'<div class="between wrap">'+(recordData.length>1?btn('play','Воспроизвести','play','primary'):'')+btn('report','Отчёт','audit','',id)+'</div></div>','drawer wide',id);
 if(recordData.length)playerFrame()
}
async function showReport(id){
 const rec=await readDetail('Отчёт аудита',id,()=>api.report(id));if(!rec)return;
 savedReport=rec.report_markdown||'';
 show('Отчёт аудита','<div class="stack"><div class="between"><code>'+esc(id)+'</code>'+btn('download','Скачать .md','download','',id)+'</div><pre class="data report">'+esc(savedReport)+'</pre>'+btn('detail','Открыть запрос','','plain',id)+'</div>','drawer wide',id)
}
async function certificate(id){
 const res=await readDetail('Сертификат',id,()=>api.credentials(id));if(!res)return;
 show('Сертификат OpenSSH','<div class="stack"><pre class="data">'+esc(res.cert_details)+'</pre>'+(res.ssh_command?'<h3>Команда подключения</h3><pre class="data">'+esc(res.ssh_command)+'</pre>':'')+btn('detail','К запросу','','plain',id)+'</div>','drawer wide',id)
}
async function verifyLog(){
 const res=await readDetail('Проверка журнала','verify',()=>api.verify());if(!res)return;
 const blocks=db.events.slice(0,6).reverse();
 const defaultSeq=db.events[0]?.seq_no??1;
 const seqOpts=db.events.slice(0,30).map(e=>opt(String(e.seq_no),'#'+e.seq_no+' · '+(eventNames[e.event_type]||e.event_type),String(defaultSeq))).join('');
 const tamperHtml=api.tamper?'<details class="stack" style="margin-top:6px"><summary style="cursor:pointer;font-size:.88rem;color:var(--second)">Тест подделки журнала (для жюри)</summary><div class="stack" style="margin-top:12px"><label>Режим'+select('tamperMode',opt('modify','Изменить команду (UPDATE)','modify')+opt('delete','Удалить запись (DELETE)','modify'))+'</label><label>Запись'+select('tamperSeq',seqOpts)+'</label><label>Новое значение команды<input id="tamperCmd" value="ls -la" maxlength="200"></label><div class="line-actions">'+btn('restore','Восстановить','','plain')+btn('tamper','Подделать','alert','danger')+'</div></div></details>':'';
 show('Целостность журнала','<div class="stack"><h3 class="row '+(res.valid?'ok':'danger')+'">'+ico(res.valid?'shield':'alert',21)+(res.valid?'Цепочка SHA-256 цела':'Обнаружено нарушение')+'</h3>'+info([['Проверено записей',String(res.total_records)],['Хеш последней записи','<code>'+esc(res.last_hash)+'</code>']])+
 (res.errors||[]).slice(0,6).map(e=>'<p class="danger">№ '+esc(e.seq_no)+' · '+esc(e.message)+(e.expected_hash?'<br><small class="mono">expected: '+esc(String(e.expected_hash).slice(0,16))+'… · actual: '+esc(String(e.actual_hash||'').slice(0,16))+'…</small>':'')+'</p>').join('')+
 (blocks.length?'<h3>Последние события</h3><div class="chain">'+blocks.map(e=>btn('event','#'+e.seq_no,'','mono',String(e.seq_no))).join('')+'</div>':'')+tamperHtml+(api.demo?'<small>Проверка охватывает демонстрационные события этой вкладки.</small>':'')+btn('close','Готово','','primary')+'</div>','drawer','verify')
}
function downloadReport(id){
 const link=document.createElement('a');link.href=URL.createObjectURL(new Blob([savedReport],{type:'text/markdown;charset=utf-8'}));
 link.download='audit-'+id+'.md';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),3000)
}
async function changeStatus(cmd,id){
 const g=getGrant(id),reason=$('#comment')?.value.trim()||'',who=$('select[name=reviewer]',element)?.value||view.reviewer;
 const body=cmd==='approve'?{approver_user:who,comment:reason}:cmd==='deny'?{approver_user:who,reason}:cmd==='complete'?{actor:g.admin_user}:{actor:view.reviewer,reason:reason||'Отзыв доступа'};
 const wasTerminal=view.page==='terminal';
 await api.change(id,cmd,body);
 closeUI();await loadData();
 if(cmd==='approve')grantDetail(id);
 else if(wasTerminal){view.session='';setScreen('sessions','active')}
 notify(({approve:'Доступ одобрен',deny:'Запрос отклонён',complete:'Сессия завершена',revoke:'Доступ отозван'})[cmd])
}
async function handleAction(target){
 const cmd=target.dataset.cmd,id=target.dataset.id;
 if(!cmd)return;
 const wasMenu=menu.contains(target);if(wasMenu)menu.hidden=true;
 if(element.open&&target.closest('dialog')&&cmd!=='play')dialogVersion++;
 switch(cmd){
 case 'nav':if(id==='terminal')view.session='';setScreen(id);break;
 case 'sidebar':shell.classList.toggle(matchMedia('(max-width:980px)').matches?'mobile':'compact');break;
 case 'find':openSearch();break;
 case 'new':newForm(id);break;
 case 'fill':$('textarea[name=purpose]').value=target.dataset.id;$('textarea[name=purpose]').focus();break;
 case 'range':
  view.period=+id;all('[data-cmd=range]').forEach(b=>b.setAttribute('aria-pressed',String(+b.dataset.id===view.period)));plot();break;
 case 'session-list':setScreen('sessions','active');break;
 case 'detail':grantDetail(id);break;
 case 'more':rowMenu(target,id);break;
 case 'alerts':setScreen('alert');break;
 case 'help':help();break;
 case 'settings':settings();break;
 case 'account':popup(target,db.users.filter(u=>u.role==='approver').map(u=>['choose',u.name,u.id===view.reviewer?'check':'shield',u.id]));break;
 case 'choose':view.reviewer=id;renderSide();shell.classList.remove('mobile');notify('Согласующий — '+person(id).name);break;
 case 'refresh':await loadData();notify('Данные обновлены');break;
 case 'retry':await loadData().catch(fatal);break;
 case 'close':closeUI();break;
 case 'clear':setScreen(view.page);break;
 case 'filters':view.showFilters=!view.showFilters;renderList();break;
 case 'prev':case 'next':view.offset+=cmd==='next'?12:-12;fillRows();window.scrollTo(0,0);break;
 case 'sort':view.newest=!view.newest;view.offset=0;fillRows();break;
 case 'host-sessions':setScreen('sessions','active');view.server=id;renderList();break;
 case 'approve':case 'deny':await changeStatus(cmd,id);break;
 case 'self-approve':{
  const g=getGrant(id);
  try{await api.change(id,'approve',{approver_user:g.admin_user,comment:'Проверка самоодобрения (4 глаза)'});notify('Ошибка: самоодобрение прошло',true)}
  catch(err){errorMessage(Error('Заблокировано (правило 4 глаз): '+err.message));notify('HTTP 403: самоодобрение запрещено')}
  break
 }
 case 'tamper':{
  const mode=$('select[name=tamperMode]',element)?.value||'modify';
  const seq_no=Number($('select[name=tamperSeq]',element)?.value||1);
  const new_cmd=$('#tamperCmd',element)?.value||'ls -la';
  await api.tamper(mode,seq_no,new_cmd);await loadData();await verifyLog();
  notify('Запись #'+seq_no+(mode==='delete'?' удалена':' изменена')+' (тест)');break
 }
 case 'restore':await api.restore();await loadData();await verifyLog();notify('Журнал восстановлен из резервной копии');break;
 case 'complete':case 'revoke':confirmEnd(cmd,id);break;
 case 'confirm-complete':case 'confirm-revoke':await changeStatus(cmd.slice(8),id);break;
 case 'ssh':view.session=id;setScreen('terminal');$('#line')?.focus();break;
 case 'sample':$('#line').value=id;$('#line').focus();break;
 case 'certificate':await certificate(id);break;
 case 'replay':await replay(id);break;
 case 'report':await showReport(id);break;
 case 'download':downloadReport(id);break;
 case 'verify':await verifyLog();break;
 case 'event':eventDetail(id);break;
 case 'play':play();break
 }
}
document.addEventListener('click',async e=>{
 if(e.target===element){const r=element.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)closeUI();return}
 if(!menu.contains(e.target))menu.hidden=true;
 const target=e.target.closest('[data-cmd]');if(!target||target.disabled)return;
 e.preventDefault();if(target.tagName==='BUTTON'&&['approve','deny','confirm-complete','confirm-revoke','refresh'].includes(target.dataset.cmd))target.disabled=true;
 try{await handleAction(target)}catch(err){errorMessage(err)}finally{if(target.tagName==='BUTTON')target.disabled=false}
});
document.addEventListener('input',e=>{
 let el=e.target;
 if(el.id==='query'){view.query=el.value;view.offset=0;fillRows()}
 if(el.id==='finder')searchResults(el.value);
 if(el.id==='frame'){stopPlayer();playerFrame()}
});
document.addEventListener('change',e=>{
 const el=e.target,n=el.name;
 if(el.closest('#controls')){view[n]=el.type==='checkbox'?el.checked:el.value;view.offset=0;renderList()}
 if(n==='ttl'){let custom=el.value==='custom';$('#customTTL').hidden=!custom;let seconds=$('input[name=seconds]');seconds.disabled=!custom;seconds.required=custom}
 if(n==='session'){view.session=el.value;renderTerminal()}
 if(n==='defaultReviewer'){view.reviewer=el.value;renderSide()}
 if(n==='theme'){document.documentElement.dataset.theme=el.value;try{localStorage.setItem('ck-theme',el.value)}catch{}}
});
document.addEventListener('submit',async e=>{
 e.preventDefault();const form=e.target,data=Object.fromEntries(new FormData(form)),submit=$('button[type=submit]',form)||$('button.primary',form);
 if(submit.disabled)return;
 try{
  if(form.id==='requestForm'){
   const purpose=data.purpose.trim(),ttl_seconds=Number(data.ttl==='custom'?data.seconds:data.ttl);
   if(purpose.length<3)throw Error('Укажите цель доступа длиной от трёх символов.');
   if(ttl_seconds<30||ttl_seconds>3600||!Number.isInteger(ttl_seconds))throw Error('Укажите срок от 30 до 3 600 секунд.');
   submit.disabled=true;
   const result=await api.create({purpose,ttl_seconds,admin_user:data.admin_user,server_id:data.server_id});
   closeUI();await loadData();setScreen('requests','pending');grantDetail(result.id);
  }else if(form.id==='command'){
   let command=data.command.trim(),id=view.session;
   if(!command)return;
   submit.disabled=true;
   const messages=commandLog.get(id)||[];commandLog.set(id,messages);
   messages.push('$ '+command);form.reset();showLog();
   try{
    const result=await api.execute(id,command);
    const analysisNote=result.analysis?.reason?((result.analysis.is_dangerous?'[ALERT '+String(result.analysis.severity||'high').toUpperCase()+'] ':'[OK] ')+result.analysis.reason+(result.analysis.recommend_revoke?' — рекомендуется отозвать доступ':'')):'';
    messages.push([result.stdout,result.stderr,analysisNote,result.exit_code?'Код выхода '+result.exit_code:''].filter(Boolean).join('\n').trim()||'Выполнено');
    if(result.analysis?.is_dangerous)notify('Опасная команда: '+result.analysis.reason,true);
   }catch(err){messages.push('Ошибка · '+err.message)}
   showLog();$('#line')?.focus();
   if(!api.demo){db=await api.load();renderSide();if(view.page==='terminal'&&getGrant(view.session)?.status!=='active')renderTerminal()}
  }
 }catch(err){errorMessage(err)}finally{submit.disabled=false}
});
element.addEventListener('cancel',e=>{e.preventDefault();closeUI()});
document.addEventListener('keydown',e=>{
 if(e.key==='Escape'){menu.hidden=true;shell.classList.remove('mobile')}
 if(e.target.id==='finder'&&['Enter','ArrowDown'].includes(e.key)){
  e.preventDefault();const b=$('#matches button');if(e.key==='Enter')b?.click();else b?.focus();return
 }
 if(e.target.closest('#matches,#popup')&&['ArrowDown','ArrowUp'].includes(e.key)){
  e.preventDefault();const items=all('button',e.target.closest('#matches,#popup'));items[(items.indexOf(e.target)+(e.key==='ArrowDown'?1:-1)+items.length)%items.length]?.focus();return
 }
 if(!db||element.open||e.target.matches('input,textarea,select'))return;
 if(e.code==='KeyK'&&(e.metaKey||e.ctrlKey)){e.preventDefault();openSearch()}
 if(e.code==='KeyN'&&!e.metaKey&&!e.ctrlKey&&!e.altKey){e.preventDefault();newForm()}
});
window.addEventListener('resize',()=>menu.hidden=true);
window.addEventListener('scroll',()=>menu.hidden=true);
let nextCheck=0;
setInterval(async()=>{
 if(!db||refreshing||document.hidden)return;updateClocks();
 if(Date.now()>=nextCheck&&db.grants.some(g=>g.status==='active'&&left(g)===0)){
  nextCheck=Date.now()+5000;
  refreshing=true;
  try{
   const showExpired=selection&&getGrant(selection)?.status==='active'&&left(getGrant(selection))===0;
   await loadData();if(showExpired&&element.open)grantDetail(selection)
  }catch(err){errorMessage(err)}finally{refreshing=false}
 }
},1000);


loadData().catch(fatal);
