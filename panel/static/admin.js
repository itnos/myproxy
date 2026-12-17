(() => {
  const root = document.getElementById('mp-route-lab')
  const el = key => root.querySelector('#mpl-' + key)
  const make = (tag, cls, label) => {
    const node = document.createElement(tag)
    if (cls) node.className = cls
    if (label) node.textContent = label
    if (tag === 'button') node.type = 'button'
    return node
  }
  const say = (key, text) => { el(key).textContent = text }
  const press = (node, val) => node.setAttribute('aria-pressed', String(val))
  const notice = (key, text) => {
    say(key, text)
    el(key).hidden = !text
  }
  const upper = s => s.replace(/[a-z]/g, v => v.toUpperCase())
  const codes = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' ')
  const locale = typeof Intl.DisplayNames==='function' ? new Intl.DisplayNames(['ru'],{type:'region'}) : null
  const labels = {IL:'Израиль',CZ:'Чехия',PL:'Польша',DE:'Германия',NL:'Нидерланды',FI:'Финляндия',US:'США'}
  const country = code => labels[code] || locale?.of(code) || code
  const choices = codes.filter(c=>c!=='RU').sort((a,b)=>country(a).localeCompare(country(b),'ru'))
  let db, loading=false, signedIn=Date.now()
  const fields=el('fields')
  const active=code=>db.nodes[db.active[code]]
  const tags=c=>Object.keys(db.rules).filter(p=>db.rules[p]===c).map(p=>p+'-')
  const target=c=>c&&active(c)?country(c)+' · '+active(c).name:'Блокировка'
  const prefix=s=>upper(s.trim()).replace(/-$/,'')
  const txt=(text,css='mp-info')=>make('div',css,text)
  const bt=(text,fn,cls='mp-action')=>{
    const b=make('button',cls,text)
    b.onclick=fn
    return b
  }
  const row=(...nodes)=>{const d=make('div','mp-byline'); d.append(...nodes); return d}
  const control=(name,node)=>{
    const label=make('label','mp-label',name)
    label.append(node); fields.append(label)
    return node
  }
  function input(label,value='',type='text',max=64){
    const i=make('input'); i.type=type;i.value=value;i.maxLength=max;i.autocomplete=type==='password'?'new-password':'off';i.spellcheck=false
    return control(label,i)
  }
  function select(label,items,choice){
    const sel=make('select')
    for (const [value,name] of items) sel.add(new Option(name,value))
    if(choice!==undefined) sel.value=choice
    return control(label,sel)
  }
  const locations=()=>Object.keys(db.active).map(c=>[c,target(c)])
  const detail=t=>fields.append(txt(t))
  const summary=t=>fields.append(txt(t,'mp-readout'))
  const main=(text,f)=>fields.append(bt(text,f,'mp-mainbtn'))
  const logout=async()=>{
    try{await fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json','X-MP':'1'},body:'{}'})}finally{location.replace('/')}
  }
  async function api(data,path='/api/manage'){
    const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-MP':'1'},body:JSON.stringify({...data,rev:db?.rev})})
    if(r.status===401){location.replace('/#login');throw Error('Войдите снова.')}
    if(r.status===429)throw Error('Слишком много запросов. Повторите чуть позже.')
    if(!r.headers.get('Content-Type')?.includes('application/json'))throw Error('Служба недоступна. Проверьте состояние ещё раз.')
    const result=await r.json()
    if(!r.ok)throw Error(result.error||'Операция не завершена.')
    signedIn=Date.now()
    return result
  }
  async function task(fn,wait='Проверяю…'){
    if(loading)return
    loading=true
    const lock=[...root.querySelectorAll('button,input,select')].filter(n=>!n.disabled)
    lock.forEach(n=>n.disabled=true)
    notice('error','');notice('message','')
    say('wait',wait)
    try{await fn()}catch(e){notice(el('flow').hidden?'message':'error',e.message||'Ошибка сети. Обновите страницу.')}
    finally{loading=false;lock.forEach(n=>n.disabled=false);say('wait','')}
  }
  function screen(title,step){
    el('admin').hidden=true;el('flow').hidden=false
    notice('error','');say('title',title);say('step',step)
    fields.replaceChildren();window.scrollTo(0,0)
  }
  function preview(){
    const s=el('name').value.trim()
    const p=/^([a-zA-Z][a-zA-Z0-9]{1,9})-(.+)$/.exec(s)
    const c=!s?null:p?db.rules[upper(p[1])]:/^[^\s-]*-/.test(s)?null:db.default
    const node=active(c), route=node && db.sync
    say('match',!s?'Введите имя':p?upper(p[1])+'- → '+(node?.name||'нет правила'):!node?'Нет маршрута':'По умолчанию → '+node.name)
    say('country',!db.sync?'Нет данных':node?country(c):'Блокировка')
    say('address-out',!db.sync?'Проверьте Amnezia':node?node.ip:'Прямой выход закрыт')
    say('hop',route?(node.transport==='reverse4'?'IPv4':'IPv6'):'Стоп')
    el('route').classList.toggle('mp-stop',!route)
    el('end-ico').setAttribute('href',route?'#mpl-globe':'#mpl-lock')
    for(const btn of el('quick').querySelectorAll('button'))press(btn,s===btn.dataset.name)
  }
  const byteFormat=new Intl.NumberFormat('ru-RU',{maximumFractionDigits:2})
  function traffic(bytes){
    if(!Number.isFinite(bytes)||bytes<0)return '—'
    const units=['Б','кБ','МБ','ГБ','ТБ','ПБ','ЭБ']
    let i=0
    while(bytes>=1000&&i<units.length-1){bytes/=1000;i++}
    return byteFormat.format(bytes)+'\u00a0'+units[i]
  }
  const handshakeDate=new Intl.DateTimeFormat('ru-RU',{day:'2-digit',month:'2-digit',year:'2-digit'})
  function lastContact(t){
    if(t===0)return make('span','mp-mini','Нет обмена')
    if(!Number.isSafeInteger(t)||t<0||t>8640000000000)return make('span','','—')
    const date=new Date(t*1000)
    const stamp=make('time','',clock(t))
    stamp.dateTime=date.toISOString()
    stamp.title=date.toLocaleString('ru-RU')
    stamp.append(make('small','mp-mini',handshakeDate.format(date)))
    return stamp
  }
  function renderClients(){
    const body=el('clients'), rows=document.createDocumentFragment()
    const n=db.clients.length
    say('count','Всего '+n+(db.observedAt?' · данные на '+clock(db.observedAt):''))
    el('peer-table').hidden=!n
    el('stats-note').hidden=!n
    notice('empty',n?'':db.sync?'В Amnezia пока нет клиентов.':'Не удалось получить список клиентов.')
    for(const c of db.clients){
      const tr=make('tr')
      const name=make('th','mp-client-name',c.name)
      name.scope='row'
      const dest=make('td','mp-dest',target(c.code))
      if(!c.code||!active(c.code))dest.classList.add('mp-muted')
      tr.append(name,make('td','mp-mono',c.address),dest)
      for(const [caption,value] of [['Скачано',traffic(c.downloadBytes)],['Отправлено',traffic(c.uploadBytes)],['Последняя связь',lastContact(c.lastHandshake)]]){
        const cell=make('td','mp-figure'),label=make('span','mp-caption',caption)
        label.setAttribute('aria-hidden','true')
        cell.append(label,value)
        tr.append(cell)
      }
      rows.append(tr)
    }
    body.replaceChildren(rows)
  }
  const sampleName='Alex'
  function render(msg,keepPosition=false){
    el('admin').hidden=false;el('flow').hidden=true;fields.replaceChildren()
    say('version',db.version||'')
    showRelease()
    say('gateway',location.hostname)
    notice('sync',db.sync?'':'Не удалось подтвердить маршруты клиентов. Проверьте подключение Amnezia и обновите данные.')
    say('default',target(db.default)+' · клиентов без префикса — '+db.clients.filter(c=>!/^[^\s-]*-/.test(c.name.trim())).length)
    notice('message',msg||'')
    if(!el('name').value) el('name').value=db.clients[0]?.name||sampleName
    const quick=el('quick');quick.replaceChildren(make('span','mp-light','Пример имени'))
    for(const p of ['',...Object.keys(db.rules).slice(0,8)]){
      const name=(p?p+'-':'')+sampleName
      const btn=bt(p?name:'Без префикса',()=>{el('name').value=name;preview()},'')
      btn.dataset.name=name;quick.append(btn)
    }
    preview()
    const rules=el('rules');rules.replaceChildren()
    for(const [p,c] of Object.entries(db.rules)){
      const title=make('strong')
      title.append(make('span','mp-pfx mp-mono',p+'-'),make('span','',country(c)))
      const info=make('div','mp-details')
      info.append(title,make('small','',p+'-'+sampleName+' → '+active(c).name))
      const d=make('div','mp-prow')
      d.append(info,bt('Изменить',()=>editRule(p),'mp-edit'));rules.append(d)
    }
    const servers=el('servers');servers.replaceChildren()
    if(db.pending){
      const p=db.pending
      servers.append(row(txt(p.name+' · ожидает код до '+clock(p.until)),bt('Отозвать код',()=>revoke(p),'mp-danger')))
    }
    for(const [key,s] of Object.entries(db.nodes)){
      const n=Number(key), on=db.active[s.code]===n
      const detail=make('div','mp-details')
      detail.append(make('strong','',s.name+' · '+country(s.code)),make('small','mp-mono',s.ip+' · '+(s.transport==='reverse4'?'обратный IPv4':'IPv6')))
      const line=make('div','mp-srow')
      const status=s.age===null?'Нет связи':s.age<210?'Связь '+s.age+' с назад':'Давно нет связи'
      line.append(row(detail,txt(status,s.age!==null&&s.age<210?'mp-ready mp-mini':'mp-block mp-mini')))
      if(s.externalPort)line.append(txt('UDP на входе '+(53200+n)+' · на выходе '+s.externalPort,'mp-mini'))
      const links=tags(s.code).concat(db.default===s.code?['без префикса']:[])
      line.append(txt(on?'Основной · '+(links.join(', ')||'нет правил'):'Резерв · трафик не назначен'))
      const acts=make('div','mp-rack')
      acts.append(bt('Проверить',()=>task(async()=>{const test=await api({op:'probe',id:n});notice('message',s.name+' · подтверждён выход '+test.ip);window.scrollTo(0,0)}),'mp-switch'))
      if(on)acts.append(bt('Заменить',()=>onboard(s),'mp-switch'))
      else{
        acts.append(bt('Включить',()=>activate(n),'mp-switch'))
      }
      if(s.move)acts.append(bt('Переезд',()=>{screen(s.name,'Перенос входа');detail('Выполните на выходном VPS от root. Проверьте адрес и подтвердите MOVE только при переключении на новый вход. Затем проверьте внешний IPv4.');copyBox('Команда переключения',s.move)}))
      acts.append(bt('Удалить',()=>remove(n),'mp-danger'))
      line.append(acts); servers.append(line)
    }
    if(!Object.keys(db.nodes).length)servers.append(txt('Добавьте первый выходной VPS.'))
    renderClients()
    if(!keepPosition)window.scrollTo(0,0)
  }
  async function load(msg,keepPosition=false){db=await api({op:'state'});render(msg,keepPosition)}
  const updating=u=>u&&['queued','running'].includes(u.phase)
  let releaseRequest=null, releaseInfo=null, releaseError=''
  function showRelease(){
    const offer=releaseInfo?.newer && releaseInfo.installed===db.version && !updating(db.update)
    notice('update',offer?'Обновить MyProxy до '+releaseInfo.available:'')
    const failed=db.update?.phase==='failed'&&(db.observedAt||Date.now()/1000)-db.update.at<3600
    notice('update-result',releaseError||((failed||updating(db.update))?db.update.message:''))
  }
  function latestRelease(){
    if(releaseRequest)return releaseRequest
    releaseRequest=api({op:'update_check'}).then(info=>{
      releaseInfo=info
      releaseError=''
      showRelease()
      return info
    }).catch(error=>{
      releaseInfo=null
      releaseError=error.message||'Не удалось проверить обновления на GitHub.'
      showRelease()
      throw error
    }).finally(()=>{releaseRequest=null})
    return releaseRequest
  }
  async function trackUpdate(job){
    screen('Обновление MyProxy',job.target)
    summary('Установка версии '+job.target)
    detail('Обновление продолжится, даже если закрыть страницу. После перезапуска сайта может понадобиться повторный вход.')
    for(let i=0;i<90;i++){
      await new Promise(resolve=>setTimeout(resolve,2000))
      let state
      try{state=await api({op:'update_status'})}
      catch{say('wait','Жду перезапуска панели…');continue}
      const u=state.update
      if(!u||u.token!==job.token)break
      if(updating(u)){say('wait',u.message);continue}
      if(u.phase==='done'&&state.version===job.target){
        say('wait',u.message);location.reload();return
      }
      throw Error(u.message||'Установку не удалось подтвердить. Проверьте версию панели.')
    }
    detail('Проверка заняла больше времени. Вернитесь к маршрутам и проверьте установленную версию.')
  }
  async function checkUpdate(){
    screen('Обновление MyProxy','Подтверждение')
    const state=await api({op:'update_status'})
    if(updating(state.update))return trackUpdate(state.update)
    const info=await latestRelease()
    if(!info.newer){
      detail('У вас актуальная версия. На GitHub опубликована '+info.available+'.')
      main('К маршрутам',()=>task(()=>load()))
      return
    }
    summary(info.installed+' → '+info.available)
    detail(info.notes)
    detail('Цифровая подпись проверена. Обновятся файлы панели. Пароль, профили Amnezia и маршруты сохранятся.')
    detail('Если сайт перезапустится, войдите с прежним паролем.')
    main('Установить '+info.available,()=>task(async()=>{
      const result=await api({op:'update_install',target:info.available,token:info.token})
      await trackUpdate(result.update)
    },'Запускаю обновление…'))
  }
  const change=(req,msg)=>task(async()=>{await api(req);await load(msg)},'Применяю и проверяю…')
  function editDefault(){
    screen('Выход без префикса','Для всех имён без кода')
    const sel=select('Направление',[['','Блокировка'],...locations()],db.default||'')
    const count=db.clients.filter(c=>!/^[^\s-]*-/.test(c.name.trim())).length
    summary('Сейчас — '+target(db.default)+'. Затронуто клиентов — '+count+'.')
    detail('Неизвестный префикс блокируется. При падении выбранного выхода переключения на Россию нет.')
    main('Применить',()=>change({op:'default',code:sel.value||null},'Обновлён маршрут без префикса.'))
  }
  function editRule(old){
    screen(old?'Изменить '+old+'-':'Добавить префикс','Правила маршрутизации')
    if(!locations().length){detail('Сначала добавьте и включите сервер.');return}
    const val=input('Префикс',old?old+'-':'','text',11);val.placeholder='WORK-'
    const dest=select('Страна и основной сервер',locations(),old?db.rules[old]:undefined)
    const hint=txt('','mp-readout')
    fields.append(hint)
    const show=()=>hint.textContent=(prefix(val.value)||'WORK')+'-'+sampleName+' → '+target(dest.value)
    val.oninput=dest.onchange=show;show()
    detail('2–10 латинских букв или цифр. Начните с буквы. Смена префикса заблокирует старые имена с этим кодом.')
    main('Сохранить',()=>change({op:'rule',old,prefix:prefix(val.value),code:dest.value},'Правило сохранено.'))
    if(old)fields.append(bt('Удалить префикс',()=>{screen('Удалить '+old+'-?','Префиксы');summary('Имена с этим префиксом потеряют выход.');main('Подтвердить удаление',()=>change({op:'delete',prefix:old},'Префикс удалён.'))},'mp-danger'))
  }
  function remove(id){
    const s=db.nodes[id],on=db.active[s.code]===id
    screen('Удалить '+s.name+'?',on?'Активный выход':'Резерв')
    let dest,check
    if(on){
      const refs=tags(s.code)
      if(db.default===s.code)refs.push('без префикса')
      summary('Клиентов по этому маршруту — '+db.clients.filter(v=>v.code===s.code).length+'. Назначения — '+(refs.join(', ')||'нет')+'.')
      dest=select('После удаления',[['','Заблокировать выход и снять назначения'],...Object.entries(db.nodes).filter(([k,v])=>+k!==id&&v.code===s.code).map(([k,v])=>[k,'Переключить на '+v.name])])
      check=make('input');check.type='checkbox'
      const hint=txt('','mp-readout mp-mono');fields.append(hint)
      control('Сверил отпечаток резерва с его консолью',check).parentElement.classList.add('check')
      dest.onchange=()=>{
        const fp=db.nodes[dest.value]?.fingerprint
        hint.textContent=fp||'';check.checked=false
        hint.hidden=check.parentElement.hidden=!fp
      }
      dest.onchange()
      detail('Без замены этот выход и его правила будут отключены. Прямой выход останется закрытым.')
    }
    detail('Будут удалены локальный туннель и его ключи. Зарубежный VPS и подключения других входов сохранятся.')
    if(s.cleanup){
      detail('Если хотите также убрать эту связку на выходном VPS, сохраните команду сейчас и выполните её там после удаления.')
      copyBox('Команда для выходного VPS',s.cleanup)
    }
    const name=input('Для подтверждения введите '+s.name)
    main('Удалить сервер из панели',()=>change({op:'remove',id,confirm:name.value,confirmKey:check?.checked?db.nodes[dest.value]?.fingerprint:null,replacement:dest?.value?+dest.value:null},'Связка '+s.name+' удалена на этом входе.'))
  }
  function copyBox(label,value){
    const box=make('textarea','mp-copy')
    box.value=value;box.readOnly=true;box.rows=value.length>90?5:2
    control(label,box)
    const copy=bt('Скопировать',async()=>{
      try{await navigator.clipboard.writeText(value);copy.textContent='Скопировано'}
      catch{box.focus();box.select();copy.textContent='Скопируйте выделенный текст'}
    })
    fields.append(copy)
  }
  const clock=t=>new Date(t*1000).toLocaleTimeString('ru-RU')
  const revoke=p=>change({op:'revoke',id:p.id},'Приглашение закрыто.')
  function ticket(result){
    const p=result.pending
    screen(p.name+' · '+p.ip,'Обратный IPv4')
    summary('Код действует один раз до '+clock(p.until)+' по времени устройства. После закрытия этой страницы код больше не показывается.')
    detail('В консоли выходного VPS выполните команду от root. Дождитесь запроса кода, затем вставьте его отдельно.')
    copyBox('1. Команда установки',result.command)
    copyBox('2. Одноразовый код',result.token)
    detail('После установки сравните отпечаток из консоли с отпечатком на следующем экране.')
    main('Проверить подключение',()=>task(async()=>{
      db=await api({op:'state'})
      const found=Object.entries(db.nodes).find(([,v])=>v.name===p.name&&v.ip===p.ip&&v.transport==='reverse4')
      if(found)activate(+found[0])
      else if(db.pending?.id===p.id)throw Error('Ожидаем регистрацию. Завершите установку на выходе.')
      else render('Приглашение завершилось. Если узел не появился, создайте новое.')
    }))
    fields.append(bt('Отозвать код',()=>revoke(p),'mp-danger'))
  }
  function activate(id){
    const s=db.nodes[id],old=active(s.code)
    screen('Подключить '+s.name,'Проверка выхода')
    if(s.externalPort)detail('Для обмена между серверами разрешите UDP на входе '+(53200+id)+' и на выходе '+s.externalPort+' только для адресов этой пары.')
    summary(old?country(s.code)+' · '+old.name+' → '+s.name+'. Прежний сервер останется в резерве.':country(s.code)+' · '+s.ip)
    let p
    if(!old)p=input('Префикс клиентов',(s.suggest||s.code)+'-','text',11)
    let check
    if(s.fingerprint){
      summary(s.fingerprint)
      check=make('input');check.type='checkbox'
      control('Отпечаток совпадает с консолью выхода',check).parentElement.classList.add('check')
    }
    detail('Переключение произойдёт только после проверки внешнего IPv4. Открытые соединения могут прерваться.')
    main(old?'Переключить направление':'Проверить и включить',()=>change({op:'activate',id,confirm:check?.checked?s.fingerprint:null,prefix:p?prefix(p.value):null},'Активный выход — '+s.name+'.'))
  }
  function onboard(old){
    screen(old?'Заменить '+old.name:'Новый выходной VPS','Способ подключения')
    detail('Панель зайдёт на VPS по SSH и создаст зашифрованный туннель по IPv6. На обоих серверах нужен IPv6.')
    main('IPv6 через SSH',()=>serverForm(old,false))
    detail('При наличии только IPv4 запустите команду из GitHub на выходном VPS. Он сам установит соединение со входом. Нужна доступность HTTPS и двусторонний обмен UDP.')
    if(!db.pending)main('Обратное подключение по IPv4',()=>serverForm(old,true))
    else detail('Сначала завершите приглашение для '+db.pending.name+' или отзовите его в списке серверов.')
  }
  function serverForm(old,reverse){
    screen(old?'Заменить '+old.name:'Новый выходной VPS','1 из 2 · Подключение')
    const geo=select('Страна',choices.map(c=>[c,country(c)+' · '+c]),old?.code||'CZ')
    geo.disabled=!!old
    const name=input('Имя сервера','','text',32)
    const p=input('Префикс для новой страны','','text',11)
    geo.onchange=()=>{
      let i=1
      const label=()=>geo.value+'-'+String(i).padStart(2,'0')
      while(Object.values(db.nodes).some(s=>s.name===label()))i++
      name.value=label()
      p.parentElement.hidden=!!active(geo.value);p.value=geo.value+'-'
    };geo.onchange()
    if(reverse){
      const host=input('Публичный IPv4 выходного VPS')
      detail('Одноразовый код будет привязан к этому адресу на 10 минут. Нужны Linux x86_64, systemd, TUN и прямой публичный IPv4.')
      main('Создать приглашение',()=>task(async()=>ticket(await api({op:'invite',host:host.value.trim(),code:geo.value,name:name.value.trim(),prefix:prefix(p.value)}))))
      return
    }
    const host=input('Публичный IPv4 или IPv6 для SSH')
    if(db.ingress6){
      const help=make('details','mp-ip-help')
      help.append(make('summary','','Как узнать IPv6 на Debian или Ubuntu?'))
      fields.append(help)
      const hint=txt('Выполните в терминале выходного VPS. Команда покажет IPv6, с которого этот VPS пойдёт именно к вашему входу. Вставьте адрес без скобок и без /125.')
      help.append(hint)
      const command='ip -6 route get '+db.ingress6+" | awk '{for (i=1;i<NF;i++) if ($i==\"src\") {print $(i+1); exit}}'"
      const box=make('textarea','mp-copy');box.readOnly=true;box.value=command;box.rows=4
      box.setAttribute('aria-label','Команда для проверки IPv6')
      const copy=bt('Скопировать команду',async()=>{
        try{await navigator.clipboard.writeText(command);copy.textContent='Скопировано'}
        catch{box.focus();box.select();copy.textContent='Скопируйте выделенную команду'}
      })
      help.append(box,copy,txt('Если адреса нет, проверьте ip -6 addr show scope global и маршрут IPv6. Можно выбрать обратный IPv4.'))
    }else detail('У входа не найден исходящий IPv6. Проверьте ip -6 route get 2606:4700:4700::1111 или выберите обратный IPv4.')
    const port=input('Порт SSH','22','text',5);port.inputMode='numeric'
    const user=input('Пользователь с правами root или sudo -n','root','text',31)
    detail('Нужен Debian 13 x86_64 с Python 3, systemd, TUN, IPv6 и публичным IPv4. Подойдёт и общий выход MyProxy. Если по IPv4 нет доступа, укажите IPv6.')
    main('Получить отпечаток SSH',()=>task(async()=>{
      const q={host:host.value.trim(),port:Number(port.value),user:user.value.trim(),code:geo.value,name:name.value.trim(),prefix:prefix(p.value)}
      const key=await api({op:'fingerprint',host:q.host,port:q.port})
      screen('Подтверждение VPS','2 из 2 · Установка')
      summary(q.name+' · '+country(q.code)+' · '+q.user+'@'+q.host+' · '+q.port)
      detail('Сверьте отпечаток ключа с консолью хостинга. Серверу будут установлены AmneziaWG и правила пересылки трафика.')
      fields.append(txt(key.algorithm+' · '+key.fingerprint,'mp-readout mp-mono'))
      const agree=make('input');agree.type='checkbox'
      control('Отпечаток совпадает. Это мой VPS.',agree).parentElement.classList.add('check')
      const pass=input('Разовый ввод пароля SSH','','password',512)
      detail('Пароль передаётся через HTTPS и не записывается в базу. Установка может занять несколько минут. Действующие маршруты не меняются.')
      main('Установить и добавить в резерв',()=>task(async()=>{
        if(!agree.checked || !pass.value)throw Error('Сверьте ключ и введите пароль.')
        const pending=api({...q,op:'add',fingerprint:key.fingerprint,password:pass.value})
        pass.value=''
        const result=await pending
        db=await api({op:'state'})
        activate(result.added)
      },'Устанавливаю. Не закрывайте страницу…'))
    }))
  }
  function transfer(){
    screen('Перенос на другой вход','Резервная копия')
    detail('В зашифрованный файл войдут ключи AmneziaWG, список клиентов, правила и туннели. Сохраните файл отдельно от сервера, а пароль — в менеджере паролей. Пароль администратора и сертификат HTTPS на новом сервере останутся местными.')
    main('Скачать зашифрованную копию',()=>migration(false))
    if(Object.keys(db.nodes).length||db.pending)detail('Для восстановления установите панель на новом входе без выходов и приглашений.')
    else main('Восстановить из файла',()=>migration(true))
  }
  function migration(restore){
    screen(restore?'Восстановление':'Скачать копию','Перенос входа')
    let file,repeat
    if(restore){
      detail('Нужна новая установка AmneziaWG с той же подсетью. Тестовый профиль этого входа будет заменён. Файл передаётся зашифрованным по HTTPS.')
      file=input('Файл резервной копии','','file')
      file.accept='.mpbackup,application/octet-stream'
    }
    const pass=input('Текущий пароль администратора','','password',192)
    const key=input('Отдельный пароль архива от 15 символов','','password',256)
    if(!restore)repeat=input('Повторите пароль архива','','password',256)
    const send=(op,extra={})=>api({op,password:pass.value,phrase:key.value,...extra},'/api/transfer')
    main(restore?'Проверить файл':'Создать и скачать',()=>task(async()=>{
      if(key.value.length<15||key.value===pass.value)throw Error('Укажите отдельный пароль архива от 15 символов.')
      if(restore){
        const f=file.files[0]
        if(!f||f.size>12*1024*1024)throw Error('Выберите файл до 12 МиБ.')
        const archive=(await f.text()).trim()
        const info=await send('preview',{archive})
        screen('Подтвердите перенос','Последний шаг')
        summary(info.origin+' → '+info.target+' · UDP '+info.oldport+' → '+info.port)
        detail('Клиентов в копии — '+info.clients+'. Профилей на новом входе под замену — '+info.replace+'. Выходы — '+(info.servers.join(', ')||'нет')+'.')
        detail('Если изменился адрес входа, на каждом выходе выполните команду «Переезд». Обновите адрес и порт в клиентах. До восстановления связи выход в интернет будет закрыт.')
        const confirm=input('Введите IP нового входа '+info.target)
        main('Заменить профили и восстановить',()=>task(async()=>{
          await send('restore',{archive,confirm:confirm.value})
          pass.value='';key.value=''
          await load('Копия восстановлена. Откройте «Переезд» у выходов, которые надо перенастроить. Проверьте каждый выход и адреса клиентов.')
        },'Переношу настройки…'))
      }else{
        if(key.value!==repeat.value)throw Error('Пароли архива не совпадают.')
        const info=await send('export')
        key.value='';pass.value='';repeat.value=''
        const url=URL.createObjectURL(new Blob([info.archive],{type:'application/octet-stream'}))
        const link=make('a')
        link.download='myproxy-'+new Date().toISOString().slice(0,10)+'.mpbackup'
        link.href=url;fields.append(link);link.click();link.remove()
        setTimeout(()=>URL.revokeObjectURL(url),60000)
        screen('Копия создана','Резервная копия')
        summary('Клиентов в архиве — '+info.clients+'. Убедитесь, что файл .mpbackup сохранился на устройстве.')
      }
    },'Проверяю архив…'))
  }
  el('transfer').onclick=transfer
  el('name').oninput=preview
  el('logout').onclick=logout
  el('back').onclick=()=>task(()=>load())
  for(const id of ['refresh','client-refresh']){
    el(id).onclick=()=>task(async()=>{
      const label=el(id).textContent
      say(id,'Обновляю…')
      try{await load('',true)}finally{say(id,label)}
    })
  }
  el('plusrule').onclick=()=>editRule()
  el('change').onclick=editDefault
  el('update').onclick=()=>task(checkUpdate,'Проверяю выпуск на GitHub и его подпись…')
  el('add').onclick=()=>onboard()
  function checkIdle(){
    if(!loading&&Date.now()-signedIn>=1200000)location.replace('/#login')
  }
  setInterval(checkIdle,15000)
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkIdle()})
  window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
  task(async()=>{
    await load()
    // Do not block the dashboard on GitHub. Installation is a separate,
    // explicit action that requires the version and the signed package ID.
    if(updating(db.update))return trackUpdate(db.update)
    latestRelease().catch(()=>{})
  })
})()
