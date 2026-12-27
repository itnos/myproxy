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
	function icon(id,cls='mp-ic'){
		const svg=document.createElementNS('http://www.w3.org/2000/svg','svg')
		const use=document.createElementNS(svg.namespaceURI,'use')
		svg.setAttribute('class',cls)
		svg.setAttribute('aria-hidden','true')
		use.setAttribute('href','#mpl-'+id)
		svg.append(use)
		return svg
	}
	const say = (key, text) => { el(key).textContent = text }
	const press = (node, val) => node.setAttribute('aria-pressed', String(val))
	const notice = (key, text) => {
		say(key, text)
		el(key).hidden = !text
	}
	const upper = s => s.replace(/[a-z]/g, v => v.toUpperCase())
	const codes = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' ')
	const locale = typeof Intl.DisplayNames==='function' ? new Intl.DisplayNames(['ru'],{type:'region'}) : null
	const labels = {RU:'Россия',IL:'Израиль',CZ:'Чехия',PL:'Польша',DE:'Германия',NL:'Нидерланды',FI:'Финляндия',US:'США'}
	const country = code => !code?'':labels[code] || locale?.of(code) || code
	const countries=[['','Не указана'],...[...codes].sort((a,b)=>country(a).localeCompare(country(b),'ru')).map(c=>[c,country(c)+' · '+c])]
	let db, loading=false, sessionChecked=0, sessionUntil=0
	const fields=el('fields')
	const serverById=id=>db.nodes[id]
	const serverNumber=(key,node)=>node.serverNumber??Number(key)
	const gatewayIds=k=>k?.startsWith('chain:')?serverIds(k):k?[k]:[]
	const assigned=id=>[db.default,...Object.values(db.rules)].some(k=>gatewayIds(k).includes(id))
	function currentGateway(k,prefix=''){
		if(!k)return null
		if(Object.hasOwn(db.byPrefix||{},prefix))return db.byPrefix[prefix]
		return k?.startsWith('chain:')?db.gatewayExits?.[k]??null:k
	}
	const gatewayLabel=k=>k?.startsWith('chain:')?viaServer(k)+waitLabel(k):target(k)
	const ruleOn=r=>r.target!=='paused'&&r.enabled!==false
	const tags=c=>Object.keys(db.rules).filter(p=>gatewayIds(db.rules[p]).includes(c)).map(exitName)
	const serverCountry=node=>country(node.code)
	function flag(node){
		if(!codes.includes(node?.code))return ''
		const mark=make('span','mp-flag')
		mark.append(icon('flag-'+node.code,'mp-flag-art'))
		mark.title=serverCountry(node)
		mark.setAttribute('role','img')
		mark.setAttribute('aria-label',mark.title)
		return mark
	}
	function destination(id){
		const label=make('span','mp-destination')
		label.append(flag(serverById(id)),make('span','',target(id)))
		return label
	}
	const serverWithStatus=node=>node.name+(node.disabled?' · выключен':'')
	const target=id=>id&&serverById(id)?serverWithStatus(serverById(id)):'Блокировка'
	const importKind=k=>k==='xray'?'Xray':'AmneziaWG'
	const transport=s=>s.imported?importKind(s.imported):s.transport==='reverse4'?'обратный IPv4':'IPv6'
	const exitIp=s=>s?.exitIp||(!s?.imported&&s?.ip)||''
	const hasDirectReserve=t=>t?.split('@')[0].endsWith(',direct')||false
	const serverIds=t=>/^(node|chain):/.test(t)?t.split(':')[1].split('@')[0].split(',').filter(id=>id!=='direct'):[]
	const failureWait=t=>t?.split('@')[1]||'60'
	const orderedTarget=(ids,seconds,direct=false)=>ids.length<2&&!direct?(ids.length?'node:'+ids[0]:''):
		'chain:'+ids.join(',')+(direct?',direct':'')+(seconds==='60'?'':'@'+seconds)
	const waitLabel=t=>t?.startsWith('chain:')?' · резерв через '+(Number(failureWait(t))/60)+' мин':''
	const healthLabel={up:'Доступен',bridge:'Нет связи с туннелем',stale:'Нет свежих данных',down:'Недоступен',pending:'Проверяется',checking:'Ждём ответа',recovering:'Есть связь'}
	const downtime=s=>Number.isFinite(s?.downSeconds)&&!s.disabled?
		(s.downSeconds<60?'меньше минуты':Math.floor(s.downSeconds/60)+' мин'+(s.downSeconds%60?' '+s.downSeconds%60+' с':'')):''
	const healthHelp={
		bridge:'По этому пути не удалось подключить туннель к MyProxy. Повторим подключение автоматически.',
		stale:'Проверок не было более 95 секунд. Прежний выход после успешного замера сохраняется. Для новых маршрутов ждём свежего ответа.',
		checking:'Сервер перестал отвечать. Переключение зависит от времени ожидания в правиле.',
		recovering:'Сервер снова отвечает. Если других рабочих выходов нет, трафик уже может идти через него. При работающем резерве ждём 2 минуты устойчивой связи.'
	}
	const namedServer=id=>db.nodes[id]?.name||'Нет сервера'
	const viaServer=t=>serverIds(t).map(id=>namedServer(id)+(db.nodes[id]?.disabled?' (выключен)':'')).join(' → ')+(hasDirectReserve(t)?' → Напрямую':'')
	const autoDns=policy=>!policy||policy.mode==='auto'
	const dnsReserve=id=>!autoDns(db.domainRouting?.dns)&&db.domainRouting.dns.servers.includes(id)
	const assignments=id=>{
		const d=db.domainRouting
		if(!d)return []
		return [d.default,d.confirmed,d.unknown,...d.rules.map(r=>r.target)].filter(t=>serverIds(t).includes(String(id)))
	}
	const prefix=s=>upper(s.trim()).replace(/-$/,'')
	const txt=(text,css='mp-info')=>make('div',css,text)
	const bt=(text,fn,cls='mp-action')=>{
		const b=make('button',cls,text)
		b.onclick=fn
		return b
	}
	const row=(...nodes)=>{const d=make('div','mp-byline'); d.append(...nodes); return d}
	const control=(name,node,parent=fields)=>{
		const label=make('label','mp-label',name)
		label.append(node); parent.append(label)
		return node
	}
	function input(label,value='',type='text',max=64,parent=fields){
		const i=make('input'); i.type=type;i.value=value;i.maxLength=max;i.autocomplete=type==='password'?'new-password':'off';i.spellcheck=false
		return control(label,i,parent)
	}
	// Keep the panel login separate from SSH keys and archive passphrases.
	function adminPassword(label='Текущий пароль администратора',parent=fields){
		const form=make('form')
		form.id='mpl-reauth';form.method='post';form.autocomplete='on'
		form.onsubmit=e=>e.preventDefault()
		const user=make('input')
		user.hidden=true;user.name='username';user.autocomplete='username';user.value='admin'
		form.append(user)
		const pass=input(label,'','password',192,form)
		pass.id='mpl-current-password';pass.name='password';pass.autocomplete='current-password'
		parent.append(form)
		return pass
	}
	function separatePassword(label,max,parent=fields){
		const field=input(label,'','password',max,parent)
		field.dataset.bwignore='true'
		return field
	}
	function select(label,items,choice,parent=fields){
		const sel=make('select');sel.setAttribute('aria-label',label)
		for (const [value,name] of items) sel.add(new Option(name,value))
		if(choice!==undefined) sel.value=choice
		return control(label,sel,parent)
	}
	const serversForRoute=()=>Object.keys(db.nodes).map(id=>[id,target(id)])
	const detail=t=>fields.append(txt(t))
	const summary=t=>fields.append(txt(t,'mp-readout'))
	const main=(text,f)=>fields.append(bt(text,f,'mp-mainbtn'))
	const logout=()=>task(async()=>{
		const reply=await api({},'/api/logout')
		if(!reply.ok)throw Error('Выход не подтверждён. Повторите попытку.')
		unsaved=null
		location.replace('/')
	},'Завершаю сеанс…')
	class MissingReply extends Error {}
	class RouteConflict extends Error {}
	const transferTooLarge='Размер запроса превышает 12 МиБ. Уменьшите объём данных.'
	async function api(data,path='/api/manage',signal){
		const body=JSON.stringify(path==='/api/login'||path==='/api/logout'?data:{...data,rev:db?.rev})
		if(path==='/api/transfer'&&body.length>4*1024*1024&&new Blob([body]).size>12*1024*1024)throw Error(transferTooLarge)
		const r=await fetch(path,{signal,method:'POST',mode:'same-origin',referrerPolicy:'strict-origin',redirect:'error',headers:{'Content-Type':'application/json','X-MP':'1'},body})
			.catch(e=>{
				if(signal?.aborted)throw e
				throw new MissingReply('Связь с панелью прервалась.')
			})
		if(r.status===401){unsaved=null;location.replace('/#login');throw Error('Войдите снова.')}
		// nginx can reject the body before the panel can return JSON.
		if(r.status===413)throw Error(path==='/api/transfer'?transferTooLarge:'Запрос слишком большой. Уменьшите объём данных.')
		if(r.status===429){
			if(path==='/api/login')throw Error('Слишком много попыток. Подождите пять минут.')
			if(path==='/api/transfer'&&data.op==='amnezia_admin'&&r.headers.get('Content-Type')?.includes('application/json')){
				const limit=await r.json().catch(()=>null)
				if(typeof limit?.error==='string'&&limit.error)throw Error(limit.error)
			}
			throw Error('Слишком много запросов. Повторите чуть позже.')
		}
		const ResponseError=r.ok||r.status>=500?MissingReply:Error
		if(!r.headers.get('Content-Type')?.includes('application/json'))throw new ResponseError('Служба недоступна. Проверьте состояние ещё раз.')
		const result=await r.json().catch(()=>{throw new ResponseError('Ответ панели получен не полностью.')})
		if(r.status===400&&result?.conflict==='routing')throw new RouteConflict(result.error)
		if(!r.ok){
			const error=new ResponseError(result?.error||'Операция не завершена.')
			if(result?.sourceIssue===true)error.sourceIssue=true
			if(result?.installer==='missing')error.updateRequired=true
			throw error
		}
		const ttl=r.headers.get('X-MP-Session-TTL')
		if(ttl&&/^\d+$/.test(ttl)){
			sessionChecked=Date.now()
			sessionUntil=sessionChecked+Number(ttl)*1000
			const warning=el('session-warning')
			if(warning)warning.hidden=r.headers.get('X-MP-Session-Temporary')!=='1'
		}
		return result
	}
	async function task(fn,wait='Проверяю…'){
		if(loading)return
		stopStatus()
		loading=true
		const lock=[...root.querySelectorAll('button,input,select,textarea')].filter(n=>!n.disabled)
		lock.forEach(n=>n.disabled=true)
		notice('error','');notice('message','')
		if(editor.open){notice('editor-error','');notice('editor-wait',wait)}
		else say('wait',wait)
		try{await fn()}catch(e){
			const target=editor.open?'editor-error':el('flow').hidden?'message':'error'
			notice(target,e.message||'Ошибка сети. Обновите страницу.')
			if(e.updateRequired)el(target).append(updateAction())
			if(editor.open||e.updateRequired)el(target).scrollIntoView({block:'nearest'})
		}finally{
			loading=false
			lock.forEach(n=>n.disabled=false)
			say('wait','')
			notice('editor-wait','')
		}
	}
	const editor=el('editor'),editorFields=el('editor-fields'),editorActions=el('editor-actions')
	const closeEditor=()=>editor.close()
	el('editor-close').onclick=closeEditor
	editor.oncancel=e=>{if(loading)e.preventDefault()}
	editor.onclick=e=>{
		if(loading||e.target!==editor)return
		const r=editor.getBoundingClientRect()
		if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)closeEditor()
	}
	editor.onclose=()=>{
		if(editor.open)return
		editorFields.replaceChildren()
		editorActions.replaceChildren()
		if(dashboardOpen())followStartup()
	}
	function openEditor(title,subtitle=''){
		stopStatus()
		say('editor-heading',title)
		notice('editor-sub',subtitle)
		notice('editor-error','')
		notice('editor-wait','')
		editorFields.replaceChildren()
		editorActions.replaceChildren()
		if(!editor.open)editor.showModal()
		else el('editor-close').focus({preventScroll:true})
		editor.scrollTop=0
		return editorFields
	}
	function detailDialog(closeLabel,titleId='mpl-sync-detail-title'){
		const dialog=make('dialog','mp-sync-detail')
		const heading=make('div','mp-editor-head')
		const title=make('h2'),close=bt('',()=>dialog.close(),'mp-editor-icon')
		close.append(icon('close'))
		close.setAttribute('aria-label',closeLabel)
		title.id=titleId
		dialog.setAttribute('aria-labelledby',title.id)
		heading.append(title,close)
		dialog.append(heading)
		dialog.addEventListener('close',()=>dialog.remove())
		dialog.onclick=e=>{
			if(e.target!==dialog)return
			const r=dialog.getBoundingClientRect()
			if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dialog.close()
		}
		root.append(dialog)
		return {dialog,title}
	}
	function optionHelp(label,...paragraphs){
		const help=bt('',()=>{
			const {dialog,title}=detailDialog('Закрыть подсказку')
			dialog.classList.add('mp-sync-help')
			title.textContent=label
			for(const text of paragraphs)dialog.append(text instanceof HTMLElement?text:make('p','',text))
			dialog.showModal()
		},'mp-ip-question')
		help.type='button'
		help.setAttribute('aria-label','Подсказка · '+label)
		help.setAttribute('aria-haspopup','dialog')
		help.append(make('span','','?'))
		return help
	}
	function optionWithHelp(parent,label,enabled,...paragraphs){
		const line=make('div')
		const box=toggle(label,'',enabled,line)
		line.append(optionHelp(label,...paragraphs))
		parent.append(line)
		return box
	}
	function editorButtons(save,back){
		const group=make('div','mp-editor-buttons')
		group.append(bt(back?'Назад':'Отмена',back||closeEditor,'mp-editor-cancel'),save)
		editorActions.append(group)
	}
	let feedbackTimer
	const clientFeedback=text=>keepDashboardPosition(()=>notice('client-feedback',text))
	function applyEditor(req,message){
		const home=el('flow').hidden
		return task(async()=>{
			const result=await api(req)
			closeEditor()
			await load(result.warning||(home?'':message),home)
			if(!home)return
			if(!result.warning){
				clearTimeout(feedbackTimer)
				clientFeedback(message)
				feedbackTimer=setTimeout(()=>clientFeedback(''),3600)
			}
			const buttons=el('exits').querySelectorAll('[data-exit]')
			const focus=req.op==='client_exit'?
				[...el('clients').rows].find(tr=>tr.dataset.rowId===req.ref)?.querySelector('.mp-pick-exit'):
				[...buttons].find(b=>b.dataset.exit===(req.op==='default'?'':req.exitId))||el('add-exit')
			focus?.focus({preventScroll:true})
		},'Применяю и проверяю…')
	}
	// Keep only navigation metadata in this history entry. Never persist form
	// values, lists, connection details or actions to replay on reload.
	let view=null,unsaved=null,scrollTimer
	function bookmark(next){
		clearTimeout(scrollTimer)
		view=next
		try{history.replaceState(view,'')}catch{}
	}
	function rememberScroll(){
		if(view)bookmark({...view,y:window.scrollY})
	}
	window.addEventListener('scroll',()=>{
		if(!view)return
		clearTimeout(scrollTimer)
		scrollTimer=setTimeout(rememberScroll,160)
	},{passive:true})
	window.addEventListener('pagehide',rememberScroll)
	window.addEventListener('beforeunload',event=>{
		if(!unsaved?.())return
		event.preventDefault()
		event.returnValue=true
	})
	function restoreView(saved){
		if(!saved?.page)return
		const client=db.clients.find(c=>c.ref===saved.ref)
		switch(saved.page){
			case 'settings':transfer();break
			case 'telegram':telegramSettings();break
			case 'addresses':addresses();break
			case 'prefix':domainEditor({resume:{section:'prefix'}});break
			case 'client':if(!client)return;clientCard(client);break
			case 'xray':xrayList(client?.ref);break
			case 'routing':domainEditor({resume:saved,fromDashboard:saved.fromDashboard===true});break
			default:return
		}
		if(Number.isFinite(saved.y)&&view?.section===saved.section)window.scrollTo(0,saved.y)
	}
	function screen(title,step,settings=false,place=null){
		unsaved=null
		bookmark(place)
		if(editor.open)closeEditor()
		stopStatus()
		say('back',settings?'← К настройкам':'← На главную')
		el('back').onclick=settings?transfer:()=>task(()=>load())
		el('admin').hidden=true;el('flow').hidden=false
		notice('error','');say('title',title);say('step',step)
		fields.replaceChildren();window.scrollTo(0,0)
	}
	const exits=()=>Object.entries(db.exitProfiles)
	const exitName=id=>id===''?'По умолчанию':db.exitProfiles[id]?.name||'Выход не найден'
	const skipCommon=(id,state=db)=>state.skipCommonRules?.includes(id)??false
	const exitPolicy=id=>skipCommon(id)?' · Без общих правил':''
	const exitTarget=id=>id===''?db.default:db.rules[id]
	const sourceLabel=c=>c.manual?'Вручную':c.exitId?'По префиксу '+db.exitProfiles[c.exitId].prefix+'-':'Автоматически'
	// Пример для ещё не сохранённого имени. Текущие назначения приходят от службы.
	function namePrefix(value){
		const match=/^([a-zA-Z][a-zA-Z0-9]{1,9})-(.+)$/.exec(value.trim())
		return match?upper(match[1]):''
	}
	function autoExit(value){
		const code=namePrefix(value)
		return code?exits().find(([,v])=>v.prefix===code)?.[0]||'':''
	}
	const routeFor=c=>c.name.trim()?exitTarget(c.exitId):null
	const grouped=c=>routeFor(c)?.startsWith('chain:')
	const unavailable=c=>!c.serverId&&!!routeFor(c)
	const clientExit=c=>unavailable(c)?'Нет доступного выхода':target(c.serverId)
	function showSync(){
		const msg=[]
		if(db.routeIssue)msg.push(db.routeIssue)
		if(db.reloadOnSwitch)msg.push('При переключении выхода может потребоваться перезапуск sing-box. Соединения других клиентов могут прерваться.')
		if(!db.sync)msg.push('Не удалось подтвердить маршруты Amnezia. Проверьте подключение и обновите данные.')
		if(db.xray?.length&&db.xrayReady===false)msg.push('Приём Xray недоступен. Служба повторит запуск. Выходы в списке клиентов показаны для Amnezia.')
		notice('sync',msg.join(' '))
	}
	function renderExits(){
		const box=el('exits')
		const items=[['',{}],...exits()]
		say('exit-count',items.length)
		const focus=document.activeElement
		const buttons=items.map(([id,profile])=>{
			const line=make('div','mp-exit-line')
			const open=bt('',()=>id?editExit(id):editDefault(),'mp-exit-link')
			open.setAttribute('aria-haspopup','dialog')
			const name=make('span','mp-exit-heading')
			if(!id)name.append(icon('pin'))
			name.append(make('strong','',exitName(id)))
			if(profile.prefix)name.append(make('small','mp-prefix-code',profile.prefix+'-'))
			if(skipCommon(id))name.append(make('small','mp-prefix-code','Без общих правил'))
			const path=make('span','mp-exit-path'),key=exitTarget(id)
			const current=currentGateway(key,id),ids=gatewayIds(key)
			for(const sid of ids){
				if(path.childElementCount)path.append(' → ')
				const active=current===sid&&db.nodes[sid]&&!db.nodes[sid].disabled
				path.append(make('span',active?'mp-active-hop':db.nodes[sid]?.disabled?'mp-off-hop':'',namedServer(sid)))
			}
			if(!key)path.textContent='Блокировка'
			else if(!current||db.nodes[current]?.disabled)path.append(make('span','mp-block',' · Нет выхода'))
			if(ids.length>1)path.title=gatewayLabel(key)
			const count=db.clients.filter(c=>c.exitId===id).length
			const users=make('span','mp-exit-users',String(count))
			users.prepend(icon('users'))
			users.title='Клиентов · '+count
			users.setAttribute('aria-label',users.title)
			open.append(name,path,users,icon('down'))
			open.title='Изменить выход «'+exitName(id)+'»'
			open.dataset.exit=id
			line.append(open)
			return line
		})
		const ref=box.contains(focus)?focus.dataset.exit:undefined
		box.replaceChildren(...buttons)
		if(ref!==undefined)buttons.find(line=>line.firstChild.dataset.exit===ref)?.firstChild.focus({preventScroll:true})
	}
	function syncGateways(data){
		if(!data.gatewayExits)return false
		const exits=['',...Object.keys(db.rules)]
		const active=exits.map(id=>currentGateway(exitTarget(id),id))
		db.gatewayExits=data.gatewayExits
		db.byPrefix=data.byPrefix||{}
		for(const c of db.clients){
			if(c.paused)continue
			const key=routeFor(c),p=c.exitId
			const choice=currentGateway(key,p)
			const dns=data.dnsByPrefix?.[p]
			c.serverId=choice
			if(dns!==undefined)c.dnsExit=dns
		}
		return exits.some((id,i)=>active[i]!==currentGateway(exitTarget(id),id))
	}
	const defaultClients=()=>db.clients.filter(c=>c.exitId==='')
	function preview(){
		const s=el('name').value.trim()
		const p=autoExit(s)
		const c=s.trim()?exitTarget(p):null
		const node=serverById(currentGateway(c,p||'')), route=node && !node.disabled && db.sync
		say('match',!s?'Введите имя':exitName(p))
		say('country',!db.sync?'Нет данных':node?.disabled?'Сервер выключен':node?node.name:c?'Нет доступного выхода':'Блокировка')
		say('address-out',!db.sync?'Проверьте Amnezia':route?exitIp(node)||'IP выхода не проверен':'Прямой выход закрыт')
		say('hop',route?(node.imported?importKind(node.imported):node.transport==='reverse4'?'IPv4':'IPv6'):'Стоп')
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
	// All three resource plots share the selected interval and the same scale.
	function resourceView(get,stamp){
		const keys=['cpu','ram','disk'],names=['Процессор','Память','Диск']
		const range=get('position'),axis=get('axis'),panel=get('system')
		const fmt=new Intl.NumberFormat('ru-RU',{maximumFractionDigits:1})
		const pct=v=>Number.isFinite(v)?fmt.format(v)+'%':'—'
		const at=t=>stamp.format(t*1000)
		const duration=n=>n<60?n+' с':n<3600?Math.floor(n/60)+' мин'+(n%60?' '+n%60+' с':''):Math.floor(n/3600)+' ч '+Math.floor(n/60%60)+' мин'
		const text=(key,label)=>{get(key).textContent=label}
		const help={
			resources:['Ресурсы входного сервера','Вверху показаны свежие замеры всего VPS. На графиках сплошная линия показывает среднее, пунктир — наибольшее значение за интервал. Коснитесь графика или наведите указатель, чтобы сравнить все три показателя за одно время.','За час видны 60 минут, за сутки — 24 часа. История за последние сутки хранится на этом сервере. Пробел означает, что замеров нет.'],
			cpu:['Процессор','Текущее значение показывает, какую часть времени за последнюю секунду работали все виртуальные ядра вместе. Если полностью занято одно из четырёх ядер, общая нагрузка будет около 25%.','Среднее считается по процессорному времени. Пик — самая загруженная секунда. Рядом с названием указано, как долго загрузка превышала 90% суммарно за выбранный период.'],
			ram:['Оперативная память','Показана доля занятой памяти. Из общего объёма вычитается память, которую Linux может предоставить приложениям без подкачки. В неё входит часть освобождаемого кэша.','Под процентом виден доступный объём. Чем выше пик на графике, тем меньше был запас памяти.'],
			disk:['Место на диске','Показано заполнение корневой файловой системы /. Резерв для системных задач исключён из доступного объёма. Другие разделы не учитываются.','Под процентом видно, сколько места ещё доступно. Если осталось меньше 10%, подсветка напомнит проверить свободное место.']
		}
		let data=null,index=-1,temporary=false
		function explain(key){
			const [title,first,second]=help[key]
			text('guide-title',title)
			text('help1',first)
			text('help2',second)
			get('guide').showModal()
		}
		for(const b of panel.querySelectorAll('button[data-help]'))b.onclick=()=>explain(b.dataset.help)
		get('dismiss').onclick=()=>get('guide').close()
		function note(message){
			text('note',message||(temporary?'История только в памяти':data?.partial.length?'Неполные данные':
				data?.since>data?.start?'Сбор с '+at(data.since):''))
		}
		function live(current,temp=false,message=''){
			temporary=temp
			text('now',current?'Сейчас · '+new Date(current.at*1000).toLocaleTimeString('ru-RU'):'Сейчас')
			text('cpu',pct(current?.cpu))
			text('cores',current?.cores?current.cores+' vCPU':'')
			for(const key of ['ram','disk']){
				const item=current?.[key],mem=key==='ram',id=mem?'avail':'free'
				text(key,pct(item?.used))
				text(key+'-size',item?traffic(item.total):'')
				text(id,item?traffic(item.free)+(mem?' доступно':' свободно'):'')
				const low=!!item&&!mem&&item.used>90
				get(key).classList.toggle('ms-low',low)
				get(id).classList.toggle('ms-low',low)
			}
			note(message||(!current?'Нет свежих данных':''))
		}
		function select(i){
			if(!data)return
			index=i
			const group=i<0?data.overall:data.bins[i]
			const span=i<0?(data.step===60?'За час':'За сутки'):at(data.start+i*data.step)+'–'+at(data.start+(i+1)*data.step)
			text('selection',span+((i>=0&&data.partial.includes(i))?' · частично':''))
			let spoken=span
			for(const [k,key] of keys.entries()){
				const pair=group?.[key],label=get(key+'-stat')
				const cursor=get(key+'-plot').querySelector('.ms-selection')
				if(cursor){
					cursor.setAttribute('visibility',i<0?'hidden':'visible')
					if(i>=0)cursor.setAttribute('x',32+i*Number(cursor.getAttribute('width')))
				}
				label.replaceChildren()
				if(!pair){
					label.textContent='Нет замеров'
					spoken+=', '+names[k]+' нет замеров'
					continue
				}
				const peak=document.createElement('em')
				peak.textContent=pct(pair[1])
				label.append(pct(pair[0]),peak)
				spoken+=', '+names[k]+' в среднем '+pct(pair[0])+', пик '+pct(pair[1])
			}
			text('high',group?.high?'>90% · '+duration(group.high):'')
			if(i>=0)range.value=i
			range.setAttribute('aria-valuetext',spoken)
		}
		function draw(){
			if(!data||!panel.clientWidth)return
			const n=data.bins.length
			for(const key of keys){
				const chart=get(key+'-plot'),w=chart.clientWidth-32,h=chart.clientHeight-10
				if(w<=0||h<=0)continue
				const x=i=>32+i*w/n,y=v=>5+h*(1-v/100)
				const node=(tag,attrs)=>{
					const elem=document.createElementNS('http://www.w3.org/2000/svg',tag)
					for(const [k,v] of Object.entries(attrs))elem.setAttribute(k,v)
					chart.append(elem)
					return elem
				}
				chart.replaceChildren()
				for(const v of [0,50,100]){
					node('line',{x1:32,x2:32+w,y1:y(v),y2:y(v),stroke:'var(--edge)'})
					node('text',{x:26,y:y(v)+3.5,'text-anchor':'end'}).textContent=v
				}
				// A gap must stay a gap. Separate paths also let the first
				// measured minute stand on its own with no invented baseline.
				let i=0
				while(i<n){
					if(!data.bins[i]?.[key]){i++;continue}
					const start=i
					while(i<n&&data.bins[i]?.[key])i++
					for(const k of [0,1]){
						const value=j=>y(data.bins[j][key][k])
						let d='M'+x(start)+' '+value(start)
						for(let j=start;j<i;j++)d+=' L'+x(j+.5)+' '+value(j)
						d+=' L'+x(i)+' '+value(i-1)
						if(!k)node('path',{d:d+' L'+x(i)+' '+y(0)+' L'+x(start)+' '+y(0)+' Z',fill:'var(--in)',opacity:'.11'})
						node('path',{d,fill:'none',stroke:k?'var(--peak)':'var(--in)','stroke-width':k?1.6:2.1,
							'stroke-dasharray':k?'4 3':'none','stroke-linecap':'round','stroke-linejoin':'round'})
					}
				}
				node('rect',{class:'ms-selection',x:32,y:4,width:w/n,height:h+2,visibility:'hidden'})
			}
			const steps=panel.clientWidth<430?4:6
			axis.replaceChildren()
			for(let i=0;i<=steps;i++){
				const mark=document.createElement('span')
				mark.textContent=at(data.start+data.step*n*i/steps)
				axis.append(mark)
			}
			select(index)
		}
		function update(result){
			const next=result.chart
			if(next){
				if(![60,3600].includes(next.step)||next.bins?.length!==(next.step===60?60:24)||!Array.isArray(next.partial))throw Error()
				if(data&&index>=0&&data.start!==next.start)index=-1
				data=next
				range.max=data.bins.length-1
				range.disabled=!data.overall
				if(index<0)range.value=range.max
				draw()
			}
			live(result.current,result.temporary)
		}
		function reset(){
			data=null
			index=-1
			range.disabled=true
			axis.replaceChildren()
			for(const key of keys){
				get(key+'-plot').replaceChildren()
				text(key+'-stat','')
			}
			text('selection','')
			text('high','')
			live(null,false,'Загрузка…')
		}
		function point(e){
			if(!data)return
			const box=range.getBoundingClientRect(),n=data.bins.length
			const i=Math.min(n-1,Math.max(0,Math.floor((e.clientX-box.left)*n/box.width)))
			if(i!==index)select(i)
		}
		// Handle touch on the plot. A native range thumb otherwise offsets
		// the selected minute on narrow screens. Keep it for keyboard input.
		const surface=get('history')
		surface.onpointerdown=e=>{
			e.preventDefault()
			surface.classList.add('ms-pointing')
			range.focus({preventScroll:true})
			point(e)
		}
		surface.onpointermove=point
		range.oninput=range.onfocus=()=>select(+range.value)
		range.onblur=surface.onpointercancel=()=>{surface.classList.remove('ms-pointing');select(-1)}
		surface.onpointerleave=e=>{if(e.pointerType==='mouse')select(-1)}
		range.onkeydown=e=>{
			surface.classList.remove('ms-pointing')
			if(e.key==='Escape')select(-1)
		}
		if(window.ResizeObserver)new ResizeObserver(draw).observe(panel)
		return {update,reset,help:()=>explain('resources'),failed:()=>live(null,temporary,'Не удалось обновить')}
	}
	// The dashboard only receives aggregates for the requested slice. Keep
	// this request independent of server polling and of any settings write.
	const trafficChart=(()=>{
		const get=id=>el('mt-'+id),client=get('client'),server=get('server')
		const plot=get('plot'),picker=get('pick'),popup=get('popup'),columns=get('columns')
		const stamp=new Intl.DateTimeFormat('ru-RU',{hour:'2-digit',minute:'2-digit',hourCycle:'h23'})
		let period='day',request=null,chart=null,active=-1,lastRead=0
		const resources=resourceView(get,stamp)
		let system=false,liveTimer=null
		const time=i=>stamp.format((chart.start+i*chart.step)*1000)
		function hide(){
			if(active>=0)columns.children[active]?.classList.remove('mt-active')
			active=-1
			popup.hidden=true
		}
		function ticks(){
			if(!chart)return
			const count=plot.clientWidth<390?4:6
			get('ticks').replaceChildren()
			for(let n=0;n<=count;n++){
				const mark=make('span','',time(chart.bins.length*n/count))
				mark.style.left=100*n/count+'%'
				get('ticks').append(mark)
			}
		}
		function show(i){
			if(!chart||!columns.children[i])return
			hide()
			active=i
			columns.children[i].classList.add('mt-active')
			picker.value=i
			const pair=chart.bins[i],range=time(i)+'–'+time(i+1)
			const [down,up]=pair||[0,0],sum=down+up,pct=sum?Math.round(100*down/sum):0
			get('range').textContent=range
			get('sum').textContent=pair?traffic(sum):'Нет данных'
			get('dval').textContent=traffic(down)
			get('uval').textContent=traffic(up)
			get('dpct').textContent=sum?pct+'%':'—'
			get('upct').textContent=sum?100-pct+'%':'—'
			get('dval').parentElement.hidden=get('uval').parentElement.hidden=!pair
			const startsHere=chart.since>chart.start+i*chart.step&&chart.since<chart.start+(i+1)*chart.step
			get('quality').hidden=!pair||(!chart.partial.includes(i)&&!startsHere)
			get('quality').textContent=chart.partial.includes(i)?'Неполные данные':'Сбор с '+stamp.format(chart.since*1000)
			picker.setAttribute('aria-valuetext',range+(pair?', входящий '+traffic(down)+', исходящий '+traffic(up)+', всего '+traffic(sum):', нет данных'))
			popup.hidden=false
			const w=popup.parentElement.clientWidth,x=w-plot.clientWidth+(i+.5)*plot.clientWidth/chart.bins.length
			const pw=popup.offsetWidth
			popup.style.left=Math.max(0,Math.min(w-pw,x+pw+13<=w?x+13:x-pw-13))+'px'
		}
		function redraw(next){
			const previous=active
			hide()
			chart=next
			const {bins,step,partial}=chart
			const measured=bins.filter(Boolean)
			const down=measured.reduce((t,v)=>t+v[0],0),up=measured.reduce((t,v)=>t+v[1],0)
			for(const [id,v] of [['total',down+up],['down',down],['up',up]])get(id).textContent=measured.length?traffic(v):'—'
			const max=Math.max(4,...measured.map(([d,u])=>d+u))
			const power=10**Math.floor(Math.log10(max/4))
			const inc=power*[1,1.25,1.5,2,2.5,3,4,5,6,7,8,9,10].find(v=>power*v>=max/4)
			const scale=inc*4
			const unit=Math.max(0,Math.min(6,Math.floor(Math.log10(scale)/3)))
			get('unit').textContent=['Б','кБ','МБ','ГБ','ТБ','ПБ','ЭБ'][unit]+(step===60?' за минуту':' за час')
			const offset=Math.max(0,Math.floor(((chart.since||chart.start)-chart.start)/step))
			const missing=partial.length||measured.length+offset<bins.length
			get('status').textContent=!measured.length?'Собираем данные':missing?'Неполные данные':
				chart.since>chart.start?'Сбор с '+stamp.format(chart.since*1000):''
			const ruler=get('ruler')
			ruler.replaceChildren()
			for(let n=0;n<=4;n++){
				const line=make('div')
				line.style.bottom=25*n+'%'
				line.append(make('span','',byteFormat.format(inc*n/1000**unit)))
				ruler.append(line)
			}
			columns.classList.toggle('mt-fine',step===60)
			columns.replaceChildren(...bins.map(pair=>{
				const slot=make('div','mt-slot')
				if(!pair){slot.classList.add('mt-missing');return slot}
				const [d,u]=pair,sum=d+u
				const bar=make('div','mt-bar')
				bar.style.height=100*sum/scale+'%'
				for(const [cls,value] of [['mt-in',d],['mt-out',u]]){
					const part=make('span',cls)
					part.style.height=(sum?100*value/sum:0)+'%'
					bar.append(part)
				}
				slot.append(bar)
				return slot
			}))
			ticks()
			picker.disabled=false
			picker.max=bins.length-1
			picker.value=picker.max
			picker.removeAttribute('aria-valuetext')
			if(previous>=0)show(previous)
		}
		function cancel(){
			clearTimeout(liveTimer)
			liveTimer=null
			request?.abort()
			request=null
			hide()
		}
		async function refresh(changed=false,nowOnly=false){
			if(!changed&&request)return
			if(!changed&&!nowOnly&&Date.now()-lastRead<8500){
				if(!system||liveTimer)return
				nowOnly=true
			}
			if(changed&&system){
				cancel()
				chart=null
				resources.reset()
			}else if(changed){
				cancel()
				chart=null
				for(const id of ['total','down','up'])get(id).textContent='—'
				for(const id of ['ruler','columns','ticks'])get(id).replaceChildren()
				get('unit').textContent=period==='day'?'За час':'За минуту'
				get('status').textContent='Загрузка…'
				picker.disabled=true
			}
			const req=request=new AbortController(),view=db
			clearTimeout(liveTimer)
			if(!system)lastRead=Date.now()
			const timer=setTimeout(()=>req.abort(),7000)
			try{
				if(system){
					const result=await api({op:'resources',period:nowOnly?'now':period},'/api/manage',req.signal)
					if(request===req&&view===db){
						resources.update(result)
						if(result.chart)lastRead=Date.now()
					}
					return
				}
				const data=await api({op:'traffic',period,server:server.value,client:client.value},'/api/manage',req.signal)
				if(request!==req||view!==db)return
				const next=data.chart
				if(!next||!Array.isArray(next.bins)||next.bins.length!==(period==='day'?24:60)||
					next.step!==(period==='day'?3600:60)||!Number.isFinite(next.start)||!Array.isArray(next.partial)||
					next.bins.some(b=>b!==null&&(!Array.isArray(b)||b.length!==2||b.some(v=>!Number.isFinite(v)||v<0))))throw Error()
				redraw(next)
			}catch{
				if(request===req){
					if(system){
						if(!nowOnly)lastRead=0
						resources.failed()
					}
					else get('status').textContent=chart?'Не обновлено':'Данные недоступны'
				}
			}finally{
				clearTimeout(timer)
				if(request===req){
					request=null
					if(system)liveTimer=setTimeout(()=>{
						if(system&&dashboardOpen())refresh(false,Date.now()-lastRead<8500)
					},2000)
				}
			}
		}
		function init(){
			function options(field,list){
				const old=field.value
				field.replaceChildren(...list.map(([value,name])=>new Option(name,value)))
				if(list.some(([id])=>old===id))field.value=old
			}
			options(server,[['','Все серверы'],...Object.entries(db.nodes).map(([id,s])=>[id,s.name]),['direct','Напрямую']])
			const names=new Set(),duplicates=new Set()
			for(const {name} of db.clients)names.has(name)?duplicates.add(name):names.add(name)
			options(client,[['','Все клиенты'],...db.clients.map(c=>[c.ref,duplicates.has(c.name)?c.name+' · '+c.address:c.name])])
			refresh(true)
		}
		for(const id of ['day','hour'])get(id).onclick=()=>{
			if(period===id)return
			period=id
			for(const p of ['hour','day'])press(get(p),p===period)
			refresh(true)
		}
		for(const id of ['traffic','resources'])get(id).onclick=()=>{
			const next=id==='resources'
			if(next===system)return
			system=next
			get('filters').hidden=get('traffic-body').hidden=system
			get('host').hidden=get('system').hidden=!system
			press(get('traffic'),!system)
			press(get('resources'),system)
			refresh(true)
		}
		client.onchange=server.onchange=()=>refresh(true)
		function point(e){
			if(!chart)return
			const box=plot.getBoundingClientRect(),size=chart.bins.length
			const i=Math.max(0,Math.min(size-1,Math.floor((e.clientX-box.left)*size/box.width)))
			if(i!==active)show(i)
		}
		picker.onpointermove=point
		picker.onpointerdown=e=>{e.preventDefault();picker.focus({preventScroll:true});point(e)}
		picker.onpointerleave=e=>{if(e.pointerType==='mouse')hide()}
		picker.onpointercancel=picker.onblur=hide
		picker.oninput=picker.onfocus=()=>show(+picker.value)
		picker.onkeydown=e=>{if(e.key==='Escape')hide()}
		document.addEventListener('pointerdown',e=>{if(e.target!==picker)hide()})
		get('question').onclick=()=>system?resources.help():get('info').showModal()
		get('close').onclick=()=>get('info').close()
		if(window.ResizeObserver)new ResizeObserver(()=>{ticks();if(active>=0)show(active)}).observe(plot)
		return {init,cancel,refresh}
	})()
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
	function clientCell(css,caption,value){
		const cell=make('td',css),label=make('span','mp-caption',caption)
		label.setAttribute('aria-hidden','true')
		cell.append(label,value)
		return cell
	}
	function columnButtons(type,selector){
		const scroll=el(type+'-scroll'),table=scroll.firstElementChild
		const pager=make('span','mp-column-buttons')
		pager.hidden=true
		scroll.closest('.mp-dashboard').querySelector('.mp-dash-foot').append(pager)
		function move(step){
			const x=scroll.scrollLeft,w=scroll.clientWidth
			const left=table.getBoundingClientRect().left
			const columns=[...table.querySelectorAll(selector)].map(n=>n.getBoundingClientRect().left-left)
			const next=step>0?columns.filter(p=>p>x+1&&p<=x+w).pop():columns.find(p=>p>Math.max(0,x-w)&&p<x-1)
			scroll.scrollTo({left:step<0&&x<=w?0:next??x+step*w,behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'})
		}
		for(const [step,label] of [[-1,'Предыдущие столбцы'],[1,'Следующие столбцы']]){
			const button=bt('',()=>move(step),'mp-column')
			button.append(icon('down'))
			button.setAttribute('aria-controls',scroll.id)
			button.setAttribute('aria-label',label+(type==='server'?' серверов':' клиентов'))
			pager.append(button)
		}
		function refresh(){
			const max=scroll.scrollWidth-scroll.clientWidth
			pager.hidden=max<=1
			pager.firstChild.disabled=scroll.scrollLeft<1
			pager.lastChild.disabled=scroll.scrollLeft>=max-1
		}
		const observer=new ResizeObserver(refresh)
		observer.observe(table)
		observer.observe(scroll)
		scroll.addEventListener('scroll',refresh)
	}
	columnButtons('client','thead th')
	columnButtons('server','.mp-col-proto,.mp-col-traffic>span')
	const selectedRow={server:null,client:null}
	// Снимаем положение после ответа сервера, чтобы не отменить жест во время запроса.
	function keepDashboardPosition(update){
		if(el('admin').hidden)return update()
		const y=window.scrollY
		const scrollers=['client','server'].map(type=>{
			const box=el(type+'-scroll'),left=box.scrollLeft
			return {box,left,end:left>0&&box.scrollWidth-box.clientWidth-left<1}
		})
		const visible=row=>{
			const rect=row.getBoundingClientRect()
			return rect.top<innerHeight&&rect.bottom>0
		}
		const row=y>0&&[...el('clients').rows,...el('servers').querySelectorAll('[data-row-id]')].find(visible)
		const top=row&&row.getBoundingClientRect().top
		const list=row&&row.closest('#mpl-clients,#mpl-servers')
		update()
		for(const {box,left,end} of scrollers){
			const x=end?box.scrollWidth-box.clientWidth:left
			if(Math.abs(box.scrollLeft-x)>0.5)box.scrollLeft=x
		}
		if(!y)return
		const anchor=row&&(row.isConnected?row:[...list.querySelectorAll('[data-row-id]')].find(r=>r.dataset.rowId===row.dataset.rowId))
		const shift=anchor?anchor.getBoundingClientRect().top-top:y-window.scrollY
		if(Math.abs(shift)>0.5)window.scrollBy(0,shift)
	}
	const clientType=c=>db.xray?.some(item=>item.client===c.ref)?'Amnezia + Xray':'Amnezia'
	function trackRow(element,type,id,caption){
		element.dataset.rowId=id
		function mark(row,value){
			row.classList.toggle('mp-highlight',value)
			press(row.querySelector('[data-row-caption]'),value)
		}
		// Явная цель касания под именем исключает попадание в соседнюю кнопку.
		caption.dataset.rowCaption=''
		caption.setAttribute('role','button')
		caption.tabIndex=0
		caption.onkeydown=event=>{
			if(event.key!=='Enter'&&event.key!==' ')return
			event.preventDefault()
			if(!event.repeat)caption.click()
		}
		mark(element,selectedRow[type]===id)
		element.addEventListener('click',event=>{
			if(event.target.closest('button,a,input,select,textarea'))return
			const previous=element.closest('.mp-table-scroll').querySelector('.mp-highlight')
			if(previous&&previous!==element)mark(previous,false)
			selectedRow[type]=selectedRow[type]===id?null:id
			mark(element,selectedRow[type]===id)
		})
	}
	const clientRows=new Map()
	let clientPeriod='today'
	const clientFigures=c=>clientPeriod==='total'?c:c.periods?.[clientPeriod]
	function chooseClientPeriod(value){
		clientPeriod=value
		el('client-periods').value=value
		for(const {refreshTraffic} of clientRows.values())refreshTraffic()
	}
	let recentTimer,clockStamp,clockOffset=0
	function markRecent(at){
		clearTimeout(recentTimer)
		// Повторная отрисовка того же замера не продлевает пять минут.
		if(at&&at!==clockStamp){
			clockStamp=at
			clockOffset=at*1000-Date.now()
		}
		if(document.hidden||el('admin').hidden||!clientRows.size)return
		const now=Date.now()+clockOffset
		// Календарный день в часовом поясе браузера. В полночь обновляем и строки без нового обмена.
		const today=new Date(now).setHours(0,0,0,0)
		const tomorrow=new Date(now).setHours(24,0,0,0)
		let next=tomorrow-now
		for(const {c,tr} of clientRows.values()){
			const t=c.lastSeen
			const timestamp=t*1000
			const date=tr.querySelector('time small')
			const sameDay=timestamp>=today&&timestamp<tomorrow
			if(date&&date.hidden!==sameDay)date.hidden=sameDay
			const age=now-timestamp
			const recent=Number.isSafeInteger(t)&&t>0&&age>=0&&age<300000
			tr.classList.toggle('mp-recent',recent)
			if(recent)next=Math.min(next,300000-age)
		}
		recentTimer=setTimeout(markRecent,next)
	}
	function clientSync(ok){
		const at=db.clientsAt||db.observedAt
		const n=db.clients.length
		const label='По умолчанию · '+defaultClients().length+' из '+n+(at?' · данные на '+clock(at):'')
		el('count').classList.toggle('mp-waiting',!ok)
		say('count',ok?label:label+' · жду обновления')
	}
	function renderClients(){
		clientRows.clear()
		db.clientsAt??=db.observedAt
		if(!db.clients.some(c=>c.ref===selectedRow.client))selectedRow.client=null
		const body=el('clients'), rows=document.createDocumentFragment()
		const n=db.clients.length
		say('client-count',n)
		const periods=el('client-periods')
		periods.value=clientPeriod
		periods.hidden=!n
		periods.onchange=()=>chooseClientPeriod(periods.value)
		clientSync(true)
		el('peer-table').hidden=!n
		notice('empty',n?'':db.sync?'В Amnezia пока нет клиентов.':'Не удалось получить список клиентов.')
		for(const c of db.clients){
			const tr=make('tr')
			const name=make('th','mp-client-name')
			const client=bt(c.name,()=>clientCard(c),'mp-peer-link')
			client.title='Открыть карточку клиента'
			const captionType=make('small','mp-mini',clientType(c))
			if(c.keenetic){
				captionType.append(' + Keenetic')
				const sync=c.keeneticSync
				if(sync?.auto&&!sync.hold&&!sync.pending&&!c.paused){
					captionType.title='Автосинхронизация включена'
					captionType.setAttribute('aria-label',captionType.textContent+' · '+captionType.title)
					captionType.append(icon('sync-icon'))
				}
			}
			name.append(client,captionType)
			name.scope='row'
			const entry=clientCell('mp-peer-entry','Вход',c.entry||'—')
			entry.title=c.entry?'Адрес в последнем конфиге MyProxy':'Нет данных о выданном конфиге'
			if(!c.entry)entry.classList.add('mp-muted')
			const pick=bt('',()=>chooseExit(c),'mp-pick-exit')
			const caption=make('strong','',exitName(c.exitId))
			caption.append(icon('down'))
			const reason=make('small','mp-mini',sourceLabel(c))
			if(c.manual)reason.classList.add('mp-by-hand')
			pick.append(caption,reason)
			pick.setAttribute('aria-haspopup','dialog')
			pick.setAttribute('aria-label','Основной выход · '+c.name+' · '+exitName(c.exitId)+' · '+sourceLabel(c))
			const incomplete=make('small','mp-mini','Неполные данные')
			name.append(incomplete)
			const dest=clientCell('mp-dest','Сейчас через','')
			const down=clientCell('mp-figure','Скачано',''),up=clientCell('mp-figure','Отправлено','')
			const seen=clientCell('mp-figure','Последняя связь','')
			tr.append(name,clientCell('mp-assignment','Выход',pick),dest,make('td','mp-mono',c.address),entry,down,up,seen)
			let lastSeen,via
			function refreshTraffic(){
				const figures=clientFigures(c)
				for(const [cell,value] of [[down,figures?.downloadBytes],[up,figures?.uploadBytes]]){
					const text=traffic(value)
					if(cell.lastChild.data!==text)cell.lastChild.data=text
				}
			}
			function refresh(){
				incomplete.hidden=!c.incomplete
				if(!dest.title||via!==c.serverId){
					via=c.serverId
					dest.title=gatewayLabel(routeFor(c))
					dest.classList.toggle('mp-muted',c.paused||!serverById(via))
					dest.replaceChildren(dest.firstChild,c.paused?'На паузе':unavailable(c)?clientExit(c):destination(via))
					if(grouped(c)&&via&&gatewayIds(routeFor(c))[0]!==via&&!c.paused)dest.append(make('small','mp-mini','Резерв'))
				}
				refreshTraffic()
				if(lastSeen!==c.lastSeen||seen.childElementCount===1){
					lastSeen=c.lastSeen
					seen.lastChild.replaceWith(lastContact(lastSeen))
				}
			}
			clientRows.set(c.ref,{c,tr,refresh,refreshTraffic})
			refresh()
			trackRow(tr,'client',c.ref,captionType)
			rows.append(tr)
		}
		body.replaceChildren(rows)
		markRecent(db.observedAt)
	}
	const sampleName='Test'
	// На открытой главной читаем готовые замеры без запуска проверок и продления сеанса.
	let statusRequest=null,pendingTimer=0
	const checksPending=()=>Object.values(db.nodes).some(s=>s.subscriptionChecking||(!s.disabled&&s.health==='pending'))
	function followStartup(){
		clearTimeout(pendingTimer)
		if(checksPending()){
			pendingTimer=setTimeout(pollServers,2000)
		}
	}
	const serverRows=new Map(),lastTap=new Map()
	const dashboardOpen=()=>db&&!document.hidden&&!el('admin').hidden&&el('flow').hidden&&!loading&&!editor.open
	function stopStatus(){
		trafficChart.cancel()
		statusRequest?.abort()
		statusRequest=null
	}
	function serverStamp(t){
		const d=new Date(t*1000)
		return (d.toDateString()===new Date().toDateString()?'':handshakeDate.format(d)+' ')+clock(t)
	}
	function syncNote(at){
		if(at)el('server-sync').dataset.at=String(at)
		const last=Number(el('server-sync').dataset.at)
		const label=last?'Данные на '+serverStamp(last):'Статусы серверов'
		el('server-sync').classList.toggle('mp-waiting',!at)
		const cadence=checksPending()?' · каждые 2 с':' · каждые 10 с'
		say('server-sync',label+(at?cadence:' · не удалось обновить, повторю автоматически'))
	}
	async function pollServers(){
		if(!dashboardOpen()||statusRequest)return
		trafficChart.refresh()
		const view=db,request=new AbortController()
		const current=()=>statusRequest===request&&view===db&&dashboardOpen()
		statusRequest=request
		const timer=setTimeout(()=>request.abort(),8000)
		try{
			const data=await api({op:'server_status',includeClients:true},'/api/manage',request.signal)
			if(!current())return
			const stats=data.clientStats
			const rosterChanged=stats&&(Object.keys(stats).length!==clientRows.size||db.clients.some(c=>
				stats[c.ref]?.name!==c.name||stats[c.ref]?.address!==c.address))
			if(data.rev!==view.rev||rosterChanged){
				// A subscription or another administrator changed the configuration.
				// A menu can refer to a removed or replaced server. Wait until it closes.
				if(expandedServer()){
					say('server-sync','Настройки изменились. Закройте меню, чтобы обновить список.')
					return
				}
				const fresh=await api({op:'state',background:true},'/api/manage',request.signal)
				if(!current()||expandedServer())return
				// При временной недоступности Amnezia служба возвращает пустой список.
				// Не убираем уже показанные строки, пока не получим достоверный ответ.
				if(!fresh.sync&&!fresh.clients.length&&view.clients.length)throw Error()
				db=fresh
				render(el('message').textContent,true)
				return
			}
			if(!data.observedAt||!data.nodes||[...serverRows.keys()].some(key=>!data.nodes[key]))throw Error()
			keepDashboardPosition(()=>{
				for(const [key,refresh] of serverRows)refresh(data.nodes[key])
				if(data.xrayIssues)for(const item of db.xray||[])item.sourceIssue=data.xrayIssues.includes(item.ref)
				if((data.xrayReady!==undefined&&db.xrayReady!==data.xrayReady)||db.reloadOnSwitch!==data.reloadOnSwitch){
					if(data.xrayReady!==undefined)db.xrayReady=data.xrayReady
					db.reloadOnSwitch=data.reloadOnSwitch
					showSync()
				}
				if(syncGateways(data))renderExits()
				db.observedAt=data.observedAt
				if(stats)db.clientsAt=data.clientsAt||data.observedAt
				for(const {c,refresh} of clientRows.values()){
					if(stats)Object.assign(c,stats[c.ref])
					refresh()
				}
				markRecent(data.observedAt)
				clientSync(!!stats)
				syncNote(data.observedAt)
			})
			followStartup()
		}catch{
			if(current())keepDashboardPosition(()=>{syncNote(null);clientSync(false)})
		}finally{
			clearTimeout(timer)
			if(statusRequest===request)statusRequest=null
		}
	}

	let usagePeriod='today'
	const expandedServer=()=>el('servers').querySelector('.mp-server-title[aria-expanded=true]')
	function closeServerMenu(restoreFocus=false){
		const button=expandedServer()
		if(!button)return
		button.setAttribute('aria-expanded','false')
		button.title='Подробнее и действия'
		document.getElementById(button.getAttribute('aria-controls')).hidden=true
		if(restoreFocus)button.focus({preventScroll:true})
	}
	document.addEventListener('click',event=>{
		if(!event.target.closest('.mp-server-title,.mp-server-drawer,.mp-periods,.mp-server-meter'))closeServerMenu()
	},true)
	el('servers').addEventListener('keydown',event=>{
		if(event.key==='Escape')closeServerMenu(true)
	})
	function serverMeters(){
		const meters=[]
		const periods=el('periods')
		periods.hidden=true
		periods.value=usagePeriod
		periods.onchange=()=>{
			usagePeriod=periods.value
			for(const refresh of meters)refresh()
		}
		return (line,s)=>{
			const data=make('div','mp-server-meter')
			const redraw=()=>{
				const usage=s.usage
				data.hidden=!usage
				if(!usage)return
				periods.hidden=false
				if(usage.since)data.title='Начало учёта · '+new Date(usage.since*1000).toLocaleString('ru-RU')
				const {rx,tx}=usage[usagePeriod]||{}
				data.replaceChildren()
				for(const [label,mark,val] of [['Принято','↓',rx],['Отправлено','↑',tx],['Всего','Всего',rx+tx]]){
					const figure=make('span')
					const value=traffic(val)
					figure.title=label+' · '+value
					const caption=make('small','',mark)
					caption.setAttribute('aria-hidden','true')
					figure.append(make('span','mp-sr-traffic',label+' '),caption,make('b','',value))
					data.append(figure)
				}
			}
			meters.push(redraw)
			redraw()
			line.append(data)
			return redraw
		}
	}
	function render(msg,keepPosition=false){
		if(keepPosition)return keepDashboardPosition(()=>dashboard(msg))
		dashboard(msg)
		window.scrollTo(0,0)
	}
	function dashboard(msg){
		unsaved=null
		if(view)bookmark(null)
		el('back').onclick=null
		if(!db.exitProfiles&&Object.keys(db.rules).length)throw Error('Обновите службу управления и перезагрузите страницу.')
		db.exitProfiles??={}
		el('admin').hidden=false;el('flow').hidden=true;fields.replaceChildren()
		say('version',db.version||'')
		showRelease()
		const domains=db.domainRouting
		const active=domains?.enabled?domains.rules.filter(ruleOn).length:0
		say('active-rules',active)
		el('domains').title=domains?.enabled?'Маршрутизация по доменам и IP · активных правил — '+active:'Маршрутизация по доменам и IP выключена'
		el('domains').setAttribute('aria-label',el('domains').title)
		say('server-count',Object.keys(db.nodes).length)
		showSync()
		renderExits()
		notice('message',msg||'')
		notice('endpoint-warning',db.endpoint&&!db.endpoint.ready?'Дополнительный порт VPN недоступен. Откройте настройки домена и порта.':db.endpoint&&!db.endpoint.siteOK?'Проверьте HTTPS в настройках домена. Вход по IP сохранён.':'')
		renderServers()
		renderClients()
		trafficChart.init()
	}
	function namePreview(){
		fields.append(el('prefixes').content.cloneNode(true))
		el('name-label').append(optionHelp('Проверить имя',
			'Введите имя клиента в Amnezia, чтобы увидеть, какой выход MyProxy выберет по префиксу или по умолчанию. У существующего клиента ручное назначение имеет приоритет.'))
		say('gateway',db.endpoint?.ip||location.hostname)
		el('name').oninput=preview
		el('name').value=defaultClients()[0]?.name||sampleName
		const quick=el('quick')
		for(const p of ['',...exits().map(([,v])=>v.prefix).filter(Boolean).slice(0,8)]){
			const name=(p?p+'-':'')+sampleName
			const btn=bt(p?name:'Без префикса',()=>{el('name').value=name;preview()},'')
			btn.dataset.name=name;quick.append(btn)
		}
		preview()
	}
	// Group only the displayed rows. DNS, service paths and exit priority keep their own order.
	function serverRowsByAddress(){
		const groups=new Map()
		for(const entry of Object.entries(db.nodes)){
			const address=entry[1].ip||entry[0]
			if(!groups.has(address))groups.set(address,[])
			groups.get(address).push(entry)
		}
		return groups.values()
	}
	function renderServers(){
		if(!Object.hasOwn(db.nodes,selectedRow.server))selectedRow.server=null
		const servers=el('servers');servers.replaceChildren()
		serverRows.clear()
		followStartup()
		syncNote(db.observedAt||Math.floor(Date.now()/1000))
		const appendUsage=serverMeters()
		el('pending').replaceChildren()
		if(db.pending){
			const p=db.pending
			el('pending').append(row(txt(p.name+' · ожидает код до '+clock(p.until)),bt('Отозвать код',()=>revoke(p),'mp-danger')))
		}
		if(Object.keys(db.nodes).length){
			const head=make('div','mp-sline mp-server-head')
			head.setAttribute('aria-hidden','true')
			for(const [cls,name] of [['title','Сервер и IP'],['proto','Протокол']]){
				head.append(make('span','mp-col-'+cls,name))
			}
			const traffic=make('span','mp-col-traffic')
			for(const label of ['↓ Принято','↑ Отправлено','Всего'])traffic.append(make('span','',label))
			head.append(traffic)
			servers.append(head)
		}
		for(const group of serverRowsByAddress()){
			let list=servers
			if(group.length>1){
				// A new channel can reuse a lower interface slot than the original.
				group.sort(([a,x],[b,y])=>serverNumber(a,x)-serverNumber(b,y))
				const block=make('div','mp-ip-group')
				block.setAttribute('role','group')
				const ip=group[0][1].ip
				block.setAttribute('aria-label',(group.some(([,s])=>s.imported)?'Подключения с общим IP ':'Подключения к VPS ')+ip)
				list=make('div','mp-ip-channels')
				block.append(list)
				servers.append(block)
			}
			for(const [key,s] of group)appendServer(list,key,s)
		}
		if(!Object.keys(db.nodes).length)servers.append(txt('Добавьте сервер по SSH, из конфига или подписки.'))
		function appendServer(list,key,s){
			const n=Number(key), off=!!s.disabled
			const line=make('div','mp-srow')
			line.dataset.server=key
			const strip=make('div','mp-sline')
			const title=make('button','mp-server-title')
			title.title='Подробнее и действия'
			title.append(flag(s),make('span','mp-server-number',String(serverNumber(key,s))),make('strong','',s.name))
			const badge=make('span'),addr=make('span','mp-server-ip mp-mono')
			const last=make('span','mp-server-last'),connection=txt('','mp-mini'),checked=txt('','mp-mini')
			const proto=make('span','mp-server-proto',transport(s))
			const subscriptionWarning=txt('','mp-mini')
			const info=make('div','mp-server-info')
			info.append(badge,addr)
			function drawStatus(){
				subscriptionWarning.hidden=!s.sshIssue&&!s.subscriptionIssue&&!s.subscriptionChecking
				subscriptionWarning.classList.toggle('mp-block',!s.subscriptionChecking)
				subscriptionWarning.textContent=s.sshIssue?'Ошибка подключения по SSH':s.subscriptionChecking?'Проверяем подписку…':
					s.subscriptionIssue?'Не удалось подтвердить настройки подписки. Проверьте её через меню сервера.':''
				const ready=s.health==='up'
				const status=off?'Выключен':!s.health||s.health==='pending'?'Проверяем выход':healthLabel[s.health]
				const tone=off?'':ready?'mp-ready':healthHelp[s.health]?'mp-waiting':s.health==='down'?'mp-block':''
				badge.className='mp-server-state '+tone
				badge.textContent=status
				badge.title=off?'':healthHelp[s.health]||(s.health==='down'?'Сервер включён. MyProxy продолжает проверять выход в интернет.':'')
				const ip=s.exitIp||(!s.imported&&ready?s.ip:'')
				addr.textContent=ip||(s.ip?'Узел '+s.ip:'IP не проверен')
				addr.title=ip?(ready?'IP выхода':'Последний известный IP выхода'):'Адрес подключения. IP выхода пока не подтверждён.'
				const at=s.lastOk
				last.hidden=off||!at
				last.textContent=at?serverStamp(at):''
				last.title='Последняя успешная проверка выхода в интернет'
				connection.textContent=[serverCountry(s),transport(s),s.subscription?'подписка':'',!ip?'IP выхода не проверен':''].filter(Boolean).join(' · ')
				checked.textContent=s.lastOk?'Последняя успешная проверка IP · '+serverStamp(s.lastOk):
					'Выход в интернет пока не подтверждён.'
				if(downtime(s))checked.textContent+=' По последней проверке нет ответа '+downtime(s)+'. У каждого маршрута своё время переключения.'
			}
			drawStatus()
			const feedback=txt('','mp-mini')
			feedback.setAttribute('role','status')
			feedback.hidden=true
			function perform(message,fn){
				return task(async()=>{
					feedback.hidden=false
					feedback.textContent=message
					feedback.classList.remove('mp-block')
					try{await fn()}catch(error){
						feedback.classList.add('mp-block')
						feedback.textContent=error.message||'Обновите данные и проверьте состояние сервера.'
					}
				},message)
			}
			const power=bt('',event=>{
				// Защита от второго касания даже при очень быстром ответе панели.
				const now=performance.now()
				if(event.detail&&now-lastTap.get(key)<300)return
				if(event.detail)lastTap.set(key,now)
				return task(saveSwitch,'Сохраняю выбор…')
			},'mp-toggle')
			async function saveSwitch(){
				// Reflect the click immediately. Only the save needs an acknowledgement.
				power.setAttribute('aria-checked',String(off))
				power.setAttribute('aria-busy','true')
				badge.className='mp-server-state'
				badge.textContent=off?'Включаем…':'Выключаем…'
				last.hidden=true
				feedback.hidden=true
				let result
				try{
					result=await api({op:'server_switch',id:n,enabled:off})
				}catch(error){
					power.setAttribute('aria-checked',String(!off))
					power.removeAttribute('aria-busy')
					drawStatus()
					feedback.classList.add('mp-block')
					feedback.textContent=error.message||'Не удалось подтвердить сохранение. Проверю состояние сервера.'
					feedback.hidden=false
					setTimeout(pollServers,0)
					return
				}
				db.rev=result.rev
				syncGateways(result)
				Object.assign(s,{disabled:!off,health:off?'pending':null,downSeconds:null,exitIp:null,age:null,dnsHealth:null,lastHandshake:null})
				render('',true)
				el('servers').querySelector('[data-server="'+key+'"] .mp-toggle')?.focus({preventScroll:true})
			}
			power.append(make('span','mp-knob'))
			power.setAttribute('role','switch')
			power.setAttribute('aria-checked',String(!off))
			power.setAttribute('aria-label',s.name)
			power.title=off?'Включить '+s.name+' и проверить выход в интернет':'Выключить '+s.name+' и сразу перейти к следующему доступному серверу в каждом правиле'
			const drawer=make('div','mp-server-drawer')
			drawer.id='mpl-server-actions-'+key
			drawer.hidden=true
			title.setAttribute('aria-controls',drawer.id)
			title.setAttribute('aria-expanded','false')
			title.onclick=()=>{
				const opening=drawer.hidden
				closeServerMenu()
				if(opening){
					drawer.hidden=false
					title.setAttribute('aria-expanded','true')
					title.title='Свернуть'
				}
			}
			const protocol=make('div','mp-server-method')
			protocol.append(proto,last)
			strip.append(power,title,info,protocol)
			trackRow(strip,'server',key,info)
			line.append(strip)
			const meta=make('div','mp-server-meta')
			const handshake=txt('','mp-mini')
			const showHandshake=()=>{
				handshake.hidden=!s.lastHandshake||s.imported||off
				if(!handshake.hidden)handshake.textContent='Обмен ключами · '+serverStamp(s.lastHandshake)
			}
			showHandshake()
			meta.append(connection,checked,handshake)
			if(s.externalPort)meta.append(txt('UDP на входе '+(53200+(s.portPair??n))+' · на выходе '+s.externalPort,'mp-mini'))
			const links=tags(key).concat(gatewayIds(db.default).includes(key)?['Выход по умолчанию']:[])
			const routes=db.domainRouting
			if(routes){
				const count=routes.rules.filter(r=>serverIds(r.target).includes(key)).length
				if(count)links.push('Правил — '+count)
				if([routes.default,routes.confirmed,routes.unknown].some(t=>serverIds(t).includes(key)))links.push('Вне правил')
				if(dnsReserve(n))links.push('Резерв DNS')
			}
			if(links.length)meta.append(txt(links.join(' · '),'mp-mini'))
			const redrawUsage=appendUsage(strip,s)
			serverRows.set(key,data=>{
				Object.assign(s,data)
				showHandshake()
				drawStatus()
				redrawUsage()
				drawRepair()
			})
			line.append(subscriptionWarning,feedback)
			const acts=make('div','mp-server-acts')
			const repair=bt('Восстановить подключение',()=>repairReverse(n),'mp-switch')
			function drawRepair(){
				if(!off&&!s.disabled&&s.health==='down'&&s.tunnelDown&&s.transport==='reverse4'&&!s.imported&&
					!s.relocated&&s.ownerKey&&s.fingerprint&&paired(n,s)){
					if(!repair.parentNode)acts.prepend(repair)
				}else repair.remove()
			}
			drawRepair()
			acts.addEventListener('click',event=>{
				if(event.target.closest('button'))closeServerMenu(true)
			},true)
			if(!off){
				acts.append(bt('Проверить IP выхода',()=>perform('Проверяю выход в интернет через этот сервер…',async()=>{
					const test=await api({op:'probe',id:n})
					if(test.status)serverRows.get(key)(test.status)
					feedback.textContent='Проверка пройдена · IP выхода '+test.ip+(test.status?.lastOk?' · '+serverStamp(test.status.lastOk):'')
				}),'mp-switch'))
				acts.append(bt('Создать выход',()=>editExit(null,key),'mp-switch'))
				if(s.fingerprint)acts.append(bt('Отпечаток',()=>{feedback.classList.remove('mp-block');feedback.textContent=s.fingerprint;feedback.hidden=false},'mp-switch'))
				if(s.subscription)acts.append(bt('Обновить из подписки',()=>refreshSubscription(n),'mp-switch'))
			}
			if(s.subscription)acts.append(bt('Восстановить подключение',()=>repairSubscription(n),'mp-switch'),
				bt('Способ загрузки подписки',()=>subscriptionPath(n),'mp-switch'))
			acts.append(bt('Изменить имя и страну',()=>editServer(n),'mp-switch'))
			if(!s.imported&&s.ip&&['ssh6','reverse4'].includes(s.transport||'ssh6')&&!otherChannel(s))
				acts.append(bt('Добавить '+secondLabel(s),()=>secondChannel(n),'mp-switch'))
			if(n&&!s.imported&&s.ownerKey&&paired(n,s))acts.append(bt('Способ подключения',()=>connectionMode(n),'mp-switch'))
			if(n&&!s.imported&&s.sshHosts?.length)acts.append(bt(s.ssh?'SSH · '+sshKind(s.ssh.kind):'SSH',()=>sshSettings(n),'mp-switch'))
			if(s.move)acts.append(bt('Переезд',()=>moveExit(n)))
			acts.append(bt('Удалить',()=>remove(n),'mp-danger'))
			drawer.append(meta,acts)
			line.append(drawer);list.append(line)
		}
	}
	async function load(msg,keepPosition=false){db=await api({op:'state'});render(msg,keepPosition)}
	const updating=u=>u&&['queued','running'].includes(u.phase)
	let releaseRequest=null, releaseInfo=null, releaseError='',releaseChecked=0,releaseTimer
	const openUpdate=()=>task(()=>checkUpdate(),'Проверяю сведения о выпуске…')
	const refreshUpdate=()=>task(()=>checkUpdate(true),'Проверяю версию на GitHub…')
	function updateAction(){
		const button=bt('Обновление MyProxy',openUpdate,'mp-update')
		button.append(icon('down'))
		return button
	}
	function showRelease(){
		const offer=releaseInfo?.newer && releaseInfo.installed===db.version && !updating(db.update)
		const update=el('update')
		update.hidden=!offer
		if(offer){
			update.replaceChildren(make('span','','Доступно обновление MyProxy '+releaseInfo.available),icon('down'))
			update.title='Открыть описание обновления'
		}
		const failed=db.update?.phase==='failed'&&(db.observedAt||Date.now()/1000)-db.update.at<3600
		notice('update-result',(!offer&&releaseError)||((failed||updating(db.update))?db.update.message:
			releaseRequest&&!offer?'Проверяю версию MyProxy…':''))
	}
	function latestRelease(refresh=false){
		if(releaseRequest)return releaseRequest
		const slow=setTimeout(()=>keepDashboardPosition(showRelease),1000)
		releaseRequest=api(refresh?{op:'update_check',refresh:true}:{op:'update_check'}).then(info=>{
			releaseInfo=info
			releaseError=info.warning||''
			return info
		}).catch(error=>{
			if(!refresh)releaseInfo=null
			releaseError=error.message||'Не удалось проверить обновления на GitHub.'
			throw error
		}).finally(()=>{
			clearTimeout(slow)
			releaseChecked=Date.now()
			releaseRequest=null
			keepDashboardPosition(showRelease)
			pollRelease()
		})
		return releaseRequest
	}
	function pollRelease(){
		clearTimeout(releaseTimer)
		if(!db||document.hidden||updating(db.update)||releaseRequest)return
		const delay=releaseChecked+(releaseError?30000:300000)-Date.now()
		if(delay>0||loading||el('admin').hidden){
			releaseTimer=setTimeout(pollRelease,delay>0?delay:5000)
			return
		}
		latestRelease().catch(()=>{})
	}
	async function trackUpdate(job){
		screen('Обновление MyProxy',job.target)
		summary('Обновление до '+job.target)
		say('wait',job.message)
		const background=txt('Обновление продолжится, даже если закрыть страницу. После перезапуска сайта может понадобиться повторный вход.')
		fields.append(background)
		for(let i=0;i<125;i++){
			await new Promise(resolve=>setTimeout(resolve,2000))
			let state
			try{state=await api({op:'update_status'})}
			catch{say('wait','Жду перезапуска панели…');continue}
			const u=state.update
			if(!u||u.token!==job.token)break
			db.update=u
			if(updating(u)){say('wait',u.message);continue}
			if(u.phase==='done'&&state.version===job.target){
				say('wait',u.message);location.reload();return
			}
			background.remove()
			main('Проверить ещё раз',refreshUpdate)
			throw Error(u.message||'Установку не удалось подтвердить. Проверьте версию панели.')
		}
		detail('Проверка заняла больше времени. Вернитесь к маршрутам и проверьте установленную версию.')
	}
	async function checkUpdate(settings=false){
		screen('Обновление MyProxy','Подтверждение',settings)
		const state=await api({op:'update_status'})
		if(updating(state.update))return trackUpdate(state.update)
		if(state.version!==db.version){location.reload();return}
		let info
		try{info=await latestRelease(settings)}
		catch(error){main('Проверить ещё раз',refreshUpdate);throw error}
		if(!info.newer){
			detail('Установлена '+info.installed+'. Новых версий на GitHub нет.')
			main('Проверить ещё раз',refreshUpdate)
			return
		}
		summary(info.installed+' → '+info.available)
		fields.append(txt(info.notes,'mp-info mp-release-notes'))
		if(info.warning)detail('GitHub временно недоступен. Показано последнее проверенное описание.')
		detail('Панель скачает обновление и проверит его подпись после нажатия «Установить». Пароль, профили Amnezia и маршруты сохранятся.')
		detail('Если сайт перезапустится, войдите с прежним паролем.')
		main('Установить '+info.available,()=>task(async()=>{
			let result
			try{result=await api({op:'update_install',target:info.available,token:info.token})}
			catch(error){
				fields.querySelector('.mp-mainbtn')?.remove()
				main('Проверить ещё раз',refreshUpdate)
				throw error
			}
			await trackUpdate(result.update)
		},'Готовлю загрузку обновления…'))
	}
	const change=(req,msg)=>task(async()=>{const result=await api(req);await load(result.warning||msg)},'Применяю и проверяю…')
	const specificServers=()=>Object.entries(db.nodes).map(([id,s])=>[id,s.name+' · '+transport(s)+(s.disabled?' · выключен':'')])
	function serverOrder(start,changed,{canClear=false,dns=false,allowDirect=false}={}){
		const specific=specificServers()
		let direct=allowDirect&&hasDirectReserve(start)
		const ids=dns?(start?.servers||[]).map(String):serverIds(start)
		const box=make('div','mp-server-order')
		const list=make('div','mp-priorities')
		const add=make('select')
		const hint=txt('')
		const pending=txt('Новые выходы проверяются после применения правил. В черновике они могут отображаться как неподтверждённые.')
		const timing=make('div','mp-failover')
		const delay=select(dns?'Переключить DNS после сбоя':'Переключить после сбоя',
			Array.from({length:30},(_,i)=>[String(60*(i+1)),(i+1)+' мин']),dns?String(start?.delay||60):failureWait(start),timing)
		const value=()=>dns?{servers:ids.map(Number),delay:Number(delay.value)}:orderedTarget(ids,delay.value,direct)
		delay.onchange=()=>changed(value())
		if(!dns){
			const help=make('details','mp-failover-help')
			help.append(make('summary','','Как работает резерв?'),
				txt('MyProxy проверяет сервер примерно раз в 30 секунд. Время сбоя считается с первой неудачной проверки. Все маршруты видят одно и то же время, у каждого свой порог.'),
				txt('Когда сбой достигнет порога, новые соединения пойдут через следующий доступный сервер. До этого возможен перерыв. Изменение правила не обнуляет время сбоя.'),
				txt('После запуска, ручного включения или отказа всех выходов достаточно первой успешной проверки. Пока резерв работает, для возврата на более приоритетный сервер нужны 2 минуты устойчивой связи.'))
			timing.append(help)
		}
		function update(focus){
			list.replaceChildren()
			for(const [index,id] of ids.entries()){
				const node=db.nodes[id],name=namedServer(id)
				const item=make('div','mp-priority')
				const desc=make('div','mp-details')
				const status=node?.disabled?'Выключен':dns?node?.dnsHealth?'DNS · '+healthLabel[node.dnsHealth]?.toLowerCase():'DNS · проверка после применения':
					healthLabel[node?.health]?.toLowerCase()
				const state=!dns&&downtime(node)?'нет ответа '+downtime(node):status
				desc.append(make('strong','',name),make('small','',node?[transport(node),exitIp(node),state].filter(Boolean).join(' · '):'Сервер удалён'))
				item.append(make('span','mp-priority-index',String(index+1)),desc)
				const buttons=make('div','mp-priority-ops')
				for(const [label,glyph,move] of [['Выше','↑',-1],['Ниже','↓',1],['Убрать','×',0]]){
					const button=bt(glyph,()=>{
						ids.splice(index,1)
						if(move)ids.splice(index+move,0,id)
						update(move?index+move:Math.min(index,ids.length-1))
						changed(value())
					},'mp-switch')
					button.setAttribute('aria-label',label+(dns?' в резерве DNS · ':' · ')+name)
					button.disabled=move?index+move<0||index+move>=ids.length:ids.length===1&&!canClear
					if(!move||ids.length>1)buttons.append(button)
				}
				if(canClear||ids.length>1)item.append(buttons)
				list.append(item)
			}
			if(direct){
				const item=make('div','mp-priority mp-priority-direct')
				const desc=make('div','mp-details')
				desc.append(make('strong','','Напрямую с вашего сервера'),
					make('small','',db.endpoint?.ip?'IP выхода · '+db.endpoint.ip:'IP вашего сервера'))
				const buttons=make('div','mp-priority-ops')
				const remove=bt('×',()=>{direct=false;update(ids.length);changed(value())},'mp-switch')
				remove.setAttribute('aria-label','Убрать · Напрямую с вашего сервера')
				buttons.append(remove)
				item.append(make('span','mp-priority-index',String(ids.length+1)),desc,buttons)
				list.append(item)
			}
			add.replaceChildren()
			const label=dns?'Добавить резерв DNS':ids.length?'Добавить резервный сервер':'Выберите сервер'
			add.setAttribute('aria-label',label)
			add.add(new Option(label,''))
			if(allowDirect&&ids.length&&!direct)add.add(new Option('Напрямую с вашего сервера','direct'))
			if(ids.length<32)for(const [id,name] of specific)if(!ids.includes(id))add.add(new Option(name,id))
			add.hidden=add.options.length===1
			timing.hidden=!direct&&ids.length<(dns?1:2)
			if(dns&&!ids.length)delay.value='60'
			hint.textContent=dns?'Основной сервер каждого клиента в списке пропускается.':
				direct?'Если все серверы недоступны, сайт увидит IP вашего сервера. При ручном выключении всех серверов ждать не нужно.':
				ids.length>1?'При ручном выключении сразу используется следующий доступный сервер. Если все недоступны, соединение блокируется.':
				'Если сервер выключен или недоступен, этот маршрут блокируется.'
			hint.hidden=!ids.length
			hint.classList.toggle('mp-direct-fallback',direct)
			pending.hidden=dns||!ids.some(id=>!db.nodes[id]?.disabled&&(!db.nodes[id]?.health||db.nodes[id].health==='pending'))
			if(focus!==undefined){
				const next=list.children[focus]?.querySelector('button:enabled')
				if(next)next.focus()
				else if(!add.hidden)add.focus()
			}
		}
		add.onchange=()=>{
			if(add.value==='direct'&&allowDirect){
				direct=true
				update(ids.length)
				changed(value())
				return
			}
			if(!add.value||ids.length>=32||ids.includes(add.value))return
			ids.push(add.value)
			update(ids.length-1)
			changed(value())
		}
		box.append(list,add,timing,hint)
		if(!dns)box.append(pending)
		update()
		return {box,value}
	}
	function gatewayEditor(initial,allowBlock,changed){
		const ids=gatewayIds(initial),verified=new Map()
		const group=make('div','mp-editor-order'),list=make('div','mp-editor-rows'),checks=make('div','mp-editor-checks')
		group.append(make('span','','Серверы по приоритету'),list)
		editorFields.append(group)
		const delay=select('Переключиться при сбое через',
			Array.from({length:30},(_,i)=>[String(60*(i+1)),(i+1)+' мин']),failureWait(initial),editorFields)
		editorFields.append(checks)
		delay.onchange=()=>changed()
		function refresh(){
			for(const id of verified.keys())if(!ids.includes(id))verified.delete(id)
			checks.replaceChildren()
			for(const id of ids){
				const node=serverById(id)
				if(!node?.fingerprint||assigned(id))continue
				const box=verified.get(id)||make('input')
				box.type='checkbox'
				verified.set(id,box)
				checks.append(txt(node.fingerprint,'mp-readout mp-mono'))
				control('Сверил отпечаток «'+node.name+'» с консолью сервера',box,checks).parentElement.classList.add('check')
			}
			checks.hidden=!verified.size
			delay.parentElement.hidden=ids.length<2
			list.replaceChildren()
			const available=serversForRoute().filter(([id])=>!ids.includes(id))
			// Native option popups cannot reliably show SVG flags on Windows.
			function picker(label,options,value,choose){
				const pick=bt('',()=>{
					const {dialog,title}=detailDialog('Закрыть список серверов','mpl-server-choice-title')
					title.textContent=label
					const choices=make('div','mp-sync-list mp-server-choices')
					for(const [id,name] of options){
						if(!id&&!value&&(ids.length||!allowBlock))continue
						const item=bt('',()=>{
							dialog.close()
							if(value!==id)choose(id)
						},'mp-server-choice')
						item.append(flag(serverById(id)),make('span','',name))
						press(item,id===value)
						choices.append(item)
					}
					choices.onkeydown=e=>{
						if(!['ArrowUp','ArrowDown','Home','End'].includes(e.key))return
						e.preventDefault()
						const next=e.key==='Home'?choices.firstElementChild:e.key==='End'?choices.lastElementChild:
							e.key==='ArrowUp'?e.target.previousElementSibling:e.target.nextElementSibling
						next?.focus()
					}
					dialog.append(choices)
					dialog.showModal()
					const selected=choices.querySelector('[aria-pressed=true]')||choices.firstElementChild
					selected?.focus()
				},'mp-server-select')
				const name=options.find(([id])=>id===value)[1]
				pick.setAttribute('aria-label',label===name?label:label+' · '+name)
				pick.setAttribute('aria-haspopup','dialog')
				pick.append(flag(serverById(value)),make('span','',name),icon('down'))
				return pick
			}
			function update(index){
				refresh()
				changed()
				list.querySelectorAll('.mp-server-select')[index]?.focus({preventScroll:true})
			}
			ids.forEach((id,i)=>{
				const row=make('div','mp-editor-rank')
				const options=[[id,serverById(id)?target(id):'Сервер удалён'],...available]
				if(allowBlock&&ids.length===1)options.push(['','Блокировка'])
				const pick=picker('Сервер '+(i+1),options,id,next=>{
					if(next)ids[i]=next
					else ids.splice(i,1)
					update(i)
				})
				row.append(make('span','',String(i+1)),pick)
				if(ids.length>1){
					const up=bt('',()=>{
						ids.splice(i-1,2,id,ids[i-1])
						update(i-1)
					},'mp-editor-icon')
					up.disabled=i===0
					up.setAttribute('aria-label','Поднять '+namedServer(id))
					up.append(icon('up'))
					const remove=bt('',()=>{ids.splice(i,1);update(Math.min(i,ids.length-1))},'mp-editor-icon')
					remove.setAttribute('aria-label','Убрать '+namedServer(id))
					remove.append(icon('close'))
					row.append(up,remove)
				}
				list.append(row)
			})
			if(!ids.length||available.length&&ids.length<32){
				const label=ids.length?'Добавить резервный сервер':allowBlock?'Блокировка':'Выберите сервер'
				const add=picker(ids.length?label:'Сервер',[['',label],...available],'',next=>{
					ids.push(next)
					update(ids.length-1)
				})
				list.append(add)
			}
		}
		refresh()
		return {value:()=>ids.length>1?orderedTarget(ids,delay.value):ids[0]||null,request(){
			const confirmations={}
			for(const [id,box] of verified)if(box.checked)confirmations[id]=serverById(id).fingerprint
			return ids.length>1?{servers:ids.map(Number),delay:Number(delay.value),confirmations}:
				{id:ids.length?Number(ids[0]):null,confirm:confirmations[ids[0]]||null}
		}}
	}
	function commonRulesOption(body,id){
		const options=make('div','mp-sync-options')
		body.append(options)
		return optionWithHelp(options,'Не использовать общие правила',skipCommon(id),
			'Для каждого клиента этого выхода действуют только его персональные правила для сайтов и IP. Общие правила, включая блокировки, не учитываются.',
			'Если персональных правил нет или ни одно не подошло, трафик идёт через этот выход. Настройки маршрутов в разделе «Если правило не подошло» не учитываются, даже если там выбрано «Напрямую».',
			'Для резерва DNS можно использовать только серверы этого выхода. Если ни один из них не отвечает, сайты по имени могут не открыться.',
			'Настройка действует для Amnezia и Xray. Списки на Keenetic остаются прежними.')
	}
	function editDefault(){
		const body=openEditor('Выход по умолчанию','Для клиентов без подходящего префикса и тех, кому этот выход назначен вручную.')
		const selection=gatewayEditor(db.default,true,update)
		const skip=commonRulesOption(body,'')
		const affected=defaultClients()
		const preview=txt('','mp-info')
		preview.setAttribute('role','status')
		body.append(preview)
		function update(){
			preview.textContent=(affected.length?'Клиенты · '+affected.map(c=>c.name).join(', '):'Клиенты пока не назначены.')+
				(selection.value()?'':' Для основного выхода включится блокировка.')
			preview.classList.toggle('mp-block',!selection.value())
		}
		update()
		editorButtons(bt('Сохранить и применить',()=>applyEditor({op:'default',skipCommonRules:skip.checked,...selection.request()},'Выход по умолчанию сохранён.'),'mp-mainbtn'))
	}
	function editExit(id=null,server=null){
		const old=db.exitProfiles[id]
		const body=openEditor(old?'Изменить выход':'Новый выход')
		const servers=serversForRoute()
		if(!servers.length&&!old){
			body.append(txt('Сначала добавьте сервер.'))
			editorButtons(bt('Добавить сервер',onboard,'mp-mainbtn'))
			return
		}
		const name=input('Название выхода',old?.name||'','text',64,body)
		name.placeholder='Например, Для поездок'
		const initial=old?db.rules[id]:server||servers.find(([key])=>!db.nodes[key].disabled)?.[0]
		const selection=gatewayEditor(initial,false,show)
		const code=input('Префикс · необязательно',old?.prefix?old.prefix+'-':'','text',11,body)
		code.placeholder='Например, WORK-'
		code.setAttribute('aria-describedby','mpl-exit-example')
		const example=make('small','mp-mini')
		example.id='mpl-exit-example'
		code.parentElement.append(example)
		const skip=commonRulesOption(body,id)
		const hint=txt('','mp-info')
		hint.setAttribute('role','status')
		let affected=[]
		const save=bt('Сохранить и применить',()=>{
			applyEditor({op:'exit_save',exitId:id,name:name.value.trim(),prefix:prefix(code.value),skipCommonRules:skip.checked,affected,...selection.request()},'Выход сохранён.')
		},'mp-mainbtn')
		function show(){
			const p=prefix(code.value)
			const sample=p||'WORK'
			example.textContent='С префиксом '+sample+'- клиент '+sample+'-'+sampleName+' получит этот выход автоматически. Оставьте поле пустым для ручного назначения.'
			const conflict=p&&exits().find(([k,v])=>k!==id&&v.prefix===p)
			const invalid=code.value.trim()!==''&&!/^[A-Z][A-Z0-9]{1,9}$/.test(p)
			const matching=c=>Boolean(p&&namePrefix(c.name)===p)
			const changed=db.clients.filter(c=>!c.manual&&(c.exitId===id)!==matching(c))
			affected=changed.map(c=>c.ref).sort()
			save.disabled=!name.value.trim()||!selection.value()||!!conflict||invalid
			const assigned=db.clients.filter(c=>c.manual?c.exitId===id:matching(c))
			const lines=[]
			if(invalid)lines.push('Префикс должен начинаться с буквы и содержать от 2 до 10 латинских букв или цифр.')
			else if(conflict)lines.push('Префикс '+p+'- уже у выхода «'+exitName(conflict[0])+'».')
			else{
				lines.push(assigned.length?'Клиенты · '+assigned.map(c=>c.name).join(', '):'Клиенты пока не назначены.')
				if(changed.length)lines.push('Изменится автоматический выбор')
				for(const c of changed)lines.push(c.name+' → '+(c.exitId===id?'По умолчанию':name.value.trim()||'Новый выход'))
			}
			hint.textContent=lines.join('\n')
			hint.classList.toggle('mp-block',invalid||!!conflict)
		}
		name.oninput=code.oninput=show
		body.append(hint)
		editorButtons(save)
		if(old)editorActions.append(bt('Удалить выход',()=>deleteExit(id),'mp-danger'))
		show()
	}
	function absentOwners(id){
		const present=new Set(db.clients.map(c=>c.ref))
		return Object.entries(db.clientExits||{}).filter(([ref,key])=>
			!present.has(ref)&&(id===undefined||key===id)).map(([ref])=>ref).sort()
	}
	function cleanupExits(refs){
		screen('Назначения без клиента','Выходы',true)
		detail('Этих клиентов нет в списке. Панель проверит профили и подключения Amnezia. Если профиль ещё существует, его назначение сохранится.')
		// У запроса панели лимит 12 КиБ. Подтверждаем только показанную часть.
		const removed=refs.slice(0,300),left=refs.length-removed.length
		if(left)detail('Показано первых '+removed.length+' из '+refs.length+'. Удалятся только назначения ниже. Остальные можно проверить после обновления списка.')
		summary(removed.map(ref=>exitName(db.clientExits[ref])+' · '+ref.slice(0,8)).join('\n'))
		fields.append(bt('Удалить устаревшие назначения',()=>change({op:'exit_cleanup',removed},left?'Показанные назначения удалены. В настройках осталось проверить ещё '+left+'.':'Устаревшие назначения удалены.'),'mp-danger'))
	}
	function deleteExit(id){
		const name=exitName(id),scroll=editor.scrollTop
		const previous=[...editorFields.childNodes],actions=[...editorActions.childNodes]
		const back=()=>{
			openEditor('Изменить выход').append(...previous)
			editorActions.append(...actions)
			editor.scrollTop=scroll
			editorActions.querySelector('.mp-danger').focus({preventScroll:true})
		}
		const clients=db.clients.filter(c=>c.exitId===id)
		const affected=clients.map(c=>c.ref).sort(),removed=absentOwners(id)
		const p=db.exitProfiles[id].prefix
		const body=openEditor('Удалить выход «'+name+'»?',(p?'Префикс '+p+'- также удалится. ':'')+'Серверы, клиенты и правила сайтов сохранятся.')
		if(removed.length&&affected.length+removed.length>400){
			body.append(txt('Сначала проверьте назначения без клиента. Затем откройте выход заново и подтвердите удаление.'))
			editorButtons(bt('Проверить назначения',()=>{closeEditor();cleanupExits(removed)},'mp-mainbtn'),back)
			return
		}
		if(removed.length)body.append(txt('Назначений без клиента — '+removed.length+'. После проверки в Amnezia они удалятся вместе с выходом.'))
		const submit=bt('Подтвердить удаление',()=>applyEditor({op:'exit_delete',exitId:id,confirm:name,affected,removed,replacement:dest?.value},'Выход «'+name+'» удалён.'),'mp-danger')
		let dest
		if(affected.length){
			body.append(txt(clients.map(c=>c.name).join(', ')))
			dest=select('Переназначить клиентов',[['choose','Выберите замену'],...exitOptions(id)],'choose',body)
			const status=make('small','mp-mini')
			dest.parentElement.append(status)
			dest.onchange=()=>{
				submit.disabled=dest.value==='choose'
				status.textContent=submit.disabled?'Выбранный выход закрепится вручную за всеми перечисленными клиентами.':
					'Для всех перечисленных клиентов закрепим выход вручную · '+gatewayLabel(exitTarget(dest.value))+'. Пауза сохранится.'
				status.classList.toggle('mp-block',!submit.disabled&&!exitTarget(dest.value))
			}
			dest.onchange()
		}else body.append(txt('У выхода нет клиентов.'))
		editorButtons(submit,back)
	}
	const exitOptions=skip=>['',...Object.keys(db.rules)].filter(id=>id!==skip).map(id=>[id,exitName(id)])
	function exitServerName(id){
		const key=exitTarget(id)
		if(!key)return 'Блокировка'
		const node=serverById(currentGateway(key,id))
		return node&&!node.disabled?node.name:'Нет доступных серверов'
	}
	function chooseExit(c){
		const body=openEditor(c.name,c.address+' · '+clientType(c)+(c.paused?' · На паузе':''))
		const options=make('div','mp-exit-options')
		const note=txt('','mp-editor-note')
		note.setAttribute('role','status')
		body.append(make('h3','','Основной выход'))
		let choice=c.manual?c.exitId:null
		const lost=c.manual&&c.exitId&&!Object.hasOwn(db.rules,c.exitId)
		if(lost)body.append(txt('Назначенный выход не найден. До выбора нового выхода доступ закрыт.','mp-info mp-block'))
		const save=bt('Сохранить и применить',()=>applyEditor({op:'client_exit',...identity(c),exitId:choice},'Выход клиента «'+c.name+'» сохранён.'),'mp-mainbtn')
		function preview(){
			save.disabled=!!lost&&choice===c.exitId
			note.hidden=save.disabled
			const message=choice===null?'При смене имени выход определится заново.':choice===''?
				'Общий выход сохранится даже при совпадении префикса.':'Выбранный выход важнее префикса и сохранится при смене имени.'
			note.textContent=message+(c.paused?' Пауза сохранится.':'')+(skipCommon(choice??c.autoExit)?
				' Для сайтов действуют только персональные правила.':' Правила для сайтов сохранятся.')
		}
		function radio(key,name,description){
			const label=make('label','mp-exit-radio')
			const box=make('input')
			box.type='radio';box.name='exit';box.value=key===null?'auto':key;box.checked=key===choice
			box.onchange=()=>{choice=key;preview()}
			const text=make('span')
			text.append(make('strong','',name),make('small','mp-mini',description))
			label.append(box,text);options.append(label)
		}
		const automatic=c.autoExit,code=db.exitProfiles[automatic]?.prefix
		const label=exitName(automatic),server=exitServerName(automatic)
		const suffix=label===server||label.endsWith(' · '+server)?'':' · '+server
		radio(null,'Автоматически',(code?'Префикс '+code+'- → ':'')+label+suffix+exitPolicy(automatic))
		options.append(make('div','mp-editor-label','Назначить вручную'))
		for(const [id,name] of exitOptions())radio(id,name,exitServerName(id)+exitPolicy(id))
		body.append(options,note)
		if(db.domainRouting?.enabled)body.append(txt('При смене выхода соединения других клиентов могут ненадолго прерваться.'))
		editorButtons(save)
		preview()
	}
	function editServer(id){
		const node=db.nodes[id],scroll=window.scrollY
		screen('Изменить имя и страну','Серверы')
		say('back','← К серверам')
		function leave(message=''){
			render(message,true)
			window.scrollTo(0,scroll)
			el('servers').querySelector('[data-server="'+id+'"] .mp-server-title')?.focus({preventScroll:true})
		}
		el('back').onclick=()=>leave()
		const name=input('Имя сервера',node.name,'text',32)
		const geo=select('Страна',countries,node.code)
		detail('Страна служит подписью. Подключение, префиксы, правила и статистика сохранятся.')
		const save=bt('Сохранить',()=>task(async()=>{
			const next=name.value.trim()
			if(!next)throw Error('Введите имя сервера.')
			await api({op:'server_edit',id,name:next,code:geo.value})
			db=await api({op:'state'})
			leave(['Изменения сохранены',next,serverCountry(db.nodes[id])].filter(Boolean).join(' · '))
		},'Сохраняю имя и страну…'),'mp-mainbtn')
		name.oninput=geo.onchange=()=>{
			save.disabled=!name.value.trim()||
				(name.value.trim()===node.name&&geo.value===node.code)
		}
		name.oninput()
		fields.append(save)
	}
	function remove(id){
		const s=db.nodes[id],on=assigned(String(id))
		screen('Удалить '+s.name+'?',s.disabled?'Сервер выключен':'Серверы')
		const inOrder=k=>gatewayIds(k).length>1&&gatewayIds(k).includes(String(id))
		const rules=Object.keys(db.rules).filter(p=>inOrder(db.rules[p]))
		if(inOrder(db.default)||rules.length){
			summary('Сначала уберите сервер из списков приоритетов и примените изменения.')
			if(inOrder(db.default))fields.append(bt('Выход по умолчанию',editDefault))
			for(const p of rules)fields.append(bt('Выход «'+exitName(p)+'»',()=>editExit(p)))
			return
		}
		const linked=assignments(id).length>0
		if(linked||dnsReserve(id)){
			const where=[linked?'из правил и резервных выходов':'',dnsReserve(id)?'из раздела «Маршрутизация DNS»':''].filter(Boolean)
			summary('Сначала уберите этот сервер '+where.join(' и ')+', затем сохраните изменения.')
			main('Открыть маршрутизацию',()=>domainEditor({showDns:dnsReserve(id)}))
			return
		}
		let dest,check
		if(on){
			const refs=tags(String(id))
			if(db.default===String(id))refs.push('выход по умолчанию')
			summary('Клиентов по этому маршруту — '+db.clients.filter(v=>v.serverId===String(id)).length+'. Назначения — '+refs.join(', ')+'.')
			const used=tags(String(id)).length>0
			const fallback=used?'Выберите другой сервер':'Заблокировать выход по умолчанию'
			dest=select('После удаления',[['',fallback],...Object.entries(db.nodes).filter(([k,v])=>+k!==id&&!v.disabled).map(([k,v])=>[k,'Переключить на '+v.name])])
			check=make('input');check.type='checkbox'
			const hint=txt('','mp-readout mp-mono');fields.append(hint)
			control('Сверил отпечаток сервера с его консолью',check).parentElement.classList.add('check')
			dest.onchange=()=>{
				const fp=db.nodes[dest.value]?.fingerprint
				hint.textContent=fp||'';check.checked=false
				hint.hidden=check.parentElement.hidden=!fp
			}
			dest.onchange()
			if(used)detail('Выберите замену или сначала удалите связанные выходы на главной странице.')
		}
		const telegramLists=[db.telegram?.watch,db.telegram?.via].filter(ids=>ids?.includes(Number(id)))
		if(telegramLists.length)detail(db.telegram.enabled&&telegramLists.some(ids=>ids.length===1)?
			'Уведомления в Telegram выключатся. Вы удаляете последний выбранный сервер наблюдения или отправки.':
			'Сервер также исчезнет из выбранных серверов Telegram.')
		if(s.imported)detail('Конфиг этого выхода будет удалён из MyProxy.'+(s.subscription?' Остальные серверы подписки сохранятся.':''))
		else detail('Будут удалены локальный туннель и его ключи.'+(s.ssh?' Сохранённый доступ SSH тоже удалится.':'')+' Выходной VPS и подключения других входов сохранятся.')
		let checking=false
		const cleanup=s.cleanup?make('div'):null
		if(cleanup){
			detail('Чтобы убрать связку и на выходном VPS, сохраните команду заранее. После удаления сервера из панели получить эту команду будет нельзя. Выполните её на выходном VPS после удаления.')
			fields.append(cleanup)
		}
		const name=input('Для подтверждения введите '+s.name)
		const submit=bt('Удалить сервер из панели',()=>change({op:'remove',id,confirm:name.value,confirmKey:check?.checked?db.nodes[dest.value]?.fingerprint:null,replacement:dest?.value?+dest.value:null},'Связка '+s.name+' удалена на этом входе.'),'mp-mainbtn')
		const validate=()=>{submit.disabled=checking||name.value!==s.name||!!(dest&&!dest.value&&tags(String(id)).length)}
		name.oninput=validate
		if(dest)dest.addEventListener('change',validate)
		fields.append(submit)
		validate()
		if(cleanup)installerBox('Команда для выходного VPS',s.cleanup,cleanup,'exit',busy=>{checking=busy;validate()})
	}
	// Move, cleanup and IPv6 help don't issue a ticket. Check only when
	// the administrator actually opens the relevant instructions.
	async function installerBox(label,value,parent=fields,kind='exit',busy=()=>{}){
		const box=make('div','mp-install-command')
		parent.append(box)
		async function check(){
			busy(true)
			box.replaceChildren(txt('Проверяю файл на GitHub…'))
			let result
			try{
				result=await api({op:'installer_check',kind})
				if(result.ref!==db.version)throw Error('Версия панели изменилась. Обновите страницу.')
			}catch(e){
				box.replaceChildren(txt(e.message,'mp-error'),bt('Повторить проверку',check))
				return
			}finally{busy(false)}
			if(!box.isConnected)return
			box.replaceChildren()
			if(result.message)box.append(txt(result.message,'mp-backup-warning'))
			if(result.installer==='missing')box.append(updateAction())
			if(['ok','unavailable'].includes(result.installer))copyBox(label,value,box)
		}
		await check()
	}
	function copyBox(label,value,parent=fields){
		const box=make('textarea','mp-copy')
		box.value=value;box.readOnly=true;box.rows=value.length>90?5:2
		control(label,box,parent)
		const copy=bt('Скопировать',async()=>{
			try{await navigator.clipboard.writeText(value);copy.textContent='Скопировано'}
			catch{box.focus();box.select();copy.textContent='Скопируйте выделенный текст'}
		})
		parent.append(copy)
	}
	const clock=t=>new Date(t*1000).toLocaleTimeString('ru-RU')
	const revoke=p=>change({op:'revoke',id:p.id},'Приглашение закрыто.')
	const secondLabel=s=>s.transport==='reverse4'?'IPv6':'обратный IPv4'
	const otherChannel=s=>Object.values(db.nodes).find(v=>!v.imported&&v.ip===s.ip&&
		(v.transport||'ssh6')===(s.transport==='reverse4'?'ssh6':'reverse4'))
	function channelName(s){
		const version=s.transport==='reverse4'?'IPv6':'IPv4'
		const base=s.name.replace(/(?:^|\s+)(?:\(IPv[46]\)|IPv[46])$/i,'').trim()||'VPS'
		const taken=new Set(Object.values(db.nodes).map(v=>v.name.toLowerCase()))
		if(db.pending)taken.add(db.pending.name.toLowerCase())
		for(let i=1;;i++){
			const suffix=' ('+version+')'+(i===1?'':' '+i)
			const name=base.slice(0,32-suffix.length).trimEnd()+suffix
			if(!taken.has(name.toLowerCase()))return name
		}
	}
	function secondChannel(id,invite=false){
		const s=db.nodes[id]
		serverForm(invite,{sourceId:id,owner:s.ownerKey,host:s.ip,name:channelName(s),code:s.code,
			reverse4:s.transport!=='reverse4',port:s.ssh?.port,user:s.ssh?.user,
			via:s.ssh?.via})
	}
	function connectionMode(id){
		const s=db.nodes[id],reverse4=s.transport!=='reverse4'
		const mode=reverse4?'reverse4':'ssh6',label=secondLabel(s)
		screen('Способ подключения',s.name)
		summary(s.ip+' · '+transport(s))
		const other=otherChannel(s)
		if(other){
			detail('Уже настроен '+label+' · '+other.name+'. Оба подключения можно выбрать в одном выходе.')
			main('К серверам',()=>task(()=>load()))
			return
		}
		if(!reverse4&&!db.ingress6){summary(ipv6Issues.no_ingress);return}
		fields.append(row(make('b','','Добавить второй канал'),optionHelp('Добавить второй канал',
			'Текущий туннель продолжит работать. Для нового создаются отдельный номер, порт и ключи.',
			'Чтобы настроить резерв, выберите оба сервера в нужном выходе или правиле.')))
		fields.append(bt('Добавить '+label+' через SSH',()=>secondChannel(id)))
		if(reverse4&&!db.pending)fields.append(bt('Добавить по приглашению',()=>secondChannel(id,true)))
		fields.append(row(make('b','','Сменить способ'),optionHelp('Сменить способ',
			'Заменит транспорт текущего туннеля. Номер, ключи, выходы и правила сохранятся. Во время проверки возможен краткий перерыв.',
			'Команду нужно выполнить на выходном VPS. MyProxy проверит внешний IP через новый канал. При неудачной проверке вернутся прежние настройки.')))
		if(s.disabled){detail('Для смены способа включите сервер.');return}
		if(db.pending){detail('Сначала завершите подключение по коду или отзовите его.');return}
		const pass=adminPassword()
		main('Перейти на '+label,()=>task(async()=>{
			try{ticket(await api({op:'transport_invite',id,mode,password:pass.value},'/api/transfer'))}
			finally{pass.value=''}
		}))
	}
	function paired(n,s){
		const index=s.portPair??n
		return n>0&&Number.isInteger(index)&&index>0&&index<=220&&s.externalPort===54000+index
	}
	function repairReverse(id){
		const s=db.nodes[id]
		if(!s||s.health!=='down'||!s.tunnelDown||s.disabled)return render()
		screen('Восстановить подключение',s.name+' · '+s.ip)
		if(db.pending){
			detail('Сначала завершите подключение по коду или отзовите код.')
			main('К серверам',()=>task(()=>load()))
			return
		}
		fields.append(row(make('b','','Проверка и подбор портов'),optionHelp('Проверка и подбор портов',
			'Сначала MyProxy проверит текущий туннель. Если он отвечает, порты останутся прежними.',
			'Если связи нет, MyProxy проверит свободные пары UDP-портов по очереди на обоих VPS. При переключении возможен короткий перерыв. После него MyProxy проверит IP выхода. При неудачной проверке вернёт прежние настройки.',
			'IP-адрес, номер сервера, ключи и правила сохранятся. Подбор запускается только по вашей команде.')))
		summary('UDP · выход '+s.externalPort+' → вход '+(53200+(s.portPair??id)))
		const methods=[]
		if(s.ssh)methods.push(['ssh','Сохранённый доступ SSH'])
		methods.push(['invite','Команда на выходном VPS'])
		const method=select('Способ восстановления',methods,methods[0][0])
		const area=make('div','mp-stack')
		fields.append(area)
		function draw(){
			area.replaceChildren()
			const ssh=method.value==='ssh'
			if(ssh)area.append(txt('SSH · '+pathLabel(s.ssh.via,true)))
			const unlock=ssh&&s.ssh.locked?separatePassword('Пароль ключа',512,area):null
			const pass=adminPassword('Пароль администратора MyProxy',area)
			area.append(bt(ssh?'Проверить и восстановить':'Получить команду',()=>task(async()=>{
				const operation=ssh?{op:'ssh_repair',keyPass:unlock?.value||''}:{op:'transport_invite',mode:'repair4'}
				const request=api({...operation,id,owner:s.ownerKey,password:pass.value},'/api/transfer')
				pass.value=''
				if(unlock)unlock.value=''
				const answer=await request
				if(answer.working)return load(s.name+' · связь восстановилась, порты не менялись.')
				if(!ssh)return ticket(answer)
				await load(s.name+' · подключение восстановлено. UDP '+(54000+answer.slot)+' → '+(53200+answer.slot)+'.')
			},ssh?'Проверяю связь и подбираю порты UDP…':'Проверяю подключение…'),'mp-mainbtn'))
		}
		method.onchange=draw
		draw()
		if(!s.ssh)fields.append(bt('Настроить доступ SSH',()=>sshSettings(id)))
	}
	function ticket(result){
		const p=result.pending
		db.pending=p
		screen(p.name+' · '+p.ip,p.repair?'Восстановление подключения':p.change?'Переход на '+transport({transport:p.change}):'Обратный IPv4')
		summary('Код действует один раз до '+clock(p.until)+' по времени устройства. После закрытия этой страницы код больше не показывается.')
		detail('В консоли выходного VPS выполните команду от root. Дождитесь запроса кода, затем вставьте его отдельно.')
		if(result.warning)fields.append(txt(result.warning,'mp-backup-warning'))
		copyBox(p.repair?'1. Команда восстановления':p.change?'1. Команда переключения':'1. Команда установки',result.command)
		copyBox('2. Одноразовый код',result.token)
		if(p.change){
			detail(p.repair?'Дождитесь завершения команды и проверьте подключение.':'Дождитесь сообщения «Подключение изменено» в консоли. Затем проверьте результат здесь.')
			main('Проверить подключение',()=>task(async()=>{
				const fresh=await api({op:'state'}),s=fresh.nodes[p.node]
				if(fresh.pending?.id===p.id)throw Error('Ожидаем выполнения команды на выходном VPS.')
				db=fresh
				if(s?.ip!==p.ip||s.transport!==p.change||s.ownerKey!==p.owner)
					return render('Смена подключения не подтверждена. Проверьте сообщение в консоли VPS.')
				if(p.repair){
					if(s.externalPort===p.previous&&s.health!=='up'&&s.health!=='recovering')
						return render('Восстановление не подтверждено. Проверьте сообщение в консоли VPS.')
					return render(s.name+' · '+(s.externalPort===p.previous?'связь восстановилась, порты не менялись.':'новые порты UDP '+s.externalPort+' → '+(53200+s.portPair)+'.'))
				}
				render(s.name+' · '+transport(s)+' · номер и правила сохранены.')
			}))
			fields.append(bt('Отозвать код',()=>revoke(p),'mp-danger'))
			return
		}
		detail('После установки сравните отпечаток из консоли с отпечатком на следующем экране.')
		main('Проверить подключение',()=>task(async()=>{
			db=await api({op:'state'})
			const found=Object.entries(db.nodes).find(([,v])=>v.name===p.name&&v.ip===p.ip&&v.transport==='reverse4')
			if(found){
				screen('Сервер добавлен','Обратный IPv4')
				summary(p.name+' · '+p.ip)
				summary(found[1].fingerprint)
				detail('Сверьте отпечаток с консолью выхода. Сервер можно выбрать в правиле. Действующие назначения сохранены.')
				main('К серверам',()=>render())
			}
			else if(db.pending?.id===p.id)throw Error('Ожидаем регистрацию. Завершите установку на выходе.')
			else render('Приглашение завершилось. Если узел не появился, создайте новое.')
		}))
		fields.append(bt('Отозвать код',()=>revoke(p),'mp-danger'))
	}
	function onboard(){
		if(!el('flow').hidden)render()
		const body=openEditor('Добавить сервер','Способ подключения')
		option('Импорт конфига или подписки','AmneziaWG, Xray или ссылка HTTPS',importServers,false,body)
		option('IPv6 через SSH','Подойдёт IPv4 или IPv6. Перед установкой MyProxy проверит доступность входного сервера по IPv6.',()=>serverForm(false),false,body)
		option('Обратное подключение по IPv4 через SSH','При установке MyProxy подберёт пару портов и проверит обмен UDP в обе стороны.',()=>serverForm(false,{reverse4:true}),false,body)
		if(!db.pending)option('Обратное подключение по приглашению','Запустите команду на выходном VPS. Нужен доступ к панели по HTTPS. Порты UDP подберутся автоматически.',()=>serverForm(true),false,body)
		else body.append(txt('Сначала завершите приглашение для '+db.pending.name+' или отзовите его в списке серверов.'))
		editorActions.append(bt('Отмена',closeEditor,'mp-editor-cancel'))
	}
	const outboundApi=(op,args)=>api({op:'outbound_'+op,...args},'/api/transfer')
	function importServers(){
		screen('Импорт выходных серверов','AmneziaWG и Xray')
		say('back','← К способам подключения')
		el('back').onclick=()=>onboard()
		if(Object.keys(db.nodes).length>=32){detail('Панель уже управляет 32 серверами. Сначала освободите место.');return}
		detail('Выберите файл или вставьте конфиг, ссылку на сервер или HTTPS-подписку. Сначала покажем совместимые серверы.')
		const file=input('Файл конфигурации','','file')
		file.accept='.conf,.json,.txt,.vpn,.awg'
		const source=control('Конфиг или ссылка',make('textarea','mp-domains'))
		const limit=4_000_000
		source.rows=4;source.spellcheck=false;source.autocapitalize='none';source.autocomplete='off'
		source.placeholder='vpn://…\nvless://…\nhttps://…'
		const box=make('div','mp-stack')
		fields.append(box)
		let via=null,known='',pending=null
		function showRoute(value){
			known=value
			box.replaceChildren()
			via=null
			box.hidden=!/^https:\/\//i.test(value)
			if(box.hidden)return
			via=servicePicker('Загружать через','direct',importPurpose,[],box)
			if(value.length>4096)return
			pending=outboundApi('lookup',{source:value}).then(answer=>{
				if(value!==known||!answer.members.length)return
				box.replaceChildren()
				via=()=>answer.via
				option('Загрузка · '+pathLabel(answer.via),'Общая настройка подписки. Серверов · '+answer.members.length,()=>subscriptionPath(answer.members[0]),false,box)
			}).catch(()=>{})
		}
		let lookupTimer
		showRoute('')
		source.oninput=()=>{
			file.value=''
			clearTimeout(lookupTimer)
			const value=source.value.trim()
			lookupTimer=setTimeout(()=>showRoute(value),180)
		}
		file.onchange=()=>{if(file.files[0]){source.value='';clearTimeout(lookupTimer);showRoute('')}}
		detail('Используйте только собственные конфиги или доверенные подписки. Ключи и адрес подписки будут видны в открытой резервной копии.')
		main('Показать серверы',()=>task(async()=>{
			const f=file.files[0]
			if(f&&(!f.size||f.size>limit))throw Error('Выберите непустой файл до 4 МБ.')
			const raw=(f?await f.text():source.value).trim()
			if(!raw||utf8(raw).length>limit)throw Error('Вставьте конфиг или ссылку до 4 МБ.')
			clearTimeout(lookupTimer)
			if(known!==raw){
				showRoute(raw)
				if(via&&!f){
					box.append(txt('Выберите способ загрузки и нажмите «Показать серверы».','mp-info'))
					return
				}
			}
			if(pending)await pending
			if(f&&via){
				source.value=raw;file.value=''
				box.append(txt('В файле ссылка на подписку. Выберите способ загрузки и нажмите «Показать серверы».','mp-info'))
				return
			}
			const preview=await outboundApi('preview',{source:raw,via:via?via():'direct'})
			file.value=source.value=''
			importPreview(preview)
		},'Читаю конфигурацию…'))
	}
	function importPreview({token,items,subscription}){
		screen('Выберите серверы',subscription?'Подписка':'Импорт конфигурации')
		say('back','← К импорту')
		el('back').onclick=importServers
		if(!items?.length){detail('Нет поддерживаемых серверов. Проверьте источник.');return}
		detail('Укажите имена серверов. Страна нужна только для подписи. Каждый сервер подключится отдельно. Действующие маршруты сохранятся.')
		if(subscription)detail('Раз в сутки MyProxy проверит выбранные серверы по этой ссылке. Если один из них исчезнет, текущие настройки сохранятся.')
		const rows=make('div','mp-import-rows')
		const existing=()=>new Set(Object.values(db.nodes).map(v=>v.name.toLowerCase()))
		const taken=existing()
		const selected=[]
		const installed=new Set(Object.values(db.nodes).map(s=>s.uid).filter(Boolean))
		const already=item=>item.already||installed.has(item.uid)
		const free=items.filter(item=>!already(item)).length
		const capacity=32-Object.keys(db.nodes).length
		const search=items.length>6?input('Поиск по имени или адресу','','search',260):null
		const status=txt('')
		status.setAttribute('role','status')
		const submit=bt('',()=>task(async()=>{
			const occupied=existing(),add=[]
			for(const item of selected){
				if(!item.box.checked)continue
				const name=item.name.value.trim(),code=item.country.value
				const fail=(field,message)=>{
					field.scrollIntoView({block:'center'})
					item.warning.hidden=false
					item.warning.textContent=message
					throw Error(message)
				}
				if(!/^[A-Za-zА-Яа-яЁё0-9 _.()-]{1,32}$/.test(name))fail(item.name,'Для имени используйте буквы, цифры, пробел, точку, дефис, подчёркивание и круглые скобки.')
				if(occupied.has(name.toLowerCase()))fail(item.name,'Имя «'+name+'» уже занято. Выберите другое.')
				occupied.add(name.toLowerCase())
				add.push({uid:item.uid,name,code})
			}
			if(!add.length)throw Error('Отметьте хотя бы один сервер.')
			const result=await outboundApi('add',{token,items:add})
			await load('Добавлено серверов · '+result.added.length+'. Их можно выбрать в правилах. Действующие назначения сохранены.')
		},'Подготавливаю выходы. При первом импорте потребуется время на установку…'),'mp-mainbtn')
		const refresh=()=>{
			const count=selected.filter(x=>x.box.checked).length
			const term=search?.value.trim().toLowerCase()||''
			let hidden=0
			for(const item of selected){
				item.box.disabled=item.already||!item.box.checked&&count>=capacity
				item.section.hidden=!!term&&!item.box.checked&&!item.filter.includes(term)
				if(item.section.hidden)hidden++
			}
			status.hidden=!hidden&&free<=capacity
			status.textContent=count>=capacity?'Достигнут лимит в 32 сервера. Снимите отметку, чтобы выбрать другой сервер.':
				hidden===items.length?'Серверов не найдено.':'Выбрано '+count+'. Можно добавить ещё '+(capacity-count)+'.'
			submit.textContent='Добавить'+(count?' · '+count:'')
			submit.disabled=!count||count>capacity
		}
		for(const [i,item] of items.entries()){
			const section=make('div','mp-import-row')
			const label=make('label','mp-choice')
			const box=make('input')
			box.type='checkbox';box.checked=items.length===1&&!already(item)
			const text=make('span')
			const base=item.label||item.host
			text.append(make('b','',base),make('small','',importKind(item.kind)+' · '+item.host+':'+item.port))
			label.append(box,text)
			const edits=make('div','mp-formgroup')
			if(already(item)){
				box.disabled=true
				text.append(make('small','mp-ready','Уже добавлен'))
			}
			const name=control('Имя сервера',make('input'),edits)
			name.autocomplete='off';name.maxLength=32
			const short=base.replace(/[^A-Za-zА-Яа-яЁё0-9 _.()-]+/g,' ').trim().slice(0,32).trim()||importKind(item.kind)+'-'+(i+1)
			let unique=short
			for(let k=2;taken.has(unique.toLowerCase());k++)unique=short.slice(0,31-String(k).length)+'-'+k
			taken.add(unique.toLowerCase())
			name.value=unique
			const geo=make('select')
			control('Страна',geo,edits)
			box.onchange=()=>{
				edits.hidden=!box.checked
				if(box.checked&&!geo.options.length)for(const [k,v] of countries)geo.add(new Option(v,k))
				refresh()
			}
			const warning=txt('','mp-block')
			warning.hidden=true
			name.oninput=geo.onchange=()=>{warning.hidden=true}
			const filter=[base,item.host,importKind(item.kind)].join(' ').toLowerCase()
			selected.push({uid:item.uid,box,name,country:geo,section,filter,warning,already:already(item)})
			section.append(label,edits,warning)
			rows.append(section)
			edits.hidden=true
			if(box.checked)box.onchange()
		}
		if(search)search.oninput=refresh
		refresh()
		fields.append(status,rows)
		if(free)fields.append(submit)
		else detail('Все серверы уже есть в панели.')
	}
	function subscriptionPath(id){
		const server=db.nodes[id],members=server.subscriptionMembers||[id]
		screen('Способ загрузки подписки',server.name)
		summary('Серверов в подписке · '+members.length)
		if(server.subscriptionIssue&&!server.subscriptionChecking)fields.append(txt('Не удалось проверить подписку. Прежние настройки сохранены.','mp-readout mp-block'))
		const via=servicePicker('Загружать через',server.subscriptionVia,importPurpose,members)
		main('Сохранить для всех серверов подписки',()=>task(async()=>{
			const answer=await outboundApi('path',{id,via:via()})
			await load('Способ загрузки сохранён. Серверов в подписке · '+answer.count,true)
		}))
	}
	function repairSubscription(id){
		const server=db.nodes[id]
		const endpoint=r=>(r.host.includes(':')?'['+r.host+']':r.host)+':'+r.port
		function menu(){
			const body=openEditor('Восстановить подключение',server.name+' · '+server.ip)
			const actions=make('div','mp-router-menu')
			function action(title,glyph,fn,...help){
				const line=make('div','mp-router-row')
				const button=bt('',fn,'mp-router-action')
				button.append(icon(glyph),make('span','',title))
				line.append(button,optionHelp(title,...help))
				actions.append(line)
			}
			action('Проверить текущий профиль','refresh-icon',()=>verify(null,menu),
				'MyProxy заново узнает IP сервера по его домену и проверит подключение с сохранёнными ключами. Это работает и без доступа к подписке.',
				'Если адрес прежний, после проверки можно перезапустить этот сервер. Если он изменился, вы увидите оба адреса до сохранения.')
			action('Выбрать локацию из подписки','globe',()=>task(async()=>{
				locations(await outboundApi('locations',{id}))
			},'Загружаю локации…'),
				'Загрузка · '+pathLabel(server.subscriptionVia)+'. Будут показаны совместимые профили из сохранённой подписки.',
				'После проверки вы сможете заменить профиль только этого сервера. Номер, название, флаг и правила сохранятся. Название и страну можно изменить в меню сервера.')
			body.append(actions)
			editorActions.append(bt('Отмена',closeEditor,'mp-editor-cancel'))
		}
		function locations(data,query='',selected='',scroll=0){
			const body=openEditor('Выбор локации',server.name+' · '+importKind(server.imported))
			const search=input('Поиск по названию или адресу',query,'text',256,body)
			const list=make('div','mp-exit-options mp-location-list')
			list.setAttribute('role','radiogroup')
			list.setAttribute('aria-label','Локации из подписки')
			const empty=txt('Ничего не найдено')
			const next=bt('Проверить подключение',()=>{
				const pos=list.scrollTop
				verify({token:data.token,uid:selected},()=>locations(data,search.value,selected,pos))
			},'mp-mainbtn')
			function filter(){
				list.replaceChildren()
				next.disabled=true
				const pattern=search.value.trim().toLowerCase()
				for(const item of data.items){
					if(!(item.label+' '+endpoint(item)).toLowerCase().includes(pattern))continue
					const line=make('label','mp-exit-radio')
					const box=make('input'),text=make('span')
					box.type='radio';box.name='location';box.value=item.uid
					box.disabled=item.already
					box.checked=!item.already&&item.uid===selected
					if(box.checked)next.disabled=false
					box.onchange=()=>{selected=item.uid;next.disabled=false;notice('editor-error','')}
					const info=[endpoint(item)]
					if(item.already)info.push('Уже добавлен')
					else if(item.current)info.push('Текущая локация')
					if(item.copies>1)info.push('Одинаковых записей · '+item.copies)
					text.append(make('strong','',item.label),make('small','',info.join(' · ')))
					line.append(box,text);list.append(line)
				}
				empty.hidden=!!list.childElementCount
				list.scrollTop=0
			}
			body.append(list,empty)
			search.oninput=filter
			editorButtons(next,menu)
			filter()
			list.scrollTop=scroll
		}
		function verify(selection,back){
			return task(async()=>{
				const r=await outboundApi(selection?'verify_profile':'verify_ip',{id,...selection})
				const body=openEditor('Проверка подключения',server.name)
				const profile=make('div','mp-keenetic-info')
				profile.append(make('strong','',r.label),make('small','',endpoint(r)))
				body.append(profile,txt('IP подключения · '+r.oldIp+(r.ip===r.oldIp?' (без изменений)':' → '+r.ip),'mp-readout'),
					txt('IP выхода в интернет · '+r.external,'mp-ready'),
					txt(r.dns?'DNS отвечает':'DNS не ответил. Сайты могут не открываться.',r.dns?'mp-ready':'mp-block'))
				if(r.disabled&&r.same){
					body.append(txt('Профиль работает. Чтобы подключиться, включите сервер в списке.','mp-editor-note'))
					editorButtons(bt('Готово',closeEditor,'mp-mainbtn'),back)
					return
				}
				body.append(txt(r.disabled?'Сервер останется выключенным.':r.same?'Перезапустится только этот сервер.':'Изменится только этот сервер. Его номер, имя и правила сохранятся.','mp-editor-note'))
				const button=bt(r.disabled?'Сохранить':r.same?'Перезапустить':'Применить',()=>task(async()=>{
					await outboundApi('replace',{id,token:r.token,confirm:true})
					closeEditor()
					const msg=r.disabled?'Профиль сохранён. Сервер выключен.':r.same?'Сервер перезапущен.':'Подключение обновлено.'
					await load(msg,true)
				},'Применяю проверенные настройки…'),'mp-mainbtn')
				editorButtons(button,back)
			},'Проверяю интернет и DNS…')
		}
		menu()
	}
	function refreshSubscription(id){
		screen('Обновить из подписки?',db.nodes[id].name)
		summary('Загрузка · '+pathLabel(db.nodes[id].subscriptionVia))
		option('Восстановить подключение','Проверить IP или выбрать другую локацию',()=>repairSubscription(id))
		option('Способ загрузки подписки','Для всех серверов этой подписки',()=>subscriptionPath(id))
		detail('Проверка запускается автоматически раз в сутки. При ошибке MyProxy повторит её через час. Срок оплаты не меняется.')
		detail('Если настройки изменились, MyProxy проверит новые подключения перед заменой. Связь может ненадолго прерваться. При ошибке останутся прежние настройки.')
		main('Обновить сейчас',()=>task(async()=>{
			const result=await outboundApi('refresh',{id})
			await load(result.added?.length===0?'В подписке нет изменений.':'Серверы подписки обновлены.',true)
		},'Проверяю подписку…'))
	}
	const ipv6Issues={
		no_ingress:'У входного сервера MyProxy нет исходящего IPv6. Сначала проверьте его сеть или подключите выход через IPv4.',
		no_address:'На выходном VPS нет готового публичного IPv6. Проверьте назначение адреса у хостера и в системе.',
		tentative:'VPS ещё проверяет свой IPv6. Подождите несколько секунд и повторите проверку.',
		duplicate:'Система обнаружила конфликт IPv6 на VPS. Уточните адрес у хостера.',
		missing_gateway:'На VPS есть IPv6, но нет маршрута по умолчанию и пути до входа MyProxy. Проверьте шлюз в консоли VPS.',
		no_route:'Путь до входа MyProxy по IPv6 недоступен. Проверьте таблицы маршрутизации и сетевые правила VPS.',
		invalid_source:'Маршрут до MyProxy найден, но у него нет подходящего исходящего IPv6. Проверьте адрес интерфейса на VPS.',
		no_reply:'Маршрут есть, но вход MyProxy не ответил на ping по IPv6. Возможно, на пути запрещён ping. Это не позволяет судить о работе туннеля.',
		no_ping:'Маршрут есть, но на VPS нет команды ping для проверки связи по IPv6.',
		check_failed:'Не удалось проверить IPv6. Проверьте доступность Python 3 и команды ip на VPS.'
	}
	function ipv6Help(parent){
		if(!db.ipv6Command)return
		const help=make('details','mp-ip-help')
		help.append(make('summary','','Проверить IPv6 в консоли VPS'))
		help.append(txt('Откройте консоль выходного VPS у хостера или подключитесь к нему по SSH через IPv4. Выполните команду от root. Команда загрузит утилиту для установленной версии MyProxy и проверит её контрольную сумму.'))
		const slot=make('div')
		help.append(slot)
		help.ontoggle=()=>{
			if(help.open&&!slot.childElementCount)installerBox('Команда для выходного VPS',db.ipv6Command,slot,'ipv6')
		}
		help.append(txt('Сначала утилита только проверит сеть. Если найдёт однозначный шлюз, предложит временный маршрут до MyProxy. Для изменения маршрута всего VPS она отдельно попросит подтверждение. Enter отменяет действие. После исправления вернитесь сюда и повторите проверку.'))
		parent.append(help)
	}
	function ipv4Options(parent,q,clear=()=>{}){
		const over6=q.host.includes(':')
		const draft={name:q.name,code:q.code,host:over6?'':q.host,port:q.port,user:q.user,via:q.via}
		if(!q.reverse4)option('Обратное подключение по IPv4 через SSH','Понадобится публичный IPv4. Туннель будет работать по UDP без промежуточного сервера.',()=>{
			clear();serverForm(false,{...draft,reverse4:true})
		},false,parent)
		if(over6&&db.ingress6)option('Войти по SSH через IPv4','Укажите IPv4 этого же VPS и заново сверьте отпечаток. Туннель по-прежнему будет работать по IPv6.',()=>{
			clear();serverForm(false,{...draft,ssh4:true})
		},false,parent)
		if(db.pending)parent.append(txt('Для обратного подключения сначала завершите или отзовите приглашение для '+db.pending.name+'.'))
		else option('Продолжить по IPv4','VPS сам подключится к MyProxy по IPv4. В консоли VPS нужно будет выполнить команду и ввести одноразовый код.',()=>{
			clear();serverForm(true,draft)
		},false,parent)
	}
	function serverForm(reverse,draft={}){
		const reverse4=!!draft.reverse4
		const source=db.nodes[draft.sourceId]
		screen(source?'Добавить '+secondLabel(source):'Новый выходной VPS',
			source?source.name:reverse?'Обратное подключение по IPv4':'1 из 2 · Подключение')
		if(draft.sourceId!==undefined&&(!source||source.ip!==draft.host||source.ownerKey!==draft.owner||
			(source.transport==='reverse4')===reverse4||otherChannel(source))){
			summary('Подключения изменились. Откройте сервер заново.')
			return
		}
		if(source&&db.pending?.ip===source.ip&&(db.pending.change||'reverse4')===(reverse4?'reverse4':'ssh6')){
			summary('Для этого подключения уже создано приглашение. Завершите установку или отзовите код в списке серверов.')
			return
		}
		if(!reverse&&!reverse4&&!db.ingress6){
			summary(source?'У входного сервера MyProxy нет исходящего IPv6. Проверьте его сеть.':ipv6Issues.no_ingress)
			if(!source)ipv4Options(fields,{...draft,host:draft.host||''})
			main('Повторить проверку',()=>task(async()=>{db=await api({op:'state'});serverForm(false,draft)}))
			return
		}
		if(source){
			const info=make('div','mp-tg-label')
			info.append(make('b','','Второй канал · '+source.ip),optionHelp('Второй канал',
				'Текущее подключение ('+transport(source)+') и правила сохранятся. У второго канала будут свои номер, порты и ключи.',
				'Для автоматического резерва добавьте оба канала в нужный выход и расставьте их в порядке приоритета.'))
			fields.append(info)
		}
		const identity=source?make('div','mp-formgroup'):fields
		if(source)fields.append(identity)
		const geo=select('Страна',countries,draft.code||'',identity)
		const name=input('Имя сервера',draft.name||'','text',32,identity)
		name.placeholder='Название для панели'
		const stored=source?.ownerKey&&source.ssh
		const saved=stored&&!reverse&&!draft.manual
		let port,user,via
		if(source){
			const choices=[]
			if(stored)choices.push(['saved','Сохранённый доступ SSH'])
			choices.push(['manual',stored?'Другой доступ SSH':'Ввести данные SSH'])
			if(reverse4&&!db.pending)choices.push(['invite','По приглашению'])
			if(choices.length>1){
				const method=select('Способ установки',choices,reverse?'invite':saved?'saved':'manual')
				method.onchange=()=>{
					serverForm(method.value==='invite',{...draft,manual:method.value==='manual',code:geo.value,name:name.value,
						port:port?.value??draft.port,user:user?.value??draft.user,via:via?via({draft:true}):draft.via})
				}
			}
		}
		if(reverse){
			const host=source?null:input('Публичный IPv4 выходного VPS',draft.host||'')
			detail('Одноразовый код будет привязан к этому адресу на 10 минут. Нужны Linux x86_64, systemd, TUN и прямой публичный IPv4.')
			main('Создать приглашение',()=>task(async()=>ticket(await api({op:'invite',host:source?source.ip:host.value.trim(),code:geo.value,name:name.value.trim()})),'Проверяю установщик на GitHub…'))
			return
		}
		if(saved){
			const access=make('div','mp-tg-label mp-ssh-summary')
			access.append(make('span','',stored.user+'@'+source.ip+':'+stored.port+' · '+sshKind(stored.kind)),
				optionHelp('Сохранённый доступ SSH',
					'Для установки MyProxy подключится по IPv4 этого VPS и сверит отпечаток SSH до входа. Пароль или ключ останется на сервере.',
					'Если изменились пользователь, порт или ключ сервера, выберите «Другой доступ SSH».'))
			fields.append(access)
			via=sshPicker(draft.via,[draft.sourceId])
			const options=make('div','mp-sync-options mp-tg-enable')
			const remember=optionWithHelp(options,'Сохранить доступ SSH',true,
				'У второго канала будет своя зашифрованная запись. Удаление первого канала её не затронет. В открытой копии JSON будет виден пароль или закрытый ключ.')
			fields.append(options)
			const unlock=stored.locked?separatePassword('Пароль ключа',512):null
			const admin=adminPassword('Пароль администратора MyProxy')
			installActions(reverse4,true,allowUnverified=>{
				if(!admin.value)throw Error('Введите пароль администратора MyProxy.')
				if(unlock&&!unlock.value)throw Error('Введите пароль закрытого ключа SSH.')
				const request=api({op:'channel_add',id:draft.sourceId,owner:draft.owner,reverse4,via:via(),
					code:geo.value,name:name.value.trim(),remember:remember.checked,allowUnverified,
					password:admin.value,keyPass:unlock?.value||''},'/api/transfer')
				admin.value=''
				if(unlock)unlock.value=''
				return request
			})
			return
		}
		const host=source?null:input(reverse4?'Публичный IPv4 выходного VPS':draft.ssh4?'IPv4 этого же VPS для SSH':'Публичный IPv4 или IPv6 для SSH',draft.host||'')
		if(!source)detail(reverse4?'Выходной VPS будет подключаться к входному по IPv4. Для работы туннеля нужен двусторонний обмен UDP.':'Можно указать IPv4 даже при проблемах с IPv6. По SSH MyProxy проверит маршрут с этого VPS до '+db.ingress6+'.')
		port=input('Порт SSH',String(draft.port||22),'text',5);port.inputMode='numeric'
		user=input('Пользователь с правами root или sudo -n',draft.user||'root','text',31)
		via=sshPicker(draft.via,source?[draft.sourceId]:[])
		if(!reverse4&&!source){
			const help=make('details','mp-ip-help')
			help.append(make('summary','','Как узнать IPv6 на Debian или Ubuntu?'))
			help.append(txt('Выполните команду на выходном VPS. Вставьте полученный адрес без скобок и длины сети. Если адреса нет, для SSH укажите IPv4.'))
			copyBox('Команда для проверки IPv6','ip -6 route get '+db.ingress6+" | awk '{for (i=1;i<NF;i++) if ($i==\"src\") {print $(i+1); exit}}'",help)
			fields.append(help)
			ipv6Help(fields)
		}
		detail('Нужен Debian 13 x86_64 с Python 3, systemd, TUN и публичным IPv4.')
		const options=make('div','mp-stack')
		main('Получить отпечаток SSH',()=>task(async()=>{
			options.replaceChildren()
			const q={host:source?source.ip:host.value.trim(),port:Number(port.value),user:user.value.trim(),code:geo.value,name:name.value.trim(),via:via(),reverse4}
			if((draft.ssh4||reverse4)&&q.host.includes(':'))throw Error('Укажите IPv4 этого же VPS.')
			let key
			try{key=await api({op:'fingerprint',host:q.host,port:q.port,via:q.via,reverse4})}
			catch(e){
				if(e instanceof MissingReply)throw e
				options.append(txt(e.message,'mp-backup-warning'))
				if(q.host.includes(':'))options.append(txt('По IPv6 не удалось получить отпечаток SSH. MyProxy ещё не проверял сеть на VPS.'))
				if(!source)ipv4Options(options,q)
				options.scrollIntoView({block:'nearest'})
				return
			}
			screen('Подтверждение VPS','2 из 2 · Проверка и установка')
			if(source){
				say('back','← К параметрам канала')
				el('back').onclick=()=>serverForm(false,{...draft,...q})
			}
			summary(q.name+(q.code?' · '+country(q.code):'')+' · '+q.user+'@'+q.host+' · '+q.port+(key.viaName?' · через '+key.viaName:''))
			detail(reverse4?'Сверьте отпечаток ключа с консолью хостинга. MyProxy установит AmneziaWG и настроит обратное подключение по IPv4.':'Сверьте отпечаток ключа с консолью хостинга. После успешной проверки IPv6 MyProxy установит AmneziaWG и настроит туннель.')
			fields.append(txt(key.algorithm+' · '+key.fingerprint,'mp-readout mp-mono'))
			const agree=make('input');agree.type='checkbox'
			control('Отпечаток совпадает. Это мой VPS.',agree).parentElement.classList.add('check')
			const login=sshInput()
			const remember=toggle('Сохранить доступ SSH','На сервере пароль или ключ хранится зашифрованным. В открытой копии он будет виден. Снимите галочку для разового входа.',true)
			if(!reverse4)detail('Если проверка не пройдёт, установка остановится. MyProxy не меняет шлюз IPv6 по SSH.')
			installActions(reverse4,!!source,allowUnverified=>{
				if(!agree.checked)throw Error('Сверьте и подтвердите отпечаток SSH.')
				return api({...q,op:'add',checkIPv6:!reverse4,allowUnverified,fingerprint:key.fingerprint,remember:remember.checked,...login.read()})
			},login.clear,q)
		}))
		fields.append(options)
	}
	function installActions(reverse4,second,send,clear=()=>{},q=null){
		const result=make('div','mp-stack')
		result.setAttribute('aria-live','polite')
		const start=bt(reverse4?'Подключить по IPv4':'Проверить IPv6 и добавить',()=>install(false),'mp-mainbtn')
		fields.append(start,result)
		function install(allowUnverified){
			return task(async()=>{
				const request=send(allowUnverified)
				result.replaceChildren()
				let answer
				try{answer=await request}
				catch(e){
					clear()
					if(e instanceof MissingReply)throw Error(e.message+' Проверьте список серверов перед повторной установкой.')
					result.append(txt(e.message,'mp-backup-warning'))
					if(!second)ipv4Options(result,q,clear)
					result.scrollIntoView({block:'nearest'})
					return
				}
				if(answer.ipv6){
					const reason=answer.ipv6.status
					start.textContent='Повторить проверку и добавить'
					result.append(make('b','','Установка не началась'),txt(ipv6Issues[reason]||ipv6Issues.check_failed,'mp-readout'))
					if(reason!=='no_ingress')ipv6Help(result)
					if(reason==='no_reply'||reason==='no_ping'){
						option('Продолжить по IPv6 без ответа на ping','Только если вы уверены, что IPv6 работает. После установки проверьте IP выхода.',()=>install(true),false,result)
					}
					if(!second)ipv4Options(result,q,clear)
					result.scrollIntoView({block:'nearest'})
					return
				}
				clear()
				if(!Number.isInteger(answer.added))throw Error('Установка не подтверждена. Проверьте список серверов.')
				await load(second?'Второй канал добавлен. Для автоматического резерва выберите оба канала в нужном выходе.':
					'Сервер добавлен. Проверьте IP выхода перед назначением маршрутов.')
				if(second)el('servers').querySelector('[data-server="'+answer.added+'"]')?.scrollIntoView({block:'nearest'})
			},reverse4?'Подбираю порты UDP и настраиваю обратное подключение…':'Проверяю IPv6. При успехе начнётся установка…')
		}
	}
	function sshKind(kind){return ({password:'пароль',key:'ключ',certificate:'ключ и сертификат'})[kind]||'доступ'}
	function moveExit(id){
		const s=db.nodes[id]
		screen('Переезд',s.name)
		summary(s.name+' → '+(db.endpoint?.ip||location.hostname))
		fields.append(txt('После переключения старый вход потеряет этот канал. Остальные каналы на выходном VPS сохранятся.','mp-backup-warning'))
		if(s.ssh&&paired(id,s)){
			detail('MyProxy подключится по SSH к '+s.ssh.host+' и переключит только этот туннель на новый вход.')
			const unlock=s.ssh.locked?separatePassword('Пароль ключа',512):null
			const pass=adminPassword()
			const confirm=input('Для подтверждения введите '+s.name)
			main('Переключить через SSH',()=>task(async()=>{
				if(confirm.value!==s.name)throw Error('Введите имя выходного сервера.')
				await api({op:'ssh_move',id,password:pass.value,keyPass:unlock?.value||'',confirm:confirm.value},'/api/transfer')
				await load(s.name+' · выход подтвердил переключение. Проверьте внешний IPv4 кнопкой «Проверить».')
			},'Переключаю выбранный канал…'))
			fields.append(make('h2','mp-divider','Вручную через терминал'))
		}else if(paired(id,s))fields.append(bt('Настроить доступ SSH',()=>sshSettings(id)))
		detail('Выполните команду на выходном VPS от root. Сверьте адрес нового входа, подтвердите MOVE и проверьте внешний IPv4.')
		installerBox('Команда переключения',s.move)
	}
	function sshInput({confirmAdmin=false,fullAccess=false,parent=fields}={}){
		const field=input(fullAccess?'Пароль сервера или закрытый SSH-ключ':'Пароль или закрытый SSH-ключ','','password',10240,parent)
		const hint=txt('Вставьте пароль или весь ключ со строками BEGIN и END. Можно выбрать файл ключа.')
		const file=make('input');file.type='file';file.hidden=true
		const pick=bt('Выбрать файл ключа',()=>file.click(),fullAccess?'mp-switch':'mp-edit')
		const formats='ED25519 в OpenSSH или RSA в PEM'
		const keyError='Нужен закрытый ключ '+formats+' без парольной фразы. Вставьте его целиком, от BEGIN до END.'
		if(fullAccess){
			function sample(label,header){
				const block=make('p','mp-key-sample',label)
				block.append(make('code','','-----BEGIN '+header+'-----'))
				return block
			}
			const line=make('div','mp-tg-label')
			hint.id='mpl-admin-key-hint'
			field.setAttribute('aria-describedby',hint.id)
			line.append(hint,optionHelp('Формат SSH-ключа',
				'Выберите файл до 10 КиБ или вставьте закрытый ключ без парольной фразы целиком, включая строки BEGIN и END.',
				sample('ED25519 · OpenSSH','OPENSSH PRIVATE KEY'),
				sample('RSA · PEM','RSA PRIVATE KEY'),
				sample('ED25519 или RSA · PEM PKCS#8','PRIVATE KEY'),
				'Первая строка показывает формат. MyProxy проверит тип ключа и доступ к серверу. Файлы .pub, .ppk и сертификаты SSH не подойдут.'))
			parent.append(row(pick,file),line)
		}else parent.append(row(pick,file),hint)
		const unlock=input('Пароль ключа, если есть','','password',512,parent)
		if(confirmAdmin)field.dataset.bwignore=unlock.dataset.bwignore='true'
		const help=txt('Пароль ключа не сохраняется. Если хостинг выдал SSH-сертификат, вставьте его с новой строки после закрытого ключа.')
		parent.append(help)
		let pasted='',generation=0
		const errorId=fullAccess?'editor-error':'error'
		const keyLike=s=>/^\s*(?:-+BEGIN|PuTTY-User-Key-File-|(?:ssh|ecdsa|sk)-\S+\s+AAAA)/.test(s)||s.includes('PRIVATE KEY')||/[\n\r]/.test(s.trim())
		function refresh(){
			const key=keyLike(pasted||field.value)
			unlock.parentElement.hidden=help.hidden=fullAccess||!key
			if(!key)unlock.value=''
			if(fullAccess){
				hint.textContent=key?'Выбран закрытый ключ. Проверим формат и доступ по SSH.':formats+' без парольной фразы.'
				return
			}
			hint.textContent=key?'Выбран SSH-ключ. Для входа нужен закрытый ключ. Файла .pub недостаточно.':
				field.value?'Вход по паролю SSH.':'Вставьте пароль или весь ключ со строками BEGIN и END. Можно выбрать файл ключа.'
		}
		function accept(s){
			if(utf8(s).length>10240)throw Error('Ключ должен занимать не более 10 КиБ.')
			const value=fullAccess?s.trim().replace(/\r\n?/g,'\n')+'\n':s.trim()
			if(fullAccess&&!/^-----BEGIN ((?:OPENSSH |RSA )?PRIVATE KEY)-----\n[A-Za-z0-9+/=\n]+\n-----END \1-----\n$/.test(value))throw Error(keyError)
			pasted=value
			field.value='•'.repeat(16)
			unlock.value='';refresh()
		}
		// Password inputs drop newlines. Keep the pasted text only in this form's closure.
		field.onpaste=e=>{
			const s=e.clipboardData.getData('text/plain')
			if(!keyLike(s))return
			e.preventDefault()
			try{generation++;accept(s);notice(errorId,'')}catch(err){clear();notice(errorId,err.message)}
		}
		field.oninput=()=>{generation++;pasted='';refresh()}
		field.onfocus=()=>{if(pasted)field.select()}
		file.onchange=async()=>{
			const f=file.files[0]
			if(!f)return
			clear()
			const attempt=generation
			try{
				if(!f.size||f.size>10240)throw Error()
				const s=await f.text()
				if(attempt!==generation||!field.isConnected)return
				if(!s.trimStart().startsWith('-----BEGIN '))throw Error()
				accept(s)
				notice(errorId,'')
			}catch{if(attempt===generation&&field.isConnected)notice(errorId,fullAccess?keyError:'Выберите закрытый SSH-ключ в формате OpenSSH или PEM до 10 КиБ. Файл .pub не подойдёт.')}
		}
		function clear(){generation++;pasted=field.value=file.value=unlock.value='';refresh()}
		refresh()
		return {clear,read(){
			const credential=pasted||field.value
			if(!credential)throw Error('Введите пароль сервера или вставьте закрытый SSH-ключ.')
			if(fullAccess&&keyLike(credential)&&!pasted)throw Error(keyError)
			if(keyLike(credential)&&!credential.trimStart().startsWith('-----BEGIN '))throw Error('Вставьте закрытый ключ SSH целиком. Одного сертификата или .pub недостаточно.')
			if(utf8(credential).length>10240)throw Error('Проверьте размер SSH-ключа.')
			return {credential,keyPass:unlock.value}
		}}
	}
	function sshSettings(id,edit=false){
		const s=db.nodes[id],stored=s.ssh
		screen('Доступ SSH',s.name)
		const auth=(request,pass)=>api({...request,id,password:pass.value},'/api/transfer')
		if(stored&&!edit){
			summary(stored.user+'@'+stored.host+' · порт '+stored.port+' · '+sshKind(stored.kind))
			if(s.sshIssue)fields.append(txt('Ошибка подключения по SSH. Проверьте доступ и выбранные серверы.','mp-readout mp-block'))
			const via=sshPicker(stored.via,[Number(id)])
			fields.append(txt(stored.fingerprint,'mp-readout mp-mono'))
			detail('Доступ хранится в зашифрованном виде. Проверка выполняет вход без запуска команд.')
			const unlock=stored.locked?separatePassword('Пароль ключа',512):null
			const admin=adminPassword()
			main('Проверить и сохранить способ подключения',()=>task(async()=>{
				const answer=await auth({op:'ssh_test',via:via(),keyPass:unlock?.value||''},admin)
				await load(s.name+' · вход по SSH проверен'+(answer.viaName?' через '+answer.viaName:'')+'. Способ подключения сохранён.')
			},'Проверяю вход по SSH…'))
			fields.append(bt('Изменить доступ',()=>sshSettings(id,true)),bt('Удалить сохранённый доступ',()=>{
				screen('Удалить доступ SSH?',s.name)
				detail('Исчезнет запись в MyProxy. Пароль и ключи на VPS, старые копии и работа туннеля сохранятся.')
				const pass=adminPassword()
				main('Удалить доступ из MyProxy',()=>task(async()=>{
					await auth({op:'ssh_forget',confirm:s.name},pass)
					await load(s.name+' · доступ SSH удалён из панели.')
				}))
			},'mp-danger'))
			return
		}
		detail('Проверим вход и сохраним доступ для этого VPS. Туннель и маршруты останутся как есть.')
		const host=select('Адрес для SSH',s.sshHosts.map(v=>[v,v]),stored?.host||s.ip)
		const port=input('Порт SSH',String(stored?.port||22),'text',5);port.inputMode='numeric'
		const user=input('Пользователь SSH',stored?.user||'root','text',31)
		const via=sshPicker(stored?.via,[Number(id)])
		main('Получить отпечаток SSH',()=>task(async()=>{
			const dest={id,host:host.value,port:Number(port.value),user:user.value.trim(),via:via()}
			const key=await api({op:'ssh_pin',...dest})
			screen('Сохранить доступ SSH',s.name)
			el('back').onclick=()=>sshSettings(id,true);say('back','← К адресу SSH')
			summary(dest.user+'@'+dest.host+' · порт '+dest.port+(key.viaName?' · через '+key.viaName:''))
			fields.append(txt(key.algorithm+' · '+key.fingerprint,'mp-readout mp-mono'))
			if(stored&&key.fingerprint!==stored.fingerprint)fields.append(txt('Отпечаток изменился. Сверьте новый отпечаток в консоли хостинга.','mp-backup-warning'))
			const agree=toggle('Отпечаток совпадает','Сверьте его в консоли хостинга этого VPS.',false)
			const login=sshInput({confirmAdmin:true})
			const admin=adminPassword()
			detail('Доступ SSH войдёт в обе копии. В открытом JSON пароль или ключ будет виден.'+(stored?' Прежняя запись заменится после успешного входа.':''))
			main('Проверить и сохранить',()=>task(async()=>{
				if(!agree.checked)throw Error('Подтвердите отпечаток SSH.')
				const pending=auth({op:'ssh_store',...dest,fingerprint:key.fingerprint,...login.read()},admin)
				login.clear()
				await pending
				await load(s.name+' · доступ SSH проверен и сохранён.')
			},'Проверяю вход по SSH…'))
		}))
	}
	function option(name,hint,action,danger=false,parent=fields){
		const button=bt('',action,'mp-setting'+(danger?' mp-risk':''))
		button.setAttribute('aria-label',name)
		button.append(make('b','',name),make('small','',hint))
		parent.append(button)
	}
	function toggle(label,hint,enabled,parent=fields){
		const wrap=make('label','mp-choice')
		const box=make('input');box.type='checkbox';box.checked=enabled
		box.setAttribute('aria-label',label)
		const text=make('span')
		text.append(make('b','',label),make('small','',hint))
		wrap.append(box,text);parent.append(wrap)
		return box
	}
	function addresses(){
		const a=db.endpoint
		screen('Домен и порт','Настройки',true,{page:'addresses'})
		if(!a){detail('Не удалось определить адрес входа. Обновите данные и проверьте Amnezia.');return}
		summary('Сейчас · '+a.host+':'+a.port+' для VPN')
		if(!a.ready)detail('Дополнительный порт недоступен. Проверьте, не занят ли он, или верните основной порт.')
		if(!a.siteOK)detail('Проверьте DNS и сертификат. Панель доступна по IP.')
		const domain=input('Домен, если есть',a.domain,'text',220)
		domain.placeholder='vpn.example.com';domain.autocapitalize='none'
		detail('У регистратора добавьте для домена запись A со значением '+a.ip+'. Отключите проксирование и уберите AAAA. Без домена оставьте поле пустым.')
		const site=toggle('Открывать панель по домену','MyProxy получит сертификат HTTPS. Вход по IP сохранится.',a.useSite)
		const vpn=toggle('Использовать домен для VPN','Адрес попадёт в новые профили, выданные через MyProxy.',a.useVPN)
		const port=input('Внешний порт VPN (UDP)',String(a.port),'number',5)
		port.min='1';port.max='65535';port.inputMode='numeric'
		fields.append(bt('Вернуть порт Amnezia · '+a.base,()=>{port.value=a.base;show()}))
		const preview=txt('','mp-readout'),hint=txt(''),warn=txt('','mp-info mp-block')
		fields.append(preview,hint,warn)
		function show(){
			const name=domain.value.trim().toLowerCase().replace(/\.$/,'')
			const p=Number(port.value)
			const host=site.checked?name:a.ip
			preview.textContent='Панель · https://'+(host||'…')+'\nVPN · '+((vpn.checked?name:a.ip)||'…')+':'+(p||'…')
			hint.textContent=p===a.base?'Останется основной порт Amnezia.':'Для нового порта разрешите UDP '+(p||'…')+' у хостинга. Основной порт '+a.base+' останется доступен.'
			const warnings=[]
			if(a.port!==a.base&&p!==a.port)warnings.push('Порт '+a.port+' перестанет принимать новые подключения. Обновите порт на устройствах, где он указан.')
			if(a.site&&a.site!==host)warnings.push('Вход по прежнему домену отключится. Сохраните адрес https://'+a.ip+'/')
			warn.textContent=warnings.join(' ');warn.hidden=!warnings.length
		}
		preview.style.whiteSpace='pre-line'
		domain.oninput=port.oninput=site.onchange=vpn.onchange=show;show()
		detail('Уже выданные ключи не изменятся. Приложение AmneziaVPN подставляет адрес из собственных настроек.')
		const pass=adminPassword('Пароль администратора MyProxy')
		main('Сохранить адреса',()=>task(async()=>{
			const p=Number(port.value)
			if(!Number.isInteger(p)||p<1||p>65535)throw Error('Укажите UDP-порт от 1 до 65535.')
			if(!domain.value.trim()&&(site.checked||vpn.checked))throw Error('Укажите домен или снимите обе галочки.')
			const res=await api({op:'addresses',domain:domain.value.trim(),port:p,useSite:site.checked,useVPN:vpn.checked,password:pass.value},'/api/transfer')
			pass.value=''
			if(location.hostname!==res.ip&&location.hostname!==res.site){location.replace('https://'+res.ip+'/#login');return}
			const host=vpn.checked?domain.value.trim():res.ip
			await load('Адреса сохранены. Панель · https://'+(res.site||res.ip)+'/ · VPN · '+host+':'+res.port)
			if(res.site&&location.hostname!==res.site){
				const link=make('a','mp-action','Открыть панель по домену')
				link.href='https://'+res.site+'/#login'
				link.target='_blank';link.rel='noopener noreferrer'
				el('message').append(document.createTextNode(' '),link)
			}
		},site.checked?'Проверяю домен и сертификат HTTPS. Дождитесь сообщения о сохранении. Это может занять несколько минут.':'Сохраняю адреса…'))
	}
	function identity(c){return {ref:c.ref,previous:c.name,address:c.address}}
	function clientEditor(c){
		if(c){
			screen('Переименовать клиента','Клиенты Amnezia')
			say('back','← К клиенту');el('back').onclick=()=>clientCard(c)
		}
		const body=c?fields:openEditor('Создать клиента')
		const a=db.endpoint
		if(!c&&!a?.ready){
			body.append(txt('Проверьте порт и доступность Amnezia перед созданием клиента.'))
			editorButtons(bt('Домен и порт',addresses,'mp-mainbtn'))
			return
		}
		const name=input('Имя клиента',c?.name||'','text',64,body)
		name.placeholder=sampleName
		const choice=c?null:select('Основной выход',[['auto','Автоматически'],...exitOptions()],'auto',body)
		if(choice)choice.onchange=show
		const view=txt('',c?'mp-readout':'mp-editor-note')
		body.append(view)
		function show(){
			if(view.hidden)return
			const manual=c?c.manual:choice.value!=='auto'
			const id=manual?(c?c.exitId:choice.value):autoExit(name.value)
			const dest=gatewayLabel(exitTarget(id))
			if(choice)choice.options[0].textContent='Автоматически · '+exitName(autoExit(name.value))
			view.textContent=!name.value.trim()?'Укажите имя, чтобы увидеть маршрут.':(c?.paused?'На паузе. После включения · ':'')+(manual?'Вручную · ':'Автоматически · ')+exitName(id)+' → '+dest+exitPolicy(id)
			view.classList.toggle('mp-block',!!name.value.trim()&&dest==='Блокировка')
		}
		name.oninput=show;show()
		if(c){
			detail(c.manual?'Ручной выбор выхода сохранится.':'При изменении префикса может измениться выход.')
			main('Сохранить имя',()=>change({op:'client_rename',...identity(c),name:name.value.trim()},'Имя и маршрут обновлены.'))
			return
		}
		body.append(txt('VPN · '+a.host+':'+a.port+' · UDP'))
		const format=select('Формат подключения',[['app','AmneziaVPN · ключ и QR-код'],['router','Роутер · файл AmneziaWG (.conf)']],'app',body)
		const note=txt('Оба формата будут доступны сразу после создания. Для каждого устройства создайте отдельного клиента.')
		const options=make('div','mp-sync-options')
		const more=make('div','mp-stack')
		more.id='mpl-admin-access';more.hidden=true
		const admin=optionWithHelp(options,'Права администратора',false,
			'Владелец профиля сможет управлять сервером через AmneziaVPN, создавать и удалять клиентов. Он получит полный доступ к VPS, включая данные MyProxy, и сможет удалить их все.',
			'Потребуются текущий пароль панели и действующий пароль или закрытый ключ SSH входного VPS. В профиль входят данные SSH. Пароль панели в него не попадёт.',
			'При первом подключении AmneziaVPN создаст VPN-клиента. После этого выберите выход в его карточке. Удаление клиента не отзывает доступ по SSH. Его нужно отозвать на самом сервере.',
			'После переезда создайте профиль заново на новом VPS. В резервной копии MyProxy нет данных SSH этого профиля. Прежний профиль по-прежнему указывает на старый сервер.')
		admin.setAttribute('aria-controls',more.id)
		body.append(note,options,more)
		const create=bt('Создать клиента',()=>task(async()=>{
			if(admin.checked)return extra.submit()
			const exitId=choice.value==='auto'?null:choice.value
			const info=await api({op:'client_add',name:name.value.trim(),exitId})
			info.exitId=exitId??autoExit(info.name)
			showProfile(info,format.value)
		},admin.checked?'Проверяю пароль панели и права SSH на входном сервере…':'Регистрирую клиента в Amnezia…'),'mp-mainbtn')
		editorButtons(create)
		const later=new Option('После первого подключения','later')
		let extra=null,previousExit,previousFormat
		admin.onchange=()=>{
			notice('editor-error','')
			const enabled=admin.checked
			if(enabled){
				previousExit=choice.value;previousFormat=format.value
				choice.add(later);choice.value=later.value;format.value='app'
				extra=adminProfileFields(more,name,a.ip)
			}else{
				extra.clear();extra=null
				more.replaceChildren()
				later.remove();choice.value=previousExit;format.value=previousFormat
			}
			choice.disabled=format.disabled=enabled
			view.hidden=note.hidden=enabled
			more.hidden=!enabled
			create.textContent=enabled?'Проверить и создать профиль':'Создать клиента'
			create.classList.toggle('mp-danger-fill',enabled)
			show()
			if(enabled&&editor.scrollHeight>editor.clientHeight){
				editor.scrollTop+=Math.max(0,options.getBoundingClientRect().top-editor.getBoundingClientRect().top-12)
			}
		}
		editor.addEventListener('close',()=>extra?.clear(),{once:true})
	}
	function adminProfileFields(body,name,ip){
		const warning=txt('Профиль содержит данные SSH для '+ip+'. Владелец сможет удалить всех клиентов и данные сервера.','mp-info mp-block mp-full-access')
		body.append(warning)
		const password=adminPassword('Текущий пароль панели MyProxy',body)
		const login=make('div','mp-formgroup')
		body.append(login)
		const user=input('Пользователь SSH','root','text',31,login)
		const port=input('Порт SSH','22','text',5,login);port.inputMode='numeric'
		const ssh=sshInput({parent:body,confirmAdmin:true,fullAccess:true})
		function clear(){password.value='';ssh.clear()}
		async function submit(){
			const description=name.value.trim(),userName=user.value.trim(),number=Number(port.value)
			if(!description)throw Error('Введите имя клиента.')
			if(!isSecureContext||location.protocol!=='https:'||typeof CompressionStream==='undefined')
				throw Error('Для выпуска нужен современный браузер и подключение по HTTPS.')
			if(!password.value)throw Error('Введите текущий пароль панели MyProxy.')
			if(!userName||!Number.isInteger(number)||number<1||number>65535)throw Error('Проверьте имя пользователя и порт SSH.')
			const {credential}=ssh.read()
			const kind=credential.startsWith('-----BEGIN ')?'key':'password'
			const request=api({op:'amnezia_admin',expectedIP:ip,password:password.value,user:userName,
				port:number,kind,credential},'/api/transfer')
			clear()
			const verified=await request
			if(!editor.open||!warning.isConnected)return
			if(verified.hostName!==ip||verified.port!==number||verified.userName!==userName||
				!['amnezia-awg','amnezia-awg2'].includes(verified.container)||!verified.awg||verified.awg.last_config!==undefined)
				throw Error('Не удалось подтвердить данные сервера. Обновите страницу.')
			const profile=await packProfile({format_version:1,description,hostName:ip,userName,port:number,password:credential,
				dns1:'1.1.1.1',dns2:'1.0.0.1',defaultContainer:verified.container,containers:[{container:verified.container,awg:verified.awg}]})
			if(editor.open&&warning.isConnected)showAdminProfile(profile,description,userName+'@'+ip+' · SSH '+number)
		}
		return {clear,submit}
	}
	function clientConfig(c){
		const a=db.endpoint
		screen('Скачать конфиг',c.name)
		say('back','← К клиенту');el('back').onclick=()=>clientCard(c)
		if(!a?.ready){detail('Сначала проверьте порт VPN в настройках.');return}
		summary(c.address+' → '+a.host+':'+a.port)
		detail('На сервере нет закрытого ключа устройства. Выберите подходящий способ.')
		option('У меня есть старый конфиг','Выберите .conf, .vpn или вставьте ключ vpn://. Браузер заменит адрес и порт, ключи останутся прежними.',()=>localSource(c))
		option('Выпустить новый ключ','Если файл потерян. Сначала скачайте новый конфиг, затем подтвердите замену. Старый ключ перестанет работать.',()=>prepareReplacement(c))
	}
	function prepareReplacement(c){
		const a=db.endpoint
		screen('Выпустить новый ключ',c.name)
		say('back','← К способам');el('back').onclick=()=>clientConfig(c)
		summary(c.address+' · '+a.host+':'+a.port)
		detail('Имя, внутренний IP и маршрут сохранятся. Пока вы не подтвердите замену, будет работать только прежний ключ.')
		const format=select('Формат подключения',[['app','AmneziaVPN · ключ и QR-код'],['router','Роутер · файл AmneziaWG (.conf)']])
		const pass=adminPassword('Пароль администратора MyProxy')
		main('Подготовить конфиг',()=>task(async()=>{
			const info=await api({op:'client_prepare',...identity(c),password:pass.value},'/api/transfer')
			pass.value=''
			info.original=c
			showProfile(info,format.value)
		}))
	}
	function localSource(c){
		screen('Скачать конфиг',c.name)
		say('back','← К способам');el('back').onclick=()=>clientConfig(c)
		const a=db.endpoint
		summary('Новый адрес · '+a.host+':'+a.port)
		detail('Выберите клиентский файл этого устройства. Он останется в браузере. Файл администратора с паролем SSH не подходит.')
		const file=input('Файл .conf или .vpn','','file')
		file.accept='.conf,.vpn'
		const key=make('textarea','mp-copy')
		key.rows=3;key.spellcheck=false;key.autocomplete='off';key.autocapitalize='none'
		control('Или вставьте ключ vpn://',key)
		main('Подготовить к скачиванию',()=>task(async()=>{
			if(Boolean(file.files.length)===Boolean(key.value.trim()))throw Error('Выберите один файл или вставьте один ключ.')
			if(file.files[0]?.size>131072||key.value.length>131072)throw Error('Слишком большой файл. Выберите конфиг одного устройства.')
			let info
			try{
				const original=file.files.length?await file.files[0].text():key.value.trim()
				info=await rewriteLocal(original,c,a)
			}catch(e){
				if(e instanceof ProfileError)throw e
				throw Error('Не удалось прочитать конфиг. Нужен исходный файл AmneziaWG или ключ AmneziaVPN одного клиента.')
			}
			file.value='';key.value=''
			showProfile(info,info.vpn?'app':'router')
		},'Проверяю ключ на этом устройстве…'))
	}
	class ProfileError extends Error{}
	const utf8=s=>new TextEncoder().encode(s)
	const bytes64=data=>Uint8Array.from(atob(data.replace(/-/g,'+').replace(/_/g,'/')),s=>s.charCodeAt(0))
	function base64url(bytes){
		let s=''
		for(const b of bytes)s+=String.fromCharCode(b)
		return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
	}
	async function peerPublic(key){
		// RFC 8410 PKCS#8 prefix for a raw X25519 private key. Nothing is uploaded.
		const raw=bytes64(key)
		if(raw.length!==32)throw Error()
		const der=new Uint8Array([48,46,2,1,0,48,5,6,3,43,101,110,4,34,4,32,...raw])
		try{
			const sk=await crypto.subtle.importKey('pkcs8',der,{name:'X25519'},true,['deriveBits'])
			const jwk=await crypto.subtle.exportKey('jwk',sk)
			return btoa(String.fromCharCode(...bytes64(jwk.x)))
		}catch{throw new ProfileError('Браузер не смог проверить ключ X25519. Откройте панель в актуальной версии Chrome или Safari.')}
	}
	async function deflate(bytes,unpack){
		const stream=new Blob([bytes]).stream().pipeThrough(unpack?new DecompressionStream('deflate'):new CompressionStream('deflate'))
		const reader=stream.getReader(),result=new Uint8Array(131072)
		let pos=0
		while(true){
			const {done,value}=await reader.read()
			if(done)return result.slice(0,pos)
			if(pos+value.length>result.length){await reader.cancel();throw Error()}
			result.set(value,pos);pos+=value.length
		}
	}
	async function rewriteLocal(original,c,a){
		const info={name:c.name,address:c.address,endpoint:a.host+':'+a.port,local:true,paused:c.paused,ref:c.ref}
		let profile,awg,client,conf=original
		if(original.trim().startsWith('vpn://')){
			const payload=bytes64(original.trim().slice(6))
			const length=new DataView(payload.buffer).getUint32(0)
			if(!length||length>131072)throw Error()
			const raw=await deflate(payload.subarray(4),true)
			if(raw.length!==length)throw Error()
			profile=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))
			if(profile.password||profile.userName||profile.port||profile.containers?.length!==1||!['amnezia-awg','amnezia-awg2'].includes(profile.defaultContainer))throw Error()
			awg=profile.containers[0].awg
			client=JSON.parse(awg.last_config)
			conf=client.config
			for(const obj of [awg,client]){
				for(const field of Object.keys(obj))if(/^cascade_?(endpoint|port)$/i.test(field))delete obj[field]
			}
		}
		const sections=conf.match(/^[ \t]*\[.*?\]/gm)?.map(x=>x.trim()).join(' ')
		if(sections!=='[Interface] [Peer]'||/^[ \t]*(?:PreUp|PreDown|PostUp|PostDown|SaveConfig)[ \t]*=/im.test(conf))throw Error()
		function single(regex){
			const all=[...conf.matchAll(regex)]
			if(all.length!==1)throw Error()
			return all[0][1]
		}
		const sk=single(/^[ \t]*PrivateKey[ \t]*=[ \t]*([A-Za-z0-9+/]+=*)[ \t]*\r?$/gm)
		const ip=single(/^[ \t]*Address[ \t]*=[ \t]*([0-9.]+)(?:\/32)?[ \t]*\r?$/gm)
		const pub=await peerPublic(sk)
		const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',utf8(pub)))
		const ref=[...digest].map(x=>x.toString(16).padStart(2,'0')).join('').slice(0,24)
		if(ref!==c.ref||ip!==c.address||(client&&(client.client_priv_key!==sk||client.client_pub_key!==pub)))
			throw new ProfileError('Файл принадлежит другому клиенту или ключ уже заменён. Выберите исходный конфиг этого устройства.')
		const endpoint=/^([ \t]*Endpoint[ \t]*=[ \t]*)[^\s#]+/gm
		single(endpoint)
		info.conf=conf.replace(endpoint,(_,start)=>start+info.endpoint)
		if(!profile)return info
		profile.hostName=client.hostName=a.host
		client.port=a.port;awg.port=String(a.port);client.config=info.conf
		awg.last_config=JSON.stringify(client)
		return Object.assign(info,await packProfile(profile))
	}
	async function packProfile(profile){
		const info={}
		const raw=utf8(JSON.stringify(profile)),compressed=await deflate(raw,false)
		const payload=new Uint8Array(4+compressed.length)
		new DataView(payload.buffer).setUint32(0,raw.length)
		payload.set(compressed,4);info.vpn='vpn://'+base64url(payload);info.qr=[]
		for(let i=0;i<payload.length;i+=850){
			const part=payload.slice(i,i+850),frame=new Uint8Array(8+part.length)
			const view=new DataView(frame.buffer)
			view.setInt16(0,1984);frame[2]=Math.ceil(payload.length/850);frame[3]=i/850
			view.setUint32(4,part.length);frame.set(part,8);info.qr.push(base64url(frame))
		}
		return info
	}
	const shareNames={pending:'Ожидает получения',received:'Получен',expired:'Срок истёк',revoked:'Ссылка отозвана',locked:'Ссылка заблокирована'}
	const shareTime=t=>new Date(t*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})
	const shareHex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('')
	const shareHash=async bytes=>shareHex(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
	async function sealShare(value,binding){
		// The fragment is the only copy of the browser key outside this tab.
		// Neither the URL nor the guest credential is sent to the share store.
		const raw=crypto.getRandomValues(new Uint8Array(32))
		const iv=crypto.getRandomValues(new Uint8Array(12))
		const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt'])
		const bytes=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},key,utf8(value)))
		const payload=new Uint8Array(iv.length+bytes.length)
		payload.set(iv);payload.set(bytes,iv.length)
		return {link:location.origin+'/api/transfer#'+shareHex(raw),
			packet:{token:await shareHash(raw),stamp:await shareHash(utf8(binding)),sealed:base64url(payload)}}
	}
	function shareAction(kind,item,profile=null,issued=null){
		const linked=kind==='amnezia'&&!profile?(db.xray||[]).filter(x=>x.client===item.ref):[]
		const choices=[{kind,item},...linked.map(item=>({kind:'xray',item}))]
		const source=({kind,item})=>({kind,ref:item.ref})
		let selected=choices[0]
		const caption=make('small')
		const button=bt('',()=>choose(selected),'mp-share-action')
		button.append(icon('link'),make('span','','Передать конфиг'),caption)
		button.setAttribute('aria-label','Передать конфиг')
		fields.append(button)
		let sequence=0,timer,active=null,initial=true
		function choose(next){
			return task(async()=>{
				initial=false
				sequence++
				const {share}=await api({op:'share_status',...source(next)})
				selected=next
				open(share)
			})
		}
		function render(state){
			sequence++
			clearTimeout(timer)
			if(!button.isConnected)return
			const pending=state?.state==='pending'
			const label=selected.kind==='xray'?'Xray':'Amnezia'
			caption.textContent=state?(linked.length?label+' · ':'')+shareNames[state.state]:linked.length?'Amnezia + Xray':label
			caption.classList.toggle('mp-delivered',state?.state==='received')
			if(editor.open&&active?.isConnected&&(!pending||state.handle!==active.dataset.handle)){
				if(!pending){
					active=null
					const body=openEditor('Одноразовая ссылка',label+' · '+selected.item.name)
					body.append(txt(state?.state==='received'?'Конфигурация выдана. Повторно открыть ссылку нельзя.':
						shareNames[state?.state]||'Ссылка недействительна.'))
					editorActions.append(bt('Готово',closeEditor,'mp-mainbtn'))
					return
				}
				open(state)
				return
			}
			if(pending)timer=setTimeout(refresh,10000)
		}
		async function refresh(){
			if(!button.isConnected)return
			if((loading&&!initial)||document.hidden){timer=setTimeout(refresh,5000);return}
			const version=sequence
			try{
				const related=initial&&linked.length?{linked:linked.map(v=>v.ref)}:{}
				const {share}=await api({op:'share_status',...source(selected),...related,background:true})
				if(version!==sequence)return
				if(initial&&share)selected=choices.find(v=>v.kind===share.kind&&v.item.ref===share.ref)||selected
				initial=false
				render(share)
			}catch{
				if(button.isConnected&&version===sequence)timer=setTimeout(refresh,30000)
			}
		}
		render(null)
		refresh()
		function open(state,link='',password=''){
			active=null
			render(state)
			const {kind,item}=selected
			const xray=kind==='xray',label=xray?'Xray':'Amnezia'
			const paused=item.paused||(xray&&xrayOwner(item)?.paused)
			const pending=state?.state==='pending'
			const body=openEditor(pending?'Одноразовая ссылка':'Передать конфиг',label+' · '+item.name)
			if(linked.length&&!link){
				const index=String(choices.indexOf(selected))
				const picker=select('Подключение',choices.map((v,i)=>[String(i),i?'Xray · '+v.item.name:'AmneziaVPN']),index,body)
				picker.onchange=()=>{
					const next=choices[Number(picker.value)]
					picker.value=index
					choose(next)
				}
			}
			if(state){
				const line=txt(shareNames[state.state]+' · '+(pending?'до '+shareTime(state.expires):shareTime(state.changed)),'mp-share-status')
				if(state.state==='received')line.classList.add('mp-delivered')
				body.append(line)
				if(pending){active=line;line.dataset.handle=state.handle}
			}
			if(pending){
				if(link){
					function copyField(title,value,secret){
						const line=make('div','mp-share-copy')
						const out=make('input')
						out.type=secret?'password':'text';out.value=value;out.readOnly=true
						out.autocomplete='off';out.dataset.bwignore='true'
						out.setAttribute('aria-label',title)
						const action='Скопировать '+(secret?'пароль':'ссылку')
						const copy=bt(action,async()=>{
							try{
								await navigator.clipboard.writeText(out.value)
								copy.textContent=secret?'Пароль скопирован':'Ссылка скопирована'
								setTimeout(()=>{copy.textContent=action},2200)
							}
							catch{out.type='text';out.focus();out.select();copy.textContent='Скопируйте выделенное'}
						})
						line.append(out,copy)
						body.append(line)
					}
					copyField('Одноразовая ссылка',link,false)
					copyField('Пароль для ссылки',password,true)
					const passwordField=body.lastElementChild.querySelector('input')
					const reveal=bt('Показать пароль',()=>{
						passwordField.type=passwordField.type==='password'?'text':'password'
						reveal.textContent=passwordField.type==='password'?'Показать пароль':'Скрыть пароль'
					},'mp-action mp-share-reveal')
					body.append(reveal)
					body.append(txt('Отправьте пароль отдельно. После закрытия окна скопировать ссылку и пароль повторно не получится.'))
				}else body.append(txt('Ссылка уже создана. Чтобы выдать новую, сначала отзовите предыдущую.'))
				const revoke=bt('Отозвать ссылку',()=>task(async()=>{
					const result=await api({op:'share_revoke',...source(selected),handle:state.handle})
					open(result.share)
				},'Отзываю ссылку…'),'mp-action mp-risk')
				editorActions.append(row(revoke,bt('Готово',closeEditor,'mp-mainbtn')))
				return
			}
			if(paused||(!xray&&!profile&&!db.endpoint?.ready)){
				body.append(txt(paused?'Сначала возобновите доступ.':'Проверьте домен и порт в настройках.'))
				editorActions.append(bt('Закрыть',closeEditor))
				return
			}
			function labelHelp(title,explanation){
				const line=make('div','mp-share-label')
				line.append(make('span','',title),optionHelp(title,explanation))
				return line
			}
			let sourceKey
			if(!xray&&!profile){
				const section=make('div')
				sourceKey=make('textarea','mp-copy')
				sourceKey.rows=2;sourceKey.placeholder='vpn://…';sourceKey.autocomplete='off'
				sourceKey.spellcheck=false;sourceKey.autocapitalize='none';sourceKey.maxLength=131072
				sourceKey.setAttribute('aria-label','Ключ AmneziaVPN')
				section.append(labelHelp('Ключ AmneziaVPN','MyProxy не хранит закрытый ключ устройства. Вставьте действующий ключ vpn:// этого клиента. Браузер проверит его и подставит текущий адрес сервера. Если ключ потерян, можно отдельно подтвердить его замену.'),sourceKey,
					bt('Выпустить новый ключ',()=>prepareReplacement(item),'mp-back'))
				body.append(section)
			}
			const passwordRow=make('div')
			const entry=make('div','mp-access-entry')
			const pass=make('input')
			pass.type='text';pass.maxLength=128;pass.autocomplete='off';pass.dataset.bwignore='true'
			pass.spellcheck=false;pass.autocapitalize='none';pass.setAttribute('aria-label','Пароль для ссылки')
			function generate(){pass.value=base64url(crypto.getRandomValues(new Uint8Array(12)))}
			generate()
			const regen=bt('Сгенерировать',generate)
			entry.append(pass,regen)
			passwordRow.append(labelHelp('Пароль для ссылки','Оставьте случайный пароль или введите свой, от 12 до 128 символов. Передайте его отдельно от ссылки. После пяти ошибок ссылка заблокируется.'),entry)
			const period=make('div')
			const ttl=select('Срок действия',[['900','15 минут'],['3600','1 час'],['86400','24 часа']],'3600',period)
			period.replaceChildren(labelHelp('Срок действия','Ссылка сработает один раз и только до указанного срока. Предпросмотр в мессенджере не расходует ссылку. Полученная конфигурация продолжит работать после закрытия страницы.'),ttl)
			body.append(passwordRow,period)
			editorButtons(bt('Создать ссылку',()=>task(async()=>{
				const passcode=pass.value
				if([...passcode].length<12||passcode.trim()!==passcode)throw Error('Введите пароль от 12 до 128 символов без пробелов по краям.')
				let value,binding,info=profile
				if(xray){
					value=(await api({op:'xray_link',ref:item.ref})).link
					binding=value
				}else{
					if(!info){
						if(!sourceKey.value.trim().startsWith('vpn://'))throw Error('Вставьте ключ vpn:// этого клиента.')
						try{info=await rewriteLocal(sourceKey.value.trim(),item,db.endpoint)}
						catch(e){throw e instanceof ProfileError?e:Error('Не удалось прочитать ключ AmneziaVPN.')}
					}
					value=info.vpn
					binding=[info.ref,info.address,info.endpoint].join('\n')
				}
				if(!value)throw Error('Не удалось подготовить конфигурацию.')
				const {link,packet}=await sealShare(value,binding)
				const result=await api({op:'share_create',...source(selected),...packet,passcode,ttl:Number(ttl.value)},'/api/transfer')
				pass.value=''
				if(sourceKey)sourceKey.value=''
				open(result.share,link,passcode)
				if(issued)issued()
				else if(info?.local){
					try{await api({op:'client_issued',...identity(info),endpoint:info.endpoint});item.entry=info.endpoint}
					catch{notice('editor-error','Ссылка создана. Не удалось обновить адрес в карточке клиента.')}
				}
			},'Создаю одноразовую ссылку…'),'mp-mainbtn'))
		}
	}
	function clientUsage(c,readout){
		const periods=make('select')
		for(const choice of el('client-periods').options)periods.add(choice.cloneNode(true))
		periods.id='mpl-card-periods'
		periods.setAttribute('aria-label','Период трафика клиента')
		periods.value=clientPeriod
		if(c.periods?.since)periods.title='Начало учёта по периодам · '+new Date(c.periods.since*1000).toLocaleString('ru-RU')
		const totals=make('div','mp-client-bytes'),amount=make('span')
		totals.append(periods,amount)
		readout.append(totals)
		const table=make('table','mp-usage')
		table.setAttribute('aria-label','Статистика клиента')
		const head=table.createTHead().insertRow()
		for(const text of ['Подключение','Amnezia','Xray']){
			const cell=make('th','',text)
			cell.scope='col'
			head.append(cell)
		}
		const body=table.createTBody(),cells=[]
		for(const [label,key] of [['Скачано','downloadBytes'],['Отправлено','uploadBytes'],['Последняя связь','lastSeen']]){
			const tr=body.insertRow()
			const caption=make('th','',label)
			caption.scope='row'
			tr.append(caption)
			for(const source of ['amnezia','xray']){
				const td=tr.insertCell()
				if(key==='lastSeen')td.append(lastContact(c[source]?.[key]))
				else cells.push({td,source,key})
			}
		}
		function draw(){
			const figures=clientFigures(c)
			amount.textContent='↓ '+traffic(figures?.downloadBytes)+' · ↑ '+traffic(figures?.uploadBytes)
			for(const {td,source,key} of cells)td.textContent=traffic(figures?.[source]?.[key])
		}
		periods.onchange=()=>{chooseClientPeriod(periods.value);draw()}
		draw()
		const section=make('section','mp-usage-section')
		const refresh=bt('Обновить статистику',()=>task(async()=>{
			const fresh=await api({op:'state'})
			const current=fresh.clients.find(row=>row.ref===c.ref)
			if(!current)throw Error('Не удалось найти клиента. Вернитесь к списку и обновите данные.')
			db=fresh
			clientCard(current)
		},'Обновляю статистику…'))
		section.append(table,row(txt(db.observedAt?'На '+clock(db.clientsAt||db.observedAt):''),refresh))
		fields.append(section)
		if(c.incomplete)detail('Часть данных недоступна. Итог может быть неполным. Попробуйте обновить статистику.')
	}

	function keeneticHelp(){
		const help=make('details','mp-keenetic-help'),head=make('summary')
		head.append(make('span','','?'),'Где создать токен и что включить')
		const steps=make('ol')
		const step=(title,text)=>{
			const item=make('li')
			item.append(make('strong','',title),make('div','',text))
			steps.append(item)
		}
		step('Доменное имя','Войдите в Keenetic как администратор. В разделе «Доменное имя» зарегистрируйте имя с SSL-сертификатом или используйте уже настроенное.')
		step('Удалённый доступ','Откройте «Управление → Пользователи и доступ → Локальные пользователи и службы». В разделе «Удалённое управление» выберите «Только HTTPS» и сохраните. В разделе «Доменное имя» проверьте галочку «Разрешить доступ из интернета». Страница входа станет доступна извне.')
		step('Адрес роутера','В разделе «Службы управления» посмотрите порт HTTPS. Укажите домен с этим портом, например https://router.keenetic.pro:8443. Для порта 443 номер можно пропустить.')
		step('Отдельный токен MyProxy','В «Пользователи и доступ» откройте «Токены доступа → Добавить токен». В описании укажите MyProxy, нажмите «Создать токен» и сразу скопируйте его. Полное значение показывается один раз.')
		help.append(head,steps,txt('Если вкладки нет, проверьте права администратора и версию системы. На Netcraze создание токена в панели доступно с NDMS 5.2.','mp-info'))
		return help
	}
	function keeneticOption(c){
		const hint=()=>c.keenetic?'Токен сохранён · '+c.keenetic:'Подключить роутер и проверить доступ'
		option('Роутер Keenetic',hint(),()=>show())
		const entry=fields.lastElementChild
		entry.setAttribute('aria-haspopup','dialog')
		const mainMeter=make('span','mp-dns-meter')
		entry.append(mainMeter)
		let detailMeter=null,updateMenu=null,pollTimer,epoch=0
		function drawDns(stale=false){
			const state=c.keeneticSync||{},d=state.dns
			let label=''
			const progress=state.progress
			if(state.applying){
				const steps={write:'Запись списка',link:'Подключение к VPN',check:'Проверка',remove:'Удаление старых записей',
					cool:'Ждём снижения нагрузки',save:'Сохранение',undo:'Откат'}
				label=state.stopping&&progress?.stage!=='undo'?'Останавливаем…':steps[progress?.stage]||'Проверяем Keenetic…'
				if(progress?.total)label+=' · '+progress.done+' из '+progress.total
			}else if(state.recovered)label='Прежние списки и маршруты восстановлены'
			else if(state.pending||state.applyError||state.error)label='Синхронизация не завершена'
			else if(state.ipError)label='Keenetic не подтвердил IP'
			else if(state.dnsError)label=state.dnsError
			else if(d){
				const done=d.processed===d.total
				const caption=done?'DNS проверен':d.paused?'DNS на паузе':d.stopped?'DNS остановлен':d.waiting?'DNS · повторим подключение':'Обновление DNS'
				label=d.checking&&!d.waiting&&!d.paused&&!d.stopped?'Сверяем домены с Keenetic…':caption+' · '+d.processed+' из '+d.total
				if(d.missing)label+=' · без адреса\u00a0'+d.missing
			}
			if(detailMeter?.isConnected)updateMenu(state,stale)
			if(stale)label='Нет связи с панелью · повторяем…'
			for(const area of [mainMeter,detailMeter]){
				if(!area?.isConnected)continue
				area.hidden=!label
				area.replaceChildren()
				if(!label)continue
				area.append(make('span','mp-dns-label',label))
				if(state.applying&&area===detailMeter&&progress?.stage){
					area.append(make('span','','ЦП '+progress.cpu+'% · Память '+progress.mem.toLocaleString('ru-RU')+'% · '+progress.ms+' мс'))
					if(progress.total){
						const bar=make('progress')
						bar.max=progress.total;bar.value=progress.done
						bar.setAttribute('aria-label','Выполнено операций')
						area.append(bar)
					}
				}
				if(!state.applying&&!state.pending&&!state.applyError&&!state.error&&!state.ipError&&d&&d.processed<d.total){
					const bar=make('progress')
					bar.max=d.total;bar.value=d.processed
					bar.setAttribute('aria-label','Обновление DNS')
					area.append(bar)
				}
			}
		}
		function followDns(delay=500,paint=true){
			clearTimeout(pollTimer)
			const id=++epoch
			if(paint)drawDns()
			if(!entry.isConnected||!c.keenetic)return
			pollTimer=setTimeout(async()=>{
				if(id!==epoch||!entry.isConnected)return
				if(loading||document.hidden){followDns(2000,false);return}
				const controller=new AbortController()
				const timeout=setTimeout(()=>controller.abort(),8000)
				let missed=false
				try{
					const {status}=await api({op:'keenetic_progress',...identity(c)},undefined,controller.signal)
					if(id!==epoch||!entry.isConnected||loading)return
					const finished=c.keeneticSync?.applying&&!status.applying
					if(finished&&status.appliedRev===db.rev+1)db.rev=status.appliedRev
					c.keeneticSync=status
				}catch{missed=true}
				finally{
					clearTimeout(timeout)
					if(id===epoch&&entry.isConnected){
						const s=c.keeneticSync
						followDns(s?.applying?1000:s?.dns&&s.dns.processed<s.dns.total&&!s.dns.stopped&&!s.dns.paused?2500:10000,!loading&&!missed)
						if(missed&&!loading)drawDns(true)
					}
				}
			},delay)
		}
		followDns()
		const update=url=>{
			if(url)c.keenetic=url
			else delete c.keenetic
			entry.querySelector('small').textContent=hint()
			followDns()
		}
		const open=()=>openEditor('Роутер Keenetic',c.name+' · '+c.address)
		const removeLists='Удалить с Keenetic списки и маршруты MyProxy'
		const removeToken='Удалить токен из MyProxy'
		const deviceLabel=device=>[device?.model,device?.version&&'KeeneticOS\u00a0'+device.version].filter(Boolean).join(' · ')
		function coverageLabel(c){
			return 'IP-записи · '+c.source.toLocaleString('ru-RU')+' в MyProxy → '+c.rows.toLocaleString('ru-RU')+' на Keenetic'
		}
		let deviceRequest
		async function loadDevice(line){
			if(c.keeneticSync?.hold||c.keeneticSync?.device)return
			const request=deviceRequest??=api({op:'keenetic_device',...identity(c)})
			try{
				const {device}=await request
				const label=deviceLabel(device)
				if(line.isConnected&&!c.keeneticSync?.device&&label)line.textContent=label
			}catch{
				// Optional first read for routers linked before device details were stored.
			}finally{
				if(deviceRequest===request)deviceRequest=null
			}
		}
		function routerMenu(body,details,status){
			const device=txt(deviceLabel(c.keeneticSync?.device)||'Токен сохранён в MyProxy','mp-keenetic-device')
			details.insertBefore(device,status)
			loadDevice(device)
			const mode=make('small')
			const totals=make('div','mp-keenetic-totals')
			totals.setAttribute('role','group')
			totals.setAttribute('aria-label','Сохранено на Keenetic')
			function counter(label){
				const item=make('span','',label),number=make('strong')
				item.append(number)
				totals.append(item)
				return number
			}
			const domains=counter('Домены'),ips=counter('IP и подсети')
			totals.append(optionHelp('Сохранено на Keenetic',
				'Здесь показаны записи из списков MyProxy этого клиента при последней успешной сверке с роутером. Учитываются только списки с маршрутом.',
				'Повторы в правилах MyProxy учитываются один раз. Каждый IPv4-адрес и каждая подсеть считаются одной записью.',
				'DNS показывает ход последней проверки доменов. Домены без ответа остаются в списке. Адреса из ответов DNS в счётчик IP не входят.'))
			detailMeter=make('div','mp-dns-meter')
			detailMeter.setAttribute('role','status')
			const coverage=make('small')
			coverage.hidden=true
			details.append(mode,totals,coverage,detailMeter)
			const menu=make('div','mp-router-menu')
			menu.setAttribute('role','group')
			menu.setAttribute('aria-label','Действия с Keenetic')
			const error=txt('','mp-info mp-block')
			body.append(menu,error)
			function action(title,glyph,fn,...help){
				const line=make('div','mp-router-row')
				const button=bt('',fn,'mp-router-action')
				button.append(icon(glyph),make('span','',title))
				line.append(button,optionHelp(title,...help))
				menu.append(line)
				return button
			}
			const size=make('div','mp-router-size')
			const label=make('label','','IP в одном списке')
			const limit=make('input')
			limit.id=label.htmlFor='mpl-keenetic-limit'
			limit.type='number';limit.min='100';limit.max='1000';limit.step='1'
			limit.required=true;limit.inputMode='numeric';limit.autocomplete='off'
			limit.value=String(c.keeneticSync?.ipLimit??1000)
			const help=optionHelp(label.textContent,
				'Максимум IPv4-адресов и подсетей в одном списке этого роутера. Каждая подсеть занимает одну строку. Домены остаются в отдельных списках по 300.',
				'По умолчанию в списке до 1 000 записей. Чтобы изменить размер, введите число от 100 до 1 000 и нажмите «Проверить изменения». После подтверждения этот размер будет использоваться и при автосинхронизации.',
				'Веб-интерфейс Keenetic может ограничивать ручное редактирование списков длиннее 300 строк.')
			size.append(label,help,limit)
			menu.append(size)
			const sync=action('Синхронизация','settings-icon',()=>{
				if(!limit.reportValidity())return
				preview(false,limit.valueAsNumber)
			},
				'Покажет, какие списки нужны этому клиенту, какой VPN они будут использовать и что изменится на Keenetic.',
				'Здесь можно настроить автосинхронизацию и эксклюзивный маршрут. Запись на роутер начнётся после подтверждения.')
			const syncLabel=sync.lastElementChild
			limit.oninput=()=>{
				syncLabel.textContent=limit.valueAsNumber===(c.keeneticSync?.ipLimit??1000)?'Синхронизация':'Проверить изменения'
			}
			const cancel=action('Остановить и откатить','pause-icon',()=>task(async()=>{
				const run=c.keeneticSync?.run
				if(!run)return
				const result=await api({op:'keenetic_cancel',...identity(c),run})
				c.keeneticSync=result.status
				followDns()
			},'Останавливаю синхронизацию…'),
				'MyProxy дождётся ответа на текущую команду и попытается вернуть прежние списки и маршруты. Автосинхронизация этого роутера остановится.',
				'При обрыве связи откройте эту карточку после восстановления доступа.')
			const rollback=action('Вернуть прежние списки','refresh-icon',()=>{
				const ticket=c.keeneticSync?.rollback
				if(!ticket)return
				const field=openEditor('Вернуть прежние списки?',c.name+' · Keenetic')
				field.append(txt('MyProxy проверит сохранённую конфигурацию, вернёт свои списки и маршруты до прерванной записи и остановит автосинхронизацию. Правила на сервере сохранятся.','mp-info mp-block'))
				field.append(txt('Keenetic может сохранить и другие несохранённые настройки роутера.','mp-info'))
				editorButtons(bt('Вернуть списки',()=>task(async()=>{
					const result=await api({op:'keenetic_rollback',...identity(c),ticket})
					c.keeneticSync=result.status
					show()
				},'Запускаю откат…'),'mp-mainbtn'),()=>show())
			},'После обрыва MyProxy сверит состояние роутера с сохранённым до начала записи. При сторонних изменениях откат остановится.')
			rollback.setAttribute('aria-haspopup','dialog')
			cancel.parentElement.hidden=rollback.parentElement.hidden=true
			const dns=action('Обновить DNS','refresh-icon',()=>task(async()=>{
				const result=await api({op:'keenetic_dns',...identity(c)})
				c.keeneticSync=result.status
				followDns()
			},'').finally(()=>drawDns()),
				'Keenetic снова определит IP доменов из списков MyProxy этого клиента. Списки и маршруты останутся без изменений. Роутер может использовать адрес из кэша.',
				'Обработка идёт в фоне, карточку можно закрыть. Если после повторной проверки IP не появился, домен попадёт в счётчик «без адреса».',
				'Кнопка доступна после синхронизации доменных списков, в том числе вручную. Пока идёт проверка, повторный запуск недоступен.')
			const check=action('Проверить подключение','shield',()=>task(async()=>{
				status.textContent='Проверяем подключение…'
				status.hidden=false
				try{
					const result=await api({op:'keenetic_test',...identity(c)})
					c.keeneticSync=result.status
					status.textContent='✓ Подключение проверено · '+clock(result.checkedAt)
					followDns()
				}catch(e){
					status.hidden=true
					throw e
				}
			},'').finally(()=>drawDns()),
				'Сервер MyProxy проверит HTTPS, авторизацию по сохранённому токену и доступ к спискам и маршрутам Keenetic. Данные на роутере не изменятся.')
			const replace=action('Заменить токен','lock',edit,
				'Откроется форма для нового токена Keenetic. MyProxy заменит сохранённый токен только после успешной проверки подключения.',
				'Как создать токен, указано в форме. Старая запись на самом роутере останется действительной, пока вы её не отзовёте.')
			const pause=action('Отключить автосинхронизацию','pause-icon',()=>task(async()=>{
				const result=await api({op:'keenetic_pause',...identity(c)})
				db.rev=result.rev
				c.keeneticSync=result.status
				show()
			},'Отключаю автосинхронизацию…'),
				'MyProxy перестанет отправлять изменения на Keenetic автоматически. Текущая обработка DNS остановится. Списки, маршруты и токен сохранятся.',
				'Для ручной отправки или повторного включения откройте «Синхронизация».')
			const clear=action(removeLists,'bin',()=>preview(true),
				'На роутере будут удалены только списки MyProxy этого клиента и связанные с ними маршруты DNS. Перед удалением вы увидите их перечень.',
				'Ручные записи Keenetic, исходные списки и правила в MyProxy, токен и сам клиент сохранятся. Автосинхронизация выключится. Трафик может пойти через провайдера.')
			const unlink=action(removeToken,'unlink-icon',forget,
				'В MyProxy удалятся адрес роутера, сохранённый токен и привязка списков к этому клиенту. Клиент и его правила сохранятся.',
				'На Keenetic останутся списки, маршруты и действующий токен. Если хотите удалить и списки с роутера, сделайте это до удаления токена из MyProxy.')
			for(const b of [sync,replace,clear,unlink])b.setAttribute('aria-haspopup','dialog')
			for(const b of [clear,unlink])b.classList.add('mp-router-danger')
			clear.parentElement.classList.add('mp-router-divider')
			const when=t=>new Date(t*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})
			updateMenu=(state,stale)=>{
				device.textContent=deviceLabel(state.device)||'Токен сохранён в MyProxy'
				const d=state.dns,last=state.checked||state.updated
				const label=state.pending&&!state.applying?'Сверьте списки после прерванной записи':
					state.hold?'Нужно подтвердить привязку роутера':
					state.auto?'Автосинхронизация включена':state.count?'Синхронизация вручную':'Синхронизация не настроена'
				mode.textContent=label+(last?' ·\u00a0'+when(last).replace(/\s/g,'\u00a0'):'')
				totals.hidden=stale||!state.synced
				coverage.hidden=totals.hidden||!state.coverage
				if(!coverage.hidden)coverage.textContent=coverageLabel(state.coverage)
				if(!totals.hidden){
					domains.textContent=state.synced.domains.toLocaleString('ru-RU')
					ips.textContent=state.synced.ips.toLocaleString('ru-RU')
				}
				error.textContent=state.applying?'':state.applyError||state.error||state.ipError||''
				error.hidden=!error.textContent
				if(state.applying||limit.disabled){
					limit.value=String(state.ipLimit??1000)
					limit.oninput()
				}
				for(const button of [limit,sync,dns,check,replace,pause,clear,unlink])button.disabled=!!state.applying
				cancel.parentElement.hidden=!state.applying||!state.run
				cancel.disabled=stale||!state.run
				rollback.parentElement.hidden=!!state.applying||!state.rollback
				rollback.disabled=stale||!state.rollback
				pause.parentElement.hidden=!state.auto
				clear.disabled=!!state.applying||!state.count&&!state.pending
				dns.disabled=stale||!state.canRefreshDns||!!(d&&d.processed<d.total&&!d.stopped&&!state.dnsError)
			}
			followDns()
		}
		function preview(clear,ipLimit){
			return task(async()=>{
				const result=await api({op:'keenetic_preview',...identity(c),clear,...(clear?{}:{ipLimit})})
				c.keeneticSync=result.status
				syncForm(result.plan,clear)
			},'Проверяю VPN и списки MyProxy…')
		}
		function syncForm(base,clear){
			const state=c.keeneticSync
			const resize=!clear&&base.ipLimit!==(state.ipLimit??1000)
			let plan=base
			const body=openEditor(clear?'Удалить списки и маршруты с Keenetic?':'Синхронизация',c.name+' · Keenetic')
			const tunnel=make('dl','mp-sync-tunnel')
			for(const [label,value] of [['VPN на Keenetic',base.title],['IP клиента в VPN',base.ip],['Вход MyProxy',base.gateway]]){
				tunnel.append(make('dt','',label),make('dd','',value))
			}
			if(!clear)tunnel.append(make('dt','','IP в одном списке'),make('dd','',
				(resize?(state.ipLimit??1000)+' → ':'')+base.ipLimit.toLocaleString('ru-RU')))
			body.append(tunnel)
			const lists=make('div','mp-sync-cards')
			body.append(lists)
			function card(title,action){
				const b=bt('',action,'mp-sync-card')
				b.setAttribute('aria-label',title)
				b.setAttribute('aria-haspopup','dialog')
				const name=make('b','',title),count=make('span'),hint=make('small')
				name.append(count)
				const glyph=make('span','mp-sync-glyph')
				glyph.setAttribute('aria-hidden','true')
				glyph.append(make('i'),make('i'),make('i'))
				b.append(name,hint,glyph)
				lists.append(b)
				return (n,note)=>{count.textContent=String(n);hint.textContent=note}
			}
			const entries=n=>n+' '+(n%10===1&&n%100!==11?'запись':n%10>=2&&n%10<=4&&(n%100<12||n%100>14)?'записи':'записей')
			const actions={create:'Создать',update:'Обновить',link:'Добавить маршрут',remove:'Удалить',keep:'Без изменений'}
			function details(source){
				const {dialog,title}=detailDialog('Закрыть список')
				const subtitle=make('div','mp-info'),list=make('div','mp-sync-list'),footer=make('div','mp-sync-footer')
				list.tabIndex=0
				list.setAttribute('role','region')
				list.setAttribute('aria-labelledby',title.id)
				dialog.append(subtitle,list,footer)
				const line=(name,hint,n)=>{
					const row=make('div'),left=make('div')
					left.append(make('b','',name),make('small','',hint))
					row.append(left,make('span','',entries(n)))
					list.append(row)
				}
				if(source){
					title.textContent='Списки в MyProxy'
					subtitle.textContent=c.name+' · '+entries(plan.sources.reduce((n,s)=>n+s.count,0))+' в активных правилах'
					for(const s of plan.sources)line(s.name,s.personal?'Для этого клиента':'Для всех клиентов',s.count)
					if(plan.access.length)list.append(txt('В списках есть адреса панели или VPN. Они тоже будут отправлены. Проверьте доступ после применения.\n'+plan.access.join(', '),'mp-editor-note'))
					if(plan.sources.some(s=>s.wider))list.append(txt('Keenetic учитывает поддомены и для точных имён.','mp-editor-note'))
					if(plan.sources.length){
						const check=bt('Проверить совпадения',compare)
						footer.append(check)
					}
				}else{
					title.textContent='Списки на Keenetic'
					subtitle.textContent=plan.title+' · '+plan.interface+' · '+plan.ip
					for(const p of plan.parts){
						const change=p.action==='update'?' · +'+p.added+' / −'+p.removed:''
						line(p.name,(p.kind==='i'?'IPv4 и подсети':'Домены')+' · '+actions[p.action]+change,p.action==='remove'?p.removed:p.count)
					}
					if(!clear&&plan.parts.length)footer.append(txt('В группе до 300 доменов или до '+(plan.ipLimit||1000).toLocaleString('ru-RU')+' IP-записей.'))
				}
				if(!list.childElementCount)list.append(txt('Списков пока нет.'))
				const request=new AbortController()
				async function compare(){
					const button=footer.firstElementChild
					button.disabled=true
					button.textContent='Проверяю…'
					try{
						const data=await api({op:'keenetic_compare',...identity(c),ipLimit:base.ipLimit},undefined,request.signal)
						if(!dialog.open)return
						title.textContent='Совпадения на Keenetic'
						subtitle.textContent=data.total?'MyProxy сохранит все свои адреса. После синхронизации ненужные повторы можно убрать вручную. Сначала проверьте, где ещё они используются.':'MyProxy сохранит все свои адреса.'
						list.replaceChildren()
						if(!data.total)list.append(txt('Совпадений с другими списками нет.'))
						for(const item of data.matches){
							const section=make('details'),head=make('summary','',item.name+' · '+entries(item.count))
							section.append(head,txt(item.values.join('\n')+(item.values.length<item.count?'\nПоказана часть записей.':'')))
							list.append(section)
						}
						if(data.matches.length<data.total)list.append(txt('Показаны первые '+data.matches.length+' из '+data.total+' списков.'))
						const back=bt('К спискам MyProxy',()=>{dialog.close();details(true)})
						footer.replaceChildren(back)
						list.scrollTop=0
						list.focus()
					}catch(e){
						if(!dialog.open)return
						button.disabled=false
						button.textContent='Проверить совпадения'
						footer.replaceChildren(button,txt(e.message,'mp-error'))
					}
				}
				dialog.onclose=()=>request.abort()
				dialog.showModal()
			}
			if(!clear)card('Списки в MyProxy',()=>details(true))(base.sources.length,'Из активных правил для '+c.name)
			const targetCard=card('Списки на Keenetic',()=>details(false))
			const load=txt('','mp-info mp-block')
			body.append(load)
			const summary=()=>{
				const parts=plan.parts
				load.hidden=!plan.load?.review
				if(!load.hidden)load.textContent='При замене потребуется до '+plan.load.peakGroups+' из '+plan.load.slots+
					' мест для списков. MyProxy проверит нагрузку после каждой группы.'
				const count=action=>parts.filter(x=>x.action===action).length
				const changes=['create','update','link','remove'].filter(count).map(key=>
					key==='link'?'Без маршрута — '+count(key):actions[key]+' '+count(key))
				const total=clear?parts.length:parts.length-count('remove')
				const note=changes.length?changes.join(' · '):total?'Без изменений':'Пока нет записей'
				targetCard(total,note+(total&&!clear?' · Доменов '+plan.domains.toLocaleString('ru-RU')+' · IP '+plan.ips.toLocaleString('ru-RU'):''))
			}
			summary()
			if(base.confirmExpansion)body.append(txt('После сжатия в VPN также попадут соседние IPv4 · '+base.coverage.extra.toLocaleString('ru-RU'),'mp-info mp-block'))
			if(state.ipError)body.append(txt(state.ipError,'mp-info mp-block'))
			if(!base.canApply){
				body.append(txt('Маршрутизация выключена. Списки на Keenetic сохранены.','mp-editor-note'))
				editorActions.append(bt('Назад',()=>show(),'mp-editor-cancel'))
				return
			}
			if(clear||base.waiting&&base.parts.length){
				body.append(txt(clear?'С Keenetic будут удалены только показанные списки MyProxy и их маршруты. Ручные записи на роутере, списки и правила в MyProxy сохранятся. Автосинхронизация выключится. Трафик может пойти напрямую.':
					'Подходящих правил больше нет. Списки MyProxy и их маршруты будут удалены.','mp-info mp-block'))
			}else if(base.waiting)body.append(txt('Можно включить автосинхронизацию заранее. Списки появятся на Keenetic, когда вы добавите правило для этого клиента.'))
			if(base.access.length)body.append(txt(base.access.length===1?
				'Маршрут для '+base.access[0]+' может затронуть доступ к панели или VPN.':
				'Некоторые записи затрагивают адреса панели или VPN. Проверьте их в «Списках в MyProxy».','mp-info mp-block'))
			const options=make('div','mp-sync-options')
			if(!clear)body.append(options)
			function setting(label,enabled,...paragraphs){
				return optionWithHelp(options,label,enabled,...paragraphs)
			}
			const exclusive=!clear&&setting('Эксклюзивный маршрут',base.exclusive,
				'С галочкой Keenetic направляет трафик к адресам из списков MyProxy только через VPN «'+base.title+'». Если VPN отключится, эти адреса станут недоступны.',
				'Без галочки при сбое VPN трафик может пойти напрямую через провайдера.')
			if(!clear&&base.alternate===null){
				exclusive.disabled=true
				body.append(txt('Для смены режима нужны свободные группы и завершённая синхронизация.','mp-info'))
			}
			const expansion=base.confirmExpansion&&setting('Разрешить дополнительные IP',false,
				'Для Keenetic часть адресов готовых списков объединится в подсети до /24. Соседние IP тоже пойдут через VPN. Это может увеличить трафик.',
				'На сервере останутся точные списки и порядок правил. Для дополнительных IP сервер выберет маршрут по вашим настройкам. При расширении охвата потребуется новое подтверждение.')
			const auto=!clear&&setting('Автосинхронизация',state.auto,
				'MyProxy меняет по одной группе и проверяет нагрузку. Крупные изменения потребуют подтверждения. При перегрузке MyProxy попробует вернуть прежние списки.',
				'При первой синхронизации MyProxy попросит Keenetic определить IP всех доменов. Дальше проверяются только новые имена. Карточку можно закрыть. Если после повторной проверки IP в списке Keenetic не появился, домен попадёт в счётчик «без адреса».',
				'Добавили домен или IP в список клиента — адрес появится на роутере. Убрали из всех списков клиента — он исчезнет и из списков MyProxy на Keenetic. Ручные записи сохранятся.',
				'Без галочки отправляйте изменения вручную кнопкой «Применить на Keenetic».')
			const warning=txt('Keenetic сохранит всю текущую конфигурацию.','mp-info')
			body.append(warning)
			const submit=bt('',()=>task(async()=>{
				let saved
				try{
					saved=await api({op:'keenetic_start',...(clear?{clear:true}:{ipLimit:base.ipLimit}),...identity(c),
						ticket:plan.ticket,auto:!!auto.checked,exclusive:plan.exclusive,...(expansion?.checked?{allowExpansion:true}:{})})
				}catch(error){
					show()
					throw error
				}
				if(saved.rev!==undefined)db.rev=saved.rev
				c.keeneticSync=saved.status
				show()
			},clear?'Удаляю списки и маршруты…':'Запускаю синхронизацию…'),'mp-mainbtn'+(clear?' mp-danger-fill':''))
			function refresh(){
				if(!clear){
					plan=exclusive.checked===base.exclusive||!base.alternate?base:{...base,...base.alternate}
					summary()
				}
				warning.hidden=!plan.changed&&!auto.checked
				const unchanged=!clear&&!resize&&!plan.changed&&!state.hold&&auto.checked===state.auto&&exclusive.checked===state.exclusive
				const resume=unchanged&&(state.dns?.stopped||state.dnsError)
				submit.disabled=!!(expansion&&!expansion.checked)||unchanged&&!resume&&!state.applyError
				submit.textContent=clear?'Удалить с Keenetic':plan.changed?'Применить на Keenetic':resume?'Продолжить обновление DNS':submit.disabled&&!plan.waiting?'Уже совпадает':'Сохранить'
				if(submit.disabled&&state.ipError)submit.textContent='IP не подтверждены'
			}
			if(!clear){auto.onchange=refresh;exclusive.onchange=refresh}
			if(expansion)expansion.onchange=refresh
			refresh()
			editorButtons(submit,()=>show())
		}
		function show(result,message){
			if(!c.keenetic)return edit()
			const body=open(),details=make('div','mp-keenetic-info')
			const status=txt('','mp-keenetic-status')
			status.setAttribute('role','status')
			if(result)c.keeneticSync=result.status
			status.textContent=message||(result?'✓ Подключение проверено · '+clock(result.checkedAt):'')
			status.hidden=!status.textContent
			details.append(make('strong','',c.keenetic),status)
			body.append(details)
			routerMenu(body,details,status)
		}
		function edit(){
			const body=open()
			body.append(keeneticHelp())
			const url=input('Адрес роутера',c.keenetic||'','url',255,body)
			url.placeholder='https://router.keenetic.pro:8443'
			url.readOnly=!!(c.keeneticSync?.count||c.keeneticSync?.pending||c.keeneticSync?.auto||c.keeneticSync?.hold)
			url.autocapitalize='off'
			const token=input(c.keenetic?'Новый токен доступа':'Токен доступа','','password',1024,body)
			token.placeholder='Вставьте токен MyProxy'
			token.autocapitalize='off'
			body.append(txt('Сервер проверит HTTPS и прочитает списки доменов и маршруты DNS. Настройки роутера не изменятся.'+
				(c.keenetic?' Прежний токен заменится только после успешной проверки.':''),'mp-editor-note'))
			const submit=bt('Проверить и сохранить',()=>task(async()=>{
				const result=await api({op:'keenetic_store',...identity(c),url:url.value.trim(),credential:token.value.trim()})
				token.value=''
				db.rev=result.rev
				deviceRequest=null
				update(result.url)
				show(result)
			},'Проверяю HTTPS, токен и доступ к спискам…'),'mp-mainbtn')
			function validate(){submit.disabled=!url.value.trim()||!token.value.trim()}
			token.oninput=validate
			url.oninput=validate
			validate()
			editorButtons(submit,c.keenetic?()=>show():null)
		}
		function forget(){
			const body=open()
			body.append(make('h3','',removeToken+'?'),txt(c.keenetic,'mp-readout'),
				txt('MyProxy удалит адрес роутера и сохранённый токен этого клиента. Клиент и правила сохранятся. Сам токен останется действительным на Keenetic. Отозвать его можно на роутере в разделе «Токены доступа».'))
			if(c.keeneticSync?.count||c.keeneticSync?.pending)
				body.append(txt('Списки и маршруты останутся на роутере. MyProxy потеряет привязку к ним. Если их нужно удалить, сначала выберите «Удалить с Keenetic списки и маршруты MyProxy».','mp-info mp-block'))
			editorButtons(bt('Удалить токен',()=>task(async()=>{
				const result=await api({op:'keenetic_forget',...identity(c),confirm:c.name})
				db.rev=result.rev
				delete c.keeneticSync
				update(null)
				closeEditor()
			},'Удаляю сохранённый доступ…'),'mp-mainbtn mp-danger-fill'),()=>show())
		}
	}
	function clientCard(c){
		screen(c.name,'Клиент',false,{page:'client',ref:c.ref})
		summary('IP в VPN · '+c.address+'\nВход · '+(c.entry||'—')+'\nВыход · '+(c.paused?'На паузе':clientExit(c)))
		if(grouped(c))fields.lastElementChild.textContent+='\nПриоритет · '+gatewayLabel(routeFor(c))
		if(db.domainRouting?.enabled&&c.dnsExit!==undefined){
			const server=!c.paused&&c.dnsExit!==null&&db.nodes[c.dnsExit]
			const role=server&&(String(c.dnsExit)===c.serverId?'основной':'резерв')
			fields.lastElementChild.textContent+='\nDNS · '+(server?server.name+' ('+role+')':'Запросы заблокированы')
		}
		const readout=fields.lastElementChild
		readout.style.whiteSpace='pre-line'
		option('Основной выход',exitName(c.exitId)+' · '+sourceLabel(c)+exitPolicy(c.exitId),()=>chooseExit(c))
		clientUsage(c,readout)
		shareAction('amnezia',c)
		option('Скачать конфиг','Для AmneziaVPN или роутера. Адрес и порт берутся из настроек.',()=>clientConfig(c))
		keeneticOption(c)
		const links=(db.xray||[]).filter(item=>item.client===c.ref)
		option('Подписки Xray',links.length?'Открыть подписки этого клиента.':'Подключить Xray с теми же правилами.',()=>xrayList(c.ref))
		option('Переименовать',c.manual?'Ручной выбор выхода сохранится.':'Выход определяется по новому имени.',()=>clientEditor(c))
		option(c.paused?'Возобновить доступ':'Приостановить доступ',
			c.paused?'Вернуть выход по правилу · '+gatewayLabel(routeFor(c)):'Закрыть интернет через VPN. Профиль и ключи сохранятся.',
			()=>change({op:c.paused?'client_resume':'client_pause',...identity(c)},c.paused?'Применены правила клиента.':'Доступ через VPN приостановлен.'))
		detail(links.length?'Пауза клиента закроет и Amnezia, и все привязанные подписки Xray.':'На паузе профиль Amnezia сохраняется, доступ в интернет закрыт.')
		option('Удалить клиента','Отозвать доступ и убрать запись из Amnezia и MyProxy.',()=>{
			screen('Удалить клиента?','Подтверждение')
			say('back','← К клиенту');el('back').onclick=()=>clientCard(c)
			summary(c.name+' · '+c.address)
			detail('Подключение прервётся. Выданный ключ перестанет работать на всех устройствах, которые его используют.'+(links.length?' Подписки Xray сохранятся без доступа. При смене клиента панель выдаст новые ссылки.':''))
			if(c.keenetic)detail('MyProxy удалит сохранённый токен Keenetic. Отозвать его можно в настройках роутера.')
			const name=input('Введите имя клиента для подтверждения','','text',128)
			const pass=adminPassword('Пароль администратора MyProxy')
			fields.append(bt('Удалить из Amnezia',()=>task(async()=>{
				await api({op:'client_delete',...identity(c),confirm:name.value.trim(),password:pass.value},'/api/transfer')
				pass.value='';await load('Клиент удалён из Amnezia.')
			}),'mp-mainbtn mp-danger-fill'))
		},true)
	}
	function saveKey(filename,value){
		const link=make('a')
		const url=URL.createObjectURL(new Blob([value],{type:'application/octet-stream'}))
		link.download=filename;link.href=url;fields.append(link);link.click();link.remove()
		setTimeout(()=>URL.revokeObjectURL(url),10000)
	}
	function drawCode(data,holder){
		qrcode.stringToBytes=qrcode.stringToBytesFuncs['UTF-8']
		const qr=qrcode(0,'L')
		qr.addData(data,'Byte');qr.make()
		const n=qr.getModuleCount(),scale=6
		const canvas=make('canvas','mp-qr')
		canvas.setAttribute('aria-label','QR-код подключения')
		canvas.width=canvas.height=(n+8)*scale
		const ctx=canvas.getContext('2d')
		ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height)
		ctx.fillStyle='#000'
		for(let r=0;r<n;r++)for(let c=0;c<n;c++)if(qr.isDark(r,c))ctx.fillRect((c+4)*scale,(r+4)*scale,scale,scale)
		holder.replaceChildren(canvas)
	}
	function profileCodes(codes,issued=()=>{}){
		const area=make('div','mp-codes')
		const holder=make('div')
		const note=txt(''),actions=make('div','mp-rack')
		area.append(holder,note,actions);area.hidden=true
		function frame(i){
			try{drawCode(codes[i],holder)}
			catch{holder.replaceChildren();actions.replaceChildren();note.textContent='Не удалось построить QR-код. Скачайте файл.';return}
			if(i===codes.length-1)issued()
			note.textContent=codes.length===1?'Отсканируйте код в приложении.':'Код '+(i+1)+' из '+codes.length+'. Отсканируйте все части по очереди, не закрывая сканер AmneziaVPN.'
			actions.replaceChildren()
			if(i>0)actions.append(bt('Предыдущий код',()=>frame(i-1),'mp-switch'))
			if(i+1<codes.length)actions.append(bt('Следующий код',()=>frame(i+1),'mp-switch'))
		}
		const toggleQR=bt('Показать QR-код',()=>{
			area.hidden=!area.hidden
			if(area.hidden)holder.replaceChildren()
			else frame(0)
			toggleQR.textContent=area.hidden?'Показать QR-код':'Скрыть QR-код'
		},'mp-switch')
		fields.append(toggleQR,area)
	}
	function showAdminProfile(profile,name,target){
		screen('Профиль администратора готов','Полный доступ к серверу')
		summary(name+' · '+target)
		detail('Доступ SSH проверен с самого VPS. Сохраните профиль на своём устройстве. После закрытия он исчезнет со страницы.')
		fields.append(txt('Ключ содержит данные входа на сервер. Не передавайте его другим людям.','mp-info mp-block'))
		main('Скопировать ключ vpn://',async()=>{
			try{await navigator.clipboard.writeText(profile.vpn);say('wait','Ключ скопирован. Вставьте его в AmneziaVPN.')}
			catch{notice('error','Не удалось скопировать. Скачайте файл или используйте QR-код.')}
		})
		fields.append(bt('Скачать .vpn',()=>saveKey('Amnezia-Admin.vpn',profile.vpn),'mp-switch'))
		profileCodes(profile.qr)
		detail('При подключении AmneziaVPN создаст обычную запись VPN. Удаление этой записи не отзывает доступ по SSH.')
		const close=()=>{fields.replaceChildren();task(()=>load())}
		el('back').onclick=close
		fields.append(bt('Готово',close))
	}
	function showProfile(info,mode){
		const router=mode==='router'
		const pending=info.replacement,original=info.original
		screen(pending?'Новый ключ готов':info.activated?'Ключ заменён':info.local?'Скачать конфиг':'Клиент создан',pending?'Ещё не активирован':info.local?'Ключ сохранён':'Сохраните ключ')
		// Locally rewritten profiles never leave this browser. Record only the
		// address on export. A preview, a cancelled rotation or a rejected file
		// must not replace the previously issued address.
		function issued(){
			if(!info.local||info.recording)return
			info.recording=api({op:'client_issued',...identity(info),endpoint:info.endpoint})
				.then(()=>{
					if(info.recordError){info.recordError='';notice('error','')}
				},()=>{
					info.recording=null
					info.recordError='Не удалось сохранить адрес в списке клиентов. Обновите данные и проверьте настройки входа.'
					notice('error',info.recordError)
				})
		}
		function download(name,value){
			saveKey(name,value)
			issued()
		}
		const close=()=>task(async()=>{
			if(info.recording)await info.recording
			fields.replaceChildren()
			await load(info.recordError||(pending?'Замена отменена. Прежний ключ сохранён.':info.activated?'Ключ заменён.':info.local?'Ключ на сервере остался прежним.':'Клиент добавлен в Amnezia.'))
		})
		el('back').onclick=close
		summary(info.name+' · '+info.address+'\n'+info.endpoint+' · '+(original?.paused||info.paused?'На паузе':gatewayLabel(exitTarget(original?.exitId??info.exitId??db.clients.find(v=>v.ref===info.ref)?.exitId??autoExit(info.name)))))
		fields.lastElementChild.style.whiteSpace='pre-line'
		if(pending)detail('Сохраните конфиг и подтвердите замену ниже в течение 10 минут. После этого можно будет передать новый ключ по одноразовой ссылке. До замены работает прежний ключ.')
		else if(info.activated)detail('Старый ключ отключён. Сохраните новый ключ или передайте его по ссылке сейчас.'+(info.paused?' Клиент остаётся на паузе.':''))
		else if(info.local)detail('Адрес и порт подставлены. Скачайте файл и импортируйте его на устройстве. Прежние ключи сохранены.')
		else detail('Сохраните подключение сейчас. После закрытия этой страницы получить ключ повторно нельзя. Оба формата предназначены для одного устройства.')
		const tabs=make('div','mp-formats')
		for(const [value,title] of [['app','AmneziaVPN'],['router','Роутер · .conf']]){
			const tab=bt(title,()=>showProfile(info,value),'mp-switch')
			press(tab,value===mode);tabs.append(tab)
		}
		if(info.vpn)fields.append(tabs)
		const file=info.name.replace(/[^A-Za-z0-9_-]/g,'').slice(0,15)||'AmneziaWG'
		if(router){
			main('Скачать .conf',()=>download(file+'.conf',info.conf))
			detail('Импортируйте файл в роутер с поддержкой этой версии AmneziaWG. Обычный WireGuard не поддерживает все параметры.')
		}else{
			main('Скопировать ключ vpn://',async()=>{
				try{await navigator.clipboard.writeText(info.vpn);issued();notice('error','');say('wait','Ключ скопирован. Вставьте его в AmneziaVPN.')}
				catch{
					copyBox('Ключ для AmneziaVPN',info.vpn)
					const box=fields.querySelector('textarea')
					box.addEventListener('copy',issued,{once:true});box.select()
				}
			})
			fields.append(bt('Скачать .vpn',()=>download(file+'.vpn',info.vpn),'mp-switch'))
		}
		if(info.vpn&&!pending)shareAction('amnezia',info,info,issued)
		profileCodes(router?[info.conf]:info.qr,issued)
		if(pending){
			fields.append(make('h2','mp-divider','Заменить ключ на сервере'))
			detail('После подтверждения старый ключ отключится. Импортируйте скачанный конфиг в устройство. Если вы закроете страницу до замены, прежний ключ останется действующим.')
			const saved=toggle('Новый конфиг сохранён','Вы сможете импортировать его после замены.',false)
			const confirm=input('Для подтверждения введите '+info.name,'','text',128)
			const activate=bt('Включить новый ключ и отключить старый',()=>task(async()=>{
				await api({op:'client_rotate',...identity(original),...pending,confirm:confirm.value.trim()})
				delete info.replacement
				info.activated=true
				info.paused=original.paused
				showProfile(info,'app')
			}),'mp-mainbtn mp-danger-fill')
			activate.disabled=true
			saved.onchange=confirm.oninput=()=>{activate.disabled=!saved.checked||confirm.value.trim()!==info.name}
			fields.append(activate,bt('Отменить замену',close))
		}else fields.append(bt('Готово',close))
	}
	window.addEventListener('pagehide',()=>{
		fields.replaceChildren()
		if(editorFields.querySelector('.mp-share-copy,.mp-share-label,.mp-full-access')){
			editorFields.replaceChildren()
			editorActions.replaceChildren()
			closeEditor()
		}
	})
	const routeTargets=[['client','Основной маршрут клиента'],['direct','Напрямую с вашего сервера'],['block','Блокировать']]
	function routeLabel(t){
		if(t==='paused')return 'Приостановлено'
		if(serverIds(t).length)return viaServer(t)+waitLabel(t)
		return routeTargets.find(([k])=>t===k)?.[1]||'Нет сервера, блокировка'
	}
	function siteRules(){
		const policy=db.domainRouting
		const body=openEditor('Правила для сайтов',policy?.enabled?'Действующие назначения':'Маршрутизация по доменам и IP выключена.')
		if(policy?.enabled){
			const list=make('div','mp-editor-policies')
			const clients=new Map(db.clients.map(c=>[c.ref,c.name]))
			const names=new Map(policy.lists.map(group=>[group.id,group.name]))
			function row(name,owner,target){
				const line=make('div'),label=make('span')
				label.append(make('b','',name),make('small','',owner))
				line.append(label,make('b','',routeLabel(target)))
				list.append(line)
			}
			const rules=policy.rules.filter(ruleOn)
			for(const r of rules.filter(r=>r.client).concat(rules.filter(r=>!r.client))){
				if(r.client&&!clients.has(r.client))continue
				row(names.get(r.list),r.client?clients.get(r.client):'Все клиенты',r.target)
			}
			row('Остальные сайты','Когда домен виден',policy.default)
			body.append(list)
		}
		body.append(txt(db.skipCommonRules?.length?
			'Для выходов с отметкой «Без общих правил» действуют только персональные правила клиентов.':
			'Ручной выбор действует там, где используется основной выход клиента. Отдельные правила сайтов и блокировки сохраняются.','mp-editor-note'))
		editorButtons(bt('Открыть маршрутизацию',()=>domainEditor({fromDashboard:true}),'mp-mainbtn'))
	}
	function domainEditor({saved='',showDns=false,fromDashboard=false,resume}={}){
		const d=JSON.parse(JSON.stringify(db.domainRouting||{enabled:false,default:'client',confirmed:'client',unknown:'client',lists:[],rules:[]}))
		let initial=JSON.stringify(d)
		const checkEch=policy=>policy?.ech!==false
		const targets=routeTargets
		const routeClients=db.clients
		const clients=routeClients.map(c=>[c.ref,c.name+' · '+c.address+(c.paused||(!c.serverId&&!unavailable(c))?' · заблокирован':!c.serverId?' · нет обычного выхода':'')])
		const outputsFor=t=>t&&!serverIds(t).length&&!targets.some(([k])=>t===k)?[...targets,[t,routeLabel(t)]]:targets
		const group=id=>d.lists.find(g=>g.id===id)
		const listLimit=10_000, catalogLimit=100_000, entryCount=n=>n.toLocaleString('ru-RU')
		const manualUsed=skip=>d.lists.reduce((n,g)=>n+(g===skip?0:(g.catalog?.manual.length??g.domains.length)),0)
		const serviceRows=sources=>sources.reduce((n,s)=>n+s.meta.domains+s.meta.ips,0)
		const catalogUsed=skip=>d.lists.reduce((n,g)=>n+(g===skip?0:serviceRows(g.catalog?.sources||[])),0)
		const manualError='Вручную можно добавить до '+entryCount(listLimit)+' записей во всех списках вместе.'
		const catalogError='В готовых списках доступно до '+entryCount(catalogLimit)+' записей суммарно.'
		const plurals=new Intl.PluralRules('ru')
		const countLabel=(n,one,few,many)=>entryCount(n)+' '+({one,few,many}[plurals.select(n)]||many)
		const isIP=v=>/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/.test(v)
		const ipCandidate=v=>/^[0-9.]+(?:[/:].*)?$/.test(v)||v.includes(':')&&!v.includes('://')
		// Reports belong only to this editor. Never put rejected input in a
		// saved list, the navigation state, or the payload sent to a router.
		const skippedByList=new Map()
		function skippedInfo(skipped,label=''){
			const note=make('div','mp-skipped')
			note.append(make('span','',(label?label+' · ':'')+'Пропущено записей — '+entryCount(skipped.size)))
			const help=bt('',()=>{
				const box=make('div','mp-ip-body')
				const entries=make('textarea','mp-domains')
				entries.readOnly=true
				entries.rows=7
				entries.spellcheck=false
				entries.setAttribute('aria-label','Адреса и причины пропуска')
				entries.value=Array.from(skipped,([value,reason])=>value+' — '+reason).join('\n')
				box.append(make('p','','В список попадут только подходящие адреса и домены.'),entries)
				showHelp('Пропущенные записи',box)
			},'mp-ip-question')
			help.append(make('span','','?'))
			help.setAttribute('aria-label','Почему пропущены записи'+(label?' · '+label:''))
			help.setAttribute('aria-haspopup','dialog')
			note.append(help)
			return note
		}
		const clientLabel=ref=>!ref?'Все клиенты':clients.find(([id])=>id===ref)?.[1]||'Нет клиента · правило не действует'
		const priorityHelp='Сначала MyProxy проверяет персональные правила клиента, затем общие, если они разрешены. В каждой группе сначала ищет домен. Если имя скрыто или совпадений нет, проверяет IP. Из совпадений одного типа выбирает первое включённое правило.'
		// A committed active direct route already required explicit approval on
		// this server. Drafts and restores are disabled and cannot grant it.
		const setRuleOn=(rule,on)=>{
			if(on)delete rule.enabled
			else rule.enabled=false
			return rule
		}
		function directEnabled(config=d){
			return config.enabled&&(hasDirectReserve(config.default)||
				[config.default,config.confirmed,config.unknown].includes('direct')||
				config.rules.some(r=>ruleOn(r)&&r.target==='direct'))
		}
		let savedConsent=directEnabled()
		let approved=savedConsent
		let manualDns=autoDns(d.dns)?{servers:[],delay:60}:d.dns
		const expanded=new Set(showDns?['dns']:Array.isArray(resume?.expanded)?resume.expanded:[])
		let position=resume?.position||0
		const routeView=(section,extra)=>({page:'routing',section,fromDashboard,expanded:[...expanded],position,...extra})
		const dirty=()=>initial!==JSON.stringify(d)
		function rememberHome(){
			const panels=fields.querySelectorAll('details[data-route]')
			if(!panels.length)return
			position=window.scrollY
			for(const panel of panels){
				if(panel.open)expanded.add(panel.dataset.route)
				else expanded.delete(panel.dataset.route)
			}
		}
		function back(title,section,extra){
			rememberHome()
			screen(title,'Маршрутизация по доменам и IP',true,routeView(section,extra))
			unsaved=dirty
			say('back','← К спискам и правилам')
			el('back').onclick=()=>home()
		}
		// Only locally drawn marks can become markup. All catalog text is plain text.
		const marks={
			chatgpt:'<rect x=".5" y=".5" width="23" height="23" rx="6" fill="#149982"/>'+Array.from({length:6},(_,i)=>'<path transform="rotate('+i*60+' 12 12)" d="M12 8.45l5.35 3.1v4.5a4.55 4.55 0 0 1-7.95 3" fill="none" stroke="#fff" stroke-width="1.22"/>').join(''),
			youtube:'<rect x="0" y="4.1" width="24" height="15.8" rx="5" fill="#f52933"/><path d="M9.6 8v8l7-4z" fill="#fff"/>',
			claude:'<g stroke="#e1835d" stroke-width="2.5" stroke-linecap="round"><path d="M12 2v20M2 12h20M7 3.34l10 17.32M3.34 7l17.32 10M3.34 17 20.66 7M7 20.66 17 3.34"/></g>',
			telegram:'<circle fill="#299fd9" cx="12" cy="12" r="11.6"/><path fill="#fff" d="M5.3 11.6 18 6.7q1-.4.8.8L16.6 18q-.2 1.1-1.4.4l-4-3.1q-.9-.6-.1-1.4l4.7-4.4q.5-.6-.3-.2l-6.7 4.5-3.5-1.1q-1.2-.5 0-1.1Z"/>',
			whatsapp:'<circle cx="12" cy="12" r="11.5" fill="#23bd68"/><path d="M5.7 18.8 6.8 15a6.5 6.5 0 1 1 2.7 2.6Z" stroke="white" stroke-width="1.45" fill="none"/><path d="M9.2 8.6q-.8.6-.5 1.8 1 3.6 4.7 4.8 1.6.5 2.2-1l-2-1-1 .8a7 7 0 0 1-2.3-2.3l.7-1-1-2.2Z" fill="white"/>',
			spotify:'<circle cx="12" cy="12" r="11.4" fill="#26d96b"/><path d="M5.2 9q7.3-2.1 13.7 1.1M6 12q6-1.9 12 1M6.8 14.9q5.4-1.4 10 .9" stroke="#10221b" stroke-width="1.8" stroke-linecap="round" fill="none"/>',
			tiktok:'<rect x=".7" y=".7" width="22.6" height="22.6" rx="6" fill="#0e1015"/><path d="M13 4v11.3a2.5 2.5 0 1 1-2.3-2.4V10a5.2 5.2 0 1 0 5.1 5.4V9q2 1.3 4 1.1V7.4Q16.3 7.1 15.8 4Z" fill="#fff"/>',
		}
		function serviceMark(meta){
			const badge=make('span','mp-cat-mark')
			badge.setAttribute('aria-hidden','true')
			if(Object.hasOwn(marks,meta.id))badge.innerHTML='<svg viewBox="0 0 24 24">'+marks[meta.id]+'</svg>'
			else badge.textContent=meta.name[0]
			return badge
		}
		const savedSources=g=>(g?.catalog?.sources||[]).map(s=>({meta:s.meta,values:s.rows.map(i=>g.domains[i])}))
		const pinned=g=>g?.catalog?g.catalog.manual.map(i=>g.domains[i]):g?.domains||[]
		// Keep one entry per address. Multiple sources can own the same index.
		function composeList(group,manual,sources,auto){
			const {catalog,...base}=group
			if(!sources.length)return {...base,domains:manual}
			const positions=new Map()
			const indices=items=>items.map(v=>{
				if(!positions.has(v))positions.set(v,positions.size)
				return positions.get(v)
			})
			const links=sources.map(s=>({meta:s.meta,rows:indices(s.values)}))
			const pins=indices(manual)
			return {...base,domains:[...positions.keys()],catalog:{auto,sources:links,manual:pins}}
		}
		const catTotals=(domains,ips)=>countLabel(domains,'домен','домена','доменов')+' · '+entryCount(ips)+' IP'
		const serviceCount=n=>countLabel(n,'сервис','сервиса','сервисов')
		function addressViewer(titleText,rows,query=''){
			const {dialog,title}=detailDialog('Закрыть состав списка','mp-cat-view')
			dialog.classList.add('mp-cat-dialog')
			title.textContent=titleText
			const filter=make('input'),body=make('div','mp-cat-scroll'),footer=make('div','mp-status')
			filter.type='search';filter.placeholder='Адрес или источник';filter.value=query
			filter.setAttribute('aria-label',filter.placeholder)
			let page=0,filtered=rows
			const prev=bt('‹',()=>{page--;show()}),next=bt('›',()=>{page++;show()})
			prev.setAttribute('aria-label','Предыдущие записи');next.setAttribute('aria-label','Следующие записи')
			function show(){
				const start=page*50
				body.replaceChildren()
				for(const [v,labels] of filtered.slice(start,start+50)){
					const line=make('div','mp-cat-address')
					line.append(make('b','',v),make('small','',labels.join(' · ')))
					body.append(line)
				}
				if(!filtered.length)body.append(txt('Ничего не найдено'))
				body.scrollTop=0
				prev.disabled=!page;next.disabled=start+50>=filtered.length
				footer.textContent=filtered.length?(start+1)+'–'+Math.min(start+50,filtered.length)+' из '+filtered.length:''
			}
			filter.oninput=()=>{
				const value=filter.value.toLowerCase().trim()
				filtered=rows.filter(([v,labels])=>[v,...labels].some(s=>s.toLowerCase().includes(value)))
				page=0;show()
			}
			filter.oninput()
			dialog.append(filter,body,row(prev,footer,next))
			dialog.showModal()
		}
		async function chooseServices(g,selected,accept){
			const {dialog,title}=detailDialog('Закрыть каталог','mp-cat-title')
			dialog.classList.add('mp-cat-dialog')
			title.textContent='Готовые списки'
			const current=new Map(selected.map(s=>[s.meta.id,s]))
			const checked=new Set(current.keys()),bound=new Map()
			for(const group of d.lists)if(group!==g)for(const s of group.catalog?.sources||[])bound.set(s.meta.id,group.name)
			const filter=make('input'),body=make('div','mp-cat-scroll'),message=txt('Загружаю каталог…')
			filter.type='search';filter.placeholder='Найти сервис';filter.setAttribute('aria-label',filter.placeholder)
			let index,items=[]
			const ok=bt('Готово',async()=>{
				ok.disabled=true;body.inert=true
				try{
					const ids=[...checked].filter(id=>!current.has(id))
					const resolved=new Map(current)
					if(ids.length){
						message.hidden=false;message.textContent='Проверяю списки…'
						const response=await api({op:'catalog_read',ids,version:index.version})
						for(const s of response.sources)resolved.set(s.meta.id,s)
						if(ids.some(id=>!resolved.has(id)))throw Error('Получены не все списки.')
					}
					if(!dialog.open||!filter.isConnected)return
					const next=[...checked].map(id=>resolved.get(id))
					if(catalogUsed(g)+serviceRows(next)>catalogLimit)throw Error(catalogError)
					accept(next,keep.checked)
					dialog.close()
				}catch(e){message.className='mp-error';message.hidden=false;message.textContent=e.message}
				finally{ok.disabled=false;body.inert=false}
			},'mp-mainbtn')
			const keep=toggle('Сохранить адреса снятых сервисов вручную','',true,dialog)
			function summary(){
				ok.textContent=checked.size?'Выбрать · '+checked.size:'Только вручную'
				keep.parentElement.hidden=![...current.keys()].some(id=>!checked.has(id))
			}
			keep.parentElement.classList.add('mp-cat-keep')
			function render(){
				const query=filter.value.trim().toLowerCase()
				body.replaceChildren()
				for(const m of items){
					if(!m.name.toLowerCase().includes(query)&&!m.id.includes(query))continue
					const line=make('label','mp-cat-tile'),text=make('span'),box=make('input')
					box.type='checkbox';box.checked=checked.has(m.id);box.disabled=bound.has(m.id)
					box.setAttribute('aria-label',m.name)
					box.onchange=()=>{if(box.checked)checked.add(m.id);else checked.delete(m.id);summary()}
					text.append(make('b','',m.name),make('small','',box.disabled?'Уже в «'+bound.get(m.id)+'»':catTotals(m.domains,m.ips)))
					line.append(serviceMark(m),text,box)
					body.append(line)
				}
				if(!body.childElementCount&&items.length)body.append(txt('Ничего не найдено'))
				summary()
			}
			filter.oninput=render
			ok.disabled=true;summary()
			dialog.append(filter,message,body,keep.parentElement,row(bt('Отмена',()=>dialog.close()),ok))
			dialog.showModal()
			try{
				index=await api({op:'catalog_index',refresh:false})
				items=index.services.map(m=>current.get(m.id)?.meta||m)
				message.textContent=index.warning
				message.hidden=!index.warning
			}catch(e){message.textContent=e.message;message.className='mp-error'}
			for(const s of selected)if(!items.some(m=>m.id===s.meta.id))items.push(s.meta)
			items.sort((a,b)=>a.name.localeCompare(b.name,'ru',{sensitivity:'base',numeric:true}))
			render()
			ok.disabled=!items.length
		}
		const routers=routeClients.filter(c=>c.keenetic)
		// One read per router and draft. The inputs are shared by all lists.
		const countsCache=new Map()
		function keeneticTotals(parent,section){
			if(!routers.length)return ()=>{}
			const bar=make('div','mp-ks-counts')
			bar.setAttribute('role','status')
			parent.append(bar)
			let version=0,timer
			function refresh(config){
				const request=++version
				clearTimeout(timer)
				bar.hidden=!config?.enabled||!config.lists.length
				if(bar.hidden||section&&!section.open)return
				const live=()=>request===version&&bar.isConnected&&(!section||section.open)
				bar.replaceChildren()
				const items=routers.map(c=>{
					const line=make('div'),count=make('b','','…')
					const model=c.keeneticSync?.device?.model||'Keenetic'
					line.append(make('span','',c.name+' · '+model),count)
					bar.append(line)
					return {c,count}
				})
				timer=setTimeout(async()=>{
					if(!live())return
					const rev=db.rev
					// Rule edits and saved lists use the status API. Only a large
					// changed list requires the bulk transfer request budget.
					const known=new Map(db.domainRouting?.lists.map(g=>[g.id,g]))
					const compact=g=>{
						const saved=known.get(g.id)
						if(!saved)return g
						if(JSON.stringify(saved)===JSON.stringify(g))return g.id
						const signatures=group=>group.catalog?.sources.map(s=>s.meta.signature).join(',')
						if(g.catalog&&saved.name===g.name&&saved.subdomains===g.subdomains&&signatures(saved)===signatures(g))
							return {reuse:g.id,manual:pinned(g)}
						return g
					}
					const policy=initial===JSON.stringify(config)?null:{...config,lists:config.lists.map(compact)}
					const raw=JSON.stringify(policy)
					const path=raw.length<12000&&new Blob([raw]).size<12000?'/api/manage':'/api/transfer'
					const next=async()=>{
						while(live()&&items.length){
							const {c,count}=items.shift()
							let cached=countsCache.get(c.ref)
							try{
								if(!cached||cached.rev!==rev||cached.raw!==raw||Date.now()-cached.at>30000){
									const promise=api({op:'domain_keenetic',config:policy,ref:c.ref},path)
									cached={rev,raw,at:Date.now(),promise}
									countsCache.set(c.ref,cached)
								}
								const {status,source,rows}=await cached.promise
								if(!live()||db.rev!==rev)return
								if(status){
									countsCache.delete(c.ref)
									count.textContent={paused:'На паузе',applying:'Синхронизация…',pending:'Проверьте связь'}[status]
								}else count.textContent=(source===rows?'':entryCount(source)+' → ')+entryCount(rows)+' IP'
							}catch(e){
								if(countsCache.get(c.ref)===cached)countsCache.delete(c.ref)
								if(live())count.textContent=e.message.includes('не хватает места')?'Не хватает места':'Нет данных'
							}
						}
					}
					await Promise.all([next(),next()])
				},400)
			}
			if(section)section.addEventListener('toggle',()=>refresh(d))
			return refresh
		}
		function editList(g,highlight){
			back(g?'Изменить список':'Новый список','list',{id:g?.id})
			let sources=savedSources(g),suggested='',owners=new Map()
			const initialSources=JSON.stringify(sources.map(s=>s.meta.signature))
			const header=make('div','mp-cat-field'),caption=make('div','mp-cat-caption')
			caption.append(make('b','','Готовые списки'),optionHelp('Готовые списки',
				'Выберите один или несколько сервисов. Для них будет действовать одно правило маршрутизации. Если нужны разные выходы, создайте отдельные списки.',
				'Совпадающие записи учитываются один раз. Чтобы сохранить адрес независимо от каталога, добавьте его вручную.'))
			const picker=bt('',()=>chooseServices(g,sources,(next,keep)=>{
				if(keep){
					const retained=new Set(next.map(s=>s.meta.id))
					const removed=sources.filter(s=>!retained.has(s.meta.id)).flatMap(s=>s.values)
					const merged=new Set([...tokens(),...removed])
					if(removed.length&&other+merged.size>listLimit)throw Error(manualError+' Чтобы убрать сервис, снимите галочку «Сохранить адреса снятых сервисов вручную».')
					if(removed.length)raw.value=[...merged].join('\n')
				}
				sources=next
				if(!g&&(!name.value||name.value===suggested)){
					suggested=sources.length>2?'Избранное':sources.map(s=>s.meta.name).join(' и ').slice(0,50)
					name.value=suggested
				}
				feedback.hidden=true
				renderSelection()
			}),'mp-cat-pick')
			picker.setAttribute('aria-haspopup','dialog')
			const totals=bt('',()=>addressViewer('Состав списка',[...owners]),'mp-cat-totals')
			totals.setAttribute('aria-haspopup','dialog')
			header.append(caption,picker,totals)
			fields.append(header)
			const options=make('div','mp-sync-options mp-cat-options')
			const lastApplied=db.catalogStatus?.previous?.[g?.id]
			const showDate=s=>new Date(s*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})
			const lastCheck=db.catalogStatus?.checked
			const auto=optionWithHelp(options,'Автообновление списка',g?.catalog?.auto??true,
				'Раз в час MyProxy проверяет каталог. Новые адреса добавляются, устаревшие удаляются. Ручные записи остаются.',
				'При ошибке проверки сохранится последняя рабочая версия. Снимите галочку, чтобы оставить текущий состав. Автосинхронизация с Keenetic настраивается отдельно.',
				...[lastCheck?'Последняя проверка каталога на сервере · '+showDate(lastCheck):'',
					lastApplied?'Список обновлён на сервере · '+showDate(lastApplied):''].filter(Boolean))
			const schedule=make('small','mp-status')
			options.firstElementChild.append(schedule)
			const date=make('span','mp-status'),feedback=make('div','mp-status')
			feedback.hidden=true;feedback.setAttribute('role','status')
			const refreshButton=bt('Проверить сейчас',()=>task(async()=>{
				const index=await api({op:'catalog_index',refresh:true})
				const active=new Map(sources.map(s=>[s.meta.id,s]))
				const ids=[]
				for(const [id,s] of active){
					const m=index.services.find(m=>m.id===id)
					if(!m||m.revision<s.meta.revision||m.revision===s.meta.revision&&m.signature!==s.meta.signature)
						throw Error('Не удалось подтвердить версию «'+s.meta.name+'». Состав сохранён.')
					if(m.revision>s.meta.revision)ids.push(id)
				}
				if(ids.length){
					const {sources:updates}=await api({op:'catalog_read',version:index.version,ids})
					if(!raw.isConnected)return
					for(const update of updates)active.set(update.meta.id,update)
					sources=[...active.values()]
					renderSelection()
				}
				feedback.hidden=false
				feedback.textContent=ids.length?'Новая версия в форме. Проверьте изменения перед сохранением.':'Обновлений нет.'
			},'Проверяю каталог…'))
			const previous=bt('Вернуть предыдущую редакцию',()=>task(async()=>{
				const saved=await api({op:'catalog_previous',id:g.id})
				if(!raw.isConnected)return
				sources=saved.sources
				auto.checked=false
				renderSelection()
				feedback.hidden=false
				feedback.textContent='В форме предыдущая редакция. Автообновление выключено. Сохраните изменения, чтобы применить её.'
			},'Читаю предыдущую редакцию…'))
			options.append(row(date,refreshButton),previous,feedback)
			fields.append(options)
			const name=input('Название списка',g?.name||'','text',50)
			name.placeholder='Microsoft'
			const raw=control('Домены, IPv4 или подсети',make('textarea','mp-domains'))
			const original=pinned(g).join('\n')
			raw.value=original
			raw.placeholder='microsoft.com\n1.1.1.1\n1.0.0.0/24'
			// maxlength silently truncates a pasted list, sometimes in the middle of a name.
			raw.rows=7;raw.spellcheck=false;raw.autocapitalize='none';raw.autocomplete='off'
			const count=make('span')
			const help=bt('',()=>{
				const box=make('div','mp-ip-body')
				box.append(make('p','','Разделяйте адреса переносами строк, пробелами, запятыми или точками с запятой.'),
					make('p','','Домен, IPv4 или подсеть занимают по одной записи. Лимит ручных записей общий для всех списков. Готовые считаются отдельно по каждому сервису.'),
					make('p','','Если адрес есть в двух сервисах или добавлен ещё и вручную, он учитывается в каждом источнике. Внутри списка в маршрутизацию попадёт одна запись.'),
					make('p','','Панель пропускает локальные и служебные адреса, IPv6, неверные IPv4 и подсети. Для подсети укажите её начало, например 1.0.0.0/24.'),
					make('p','','Одним списком могут пользоваться несколько правил. Число клиентов на лимит записей не влияет.'))
				showHelp('Как считаются записи',box)
			},'mp-ip-question')
			help.append(make('span','','?'))
			help.setAttribute('aria-label','Как считаются записи')
			help.setAttribute('aria-haspopup','dialog')
			const report=make('div')
			report.setAttribute('aria-live','polite')
			const info=make('div','mp-cat-summary')
			fields.append(row(count,help),report,info)
			const other=manualUsed(g),otherCatalog=catalogUsed(g)
			const subOptions=make('div','mp-sync-options mp-cat-options')
			const sub=optionWithHelp(subOptions,'Включать поддомены',g?.subdomains??true,'Для microsoft.com подойдут и login.microsoft.com, и a.b.microsoft.com.')
			fields.append(subOptions)
			const tokens=()=>[...new Set(raw.value.trim().toLowerCase().split(/[\s,;]+/).filter(Boolean).map(v=>ipCandidate(v)?v:v.replace(/\.$/,'')))]
			const changed=()=>name.value!==(g?.name||'')||raw.value!==original||sub.checked!==(g?.subdomains??true)
				||JSON.stringify(sources.map(s=>s.meta.signature))!==initialSources||!!sources.length&&auto.checked!==(g?.catalog?.auto??true)
			unsaved=()=>dirty()||changed()
			el('back').onclick=()=>{if(!changed()||confirm('Выйти без сохранения изменений списка?'))home()}
			const ipHint=txt('Правило охватит все сайты на этом IP или в подсети. Для одного адреса укажите, например, 1.1.1.1 без маски.','mp-readout')
			fields.append(ipHint)
			auto.onchange=()=>{schedule.textContent=auto.checked?'Раз в час':'Выключено'}
			function renderSelection(){
				const names=sources.map(s=>s.meta.name)
				const label=!names.length?'Только вручную':names.length<=2?names.join(' и '):serviceCount(names.length)
				const logos=make('span','mp-cat-logos'+(names.length>2?' mp-cat-tiny':''))
				for(const {meta} of sources.slice(0,20))logos.append(serviceMark(meta))
				picker.setAttribute('aria-label','Готовые списки · '+label)
				picker.title=names.join(', ')
				picker.replaceChildren(make('strong','',label),logos,make('span','mp-cat-chevron'))
				options.hidden=totals.hidden=!sources.length
				previous.hidden=!lastApplied||JSON.stringify(sources.map(s=>s.meta.signature))!==initialSources
				raw.parentElement.firstChild.nodeValue=sources.length?'Дополнительные домены и IP':'Домены, IPv4 или подсети'
				raw.placeholder=sources.length?'Необязательно':'microsoft.com\n1.1.1.1\n1.0.0.0/24'
				raw.rows=sources.length?3:7
				if(sources.length){
					const latest=Math.max(...sources.map(s=>s.meta.updated))
					date.textContent='Редакция от '+new Date(latest*1000).toLocaleDateString('ru-RU')
				}
				auto.onchange()
				raw.oninput()
			}
			function recount(manual){
				info.replaceChildren()
				info.hidden=!sources.length&&!g?.catalog
				if(info.hidden)return showCount(manual.length)
				owners=new Map()
				function add(v,source){
					if(!owners.has(v))owners.set(v,[])
					owners.get(v).push(source)
				}
				for(const s of sources)for(const v of s.values)add(v,s.meta.name)
				const overlap=manual.filter(v=>owners.has(v))
				for(const v of manual)add(v,'Вручную')
				const values=[...owners.keys()],ips=values.filter(isIP).length
				totals.replaceChildren(make('span','',catTotals(values.length-ips,ips)),make('span','','Состав списка ›'))
				const duplicates=[...owners].filter(([,labels])=>labels.length>1)
				if(duplicates.length)info.append(bt('Повторы · '+duplicates.length,()=>addressViewer('Учтены один раз',duplicates)))
				if(overlap.length)info.append(bt('Оставить только в каталоге · '+overlap.length,()=>{
					if(!confirm('Убрать совпадающие записи из ручного поля? Если они исчезнут из каталога, они исчезнут и из этого списка.'))return
					const remove=new Set(overlap)
					raw.value=tokens().filter(v=>!remove.has(draft.names.get(v)??v)).join('\n')
					raw.oninput()
				}))
				if(g&&!info.hidden){
					const before=new Set(g.domains)
					const added=values.filter(v=>!before.has(v)),removed=g.domains.filter(v=>!owners.has(v))
					if(added.length||removed.length)info.append(bt('Изменения · +'+added.length+' / −'+removed.length,()=>addressViewer('Изменения списка',
						[...added.map(v=>[v,['Добавится',...owners.get(v)]]),...removed.map(v=>[v,['Удалится']])])))
				}
				if(!info.hidden&&values.length&&other+manual.length<=listLimit&&otherCatalog+serviceRows(sources)<=catalogLimit){
					const candidate={domains:values,subdomains:sub.checked,name:name.value}
					const matches=listOverlaps([...d.lists.filter(x=>x!==g),candidate])
					const rows=[]
					for(const {entry,parents} of [...matches.domains,...matches.ips]){
						const groups=new Set([...entry.groups,...parents.flatMap(p=>p.groups)])
						if(groups.delete(candidate))rows.push([entry.value,[...groups].map(x=>x.name)])
					}
					if(rows.length)info.append(bt('Совпадения с другими списками · '+rows.length,()=>addressViewer('Совпадения с другими списками',rows),'mp-action mp-cat-risk'))
				}
				if(!info.childElementCount)info.hidden=true
				showCount(manual.length)
			}
			function showCount(here){
				const ready=otherCatalog+serviceRows(sources)
				count.textContent='Вручную · '+entryCount(other+here)+' из '+entryCount(listLimit)
				if(ready)count.append(make('br'), 'Готовые · '+entryCount(ready)+' из '+entryCount(catalogLimit))
				count.className=other+here>listLimit||ready>catalogLimit?'mp-error':'mp-info'
			}
			// Use the routing engine's IDNA and IP validation for both the
			// counter and the draft. Only explicit refusals can drop an entry.
			let draft,timer
			function finishCount(item){
				item.domains=[...new Set(item.entries.filter(v=>!item.skipped.has(v)).map(v=>item.names.get(v)??v))]
				if(item===draft){
					recount(item.domains)
					if(item.skipped.size){
						report.replaceChildren(skippedInfo(item.skipped))
						report.hidden=false
					}
				}
				return item.domains
			}
			async function resolveNames(item){
				// Recheck only new IPs, IDNs and wildcards. The transfer endpoint is
				// rate limited and is also used to save the entire policy.
				const missing=item.special.filter(v=>!item.names.has(v)&&!item.skipped.has(v))
				for(let start=0;start<missing.length;start+=listLimit){
					const batch=missing.slice(start,start+listLimit)
					const data={op:'domain_normalize',domains:batch,subdomains:item.subdomains,skipInvalidIPs:true}
					const path=new Blob([JSON.stringify(data)]).size<12000?'/api/manage':'/api/transfer'
					const result=await api(data,path,item.request.signal)
					if(!Array.isArray(result.domains)||result.domains.length!==batch.length)
						throw new MissingReply('Ответ панели получен не полностью.')
					batch.forEach((v,i)=>{
						const name=result.domains[i],reason=result.skipped?.[i]
						if(typeof name==='string'&&name&&!reason)item.names.set(v,name)
						else if(name===null&&ipCandidate(v)&&typeof reason==='string'&&reason)item.skipped.set(v,reason)
						else throw new MissingReply('Ответ панели получен не полностью.')
					})
				}
				return finishCount(item)
			}
			async function normalize(item){
				if(item.domains)return item.domains
				item.pending??=resolveNames(item)
				try{
					return await item.pending
				}catch(e){
					if(item===draft&&raw.isConnected){
						count.textContent=e.message
						count.className='mp-error'
					}
					throw e
				}finally{item.pending=null}
			}
			raw.oninput=sub.onchange=()=>{
				notice('error','')
				clearTimeout(timer)
				draft?.request.abort()
				report.hidden=true
				report.replaceChildren()
				const entries=tokens(),addresses=entries.filter(ipCandidate).length
				const special=entries.filter(v=>ipCandidate(v)||/[^\x00-\x7f]/.test(v)||v.startsWith('*.'))
				const names=new Map(),skipped=new Map()
				// Changing the mode does not change the spelling. Reject disabled
				// wildcards locally, even if they were valid in the previous mode.
				for(const v of special){
					if(draft?.names.has(v))names.set(v,draft.names.get(v))
					if(draft?.skipped.has(v))skipped.set(v,draft.skipped.get(v))
				}
				const item=draft={entries,special,names,skipped,subdomains:sub.checked,request:new AbortController()}
				subOptions.hidden=!!(addresses||sources.length)&&addresses===entries.length&&!sources.some(s=>s.meta.domains)
				ipHint.hidden=!addresses
				if(!item.subdomains&&special.some(v=>v.startsWith('*.'))){
					count.textContent='Для *. включите поддомены или укажите точное имя.'
					count.className='mp-error'
					return
				}
				if(names.size+skipped.size===special.length)return finishCount(item)
				count.textContent='Считаю записи…'
				count.className='mp-info'
				timer=setTimeout(()=>{
					if(raw.isConnected&&item===draft)normalize(item).catch(()=>{}) // reported in the counter
				},500)
			}
			renderSelection()
			const used=d.rules.filter(r=>r.list===g?.id).length
			if(used)detail('Изменения затронут все правила с этим списком. Их сейчас '+used+'.')
			main(g?'Готово':'Добавить список',()=>task(async()=>{
				const label=name.value.trim(),item=draft
				if(!label||!item.entries.length&&!sources.length)return notice('error','Укажите название и хотя бы один домен, IPv4 или подсеть.')
				if(d.lists.some(v=>v!==g&&v.name.toLowerCase()===label.toLowerCase()))return notice('error','Такой список уже есть.')
				const bad=item.entries.find(v=>!ipCandidate(v)&&(!v.includes('.')||/[:\/?#@\\]/.test(v)||(!item.subdomains&&v.startsWith('*.'))))
				if(bad)return notice('error','Проверьте «'+bad.slice(0,60)+'». Нужен домен, публичный IPv4 или подсеть IPv4 без https://, порта и пути.')
				clearTimeout(timer)
				const manual=await normalize(item)
				if(item!==draft||!raw.isConnected)return
				const id=g?.id||crypto.randomUUID().replaceAll('-','')
				const entry=composeList({id,name:label,subdomains:item.subdomains},manual,sources,auto.checked)
				const domains=entry.domains
				if(!domains.length)return notice('error','Нет подходящих записей. Добавьте домен, публичный IPv4 или подсеть IPv4.')
				if(other+manual.length>listLimit)return notice('error',manualError)
				if(otherCatalog+serviceRows(sources)>catalogLimit)return notice('error',catalogError)
				if(item.skipped.size)skippedByList.set(id,item.skipped)
				else skippedByList.delete(id)
				if(g){delete g.catalog;Object.assign(g,entry)}
				else d.lists.push(entry)
				home()
			}))
			if(g&&!used)fields.append(bt('Удалить список',()=>{d.lists=d.lists.filter(x=>x!==g);home()},'mp-danger'))
			if(used)detail('Для удаления списка сначала удалите или переназначьте связанные правила.')
			if(highlight){
				if(sources.some(s=>s.values.includes(highlight))){
					if(!owners.size)recount(pinned(g))
					addressViewer('Состав списка',[...owners],highlight)
					return
				}
				// Select the entire line, never a prefix of another IP or CIDR.
				const start=('\n'+original+'\n').indexOf('\n'+highlight+'\n')
				if(start>=0){
					// Measure wrapped lines at this screen width. Setting a selection
					// alone can leave a long textarea scrolled to its last line.
					const probe=raw.cloneNode(false)
					Object.assign(probe.style,{position:'absolute',visibility:'hidden',width:raw.offsetWidth+'px',minHeight:'0',height:'1px'})
					probe.value=original.slice(0,start)
					raw.after(probe)
					const offset=probe.scrollHeight-raw.clientHeight/2
					probe.remove()
					raw.setSelectionRange(start,start+highlight.length)
					raw.focus()
					raw.scrollTop=offset
				}
			}
		}
		const exitIcon=t=>icon({client:'user',direct:'server',block:'lock',paused:'lock'}[t]||'globe')
		const specific=specificServers()
		function dnsEditor(section,refresh){
			const off=txt('Маршрутизация выключена. Настройки DNS пока не действуют.','mp-info mp-waiting')
			const tabs=make('div','mp-rule-tabs')
			tabs.setAttribute('role','group')
			tabs.setAttribute('aria-label','Выбор резерва DNS')
			const automatic=bt('Автоматически',()=>choose(true))
			const manual=bt('Вручную',()=>choose(false))
			tabs.append(automatic,manual)
			const primary=make('div','mp-dns-primary')
			const info=make('div','mp-details')
			const brief=make('small')
			info.append(make('strong','','Сначала через основной сервер клиента'),brief)
			primary.append(exitIcon('client'),info)
			const controls=make('div','mp-dns-controls')
			const help=make('details','mp-failover-help mp-dns-help')
			const example=txt(''),behavior=txt('')
			help.append(make('summary','','Зачем это нужно?'),
				txt('DNS находит IP сайта по его имени. Если DNS не отвечает, сайты могут не открываться даже при работающем VPN.'),
				example,
				txt('Резерв DNS меняет только путь запроса адреса. Сам сайт открывается по своим правилам.'),
				txt('Для выхода с отметкой «Без общих правил» в резерв DNS попадают только серверы этого выхода. Вручную можно выбрать часть из них. Если в списке нет подходящего резерва, DNS останется только на активном сервере.'),
				behavior,
				txt('Если все разрешённые выходы недоступны, запросы DNS блокируются. Напрямую с вашего сервера они не отправляются.'),
				txt('Настройка действует для обычного DNS на порту 53 и для поиска адресов в Xray. На защищённый DNS в браузере или приложении (DoH и DoT) она не влияет.'))
			section.body.append(off,tabs,primary,controls,help)
			const order=db.dnsOrder||Object.keys(db.nodes).map(Number)
			function choose(auto){
				if(auto===autoDns(d.dns))return
				d.dns=auto?{mode:'auto'}:manualDns
				draw()
				refresh()
			}
			function draw(){
				const auto=autoDns(d.dns)
				press(automatic,auto);press(manual,!auto)
				controls.replaceChildren()
				if(!auto){
					controls.append(serverOrder(manualDns,next=>{
						d.dns=manualDns=next
						refresh()
					},{canClear:true,dns:true}).box)
					return
				}
				if(!order.length)return
				const details=make('details','mp-failover-help mp-dns-order')
				details.append(make('summary','','Порядок серверов · '+order.length))
				const list=make('ol','mp-priorities')
				for(const [i,id] of order.entries()){
					const node=db.nodes[id],item=make('li','mp-priority')
					const desc=make('div','mp-details')
					desc.append(make('strong','',namedServer(id)),
						make('small','',node?[transport(node),node.disabled?'Выключен':healthLabel[node.dnsHealth]].filter(Boolean).join(' · '):'Сервер удалён'))
					item.append(make('span','mp-priority-index',String(i+1)),desc)
					list.append(item)
				}
				details.append(list,txt('По порядку добавления. У каждого клиента свой основной сервер, его пропускаем.'))
				controls.append(details)
			}
			draw()
			return ()=>{
				const auto=autoDns(d.dns)
				const ids=auto?order:d.dns.servers
				const spare=auto?ids.length>1:ids.length>0
				const delay=(auto?60:d.dns.delay)/60
				off.hidden=d.enabled
				const names=auto?'':' · '+ids.slice(0,3).map(namedServer).join(' → ')+(ids.length>3?' и ещё '+(ids.length-3):'')
				const reserve=spare?' · резерв через '+delay+' мин'+names:specific.length?' · только основной сервер':' · нет серверов'
				section.caption.textContent=(d.enabled?'':'Выключено · ')+(auto?'Автоматически':'Вручную')+reserve
				if(!specific.length)brief.textContent='Добавьте выходные серверы, чтобы настроить резерв DNS.'
				else if(auto)brief.textContent=spare?'Если DNS не отвечает 1 минуту, выбираем первый доступный сервер по порядку добавления. Список обновляется сам.':
					'Добавьте ещё один выходной сервер, и он автоматически станет резервом DNS.'
				else brief.textContent=spare?'Если DNS не отвечает, выбираем первый доступный резерв сверху.':'Без резерва. При сбое основного сервера запросы DNS блокируются.'
				example.textContent='Например, если сервер клиента не отвечает на запрос DNS, MyProxy проверит следующий сервер из резерва.'+
					(auto?' В автоматическом режиме участвуют все подключённые серверы, включая сторонние VPN. Новый сервер попадает в конец списка, удалённый исчезает из него.':
					' Вручную вы выбираете резервные серверы и их порядок. Можно добавить и сторонний VPN. Если оставить список пустым, будет работать только основной сервер.')
				behavior.hidden=!auto&&!spare
				behavior.textContent='Примерно каждые 30 секунд MyProxy проверяет, отвечает ли DNS на 1.1.1.1 через каждый выбранный сервер.'+
					' При запуске достаточно первого ответа DNS. Если работавшее соединение перестало отвечать, ждём '+delay+' мин. Если ответа по-прежнему нет, переключаемся на доступный резерв. В это время возможен перерыв. Если ответа нет ни от одного сервера, используем первый ответивший сразу. При работающем резерве для возврата нужны 2 минуты устойчивой связи.'
			}
		}
		function exitPicker(selected,changed){
			const box=make('fieldset','mp-rule-picker')
			box.append(make('legend','','Выход'))
			const choices=make('div','mp-rule-options')
			const details={
				client:'У каждого клиента свой шлюз',
				direct:(db.endpoint?.ip?'IP выхода · '+db.endpoint.ip:'IP вашего сервера')+(checkEch(d)?'. При ECH или сомнениях — основной шлюз клиента.':''),
				block:'Закрыть доступ к адресам из списка',
				paused:'Выберите выход, чтобы включить правило',
				fixed:'Задайте основной сервер и при желании резервные'
			}
			const items=[...outputsFor(selected)]
			const fixed=serverIds(selected).length>0
			if(specific.length||fixed)items.push(['fixed','Конкретный сервер или несколько'])
			for(const [t,name] of items){
				const item=make('label','mp-rule-option')
				const radio=make('input')
				radio.type='radio';radio.name='rule-exit';radio.value=t;radio.checked=t===(fixed?'fixed':selected)
				item.dataset.kind=t
				const text=make('span','',name)
				if(details[t])text.append(make('small','',details[t]))
				item.append(exitIcon(t),text,radio)
				choices.append(item)
			}
			const order=serverOrder(selected,changed,{canClear:true})
			const mode=()=>choices.querySelector('input:checked').value
			order.box.hidden=!fixed
			choices.onchange=()=>{order.box.hidden=mode()!=='fixed';changed()}
			box.append(choices,order.box);fields.append(box)
			return ()=>mode()==='fixed'?order.value():mode()
		}
		const appliedMessage=result=>result.warning||(result.verified?.xrayReady===false
			?'Маршруты Amnezia сохранены. Приём Xray недоступен, служба повторит запуск.'
			:d.enabled?'Сохранено. Правила применены.':'Сохранено. Маршрутизация выключена.')
		// Сервер сортирует ключи JSON. Порядок самих правил и резервных серверов важен.
		function samePolicy(a,b){
			if(a===b)return true
			if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false
			const keys=Object.keys(a)
			return keys.length===Object.keys(b).length&&keys.every(k=>samePolicy(a[k],b[k]))
		}
		// Only refresh a stale revision if the policy and the choices shown to
		// the user still match. Traffic counters and router check times can vary.
		function routeInputs(state){
			return [state.domainRouting,state.default,state.rules,state.exitProfiles,state.clientExits,state.skipCommonRules,
				state.dnsOrder,state.endpoint?.ip,
				Object.entries(state.nodes).map(([id,n])=>[id,n.name,n.ip,n.uid,n.disabled]),
				state.clients.map(c=>[c.ref,c.name,c.address,c.paused,c.exitId,c.manual])]
		}
		function reviewConflict(){
			const body=openEditor('Маршрутизация изменилась')
			body.append(txt('На сервере уже другие настройки. Ваши правки остались в форме. Если загрузить данные с сервера, несохранённые правки будут потеряны.'))
			const group=make('div','mp-editor-buttons')
			group.append(bt('Оставить правки',closeEditor,'mp-editor-cancel'),bt('Загрузить с сервера',()=>task(async()=>{
				const here=view
				db=await api({op:'state'})
				restoreView(here)
			}),'mp-mainbtn'))
			editorActions.append(group)
		}
		async function savePolicy(config,allowDirect,canRefresh=true){
			const rev=db.rev
			try{
				const result=await api({op:'domains',config,allowDirect},'/api/transfer')
				if(result?.saved)return result
			}catch(e){
				if(e instanceof RouteConflict){
					// This reply is issued only before the write. Never retry a
					// request with a lost response or an uncertain commit.
					if(canRefresh){
						const fresh=await api({op:'state'})
						if(fresh.rev>rev&&samePolicy(routeInputs(db),routeInputs(fresh))){
							db=fresh
							return savePolicy(config,allowDirect,false)
						}
					}
					reviewConflict()
					return null
				}
				if(!(e instanceof MissingReply))throw e
			}
			// Запись могла завершиться до обрыва. Повторяем только чтение.
			say('wait','Ответ на сохранение не получен. Сверяю настройки с сервером…')
			let recorded=false
			for(const delay of [300,900,2000]){
				await new Promise(resolve=>setTimeout(resolve,delay))
				const request=new AbortController()
				const timer=setTimeout(()=>request.abort(),4000)
				let current
				try{current=await api({op:'state'},'/api/manage',request.signal)}
				catch(e){
					if(request.signal.aborted||e instanceof MissingReply)continue
					throw e
				}finally{clearTimeout(timer)}
				if(!current||current.rev===rev)continue
				if(current.rev!==rev+1||!samePolicy(current.domainRouting,config))
					throw Error('На сервере уже другая версия настроек. Черновик остался в форме. Сверьте его с сохранёнными настройками.')
				recorded=true
				if(current.sync===true){
					return {saved:true,rev:current.rev,config:current.domainRouting,verified:current}
				}
			}
			if(recorded)throw Error('Настройки записаны. Применение маршрутов пока не подтверждено. Проверьте состояние панели.')
			throw Error('Не удалось подтвердить сохранение. Проверьте настройки в новой вкладке. Повторно запрос не отправлялся.')
		}
		// Изменения остаются в форме до подтверждения от контроллера.
		async function saveRules(rules,{consent=false,status,remove='',onStart}={}){
			if(loading)return false
			const config={...d,rules}
			const direct=directEnabled(config)
			const prompts=[]
			if(remove)prompts.push(remove)
			if(initial!==JSON.stringify(d))prompts.push('В других настройках маршрутизации есть несохранённые изменения. Сохранить их вместе с правилом?')
			if(direct&&!approved&&!consent)prompts.push('При прямом выходе сайт увидит IP вашего сервера. Разрешить прямой выход?')
			if(prompts.length&&!confirm(prompts.join('\n\n')))return false
			onStart?.()
			let success=false
			await task(async()=>{
				if(status){
					status.className='mp-route-draft'
					status.textContent=d.enabled?'Применяю…':'Сохраняю…'
				}
				try{
					const result=await savePolicy(config,direct)
					if(!result){
						if(status)status.textContent='Изменения не сохранены.'
						return
					}
					// Используем именно ту ревизию, в которой сохранили правила.
					const latest=result.config&&Number.isInteger(result.rev)?result:await api({op:'state'})
					db.rev=latest.rev
					const updated=latest.config||latest.domainRouting
					db.domainRouting=JSON.parse(JSON.stringify(updated))
					Object.assign(d,updated)
					initial=JSON.stringify(d)
					approved=savedConsent=directEnabled()
					saved=appliedMessage(result)
					success=true
				}catch(e){
					if(!status)throw e
					status.className='mp-route-draft mp-error'
					status.textContent=e.message||'Нет подтверждения от сервера. Проверьте соединение.'
				}
			},d.enabled?'Проверяю и применяю правила…':'Сохраняю правила…')
			return success
		}
		const ruleView=rows=>({id:rows[0]?.list,refs:rows.map(v=>v.client)})
		function editRule(r,editing=r?[r]:[]){
			back(editing.length>1?'Изменить правила':r?'Изменить правило':'Новое правило','rule',ruleView(editing))
			const enabled=toggle('Включить правило','',!r||ruleOn(r))
			enabled.parentElement.classList.add('mp-routing-switch')
			enabled.setAttribute('role','switch')
			const list=select('Список доменов и IP',[])
			const assigned=new Set(d.rules.map(v=>v.list))
			const shared=new Set(d.rules.filter(v=>!v.client).map(v=>v.list))
			const groups=['Без правил','Только персональные правила','Есть правило для всех'].map(name=>{
				const g=make('optgroup');g.label=name
				return g
			})
			for(const g of d.lists){
				const index=shared.has(g.id)?2:assigned.has(g.id)?1:0
				groups[index].append(new Option(g.name,g.id))
			}
			for(const g of groups)if(g.children.length)list.append(g)
			if(r)list.value=r.list
			const audience=make('fieldset','mp-rule-picker')
			const tabs=make('div','mp-rule-tabs')
			let personal=!!r?.client
			const all=bt('Все клиенты',()=>{
				const rule=used().get('')
				if(rule)return explain(rule)
				personal=false;refreshAudience()
			})
			const why=make('span','mp-rule-why','?')
			why.setAttribute('aria-hidden','true')
			all.append(why)
			const hint=txt('')
			hint.id='mpl-shared-hint'
			hint.setAttribute('aria-live','polite')
			const some=bt('Выбрать клиентов',()=>{personal=true;refreshAudience()})
			tabs.append(all,some)
			const picker=make('div','mp-recipients')
			const search=make('input')
			search.type='search';search.placeholder='Поиск по имени или IP'
			search.setAttribute('aria-label',search.placeholder)
			const counter=make('span')
			counter.setAttribute('aria-live','polite')
			const head=row(counter,make('span','','Основной маршрут'))
			const rows=make('div','mp-recipient-list')
			const none=txt('Клиентов не найдено')
			const people=[...routeClients]
			for(const {client} of editing)if(client&&!people.some(c=>c.ref===client))people.push({ref:client,name:clientLabel(client)})
			for(const c of people){
				const line=make('div','mp-recipient')
				const label=make('label','mp-recipient-choice')
				const box=make('input')
				box.type='checkbox';box.value=c.ref;box.checked=editing.some(v=>v.client===c.ref)
				const who=make('span','',c.name)
				if(c.address)who.append(make('small','',c.address))
				const node=c.serverId&&!c.paused&&serverById(c.serverId)
				const via=make('span','mp-recipient-via',node?target(c.serverId):c.address&&!c.paused&&unavailable(c)?clientExit(c):c.address?'Заблокирован':'—')
				if(exitIp(node))via.append(make('small','',exitIp(node)))
				label.append(box,who,via)
				const taken=bt('',()=>explain(used().get(c.ref)),'mp-recipient-choice mp-taken')
				taken.setAttribute('aria-haspopup','dialog')
				taken.append(why.cloneNode(true),who.cloneNode(true),make('span'))
				line.append(label,taken)
				rows.append(line)
			}
			search.hidden=people.length<=5
			search.oninput=()=>{
				const term=search.value.trim().toLowerCase()
				let count=0
				for(const [i,c] of people.entries()){
					const show=(c.name+' '+(c.address||'')).toLowerCase().includes(term)
					rows.children[i].hidden=!show
					if(show)count++
				}
				none.hidden=!!count
			}
			search.oninput()
			picker.append(search,head,rows,none)
			const scope=txt('')
			scope.setAttribute('aria-live','polite')
			audience.append(make('legend','','Для кого'),tabs,hint,picker,scope)
			fields.append(audience)
			const destination=exitPicker(r?.target||'client',refreshAudience)

			// Несколько отмеченных клиентов получают независимые правила.
			// Повторное сохранение из того же окна обновляет их на прежних местах.
			let peers=[]
			const overlap=make('details','mp-rule-overlap')
			const orderSelect=make('select')
			overlap.append(make('summary','','Если подходят несколько списков'),
				txt(priorityHelp))
			control('Когда проверять этот список',orderSelect,overlap)
			fields.append(overlap)
			function priorities(){
				peers=editing.length===1?d.rules.filter(v=>v.client===editing[0].client):[]
				orderSelect.replaceChildren(new Option('Первым'))
				for(const v of peers)if(v!==editing[0])orderSelect.add(new Option('После «'+group(v.list).name+'»'))
				orderSelect.selectedIndex=peers.indexOf(editing[0])
			}
			const chosen=()=>personal?[...rows.querySelectorAll('input:checked:enabled')].map(box=>box.value):['']
			const used=()=>new Map(d.rules.filter(v=>!editing.includes(v)&&v.list===list.value).map(v=>[v.client,v]))
			const remaining=()=>256-d.rules.length+editing.length
			const warning=toggle('Я разрешаю прямой выход','Сайт увидит IP вашего сервера.',approved)
			if(!d.enabled)detail('Маршрутизация выключена. Сохранённое правило начнёт действовать после её включения.')
			const status=txt('','mp-route-draft')
			status.setAttribute('role','status')
			const signature=()=>JSON.stringify([list.value,chosen(),destination(),enabled.checked,orderSelect.selectedIndex])
			let baseline
			function explain(rule){
				if(!rule)return
				const name='«'+group(rule.list).name+'»'
				const box=make('div','mp-ip-body')
				box.append(make('p','',rule.client?
					'У этого клиента уже есть правило для списка '+name+'. Второе персональное правило для того же списка добавить нельзя.':
					'Для списка '+name+' уже есть правило для всех клиентов. Второе общее правило добавить нельзя.'))
				const info=make('div','mp-ip-example')
				info.append(make('span','',clientLabel(rule.client)),make('b','',routeLabel(rule.target)),
					make('span','',ruleOn(rule)?'Правило включено':'Правило выключено'))
				box.append(info,make('p','',!ruleOn(rule)?'Откройте сохранённое правило, чтобы изменить или включить его.':
					rule.client?'Чтобы сменить выход, откройте это правило.':'Для отдельных клиентов можно выбрать другой выход. Персональные правила имеют приоритет.'))
				showHelp(rule.client?'Персональное правило':'Общее правило',box,()=>{
					if(signature()===baseline||confirm('Открыть существующее правило без сохранения изменений в этой форме?'))editRule(rule)
				})
			}
			function refreshAudience(){
				const refs=chosen(),room=remaining(),busy=used()
				const full=personal&&people.length&&!rows.querySelector('input:enabled')
				press(all,!personal);press(some,personal)
				picker.hidden=!personal
				counter.textContent='Выбрано · '+(personal?refs.length:0)
				const legacy=destination()==='paused'
				if(enabled.disabled&&!legacy)enabled.checked=true
				enabled.disabled=legacy
				if(legacy)enabled.checked=false
				enabled.parentElement.querySelector('small').textContent=legacy?'Выберите выход для этого правила.':
					!enabled.checked?'MyProxy пропустит это правило и проверит остальные.':''
				warning.parentElement.hidden=!d.enabled||approved||!enabled.checked||destination()!=='direct'
				submit.disabled=!refs.length||refs.length>room||!destination()||(!warning.parentElement.hidden&&!warning.checked)
				overlap.hidden=peers.length<2||!refs.includes(editing[0]?.client)
				remove.hidden=!editing.length
				remove.textContent=editing.length>1?'Удалить правила для '+editing.length+' клиентов':'Удалить правило'
				const notices=[]
				if(editing.length===1&&refs.length&&!refs.includes(editing[0].client))
					notices.push('Это заменит правило для «'+clientLabel(editing[0].client)+'».')
				if(!personal){
					if(db.skipCommonRules?.length)notices.push('Правило не действует на выходах с отметкой «Без общих правил».')
					if([...busy.values()].some(ruleOn))notices.push('Персональные правила клиентов сохраняют приоритет.')
				}else if(!notices.length&&refs.length>1)notices.push('У каждого будет своё правило. Их можно менять отдельно.')
				scope.textContent=full?'У всех клиентов уже есть персональные правила для этого списка. Нажмите на имя, чтобы посмотреть правило.':
					refs.length>room?'Лимит — 256 правил. Можно добавить ещё '+room+'.':
					notices.join(' ')
				scope.hidden=!scope.textContent
				if(routers.length)updateCounts(refs.length&&refs.length<=room&&destination()?
					{...d,rules:proposedRules(refs,destination())}:null)
				if(baseline!==undefined){
					status.textContent=signature()!==baseline?'Изменения не сохранены.':''
					status.className='mp-route-draft'
				}
			}
			function choicesForList(){
				const busy=used(),common=busy.get('')
				why.hidden=hint.hidden=!common
				if(common){
					personal=true
					all.setAttribute('aria-haspopup','dialog')
					all.setAttribute('aria-describedby',hint.id)
					hint.textContent='Для «'+group(list.value).name+'» уже есть общее правило'+(ruleOn(common)?'.':' (выключено).')+' Нажмите «Все клиенты», чтобы посмотреть его.'
				}else{
					all.removeAttribute('aria-haspopup')
					all.removeAttribute('aria-describedby')
					hint.textContent=''
				}
				for(const line of rows.children){
					const box=line.querySelector('input')
					const rule=busy.get(box.value)
					box.disabled=box.parentElement.hidden=!!rule
					if(box.disabled)box.checked=false
					const taken=line.querySelector('.mp-taken')
					taken.hidden=!rule
					if(rule)taken.lastElementChild.textContent=ruleOn(rule)?'Есть правило':'Правило выключено'
				}
				refreshAudience()
			}
			const updateCounts=keeneticTotals(fields)
			function proposedRules(refs,target){
				const entries=refs.map(client=>setRuleOn({list:list.value,client,target},enabled.checked||target==='paused'))
				let rules=d.rules.slice()
				if(!overlap.hidden&&orderSelect.selectedIndex!==peers.indexOf(editing[0])){
					const order=peers.filter(v=>v!==editing[0])
					order.splice(orderSelect.selectedIndex,0,editing[0])
					let i=0
					rules=rules.map(v=>v.client===editing[0].client?order[i++]:v)
				}
				const byClient=new Map(entries.map(v=>[v.client,v]))
				rules=rules.flatMap(v=>editing.includes(v)?(byClient.get(v.client)||[]):v)
				rules.push(...entries.filter(v=>!editing.some(old=>old.client===v.client)))
				return rules
			}
			const submit=bt(d.enabled?'Сохранить и применить':'Сохранить правило',async()=>{
				const refs=chosen(),busy=used(),target=destination()
				if(!target||!refs.length||refs.length>remaining()||refs.some(ref=>busy.has(ref)))return
				const rules=proposedRules(refs,target)
				const removed=editing.filter(v=>!refs.includes(v.client))
				const message=removed.length?'Снять прежнее назначение для «'+removed.map(v=>clientLabel(v.client)).join('», «')+'»?':''
				if(!await saveRules(rules,{status,consent:warning.checked,remove:message}))return
				editing=d.rules.filter(v=>v.list===list.value&&byClient.has(v.client))
				bookmark(routeView('rule',ruleView(editing)))
				say('title',editing.length>1?'Изменить правила':'Изменить правило')
				priorities()
				choicesForList()
				baseline=signature()
				status.className='mp-route-draft mp-saved'
				status.textContent=!d.enabled?saved:!enabled.checked?'Сохранено. Правило выключено.':saved
			},'mp-mainbtn')
			const remove=bt('Удалить правило',async()=>{
				const message=editing.length>1?'Удалить все выбранные правила из панели?':
					'Удалить правило «'+group(editing[0].list).name+'» для «'+clientLabel(editing[0].client)+'»?'
				if(await saveRules(d.rules.filter(v=>!editing.includes(v)),{status,remove:message}))home()
			},'mp-danger')
			fields.append(submit,status,remove)
			list.onchange=choicesForList
			rows.onchange=enabled.onchange=orderSelect.onchange=warning.onchange=refreshAudience
			priorities()
			choicesForList()
			baseline=signature()
			unsaved=()=>dirty()||baseline!==signature()
			el('back').onclick=()=>{
				if(baseline===signature()||confirm('Выйти без сохранения изменений правила?'))home(editing[0])
			}
		}

		function checkName(){
			back('Проверить имя','prefix')
			namePreview()
		}
		function checkRule(){
			back('Проверка маршрута','check')
			detail('«Рассчитать» учитывает черновик. «Проверить маршрут» сравнивает адреса из DNS и ответы сайта по сохранённым правилам.')
			const who=select('Клиент',clients)
			const via=select('Подключение',[['amnezia','Amnezia'],['xray','Xray']])
			const host=input('Домен, IPv4 или ссылка','','text',4096)
			host.placeholder='https://1.1.1.1/cdn-cgi/trace'
			function parseHost(){
				const value=host.value.trim()
				if(!/[/:?#@]/.test(value))return {address:value}
				if(/^https?:\/\//i.test(value))try{
					const u=new URL(value)
					if(!u.username&&!u.password&&!u.port&&!u.hostname.includes(':'))
						return {address:u.hostname,scheme:u.protocol.slice(0,-1)}
				}catch{}
				return null
			}
			const dest=input('IPv4 сайта, если известен','','text',15)
			dest.placeholder='Например, 1.1.1.1'
			const ipRules=d.lists.some(g=>g.domains.some(isIP))
			const hint=txt('')
			fields.append(hint)
			const answer=txt('','mp-readout')
			answer.hidden=true
			const live=make('section','mp-probe')
			live.hidden=true
			live.setAttribute('role','status')
			const reset=()=>{answer.hidden=live.hidden=true;notice('error','')}
			dest.oninput=via.onchange=reset
			who.onchange=()=>{
				reset()
				via.value='amnezia'
				via.parentElement.hidden=!db.xray?.some(x=>x.client===who.value&&!x.paused)
			}
			who.onchange()
			const label=t=>t==='block'?'Блокировка':routeLabel(t)
			const pathText=s=>label(s.target)+(s.name?' · «'+s.name+'»':'')
			const onlyIp=scheme=>scheme==='http'?'HTTP по IP':'Без домена'
			function probeFacts(r){
				const target=r.saved?.target
				const blocked=r.outcome==='blocked'&&target==='block'&&!r.saved.unavailable&&r.actual==='block'
				const matched=r.outcome==='match'&&target&&target!=='block'&&r.actual===target&&
					Number.isInteger(r.status)&&r.status>=200&&r.status<600
				const different=r.outcome==='different'
				const calculated=r.outcome==='calculated'
				const status=calculated?'idle':different||r.selfRedirect||matched&&r.status>=400?'different':
					blocked||matched&&r.status<300?'ok':'unknown'
				const issues={timeout:'Тайм-аут',connection:'Нет связи',tls:'Ошибка TLS',http:'Ошибка HTTP',unavailable:'Нет выхода'}
				const text=calculated?'Только расчёт':blocked?'Блокировка':different?'Другой выход':
					matched?'HTTP '+r.status:(issues[r.issue]||'Нет подтверждения')
				return {target,blocked,matched,different,calculated,status,text}
			}
			function probeDetails(r,box){
				const {target,blocked,matched,different}=probeFacts(r)
				const columns=make('div','mp-probe-columns')
				function column(title,value,detail){
					const box=make('div')
					box.append(make('small','',title),make('b','',value))
					if(detail)box.append(make('small','',detail))
					columns.append(box)
				}
				const reference=r.saved?.name?'Список «'+r.saved.name+'»':r.saved?.skipCommonRules?'Выход без общих правил':isIP(r.host)?'Выход для IP':'Нет подходящего правила'
				column('По сохранённым правилам',target?label(r.saved.unavailable||target):'Нет данных',r.issue==='dns'?'Только по имени, IP неизвестен':target?reference:'')
				column(different?'Выбор маршрутизатора':'Фактически',matched||blocked||different?label(r.actual):'Не подтверждено',
					blocked?'Запрос остановлен':matched?'Ответ сайта · HTTP '+r.status:r.selected==='block'?'Соединение заблокировано':
						r.selected?'Выбран выход «'+label(r.selected)+'»':'')
				box.append(columns)
				if(r.saved?.chain&&!r.saved.unavailable)box.append(txt('Приоритет · '+viaServer(r.saved.chain)+waitLabel(r.saved.chain)))
				if(matched){
					const id=serverIds(r.actual)[0]
					const ip=r.actual==='direct'?db.endpoint?.ip:exitIp(db.nodes[id])
					if(ip)box.append(txt('IP выхода по данным панели · '+ip))
					if(r.status>=300){
						const note=r.selfRedirect?'Сайт перенаправляет на тот же адрес. Возможен цикл переадресаций.':
							r.status===429?'Сайт ограничил частоту запросов.':r.status===403?'Сайт отказал в доступе.':
							r.status===405?'Сайт не поддерживает запрос HEAD.':[301,302,303,307,308].includes(r.status)?'Сайт ответил перенаправлением. Новый адрес не проверялся.':
							r.status<400?'Доступность страницы не подтверждена.':
							'Сайт ответил с ошибкой. Доступность страницы не подтверждена.'
						box.append(txt(note,'mp-probe-note'))
					}
				}else if(blocked||different){
					box.append(txt(blocked?'При проверке сработало правило блокировки. Запрос на сайт не отправлялся.':
						'Из-за расхождения запрос на сайт остановлен.'))
				}else if(r.issue==='unavailable'){
					box.append(txt('Нет доступного выхода по этому правилу. Запрос на сайт не отправлялся.'))
				}else{
					const issues={
						dns:'Не удалось получить IPv4 сайта через DNS клиента.',
						tls:'Не удалось установить защищённое соединение или проверить сертификат сайта.',
						http:'Сайт не прислал корректный ответ HTTP.',
						timeout:'Время ожидания ответа истекло.',
						connection:'Соединение через выбранный выход не установлено.',
						binding:'Для этого выхода нельзя проверить сетевой интерфейс.',
						engine:'Маршрутизатор не подтвердил выбор выхода.'
					}
					box.append(txt((issues[r.issue]||issues.engine)+' Это не подтверждает блокировку.'))
				}
			}
			function showProbe(r){
				// Keep results visible even when the selected IP was last in a long DNS reply.
				const rows=[...(r.addresses||[r])].sort((a,b)=>(a.outcome==='calculated')-(b.outcome==='calculated'))
				const multi=rows.length>1
				const facts=rows.map(probeFacts)
				const split=new Set(rows.map(v=>v.saved?.target)).size>1
				const override=r.byName?.name&&rows.some(v=>v.saved?.target!==r.byName.target)
				const changes=v=>v.byIp&&v.byIp.target!==v.saved.target
				const hidden=rows.some(changes)
				const tested=facts.filter(f=>!f.calculated)
				const incomplete=tested.length<rows.length
				const bad=split||override||facts.some(f=>f.status==='different')
				const warn=hidden||facts.some(f=>f.status!=='ok')
				function headline(){
					if(facts.some(f=>f.different))return 'Маршрут отличается от расчёта'
					if(split)return 'У сайта разные маршруты'
					if(override)return 'Правило по IP меняет маршрут'
					if(rows.some(v=>v.selfRedirect))return 'Возможен цикл переадресаций'
					if(bad)return 'Сайт ответил с ошибкой'
					if(tested.some(f=>!f.matched&&!f.blocked)){
						return tested.some(f=>f.matched||f.blocked)?'Часть маршрутов не подтверждена':'Маршрут не подтверждён'
					}
					if(rows.some(v=>v.status>=300))return 'Проверьте ответ сайта'
					if(hidden)return r.scheme==='http'?'По IP маршрут меняется':'Без домена маршрут меняется'
					if(incomplete)return 'Проверены не все адреса'
					if(facts.every(f=>f.blocked))return 'Правило блокировки совпадает'
					return multi?'Все адреса идут через один выход':'Маршрут совпадает'
				}
				live.dataset.status=bad?'different':warn?'unknown':'ok'
				const heading=make('div','mp-probe-title')
				const badge=make('span','',bad||warn?'!':'✓')
				badge.setAttribute('aria-hidden','true')
				heading.append(badge,make('strong','',headline()),optionHelp('Проверка маршрута',
					priorityHelp,
					'«По домену» показывает расчёт без IP. «Без домена» — какой выход возможен для HTTPS, если имя сайта скрыто. Для HTTP отдельно показан расчёт при вводе самого IP.',
					'Сервер проверяет до четырёх адресов, начиная с разных выходов. Если вы указали IP вручную, проверяется только он. «Только расчёт» означает, что запроса к сайту не было.',
					'Ответ на HEAD для главной страницы не гарантирует работу сайта в браузере. Перенаправление на тот же адрес может указывать на цикл.'))
				const suffix=incomplete?' · проверено '+tested.length+' из '+rows.length+' IP':
					multi?' · '+rows.length+' IPv4':r.address&&r.address!==r.host?' · '+r.address:''
				live.replaceChildren(heading,make('span','mp-mono',r.scheme+'://'+r.host+suffix))
				if((multi||override)&&r.byName?.name)live.append(make('b','mp-probe-name','По домену · '+pathText(r.byName)))
				if(!multi){
					probeDetails(r,live)
					if(hidden)live.append(txt(onlyIp(r.scheme)+' · '+pathText(r.byIp)+' · расчёт','mp-probe-note'))
				}else{
					const list=make('div','mp-probe-list')
					for(const [i,item] of rows.entries()){
						const info=facts[i],entry=make('details'),line=make('summary')
						const head=make('div','mp-probe-ip')
						const status=make('b','',info.text)
						status.dataset.status=info.status
						head.append(make('span','mp-mono',item.address),status)
						line.append(head,make('span','',pathText(item.saved)))
						if(item.selfRedirect)line.append(make('small','mp-probe-note','Перенаправление на тот же адрес'))
						if(changes(item))line.append(make('small','mp-probe-note',onlyIp(r.scheme)+' · '+pathText(item.byIp)+' · расчёт'))
						const box=make('div','mp-probe-detail')
						if(info.calculated){
							box.append(bt('Проверить этот IP',()=>{
								dest.parentElement.hidden=false
								dest.value=item.address
								check.click()
							},'mp-switch'))
						}else probeDetails({...item,host:r.host},box)
						entry.append(line,box)
						list.append(entry)
					}
					live.append(list)
				}
				live.hidden=false
			}
			host.oninput=()=>{
				const {address:value,scheme}=parseHost()||{}
				reset()
				dest.value=''
				dest.parentElement.hidden=!ipRules||!value||isIP(value)
				hint.textContent=value===undefined?'Введите домен, IPv4 или ссылку HTTP/HTTPS без логина, пароля и нестандартного порта.':
					!value?'Без адреса доступен только расчёт для соединения без домена. Для проверки введите сайт или IP.':
					scheme?(isIP(value)?'IPv4':'Домен')+' · '+value+' · '+scheme.toUpperCase()+'. Путь страницы не влияет на маршрут.':
					isIP(value)?'Расчёт покажет HTTP и HTTPS. Проверка по умолчанию использует HTTPS. Для HTTP введите http:// перед IP.':
					ipRules?'Сравним все IPv4 из DNS. Можно указать один IP для запроса к сайту.':'Проверим HTTPS. Для HTTP введите http:// перед доменом.'
			}
			host.oninput()
			const calculate=bt('Рассчитать',()=>task(async()=>{
				reset()
				const parsed=parseHost()
				if(!parsed)throw Error(hint.textContent)
				const {address,scheme}=parsed
				const data={op:'domain_preview',config:d,host:address,ref:who.value}
				if(!dest.parentElement.hidden&&dest.value.trim())data.destination=dest.value.trim()
				const result=await api(data,'/api/transfer')
				answer.replaceChildren()
				function showExit(box,t,ordered,prefix=''){
					const id=serverIds(t)[0]
					const node=id!==undefined?db.nodes[id]:null
					const ip=t==='direct'?db.endpoint?.ip:exitIp(node)
					box.append(make('b','',prefix+routeLabel(t)))
					if(ip)box.append(make('span','mp-exit-ip','IP выхода · '+ip))
					if(ordered&&ordered!==t)box.append(txt('Приоритет · '+viaServer(ordered)+waitLabel(ordered)))
					if(healthHelp[node?.health])box.append(txt(healthHelp[node.health]))
					if(t==='block'&&ordered)box.append(txt(hasDirectReserve(ordered)?
						'Пока нет доступного выхода. Для прямого резерва нужно подтвердить сбой всех выбранных серверов.':
						'Нет подтверждённого выхода. Трафик блокируется без прямого выхода.'))
					if(serverIds(ordered).some(id=>!db.nodes[id]?.disabled&&(!db.nodes[id]?.health||db.nodes[id].health==='pending'))){
						box.append(txt('Проверка новых серверов начнётся после применения правил. До подтверждения MyProxy их пропускает.'))
					}
				}
				const client=routeClients.find(c=>c.ref===data.ref)
				function report(info,title,policy){
					const gateway=info.gateway||(client&&!client.paused&&serverById(client.serverId)&&!serverById(client.serverId).disabled?'node:'+client.serverId:'block')
					const order=client&&grouped(client)?routeFor(client):null
					const box=make('div','mp-route-result')
					box.append(make('strong','',title))
					const guarded=checkEch(policy)&&!info.off
					const list=info.name?'Список «'+info.name+'»':info.skipCommonRules?'Выход без общих правил':''
					function route(parent,target,chain,source='',proto=scheme){
						const prefix=source?source+' → ':''
						if(!guarded||target!=='direct'||proto==='http'){
							showExit(parent,target,chain,prefix)
							return
						}
						if(isIP(address)&&proto==='https'){
							showExit(parent,gateway,order,prefix)
							parent.append(txt('HTTPS по IP без видимого имени. Проверка ECH заменяет прямой выход на основной шлюз клиента.'+
								(gateway==='block'?' Доступного шлюза нет.':'')))
							return
						}
						if(source)parent.append(txt(source))
						for(const [condition,exit] of [[address?'Домен виден, ECH нет':'Обычное соединение без признаков ECH','direct'],
							['ECH, его имитация или сомнения при проверке',gateway]]){
							const scenario=make('div','mp-ech-case')
							scenario.append(txt(condition))
							showExit(scenario,exit,exit==='direct'?chain:order)
							parent.append(scenario)
						}
						parent.append(txt('По ссылке нельзя узнать, использует ли браузер ECH.'))
					}
					if(info.blocked)box.append(txt('Клиент заблокирован. Правила не применяются.'))
					else if(info.confirmed||(!scheme&&guarded&&info.target==='direct'&&isIP(address))){
						if(list)box.append(txt(list))
						for(const [prefix,target] of [['http',info.confirmed||info.target],['https',info.target]]){
							if(scheme&&scheme!==prefix)continue
							const line=make('div','mp-ip-preview')
							line.append(make('span','mp-mono',prefix+'://'+address))
							route(line,target,prefix==='http'?info.confirmedChain:info.chain,'',prefix)
							box.append(line)
						}
					}else{
						const source=info.off?'Маршрутизация выключена':list||(address?'Домен виден, совпадений нет':'Домен не виден')
						route(box,info.target,info.chain,source)
						if(info.name&&isIP(address)&&(!guarded||info.target!=='direct'))box.append(txt('Правило для этого IP действует и для HTTP, и для HTTPS.'))
					}
					if(info.byName?.name&&info.byName.target!==info.target){
						box.append(txt('Правило по IP меняет маршрут. По домену · '+pathText(info.byName),'mp-probe-note'))
					}
					const byIp=scheme==='http'?info.byHttp:info.byIp
					if(byIp&&byIp.target!==info.target)box.append(txt(onlyIp(scheme)+' · '+pathText(byIp),'mp-probe-note'))
					answer.append(box)
				}
				if(result.saved)report(result.saved,'Сохранено на сервере',db.domainRouting)
				report(result,!result.saved?'Сохранено на сервере':d.enabled?'После сохранения':'После включения и сохранения',d)
				if(address&&!isIP(address)&&!data.destination&&!result.blocked){
					answer.append(txt('Расчёт только по домену. Нажмите «Проверить маршрут», чтобы сравнить IP из DNS по сохранённым правилам.'))
				}
				if((result.confirmed||result.saved?.confirmed)&&scheme!=='https')answer.append(txt(
					'Для HTTP без правила из списка MyProxy проверяет совпадение адреса и порта. После перехода на HTTPS маршрут может измениться.'))
				answer.hidden=false
			},'Рассчитываю маршрут…'),'mp-switch')
			const check=bt('Проверить маршрут',()=>task(async()=>{
				reset()
				const parsed=parseHost()
				if(!parsed?.address)throw Error('Укажите домен, IPv4 или ссылку HTTP/HTTPS без пароля и нестандартного порта.')
				const query={op:'route_probe',ref:who.value,host:parsed.address,scheme:parsed.scheme||'https',via:via.value}
				if(!dest.parentElement.hidden&&dest.value.trim())query.destination=dest.value.trim()
				const result=await api(query)
				if(result.rev!==db.rev)throw Error('Настройки изменились. Обновите страницу.')
				showProbe(result)
			},'Сравниваю маршруты и ответы сайта…'),'mp-mainbtn')
			const actions=make('div','mp-route-actions')
			actions.append(calculate,check)
			const help=make('details','mp-failover-help')
			help.append(make('summary','','Как проходит проверка?'),
				txt('MyProxy проверяет маршрут клиента на копии правил, загруженных в sing-box. Если выход совпал с расчётом, сервер запрашивает только заголовки главной страницы сайта. Путь, параметры ссылки и данные входа не передаются.'),
				txt('Тест использует IPv4 и TCP без ECH. На устройстве другой DNS, ECH или HTTP/3 могут изменить маршрут. IP выхода в панели может отличаться от адреса, который увидит конкретный сайт.'))
			fields.append(actions,live,answer,help)
		}
		const cases={
			default:{
				title:'Домен виден',url:'https://example.org',
				heading:'Как откроется сайт по HTTPS?',
				intro:'Если подошло правило из списка, оно определяет выход. Иначе возможны два случая.',
				examples:[['default','Сервер видит домен'],['unknown','Сервер не видит домен']],
				note:'Браузер может передать другой домен. Например, если вместо shop.example он передал cdn.example, MyProxy проверит правила для cdn.example.'
			},
			confirmed:{
				title:'Да — HTTP по IP',url:'http://1.1.1.1',
				heading:'Когда работает HTTP по IP?',
				intro:'Если для IP нет правила, MyProxy сверяет адрес и порт в открытом запросе с адресом и портом назначения.',
				examples:[['confirmed','IP и порт совпали'],['unknown','Проверить не удалось или браузер перешёл на HTTPS']],
				note:'Например, http://1.1.1.1 может перенаправить браузер на https://1.1.1.1. Для нового соединения сработает настройка HTTPS по IP.'
			},
			unknown:{
				title:'Нет — HTTPS по IP и остальные случаи',url:'https://1.1.1.1',
				heading:'Куда пойдёт HTTPS по IP?',
				intro:'Сервер видит IP назначения. Если этот IP подходит под правило из списка, сработает правило.',
				examples:[['unknown','https://1.1.1.1 без подходящего правила']],
				note:'HTTPS скрывает сам запрос. Когда домена не видно, сервер не может отличить введённый вручную IP от сайта, который открывается по тому же адресу.'
			}
		}
		function outcome(t,key){
			if(t==='direct'&&checkEch(d)&&key==='unknown')return 'Для HTTPS без видимого имени сработает проверка ECH. Запрос пойдёт через основной шлюз клиента. Без шлюза он будет заблокирован.'
			if(t==='direct'&&checkEch(d)&&key==='default')return 'Без ECH запрос пойдёт напрямую. При признаках ECH или сомнениях — через основной шлюз клиента.'
			if(t==='direct')return 'Трафик пойдёт напрямую с вашего сервера. Сайт увидит его IP.'
			if(t==='client')return 'Трафик пойдёт через обычный шлюз клиента.'
			if(t==='block')return 'Соединение будет заблокировано.'
			if(hasDirectReserve(t))return 'Приоритет · '+viaServer(t)+'. После '+(Number(failureWait(t))/60)+' мин сбоя всех выбранных серверов новые соединения пойдут напрямую.'+
				(checkEch(d)?' При ECH или сомнениях вместо прямого выхода используется основной шлюз клиента. Без шлюза соединение блокируется.':'')
			if(serverIds(t).length>1)return 'Приоритет · '+viaServer(t)+'. При сбое MyProxy перейдёт к следующему серверу через '+(Number(failureWait(t))/60)+' мин. Если доступных нет, соединение блокируется.'
			if(serverIds(t).length)return 'Трафик пойдёт через «'+viaServer(t)+'». Если сервер недоступен, соединение блокируется.'
			return 'Сервер недоступен. Соединение будет заблокировано.'
		}
		function showHelp(heading,box,openRule){
			const dialog=make('dialog','mp-ip-help')
			dialog.setAttribute('aria-labelledby','mpl-ip-title')
			const title=make('h2','',heading)
			title.id='mpl-ip-title'
			const close=bt('×',()=>dialog.close(),'mp-ip-close')
			close.setAttribute('aria-label','Закрыть подсказку')
			box.prepend(row(title,close))
			box.append(bt(openRule?'Открыть правило':'Понятно',()=>{dialog.close();openRule?.()},'mp-mainbtn'))
			dialog.append(box)
			dialog.onclick=e=>{if(e.target===dialog)dialog.close()}
			dialog.onclose=()=>dialog.remove()
			fields.append(dialog)
			dialog.showModal()
		}
		function routeHelp(key){
			const item=cases[key]
			const box=make('div','mp-ip-body')
			if(!d.enabled)box.append(make('p','','При выключенной маршрутизации действует обычный выход клиента. Ниже показано, что изменится после включения.'))
			box.append(make('p','',item.intro))
			for(const [k,when] of item.examples){
				const sample=make('div','mp-ip-example')
				sample.append(make('span','',when),make('b','',outcome(d[k],k)))
				box.append(sample)
			}
			box.append(make('p','',item.note))
			if(key==='unknown')box.append(make('p','',checkEch(d)?
				'Проверка ECH действует и на явное правило «Напрямую» для IP. Блокировка или выбор другого сервера сохраняются.':
				'При выборе «Напрямую» сайты без видимого домена тоже смогут увидеть IP вашего сервера.'))
			if(d.confirmed==='direct'&&key==='confirmed')box.append(make('p','','На прямом выходе провайдер может прочитать открытый HTTP.'))
			showHelp(item.heading,box)
		}
		function ipBlock(value){
			const [addr,bits=32]=value.split('/')
			const start=addr.split('.').reduce((n,octet)=>n*256+Number(octet),0)
			return {start,end:start+2**(32-Number(bits))-1,bits:Number(bits)}
		}
		// Keep the sibling at each fork on the path to the excluded block.
		// No enumeration of hosts, including when removing one /32 from a /8.
		function excludeBlock(outer,inner){
			let {start,bits}=ipBlock(outer)
			const target=ipBlock(inner),keep=[]
			while(bits<target.bits){
				bits++
				const size=2**(32-bits)
				const right=target.start>=start+size
				const other=right?start:start+size
				const addr=[24,16,8,0].map(n=>(other>>>n)&255).join('.')
				keep.push(bits===32?addr:addr+'/'+bits)
				if(right)start+=size
			}
			return keep
		}
		// Match the editor's normalized draft. Never resolve names, expand a
		// subnet into hosts, or count a repeat within just one list.
		function listOverlaps(lists){
			const entries=new Map()
			for(const g of lists)for(const raw of g.domains){
				const value=raw.replace(/\/32$/,'')
				if(!entries.has(value))entries.set(value,{value,groups:[]})
				const groups=entries.get(value).groups
				if(groups.at(-1)!==g)groups.push(g)
			}
			const networks=[],ips=[],domains=[]
			const shared=(entry,parents)=>entry.groups.length>1||parents.some(p=>p.groups.some(g=>g!==entry.groups[0]))
			for(const entry of entries.values()){
				const value=entry.value
				if(isIP(value)){
					networks.push({entry,...ipBlock(value)})
				}else{
					const parents=[]
					// Only match complete labels and lists that include subdomains.
					if(value.length>253)continue
					for(let i=value.indexOf('.');i>=0;i=value.indexOf('.',i+1)){
						const parent=entries.get(value.slice(i+1))
						if(!parent)continue
						const groups=parent.groups.filter(g=>g.subdomains)
						if(groups.length)parents.push({value:parent.value,groups})
					}
					if(shared(entry,parents))domains.push({entry,parents})
				}
			}
			// Canonical CIDRs are disjoint or nested. Broadest first at the
			// same start keeps all the covering networks on a bounded stack.
			const stack=[]
			networks.sort((a,b)=>a.start-b.start||b.end-a.end)
			for(const network of networks){
				while(stack.length&&stack.at(-1).end<network.start)stack.pop()
				const parents=stack.map(n=>n.entry)
				if(shared(network.entry,parents))ips.push({entry:network.entry,parents})
				stack.push(network)
			}
			return {ips,domains}
		}
		function overlapChoices(entry,parents){
			const owners=new Map()
			for(const part of [entry,...parents])for(const g of part.groups){
				if(!owners.has(g))owners.set(g,new Set())
				owners.get(g).add(part.value)
			}
			// Prepare replacements once. In a single list all covering networks
			// are nested, so only the broadest one needs to be split.
			const choices=[]
			for(const [g,values] of owners){
				const wider=[...values].filter(value=>value!==entry.value)
				const pieces=wider.length&&isIP(entry.value)?excludeBlock(wider[0],entry.value):[]
				const remaining=new Set()
				for(const raw of g.domains){
					const value=raw.replace(/\/32$/,'')
					if(!values.has(value))remaining.add(raw)
					else if(value===wider[0])for(const piece of pieces)remaining.add(piece)
				}
				choices.push({g,wider,pieces,domains:[...remaining]})
			}
			return choices
		}
		let undoOverlap
		const listState=()=>JSON.stringify([d.lists,d.rules])
		function overlapUndo(refresh){
			const undo=undoOverlap
			if(!undo||undo.after!==listState())return
			const info=row(txt('В черновике изменено · '+undo.value),bt('Отменить',()=>{
				if(undo!==undoOverlap||undo.after!==listState())return
				d.lists=undo.lists;d.rules=undo.rules
				undoOverlap=null
				home()
				refresh?.()
			}))
			info.classList.add('mp-overlap-undo')
			return info
		}
		function resolveOverlap(entry,parents,refresh){
			const {dialog,title}=detailDialog('Отменить выбор','mpl-resolve-title')
			dialog.classList.add('mp-overlaps','mp-resolve')
			title.textContent='Где оставить запись?'
			title.after(optionHelp('Где оставить запись?',
				'Оставьте галочки в нужных списках. Кнопка «Только здесь» оставит одну галочку. Изменения вступят в силу после сохранения маршрутизации.',
				'Показано первое подходящее общее правило для этой записи. Сначала MyProxy проверяет персональные правила конкретного клиента. Если для выхода отключены общие правила, остальной трафик идёт через основной выход.',
				'Домен и IP одного сайта могут подходить под разные правила. Проверьте их вместе в разделе «Рассчитать маршрут».',
				'При исключении IP из подсети все остальные адреса сохранятся в меньших подсетях. Остальные отдельные записи в списке останутся на месте.'))
			const choices=overlapChoices(entry,parents),common=d.rules.filter(r=>!r.client)
			const rank=new Map(common.map((r,i)=>[r.list,i]))
			choices.sort((a,b)=>(rank.get(a.g.id)??common.length)-(rank.get(b.g.id)??common.length))
			const ip=isIP(entry.value)
			const list=make('div','mp-resolve-list'),before=txt(''),after=txt(''),warnings=make('div','mp-resolve-warnings')
			const apply=bt('В черновик',commit,'mp-mainbtn')
			const original=JSON.stringify(d)
			const total=manualUsed()
			const route=()=>{
				const first=common.find(r=>ruleOn(r)&&choices.some(c=>c.box.checked&&c.g.id===r.list))
				return first?group(first.list).name+' → '+routeLabel(first.target):'Нет совпадений'
			}
			function only(choice){
				for(const c of choices)c.box.checked=c===choice
				update()
			}
			for(const c of choices){
				const {g,wider}=c,line=make('div')
				const i=rank.get(g.id)??-1
				const personal=d.rules.filter(r=>r.list===g.id&&r.client&&ruleOn(r)).length
				const hint=[]
				if(wider.length)hint.push((ip?'Подсеть · ':'Поддомены · ')+wider.join(', '))
				if(i>=0)hint.push('Общее №'+(i+1)+' · '+(ruleOn(common[i])?routeLabel(common[i].target):'выключено'))
				if(personal)hint.push('Персональных правил · '+personal)
				if(i<0&&!personal)hint.push('Нет активных правил')
				c.box=toggle(g.name,hint.join('\n'),true,line)
				c.box.onchange=update
				const pick=bt('Только здесь',()=>only(c))
				pick.setAttribute('aria-label','Оставить только в «'+g.name+'»')
				line.append(pick)
				list.append(line)
			}
			const heading=row(make('b','',entry.value),bt('Убрать из всех',()=>only(null),'mp-action mp-remove-all'))
			const actions=row(bt('Отмена',()=>dialog.close()),apply)
			const preview=make('div','mp-resolve-preview')
			preview.setAttribute('role','status')
			preview.append(make('b','','Общие правила'),before,after)
			if(!d.enabled)preview.append(txt('Маршрутизация выключена.'))
			before.textContent='Сейчас · '+route()
			dialog.append(heading,list,preview,warnings,actions)
			const changed=()=>choices.filter(c=>!c.box.checked)
			function update(){
				const edits=changed(),empty=new Set(),parents=[],splits=[]
				const protectedLists=edits.filter(({g,domains})=>{
					if(!g.catalog)return false
					const next=new Set(domains)
					return savedSources(g).some(s=>s.values.some(v=>!next.has(v)))
				})
				let count=total
				for(const {g,domains,wider,pieces} of edits){
					count+=domains.length-g.domains.length
					if(!domains.length)empty.add(g.id)
					if(pieces.length)splits.push(g.name+' · '+wider[0]+' → '+countLabel(pieces.length,'запись','записи','записей'))
					else if(wider.length)parents.push(g.name+' · '+wider.join(', '))
				}
				after.hidden=!edits.length
				after.textContent='После изменения · '+route()
				warnings.replaceChildren()
				function validate(){
					apply.disabled=!edits.length||!!protectedLists.length||count>listLimit||!!warnings.querySelector('input:not(:checked)')
				}
				function confirmChange(label,details){
					toggle(label,details,false,warnings).onchange=validate
				}
				if(protectedLists.length)warnings.append(txt('Адрес из каталога. Чтобы изменить его вручную, откройте список и снимите выбор сервиса с сохранением адресов.\n'+protectedLists.map(c=>c.g.name).join(', '),'mp-error'))
				if(splits.length)warnings.append(txt('Разделим подсети, сохранив остальные IP\n'+splits.join('\n')))
				if(parents.length)confirmChange('Удалить родительские домены со всеми поддоменами',parents.join('\n'))
				if(!ip&&edits.some(c=>c.g.subdomains&&!c.wider.length))warnings.append(txt('В списках с поддоменами удаление затронет и поддомены этой записи.'))
				if(empty.size){
					const rules=d.rules.filter(r=>empty.has(r.list))
					confirmChange('Удалить пустые списки'+(rules.length?' и связанные правила':''),
						[...empty].map(id=>group(id).name).join(', ')+(rules.length?'\nПравил к удалению · '+rules.length:''))
				}
				if(count>listLimit)warnings.append(txt(manualError+' Получится '+entryCount(count)+'. Измените выбор.','mp-error'))
				validate()
			}
			function commit(){
				if(apply.disabled||original!==JSON.stringify(d))return
				const replacements=new Map(changed().map(c=>[c.g.id,c.domains]))
				const previous={value:entry.value,lists:d.lists,rules:d.rules}
				d.lists=d.lists.filter(g=>replacements.get(g.id)?.length!==0).map(g=>{
					const values=replacements.get(g.id)
					if(!values)return g
					if(!g.catalog)return {...g,domains:values}
					const pins=new Set(pinned(g)),old=new Set(g.domains)
					return composeList(g,values.filter(v=>pins.has(v)||!old.has(v)),savedSources(g),g.catalog.auto)
				})
				d.rules=d.rules.filter(r=>replacements.get(r.list)?.length!==0)
				undoOverlap={...previous,after:listState()}
				dialog.close()
				home()
				refresh()
			}
			update()
			dialog.showModal()
		}
		function dnsComparison(){
			const {dialog,title}=detailDialog('Закрыть проверку DNS','mp-cat-dns')
			dialog.classList.add('mp-cat-dialog','mp-form')
			title.textContent='Совпадения по DNS'
			title.after(optionHelp('Совпадения по DNS',
				'MyProxy запрашивает IPv4 для сохранённых доменов через DNS выбранного клиента. Сравниваются два маршрута HTTPS, когда имя видно и когда известен только IP.',
				'Проверяются только записанные имена. Поддомены, которых нет в списках, и ответы DNS на других устройствах могут отличаться.'))
			const who=select('Клиент',clients,undefined,dialog)
			const progress=txt('Проверка сохранённых правил. DNS-запросы пойдут через выход клиента.')
			progress.setAttribute('role','status')
			const body=make('div','mp-cat-summary')
			let job
			function reset(){
				body.replaceChildren()
				progress.textContent='Проверка сохранённых правил. DNS-запросы пойдут через выход клиента.'
			}
			who.onchange=reset
			const start=bt('Проверить по DNS',async()=>{
				if(job){job.abort();return}
				job=new AbortController()
				who.disabled=true
				start.textContent='Остановить'
				reset()
				let offset=0
				const risks=[],same=[],missing=[]
				const display=r=>(r.name||'Без правила')+' → '+routeLabel(r.unavailable||r.chain||r.target)+(r.unavailable?' (недоступен)':'')
				function button(label,rows){
					if(rows.length)body.append(bt(label+' · '+rows.length,()=>addressViewer(label,rows)))
				}
				try{
					progress.textContent='Запрашиваю адреса…'
					while(dialog.open){
						const data=await api({op:'catalog_dns',ref:who.value,offset},'/api/manage',job.signal)
						if(!dialog.open||job.signal.aborted)return
						const source='DNS 1.1.1.1 через '+namedServer(data.dns)+' · '+new Date(data.checked*1000).toLocaleTimeString('ru-RU')
						for(const m of data.matches)(m.risk?risks:same).push([m.host+' → '+m.ip,[
							'С именем · '+display(m.visible),'Только IP · '+display(m.hidden),'Запись · '+m.network,source]])
						for(const host of data.missing)missing.push([host,[source]])
						offset=data.done
						progress.textContent='Проверено '+offset+' из '+data.total+' · совпадений '+(risks.length+same.length)
						if(offset>=data.total)break
					}
				}catch(e){progress.textContent=job.signal.aborted?'Остановлено · проверено '+offset:e.message}
				finally{
					button('Разные маршруты',risks)
					button('Одинаковый маршрут',same)
					button('Без ответа IPv4',missing)
					start.textContent='Проверить по DNS'
					who.disabled=false
					job=null
				}
			},'mp-mainbtn')
			dialog.addEventListener('close',()=>job?.abort())
			dialog.append(progress,body,start)
			dialog.showModal()
		}
		function showOverlaps(ips,domains){
			const {dialog,title}=detailDialog('Закрыть совпадения','mpl-overlap-title')
			dialog.classList.add('mp-overlaps')
			title.textContent='Совпадения в списках'
			title.after(optionHelp('Возможные конфликты маршрутизации',
				'Показаны совпадения между разными списками MyProxy, в том числе без действующих правил. В первой строке указаны списки с самой записью. Ниже видны более широкие подсети и домены с включёнными поддоменами.',
				priorityHelp,
				'Нажмите на имя списка, чтобы открыть запись. Кнопка «Выбрать списки» позволяет убрать её из одного или нескольких списков в черновике. Адреса, полученные через DNS, в сравнении не участвуют.'))
			const tabs=make('div','mp-rule-tabs'),search=make('input'),list=make('div','mp-sync-list')
			tabs.setAttribute('role','group')
			tabs.setAttribute('aria-label','Вид совпадений')
			const ip=bt('',()=>selectRows(ips))
			const names=bt('',()=>selectRows(domains))
			tabs.append(ip,names)
			search.type='search'
			search.placeholder='Адрес или название списка'
			search.setAttribute('aria-label',search.placeholder)
			search.autocomplete='off'
			search.spellcheck=false
			list.tabIndex=0
			list.setAttribute('role','region')
			list.setAttribute('aria-label','Адреса и списки')
			const footer=make('div','mp-overlap-footer')
			const prev=bt('←',()=>draw(-1)),next=bt('→',()=>draw(1)),count=make('span')
			prev.setAttribute('aria-label','Предыдущая страница')
			next.setAttribute('aria-label','Следующая страница')
			count.setAttribute('role','status')
			footer.append(prev,count,next)
			const undo=make('div')
			dialog.append(tabs,search,undo,list,footer)
			let rows,filtered,start
			const pageSize=40
			function draw(step){
				start+=step*pageSize
				const end=Math.min(filtered.length,start+pageSize)
				list.replaceChildren()
				if(!filtered.length)list.append(txt('Совпадений по запросу нет.'))
				for(const {entry,parents} of filtered.slice(start,end)){
					const item=make('article')
					const choose=bt('Выбрать списки',()=>resolveOverlap(entry,parents,refreshReport))
					choose.setAttribute('aria-haspopup','dialog')
					item.append(row(make('b','',entry.value),choose))
					for(const part of [entry,...parents]){
						const line=make('div','mp-overlap-owners')
						if(part!==entry)line.append(make('small','',part.value))
						for(const g of part.groups){
							const link=bt(g.name,()=>{dialog.close();editList(g,part.value)})
							link.title='Показать '+part.value+' в списке «'+g.name+'»'
							line.append(link)
						}
						item.append(line)
					}
					list.append(item)
				}
				list.scrollTop=0
				prev.disabled=!start;next.disabled=end===filtered.length
				footer.hidden=filtered.length<=pageSize
				count.textContent=filtered.length?entryCount(start+1)+'–'+entryCount(end)+' из '+entryCount(filtered.length):''
			}
			function filter(keepPage=false){
				const q=search.value.trim().toLowerCase()
				const matches=part=>part.value.includes(q)||part.groups.some(g=>g.name.toLowerCase().includes(q))
				filtered=q?rows.filter(r=>matches(r.entry)||r.parents.some(matches)):rows
				start=keepPage?Math.min(start,Math.floor(Math.max(0,filtered.length-1)/pageSize)*pageSize):0
				draw(0)
			}
			function selectRows(items,keepPage=false){
				rows=items
				press(ip,rows===ips);press(names,rows===domains)
				filter(keepPage)
			}
			function refreshReport(){
				const wasIP=rows===ips
				const scroll=list.scrollTop
				if(rows){
					const updated=listOverlaps(d.lists)
					ips=updated.ips;domains=updated.domains
					if(!ips.length&&!domains.length){dialog.close();return}
				}
				ip.textContent='IP и подсети · '+entryCount(ips.length)
				names.textContent='Домены · '+entryCount(domains.length)
				ip.disabled=!ips.length;names.disabled=!domains.length
				const notice=overlapUndo(refreshReport)
				undo.hidden=!notice
				undo.replaceChildren(...(notice?[notice]:[]))
				const nextRows=ips.length&&(!rows||wasIP||!domains.length)?ips:domains
				const keep=!!rows&&wasIP===(nextRows===ips)
				selectRows(nextRows,keep)
				if(keep)list.scrollTop=scroll
			}
			search.oninput=()=>filter()
			refreshReport()
			dialog.showModal()
		}
		function displayLists(section){
			const records=n=>countLabel(n,'запись','записи','записей')
			const counts=d.lists.map(g=>{
				const ips=g.domains.reduce((n,value)=>n+Number(isIP(value)),0)
				return {ips,domains:g.domains.length-ips}
			})
			const totalIPs=counts.reduce((n,c)=>n+c.ips,0)
			const totalDomains=counts.reduce((n,c)=>n+c.domains,0)
			const count=totalIPs+totalDomains
			const bar=make('div','mp-route-tools')
			const total=make('b','mp-list-total',count?'Всего '+records(count):'Пока нет списков')
			if(count)total.append(make('small','',catTotals(totalDomains,totalIPs)))
			const actions=make('span','mp-list-actions')
			if(!dirty()&&clients.length&&d.enabled&&d.lists.length>1&&totalIPs&&totalDomains)
				actions.append(bt('Сверить DNS',dnsComparison))
			actions.append(bt('+ Список',()=>editList()))
			bar.append(total,actions)
			section.body.append(bar)
			const updateCounts=keeneticTotals(section.body,section.wrap)
			if(db.catalogStatus?.warning&&d.lists.some(g=>g.catalog?.auto))
				section.body.append(txt('Автообновление списка · '+db.catalogStatus.warning,'mp-error'))
			const undo=overlapUndo()
			if(undo)section.body.append(undo)
			if(d.lists.length>1){
				const {ips,domains}=listOverlaps(d.lists)
				if(ips.length||domains.length){
					const warning=bt('',()=>showOverlaps(ips,domains),'mp-overlap-alert')
					const counts=[]
					if(ips.length)counts.push('IP и подсети — '+entryCount(ips.length))
					if(domains.length)counts.push('Домены — '+entryCount(domains.length))
					const label=make('span','','Возможные конфликты маршрутизации')
					label.append(make('small','',counts.join(' · ')))
					warning.append(label)
					warning.setAttribute('aria-haspopup','dialog')
					section.caption.textContent='Совпадений в списках — '+entryCount(ips.length+domains.length)
					section.body.append(warning)
				}
			}
			for(const g of d.lists)if(skippedByList.has(g.id))section.body.append(skippedInfo(skippedByList.get(g.id),g.name))
			if(!d.lists.length)return updateCounts
			const grid=make('div','mp-list-grid')
			const uses=new Map()
			for(const r of d.rules)uses.set(r.list,(uses.get(r.list)||0)+1)
			for(const [index,g] of d.lists.entries()){
				const item=bt('',()=>editList(g),'mp-list-card')
				const {domains,ips}=counts[index]
				const stats=make('small','mp-list-stats')
				stats.id='mp-list-stats-'+g.id
				stats.append(make('span','',catTotals(domains,ips)),
					make('span','',countLabel(uses.get(g.id)||0,'правило','правила','правил')))
				const heading=make('span','mp-list-title')
				heading.append(make('b','',g.name))
				const size=make('small','mp-list-size',records(g.domains.length))
				size.id='mp-list-size-'+g.id
				item.title=g.name+' · '+size.textContent
				item.setAttribute('aria-label',g.name)
				const description=[size.id,stats.id]
				if(g.catalog){
					const services=serviceCount(g.catalog.sources.length)
					const detail=services+(g.catalog.auto?' · Автообновление':' · Без обновлений')
					item.title+=' · '+detail
					const source=make('small','mp-cat-card',services)
					source.id='mp-list-source-'+g.id
					source.setAttribute('aria-label',detail)
					if(g.catalog.auto)source.prepend(icon('sync-icon'))
					heading.append(source)
					description.push(source.id)
				}
				item.setAttribute('aria-describedby',description.join(' '))
				heading.append(size)
				item.append(heading,stats)
				grid.append(item)
			}
			section.body.append(grid)
			return updateCounts
		}
		function ruleCard(r){
			const name=group(r.list).name,who=clientLabel(r.client),target=routeLabel(r.target)
			const client=r.client&&routeClients.find(c=>c.ref===r.client)
			const available=client&&!client.paused&&serverById(client.serverId)
			const card=bt('',()=>editRule(r),'mp-rule-link')
			const info=make('span','mp-rule-info')
			info.append(make('b','mp-rule-name',name))
			if(r.client){
				const person=make('span','mp-rule-who',client?client.name:'Нет клиента')
				if(client){
					person.append(make('small','mp-rule-ip',client.address))
					if(!available)person.append(make('small','mp-rule-warning',client.paused?'На паузе':unavailable(client)?'Нет обычного выхода':'Заблокирован'))
				}else person.classList.add('mp-rule-warning')
				info.append(person)
			}
			const label=({client:available?'Основной':'Основной маршрут',direct:'Напрямую',block:'Блокировка'})[r.target]||target
			const extra=r.target==='direct'?db.endpoint?.ip:r.target==='client'&&available?routeLabel('node:'+client.serverId):''
			const ordered=serverIds(r.target)
			const caption=make('span','',ordered.length>3?namedServer(ordered[0])+' · резервов '+(ordered.length-1)+waitLabel(r.target):label)
			if(extra)caption.append(make('span','mp-rule-detail',extra))
			const out=make('span','mp-rule-out')
			const index=targets.findIndex(([t])=>t===r.target)
			out.dataset.tone=serverIds(r.target).length?'2':index<0?'muted':index<3?r.target:String((index-3)%5)
			out.append(exitIcon(r.target),caption)
			const destination=target+(extra?' · '+extra:'')
			card.title=name+' · '+who+' → '+destination
			card.setAttribute('aria-label','Изменить правило '+name+' · '+who+' · '+destination)
			card.append(info,out)
			const row=make('div','mp-rule-row')
			row.append(card)
			if(r.target==='paused')return row
			const hint=make('small','mp-rule-off','Выключено')
			info.querySelector('b').append(hint)
			function display(on){
				row.classList.toggle('mp-rule-disabled',!on)
				hint.hidden=on
				power.setAttribute('aria-checked',String(on))
				power.title=on?'Выключить правило':'Включить правило'
			}
			const power=bt('',async()=>{
				const on=!ruleOn(r)
				const rules=d.rules.map(v=>v===r?setRuleOn({...r},on):v)
				if(await saveRules(rules,{onStart:()=>{
					display(on)
					power.setAttribute('aria-busy','true')
				}})){
					home(d.rules.find(v=>v.list===r.list&&v.client===r.client))
				}else{
					power.removeAttribute('aria-busy')
					display(ruleOn(r))
				}
			},'mp-toggle')
			power.setAttribute('role','switch')
			power.setAttribute('aria-label','Правило «'+name+'» · '+who)
			power.append(make('span','mp-knob'))
			display(ruleOn(r))
			row.append(power)
			return row
		}
		function displayRules(section,edited){
			let selected
			const body=section.body
			if(!d.lists.length){
				body.append(bt('Создать первый список',()=>{editList();expanded.add('lists')},'mp-switch'))
				return
			}
			const add=bt('+ Правило',()=>editRule())
			if(!d.rules.length){
				const bar=make('div','mp-route-tools')
				bar.append(make('b','','Пока нет правил'),add)
				body.append(bar)
				return
			}
			// Отображаем обе группы в порядке проверки, сохраняя порядок внутри каждой.
			for(const personal of [true,false]){
				const rules=d.rules.filter(r=>!!r.client===personal)
				if(!rules.length)continue
				const title=personal?'Персональные правила':'Общие правила'
				const block=make('section',personal?'mp-rule-set mp-personal':'mp-rule-set mp-shared')
				block.setAttribute('aria-label',title)
				const bar=make('div','mp-route-tools')
				const heading=make('h3','',title)
				if(!personal)heading.append(make('small','',db.skipCommonRules?.length?'Для выходов с общими правилами':'Для всех клиентов'))
				bar.append(heading)
				if(!body.childElementCount)bar.append(add)
				const grid=make('div','mp-rules')
				for(const rule of rules){
					const card=ruleCard(rule)
					if(rule===edited)selected=card
					grid.append(card)
				}
				block.append(bar,grid)
				body.append(block)
			}
			return selected
		}
		function home(edited){
			// The previous editor is still on screen after saving. Capture its open
			// sections and scroll position before drawing the server's fresh state.
			rememberHome()
			screen('Маршрутизация по доменам и IP','MyProxy',!fromDashboard,routeView('home'))
			unsaved=dirty
			const leave=el('back').onclick
			el('back').onclick=()=>{if(initial===JSON.stringify(d)||confirm('Выйти без сохранения изменений?'))leave()}
			const enable=toggle('Включить маршрутизацию','',d.enabled)
			enable.parentElement.classList.add('mp-routing-switch')
			enable.setAttribute('role','switch')
			const draft=txt('Пока маршрутизация выключена, эти настройки не влияют на трафик.')
			fields.append(draft)
			const sections=make('div','mp-route-sections')
			fields.append(sections)
			function section(key,title,count){
				const wrap=make('details','mp-route-section')
				wrap.dataset.route=key
				wrap.open=expanded.has(key)
				wrap.ontoggle=()=>{
					if(!wrap.isConnected)return
					rememberHome()
					bookmark(routeView('home'))
				}
				const head=make('summary')
				head.setAttribute('aria-label',title)
				const titleBox=make('span','mp-route-heading')
				const caption=make('small')
				titleBox.append(make('b','',title),caption)
				head.append(titleBox)
				if(count!==undefined)head.append(make('span','mp-route-count',String(count)))
				const body=make('div','mp-route-body')
				wrap.append(head,body)
				sections.append(wrap)
				return {wrap,head,body,caption}
			}
			const updateCounts=displayLists(section('lists','Списки',d.lists.length))
			const ruleSection=section('rules','Правила маршрутизации',d.rules.length)
			const priority=optionHelp('Приоритет правил',priorityHelp,
				'Например, персональное правило по IP важнее общего по домену. Если оба правила общие, видимый домен важнее IP.')
			priority.addEventListener('click',event=>event.preventDefault())
			ruleSection.head.querySelector('b').append(priority)
			const selected=displayRules(ruleSection,edited)
			const fallback=section('fallback','Если правило не подошло')
			const scope=make('span','mp-route-scope')
			const label=make('span','','Только для выходов с общими правилами')
			label.id='mp-fallback-scope'
			fallback.head.setAttribute('aria-describedby',label.id)
			const help=optionHelp('Когда действуют эти маршруты?',
				'MyProxy проверяет сначала персональные правила, затем общие. Если совпадений нет, выбирает один из трёх маршрутов ниже.',
				'Если на выходе включено «Не использовать общие правила», эти три маршрута не учитываются. Если персональных правил нет или ни одно не подошло, трафик идёт через назначенный выход.',
				'Если проверка ECH включена, она действует и при прямом выходе по персональному правилу.')
			help.addEventListener('click',event=>event.preventDefault())
			scope.append(label,help)
			fallback.caption.before(scope)
			const guard=make('div','mp-ech')
			const ech=toggle('Проверять ECH','',checkEch(d))
			ech.setAttribute('role','switch')
			ech.parentElement.classList.add('mp-routing-switch')
			const guardBrief=txt('')
			const guardHelp=make('details','mp-failover-help')
			const current=txt(''),simulation=txt('')
			guardHelp.append(make('summary','','Что меняет проверка ECH?'),
				txt('ECH позволяет браузеру скрыть домен сайта. MyProxy видит признаки ECH, но не может прочитать скрытый домен.'),
				current,
				simulation,
				txt('Блокировки и назначенные шлюзы сохраняются. Проверка не меняет маршрутизацию DNS.'))
			guard.append(ech.parentElement,guardBrief,guardHelp)
			ech.onchange=()=>{d.ech=ech.checked;refresh()}
			const visible=make('div','mp-route-branch mp-visible-domain')
			const unnamed=make('div','mp-route-branch')
			unnamed.append(make('b','','Домен не виден'),txt('IP назначения известен всегда. Удалось ли проверить, что в самом запросе указан этот IP?'))
			fallback.body.append(guard,visible,unnamed)
			function routeField(branch,key){
				const {title,url}=cases[key]
				const area=make('div','mp-route-field')
				const label=make('label','',title)
				label.htmlFor='mp-route-'+key
				const help=bt('',()=>routeHelp(key),'mp-ip-question')
				help.append(make('span','','?'))
				help.setAttribute('aria-label','Подсказка · '+title)
				help.setAttribute('aria-haspopup','dialog')
				const titleBox=make('div')
				titleBox.append(label,make('span','mp-mono',url))
				const input=make('select')
				input.id=label.htmlFor
				for(const [value,text] of outputsFor(d[key]))input.add(new Option(text,value))
				if(specific.length){
					const group=make('optgroup')
					group.label='Конкретный сервер с возможностью добавить резерв'
					for(const [id,name] of specific)group.append(new Option('Сервер · '+name,'node:'+id))
					input.append(group)
				}
				area.append(row(titleBox,help),input)
				function setOrder(t){
					const first=serverIds(t)[0]
					input.value=first!==undefined?'node:'+first:t
					area.querySelector('.mp-server-order')?.remove()
					if(first===undefined)return
					const order=serverOrder(t,value=>{
						d[key]=value
						input.value='node:'+serverIds(value)[0]
						refresh()
					},{allowDirect:key==='default'})
					area.append(order.box)
				}
				input.onchange=()=>{
					const first=serverIds(input.value)[0],previous=serverIds(d[key])
					if(first!==undefined&&(previous.length>1||hasDirectReserve(d[key]))){
						const remaining=previous.includes(first)?previous.filter(id=>id!==first):previous.slice(1)
						d[key]=orderedTarget([first,...remaining],failureWait(d[key]),hasDirectReserve(d[key]))
					}else d[key]=input.value
					setOrder(d[key])
					refresh()
				}
				setOrder(d[key])
				branch.append(area)
			}
			routeField(visible,'default')
			routeField(unnamed,'confirmed')
			routeField(unnamed,'unknown')
			const risk=txt('','mp-route-risk')
			unnamed.append(risk)
			const dns=section('dns','Маршрутизация DNS')
			const refreshDns=dnsEditor(dns,refresh)
			const warning=toggle('Я разрешаю прямой выход','При прямом выходе сайт увидит IP входного сервера.',approved)
			warning.onchange=()=>{approved=warning.checked}
			const actions=make('div','mp-route-actions')
			const checks=make('div','mp-route-checks')
			const nameCheck=bt('Проверить имя',checkName,'mp-switch')
			nameCheck.prepend(icon('find-user'))
			checks.append(nameCheck)
			if(clients.length)checks.append(bt('Рассчитать маршрут',checkRule,'mp-switch'))
			actions.append(checks)
			const save=bt('Сохранить',()=>task(async()=>{
				if(directEnabled()&&!approved)throw Error('Подтвердите прямой выход или выберите другой маршрут.')
				state.hidden=true
				const result=await savePolicy(d,directEnabled()&&approved)
				if(!result){refresh();return}
				initial=JSON.stringify(d)
				const message=appliedMessage(result)
				// После сверки уже есть актуальная версия, включая нормализованные списки.
				async function reloadEditor(verified){
					try{db=verified||await api({op:'state'})}
					catch{
						state.hidden=false
						state.textContent='Настройки сохранены. Не удалось получить свежие данные.'
						save.textContent='Загрузить сохранённые настройки'
						save.onclick=()=>task(reloadEditor)
						sections.inert=enable.parentElement.inert=warning.parentElement.inert=true
						checks.hidden=true
						return
					}
					domainEditor({saved:message,fromDashboard})
				}
				await reloadEditor(result.verified)
			},'Проверяю и сохраняю настройки. При первом включении загрузка с GitHub может занять до трёх минут…'),'mp-mainbtn')
			actions.append(save)
			const state=txt('','mp-route-draft')
			state.setAttribute('role','status')
			fields.append(actions,state)
			const short=t=>({client:'Основной маршрут клиента',direct:'Напрямую',block:'Блокировка'})[t]||routeLabel(t)
			function refresh(){
				d.enabled=enable.checked
				draft.hidden=d.enabled
				const guarded=checkEch(d)
				guardBrief.textContent=!d.enabled?'Маршрутизация выключена. Проверка пока не действует.':guarded?
					'Если браузер скрывает домен с помощью ECH или проверка не удалась, вместо прямого выхода используем основной шлюз клиента.':
					'Проверка выключена. Сайт со скрытым доменом может увидеть IP вашего сервера.'
				current.textContent=guarded?
					'Проверка влияет на любой прямой выход, даже по правилу из списка. Если есть признаки ECH или не удалось проверить HTTPS или QUIC (в том числе HTTP/3), запрос идёт через основной шлюз клиента. Это касается и HTTPS по IP без видимого имени. Без шлюза запрос блокируется.':
					'Сейчас проверка выключена. Если по правилам выбран прямой выход, он возможен и при ECH, и для HTTPS по IP без видимого имени.'
				simulation.textContent=guarded?
					'Браузер может имитировать ECH. Тогда проверка сработает даже для сайта с открытым именем. Если домен виден и проверка не нашла признаков ECH, сохраняется выбранный маршрут.':
					'При выключенной проверке MyProxy применяет правила по доступному имени или IP. Если браузер передал другое имя, правило для скрытого домена может не сработать.'
				const reserveHint=fields.querySelector('.mp-direct-fallback')
				if(reserveHint)reserveHint.textContent='Если все серверы недоступны, сайт увидит IP вашего сервера. При ручном выключении всех серверов ждать не нужно.'+
					(guarded?' При ECH или сомнениях — через шлюз клиента.':'')
				const safeIp=guarded&&d.unknown==='direct'
				visible.querySelector('#mp-route-default option[value=direct]').textContent=guarded?'Напрямую, если нет ECH':'Напрямую с вашего сервера'
				unnamed.querySelector('#mp-route-unknown option[value=direct]').textContent=guarded?'Напрямую с проверкой ECH':'Напрямую с вашего сервера'
				risk.textContent=safeIp?'HTTPS по IP без видимого имени пойдёт через основной шлюз клиента. Другие запросы могут выйти напрямую.':
					'Напрямую пойдут и сайты без видимого домена. Они увидят IP вашего сервера.'
				fallback.caption.textContent='Домен виден · '+short(d.default)+(guarded&&d.default==='direct'?' без ECH':'')+
					'\nHTTP по IP · '+short(d.confirmed)+'\n'+(safeIp?'HTTPS по IP · основной шлюз клиента\nПрочее · '+short(d.unknown):'HTTPS по IP и прочее · '+short(d.unknown))
				refreshDns()
				risk.hidden=d.unknown!=='direct'
				warning.checked=approved
				warning.parentElement.hidden=!directEnabled()||savedConsent
				const dirty=initial!==JSON.stringify(d)
				if(dirty)saved=''
				state.hidden=!dirty&&!saved
				state.classList.toggle('mp-saved',!!saved)
				state.textContent=saved||(d.enabled?'Изменения не сохранены. При применении возможен короткий перерыв.':'Изменения не сохранены.')
				save.textContent=d.enabled?'Сохранить и применить':'Сохранить'
			}
			enable.onchange=()=>{refresh();updateCounts(d)}
			refresh()
			updateCounts(d)
			window.scrollTo(0,position)
			if(showDns){dns.wrap.scrollIntoView({block:'nearest'});showDns=false}
			else selected?.scrollIntoView({block:'nearest'})
		}
		if(resume?.section==='list'&&(!resume.id||group(resume.id)))return editList(group(resume.id))
		if(resume?.section==='rule'&&d.lists.length){
			if(!resume.id)return editRule()
			// A saved batch can be split or edited individually in another tab.
			// Reopen it together only while all selected rules still agree.
			const refs=new Set(Array.isArray(resume.refs)?resume.refs:[])
			const rows=d.rules.filter(r=>r.list===resume.id&&refs.has(r.client))
			if(rows.length&&rows.length===refs.size&&(rows.length===1||!refs.has(''))&&
				rows.every(r=>r.target===rows[0].target&&ruleOn(r)===ruleOn(rows[0])))return editRule(rows[0],rows)
		}
		if(resume?.section==='prefix')return checkName()
		if(resume?.section==='check'&&clients.length)return checkRule()
		home()
	}

	const xrayOwner=item=>db.clients.find(c=>c.ref===item?.client)
	function xrayStatus(item){
		const owner=xrayOwner(item)
		if(!item.client)return 'Нужно выбрать клиента'
		if(!owner)return 'Клиент не найден'
		if(owner.paused)return 'Клиент на паузе'
		if(item.paused)return 'Подписка на паузе'
		if(unavailable(owner))return 'Нет обычного выхода'
		if(!serverById(owner.serverId))return 'Выход заблокирован'
		if(db.xrayReady===false)return 'Приём Xray недоступен'
		return 'Доступ разрешён'
	}
	function xrayList(selected){
		const client=db.clients.find(c=>c.ref===selected)
		screen('Подписки Xray',client?client.name:'Настройки',true,{page:'xray',ref:client?.ref})
		if(client){
			say('back','← К клиенту')
			el('back').onclick=()=>clientCard(client)
		}
		const rows=(db.xray||[]).filter(item=>!client||item.client===client.ref)
		if(db.xrayReady===false)fields.append(txt('Приём Xray недоступен. Проверьте службу MyProxy.','mp-readout mp-block'))
		if(db.clients.length)main('Создать подписку',()=>xrayEdit(null,client))
		else detail('Сначала добавьте клиента Amnezia. Для него можно будет создать подписку Xray.')
		if(!rows.length){
			summary('Приложение → сторонний VPN → ваш сервер → выход по правилам клиента')
			detail('Один клиент может пользоваться Amnezia и несколькими подписками Xray. Маршруты настраиваются один раз.')
			return
		}
		const groups=new Map()
		for(const item of rows){
			const key=xrayOwner(item)?.ref||''
			if(!groups.has(key))groups.set(key,[])
			groups.get(key).push(item)
		}
		function group(c,items){
			const block=make('div','mp-xray-group')
			const heading=make('div','mp-xray-heading')
			heading.append(make('strong','',c?c.name:'Без привязки'),make('small','',c?
				'Основной выход · '+clientExit(c):'Доступ закрыт. Откройте подписку и выберите клиента.'))
			block.append(heading)
			for(const item of items){
				const b=bt('',()=>xrayCard(item),'mp-xray-item')
				b.append(make('strong','',item.name),make('small','',xrayStatus(item)+' · Загрузка · '+pathLabel(item.via)))
				if(item.sourceIssue)b.append(make('small','mp-source-error','Ошибка загрузки подписки'))
				if(!c||item.paused||c.paused||!serverById(c.serverId)||db.xrayReady===false)b.classList.add('mp-xray-inactive')
				block.append(b)
			}
			fields.append(block)
		}
		if(groups.has(''))group(null,groups.get(''))
		for(const c of db.clients)if(groups.has(c.ref))group(c,groups.get(c.ref))
	}
	function xrayPage(title,back=xrayList){
		screen(title,'Xray',true)
		say('back',back===xrayList?'← К подпискам':'← К подписке')
		el('back').onclick=back
	}
	async function xrayRefresh(ref){
		db=await api({op:'state'})
		const item=db.xray?.find(c=>c.ref===ref)
		if(ref&&!item)throw Error('Список подписок изменился. Откройте настройки заново.')
		return item
	}
	function xrayProvider(item,editable=false){
		const caption='Ссылка от VPN-провайдера'
		const panel=make('div','mp-provider')
		const address=make('textarea','mp-copy')
		address.spellcheck=false
		address.autocomplete='off'
		address.readOnly=true
		address.placeholder='••••••••••••••••'
		address.rows=1
		control(caption,address,panel)
		const original=async()=> (await api({op:'xray_original',ref:item.ref})).url
		const show=bt('Показать',()=>{
			if(address.value){concealProvider();return}
			task(async()=>{
				const url=await original()
				if(!address.isConnected||document.hidden)return
				address.value=url
				address.rows=Math.max(1,Math.min(8,Math.ceil((address.scrollHeight-4)/21)))
				show.textContent='Скрыть'
				show.setAttribute('aria-expanded','true')
			},'Открываю ссылку…')
		})
		show.setAttribute('aria-expanded','false')
		const copy=bt('Скопировать',()=>task(async()=>{
			try{
				// Safari needs the clipboard request to start during the click.
				if(navigator.clipboard?.write&&window.ClipboardItem){
					const text=original().then(url=>new Blob([url],{type:'text/plain'}))
					await navigator.clipboard.write([new ClipboardItem({'text/plain':text})])
				}else await navigator.clipboard.writeText(await original())
			}catch{
				throw Error('Скопировать не удалось. Нажмите «Показать» и скопируйте адрес вручную.')
			}
			copy.textContent='Скопировано'
			setTimeout(()=>{copy.textContent='Скопировать'},2200)
		},'Копирую ссылку…'))
		const actions=row(show,copy)
		panel.append(actions)
		fields.append(panel)
		if(!editable)return
		const replacement=input('Новая ссылка от VPN-провайдера','','password',4096)
		replacement.placeholder='https://…'
		const cancel=bt('Отменить замену',()=>{
			replacement.value=''
			replacement.parentElement.hidden=cancel.hidden=true
			panel.hidden=false
		})
		fields.append(cancel)
		replacement.parentElement.hidden=cancel.hidden=true
		actions.append(bt('Заменить',()=>{
			concealProvider()
			panel.hidden=true
			replacement.parentElement.hidden=cancel.hidden=false
			replacement.focus()
		}))
		return replacement
	}
	function concealProvider(){
		const shown=fields.querySelector('.mp-provider button[aria-expanded="true"]')
		if(shown){
			const address=fields.querySelector('.mp-provider textarea')
			address.value=''
			address.rows=1
			shown.textContent='Показать'
			shown.setAttribute('aria-expanded','false')
		}
	}
	document.addEventListener('visibilitychange',()=>{if(document.hidden)concealProvider()})
	function xrayEdit(item,preselected){
		xrayPage(item?(item.client?'Изменить подписку':'Привязать подписку'):'Новая подписка',item?()=>xrayCard(item):xrayList)
		const clients=db.clients.map(c=>[c.ref,c.name+' · '+c.address])
		const selectOwner=select('Клиент Amnezia',[['','Выберите клиента'],...clients],xrayOwner(item)?.ref||preselected?.ref||'')
		selectOwner.options[0].disabled=true
		const status=txt('','mp-readout')
		fields.append(status)
		const source=item?xrayProvider(item,true):input('Ссылка от VPN-провайдера','','password',4096)
		source.placeholder='https://…'
		if(!item)detail('Вставьте ссылку на JSON-подписку Xray или готовую ссылку ProxyGPT.')
		const via=servicePicker('Загружать через',item?.via,'Этот путь используется для проверки источника и при каждом обновлении ссылки в Happ. Путь самого клиентского трафика задаётся отдельно.')
		const label=input('Название подписки (необязательно)',item?.name||'')
		label.placeholder='Например, телефон'
		const legacy=item&&!item.client
		const confirmation=toggle(legacy?'Привязать прежнюю ссылку':'Сменить клиента и ключи',legacy?
			'Ссылка и скачанные профили сохранятся. Вместо отдельных правил старой подписки будут действовать правила выбранного клиента.':
			'Прежняя ссылка и профили перестанут работать. Передайте новую ссылку выбранному клиенту.',false)
		const save=bt('',()=>task(async()=>{
			const client=selectOwner.value
			if(!client)throw Error('Выберите клиента Amnezia.')
			if(!source.parentElement.hidden&&!source.value.trim())throw Error('Вставьте ссылку провайдера.')
			const answer=await api({op:'xray_save',ref:item?.ref||'',client,name:label.value.trim(),
				url:source.value.trim(),via:via(),confirmBinding:confirmation.checked})
			source.value=''
			const saved=await xrayRefresh(answer.ref)
			if((!item||answer.rotated)&&!saved.paused)await xrayShare(saved)
			else xrayCard(saved)
		},'Сохраняю подписку…'),'mp-mainbtn')
		fields.append(save)
		function refresh(){
			const owner=db.clients.find(c=>c.ref===selectOwner.value)
			const changing=!!item&&!!owner&&owner.ref!==item.client
			status.textContent=!owner?'С этой подпиской будут действовать правила выбранного клиента.':
				owner.paused?'Клиент на паузе. Доступ через Xray тоже закрыт.':
				unavailable(owner)?'Обычный выход сейчас недоступен.':
				!serverById(owner.serverId)?'Выход для этого клиента заблокирован. Проверьте основной выход клиента.':
				'Основной выход · '+target(owner.serverId)+'\nПравила общие для Amnezia и Xray.'
			status.style.whiteSpace='pre-line'
			confirmation.parentElement.hidden=!changing
			save.textContent=legacy?'Привязать подписку':changing?'Сменить клиента':item?'Сохранить':'Создать ссылку'
			save.disabled=!owner||(changing&&!confirmation.checked)
		}
		selectOwner.onchange=()=>{confirmation.checked=false;refresh()}
		confirmation.onchange=refresh
		refresh()
	}
	function xrayTest(item){
		const result=txt('');result.hidden=true
		fields.append(bt('Проверить источник VPN',()=>task(async()=>{
			result.textContent=''
			let t
			try{t=await api({op:'xray_test',ref:item.ref})}catch(e){if(e.sourceIssue)item.sourceIssue=true;throw e}
			item.sourceIssue=false
			fields.querySelector('.mp-source-error')?.remove()
			result.hidden=false
			result.textContent=(t.via!=null?'Загружено через «'+db.nodes[t.via]?.name+'». ':'')+'Профилей — '+t.count+', с автовыбором — '+t.automatic+'. Подключение проверьте на устройстве.'
		},'Получаю профили у VPN-провайдера…')),result)
	}
	async function xrayShare(item){
		const {link}=await api({op:'xray_link',ref:item.ref})
		xrayPage('Ссылка на подписку',()=>xrayCard(item))
		const owner=xrayOwner(item)
		summary(owner.name+' · '+item.name+'\n'+(xrayStatus(item)==='Доступ разрешён'?target(owner.serverId):xrayStatus(item)))
		fields.lastElementChild.style.whiteSpace='pre-line'
		copyBox('Ссылка MyProxy для приложения',link)
		shareAction('xray',item)
		detail('В приложении выберите импорт подписки по ссылке. Приложение должно сохранять весь профиль Xray вместе с правилами.')
		main('Открыть в Happ',()=>{location.href='happ://add/'+link})
		detail('Ссылка даёт доступ к профилям стороннего VPN и к вашему серверу. Передавайте её только владельцу устройства.')
		xrayTest(item)
		fields.append(bt('К подпискам',xrayList))
	}
	function xrayCard(item){
		xrayPage(item.name)
		const owner=xrayOwner(item)
		summary(owner?owner.name+' · '+owner.address+'\nОсновной выход · '+clientExit(owner)+'\n'+xrayStatus(item):xrayStatus(item))
		fields.lastElementChild.style.whiteSpace='pre-line'
		xrayProvider(item)
		detail('Загрузка · '+pathLabel(item.via))
		if(item.sourceIssue)fields.append(txt('Не удалось загрузить профили. Проверьте источник и выбранные серверы.','mp-readout mp-block mp-source-error'))
		if(!owner)main('Привязать к клиенту',()=>xrayEdit(item))
		else{
			if(!item.paused)main('Ссылка для приложения',()=>task(()=>xrayShare(item)))
			shareAction('xray',item)
			option('Изменить подписку','Клиент, название подписки или ссылка от провайдера.',()=>xrayEdit(item))
			option('Открыть клиента',owner.name+' · Amnezia и Xray',()=>clientCard(owner))
			xrayTest(item)
		}
		const change=(op,title,text,danger=false)=>option(title,text,()=>{
			xrayPage(title,()=>xrayCard(item))
			summary(item.name)
			detail(text+' Другие подключения через Xray могут ненадолго прерваться.')
			main(title,()=>task(async()=>{
				await api({op,ref:item.ref})
				const current=await xrayRefresh(op==='xray_remove'?null:item.ref)
				if(!current)xrayList()
				else if(op==='xray_rotate'&&!current.paused&&xrayOwner(current))await xrayShare(current)
				else xrayCard(current)
			},'Применяю настройки Xray…'))
			fields.append(bt('Отмена',()=>xrayCard(item)))
		},danger)
		if(owner){
			if(item.paused)change('xray_resume','Возобновить','Снимет паузу с подписки. Ограничения клиента сохранятся.')
			else change('xray_pause','Приостановить','Остановит доступ только по этой подписке.')
			change('xray_rotate','Сменить ключ','Старая ссылка и профили перестанут работать. Добавьте новую ссылку в приложение.')
		}
		change('xray_remove','Удалить подписку','Эта ссылка и её профили перестанут работать. Клиент и его правила сохранятся.',true)
	}

	function themeSettings(){
		const section=el('theme').content.firstElementChild.cloneNode(true)
		const buttons=section.querySelectorAll('button')
		const error=section.querySelector('[role=alert]')
		const html=document.documentElement
		function apply(mode){
			html.dataset.theme=mode
			for(const button of buttons)press(button,button.dataset.mode===mode)
		}
		apply(html.dataset.theme||'system')
		for(const button of buttons)button.onclick=()=>{
			const previous=html.dataset.theme,theme=button.dataset.mode
			if(theme===previous)return
			task(async()=>{
				apply(theme)
				error.hidden=true
				try{
					const saved=await api({op:'set_theme',theme})
					if(saved.theme!==theme)throw Error('Сервер не подтвердил выбор темы.')
				}catch(e){
					apply(previous)
					error.textContent=e.message
					error.hidden=false
				}
			},'')
		}
		fields.append(section)
	}

	function pickerGroup(parent,label,...help){
		const box=make('div','mp-tg-field')
		const heading=make('div','mp-tg-label')
		heading.append(make('span','',label),optionHelp(label,...help))
		box.append(heading)
		parent.append(box)
		return box
	}
	function serverPicker(field,initial,parent,excluded,label,all,...help){
		const ids=(db.dnsOrder||Object.keys(db.nodes).map(Number)).filter(n=>!excluded.includes(n))
		const ssh=field==='ssh',route=field==='route'||ssh
		const box=pickerGroup(parent,label,...help)
		const mode=make('select')
		mode.setAttribute('aria-label',label)
		if(ssh)mode.add(new Option('Автоматически','direct-auto'))
		if(route)mode.add(new Option(ssh?'Только напрямую':'Напрямую','direct'))
		mode.add(new Option(all,'all'))
		mode.add(new Option('Выбранные серверы','selected'))
		mode.value=Array.isArray(initial)?'selected':ssh&&initial==='direct-auto'?'direct-auto':route&&initial!=='auto'?'direct':'all'
		const selected=Array.isArray(initial)?initial.filter(id=>ids.includes(id)):[]
		const list=make('div','mp-tg-list')
		const warning=txt('','mp-info mp-block')
		box.append(mode,list,warning)
		function render(focus){
			const chosen=mode.value==='selected'
			list.hidden=!chosen
			list.replaceChildren()
			if(chosen){
				const order=field!=='watch'?[...selected,...ids.filter(id=>!selected.includes(id))]:ids
				for(const id of order){
					const node=db.nodes[id],index=selected.indexOf(id)
					const line=make('div','mp-tg-server')
					const name=(field!=='watch'&&index>=0?(index+1)+'. ':'')+node.name
					const check=toggle(name,node.disabled?'Выключен':'',index>=0,line)
					check.dataset.id=String(id)
					check.setAttribute('aria-label',node.name)
					check.onchange=()=>{
						if(check.checked)selected.push(id)
						else selected.splice(index,1)
						render(id)
					}
					if(field!=='watch'&&index>=0&&selected.length>1){
						for(const [text,glyph,move] of [['Выше','↑',-1],['Ниже','↓',1]]){
							const b=bt(glyph,()=>{
								selected.splice(index,1)
								selected.splice(index+move,0,id)
								render(id)
							},'mp-switch')
							b.setAttribute('aria-label',text+' · '+node.name)
							b.disabled=index+move<0||index+move>=selected.length
							line.append(b)
						}
					}
					list.append(line)
				}
			}
			const candidates=chosen?selected:ids
			warning.textContent=!ids.length?'Сначала добавьте сервер.':!candidates.length?'Выберите хотя бы один сервер.':
				candidates.every(n=>db.nodes[n].disabled)?'Все серверы выключены.':''
			warning.hidden=mode.value==='direct'||mode.value==='direct-auto'||!warning.textContent
			if(focus!==undefined)list.querySelector('[data-id="'+focus+'"]')?.focus()
		}
		mode.onchange=()=>render()
		render()
		return ({draft=false}={})=>{
			if(!draft&&route&&mode.value==='selected'&&!selected.length)throw Error('Выберите хотя бы один сервер.')
			return mode.value==='selected'?[...selected]:route?(mode.value==='all'?'auto':mode.value):null
		}
	}
	function sshPicker(initial,excluded){
		return serverPicker('ssh',initial??'direct-auto',fields,excluded,'Подключаться через','Только через серверы',
			'В режиме «Автоматически» MyProxy сначала подключается по SSH напрямую. Если сервер не ответит, MyProxy попробует другие включённые серверы по очереди.',
			'При первом подключении для резерва укажите публичный IPv4. Сам туннель может работать по IPv6. Если доступ SSH по IPv6 уже сохранён, при подключении через другие серверы MyProxy использует IPv4 того же VPS и сверяет ключ SSH.',
			'«Только напрямую» отключает резерв. «Только через серверы» и «Выбранные серверы» исключают прямое подключение.',
			'При несовпадении отпечатка или после начала входа повторов нет. Этот выбор касается только SSH. Трафик туннеля идёт между двумя VPS.')
	}
	function servicePicker(label,initial,purpose,excluded=[],parent=fields){
		return serverPicker('route',initial,parent,excluded,label,'Автоматически',purpose,
			'«Напрямую» использует интернет входного сервера. В режиме «Автоматически» MyProxy пробует включённые серверы в порядке добавления. Вручную можно выбрать несколько серверов и менять порядок стрелками.',
			'При ошибке соединения MyProxy пробует следующий сервер. Если выбран VPN, прямого подключения в обход него не будет.')
	}
	const pathLabel=(via,ssh=false)=>Array.isArray(via)&&!via.length?'Проверьте привязку':Array.isArray(via)?via.map(n=>db.nodes[n]?.name||'Сервер удалён').join(' → '):via==='direct-auto'?'Автоматически · сначала напрямую':via==='auto'?(ssh?'Только через серверы':'Автоматически'):ssh?'Только напрямую':'Напрямую'
	const importPurpose='MyProxy запоминает этот выбор для всей подписки. Он действует при импорте, ручном и ежедневном обновлении всех её серверов. Трафик клиентов не меняется.'
	function telegramSettings(message=''){
		screen('Уведомления в Telegram','Настройки',true,{page:'telegram'})
		const saved=db.telegram
		const options=make('div','mp-sync-options mp-tg-enable')
		const enabled=optionWithHelp(options,'Включить уведомления',!!saved?.enabled,
			'Бот сообщит о длительном сбое и о восстановлении связи. Если сервер выключили вручную, сообщений не будет.',
			'События за 30 секунд объединяются. Если отправить сообщение сразу не удалось, MyProxy повторит попытку через минуту. Когда связь уже восстановилась, придёт одна сводка.')
		fields.append(options)
		if(message)fields.append(txt(message,'mp-ready'))
		if(saved?.enabled&&saved.error)fields.append(txt(saved.error+(saved.retry?' Следующая попытка после '+serverStamp(saved.retry)+'.':saved.retry===null?' После проверки сохраните настройки заново.':''),'mp-readout mp-block'))
		else if(saved?.enabled&&(saved.pending||saved.last))detail(saved.pending?'Ожидают отправки · '+saved.pending:'Последняя отправка · '+serverStamp(saved.last))
		function entry(label,type,max,value,placeholder,...help){
			const box=pickerGroup(fields,label,...help)
			const field=make('input')
			field.setAttribute('aria-label',label)
			field.type=type;field.value=value;field.maxLength=max;field.placeholder=placeholder
			field.autocomplete=type==='password'?'new-password':'off'
			field.autocapitalize='none';field.spellcheck=false
			box.append(field)
			return field
		}
		const token=entry('Токен бота','password',148,'',saved?'Токен сохранён':'Токен от @BotFather',
			'Откройте @BotFather в Telegram, отправьте /newbot и скопируйте токен созданного бота. Для существующего бота используйте /mybots.',
			'Для замены вставьте новый токен. Чтобы оставить прежний, оставьте поле пустым. В открытой резервной копии JSON токен будет виден целиком.')
		const chat=entry('ID чата','text',20,saved?.chat||'','Личный чат или группа',
			'Для личных сообщений откройте своего бота и нажмите «Запустить». Для группы добавьте в неё бота и разрешите ему отправлять сообщения.',
			'Введите числовой идентификатор чата. У группы он отрицательный, сохраните знак минус. Перед включением отправьте пробное сообщение.')
		const picker=(field,...args)=>serverPicker(field,saved?.[field],fields,[],...args)
		const watch=picker('watch','За какими серверами наблюдать','Все включённые серверы',
			'В режиме «Все включённые серверы» новые серверы попадают под наблюдение автоматически. В выборочном режиме бот сообщает только об отмеченных серверах.',
			'Используются обычные проверки доступности MyProxy. Выбор серверов для доставки задаётся отдельно.')
		const via=picker('via','Отправлять через','Автоматически',
			'При каждой отправке MyProxy по очереди пробует включённые серверы до первого подтверждения Telegram. В автоматическом режиме используется порядок добавления серверов.',
			'В выборочном режиме отметьте нужные серверы и задайте порядок стрелками. Если доступен только один путь и он оборвётся, уведомление придёт после восстановления связи. Прямой отправки с входного сервера нет.')
		const times=make('div','mp-tg-times')
		fields.append(times)
		function minutes(label,key,help){
			const list=make('select')
			list.setAttribute('aria-label',label)
			for(let i=1;i<=30;i++)list.add(new Option(i+' мин',i))
			list.value=String(saved?.[key]||2)
			pickerGroup(times,label,help).append(list)
			return list
		}
		const down=minutes('Сообщить о сбое через','down','Отсчёт начинается с первой неудачной проверки. Если связь вернулась раньше, бот ничего не отправит. Пока сбой продолжается, повторных сообщений не будет.')
		const up=minutes('О восстановлении через','up','Бот дождётся устойчивой связи и укажет время восстановления по первой успешной проверке. Если связь снова пропадёт, отсчёт начнётся заново.')
		const config=()=>({enabled:enabled.checked,token:token.value.trim(),chat:chat.value.trim(),watch:watch(),via:via(),down:Number(down.value),up:Number(up.value)})
		const initial=JSON.stringify(config())
		unsaved=()=>initial!==JSON.stringify(config())
		const result=txt('','mp-info')
		result.hidden=true
		result.setAttribute('role','status')
		const test=bt('Отправить пробное сообщение',async()=>{
			if(test.disabled||loading)return
			test.disabled=true
			result.className='mp-info'
			result.hidden=false
			result.textContent='Отправляю…'
			try{
				const {id}=await api({op:'telegram_test',config:config()})
				while(result.isConnected){
					await new Promise(resolve=>setTimeout(resolve,900))
					if(!result.isConnected)return
					const {result:reply}=await api({op:'telegram_result',id})
					if(!reply)continue
					if(reply.error)throw Error(reply.error+(reply.retry?' Повторите через '+reply.retry+' с.':''))
					result.className='mp-ready'
					result.textContent='Telegram принял сообщение через «'+reply.server+'».'
					break
				}
			}catch(e){result.className='mp-info mp-block';result.textContent=e.message}
			finally{test.disabled=false}
		},'mp-switch')
		const testRow=make('div','mp-tg-label mp-tg-test')
		testRow.append(test,optionHelp('Пробное сообщение','Отправляет одно сообщение с текущими параметрами формы даже при выключенных уведомлениях. Настройки не сохраняются.'))
		fields.append(testRow,result)
		function save(data,text){
			task(async()=>{
				const response=await api(data)
				db.rev=response.rev
				db.telegram=response.telegram
				telegramSettings(text)
			},'Сохраняю…')
		}
		main('Сохранить',()=>save({op:'telegram_save',config:config()},enabled.checked?'Уведомления включены.':'Настройки сохранены. Уведомления выключены.'))
		if(saved){
			const label='Удалить настройки Telegram'
			const remove=bt(label,()=>{
				const {dialog,title}=detailDialog('Отмена')
				title.textContent=label+'?'
				dialog.append(txt('MyProxy удалит токен, ID чата и очередь сообщений. Бот и переписка в Telegram сохранятся.'),
					row(bt('Отмена',()=>dialog.close()),bt('Удалить',()=>{dialog.close();save({op:'telegram_delete',confirm:true},'Настройки Telegram удалены.')},'mp-danger-fill')))
				dialog.showModal()
			},'mp-action mp-risk')
			const line=make('div','mp-tg-label')
			line.append(remove,optionHelp(label,'Отключает уведомления и удаляет сохранённые параметры из MyProxy. Чтобы просто приостановить отправку, выключите уведомления и сохраните настройки.'))
			fields.append(line)
		}
	}

	function activeSessions(initial){
		const body=openEditor('Активные сеансы')
		const list=make('div','mp-sessions')
		list.setAttribute('role','list')
		list.setAttribute('aria-label','Сеансы панели')
		const count=make('strong'),note=txt('','mp-mini')
		note.setAttribute('role','status')
		const help=optionHelp('Активные сеансы',
			'Зелёная точка означает, что за последние 5 минут в этом браузере открывали панель или выполняли действие. Серый цвет означает, что вход сохранён, но недавних действий нет. Фоновое обновление данных не учитывается.',
			'Время указано по часам вашего устройства. Без галочки срок сдвигается при работе с панелью, максимум до 8 часов с момента входа. Запомненный вход действует ровно 7 дней.',
			'Вкладки одного браузера с общим входом используют один сеанс. Вход по домену и по IP создаёт разные сеансы. Завершение сеанса не отключает VPN.')
		const refresh=bt('Обновить',()=>read(false))
		refresh.prepend(icon('refresh-icon'))
		const bar=make('div','mp-sessions-bar')
		bar.append(count,help,refresh)
		body.append(bar,list,note)
		const others=bt('Завершить все, кроме текущего',()=>confirmEnd(),'mp-session-end-all')
		editorActions.append(others)
		const date=new Intl.DateTimeFormat('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})
		const stamp=t=>date.format(t*1000)
		let timer,request
		function stop(){
			clearTimeout(timer)
			request?.abort()
		}
		editor.addEventListener('close',stop,{once:true})
		function confirmEnd(s){
			stop()
			const title=!s?'Завершить все сеансы, кроме текущего?':s.current?'Выйти из панели?':'Завершить сеанс?'
			const confirm=openEditor(title)
			if(s)confirm.append(txt(s.device+' · '+(s.ip||'IP неизвестен')+'\nВход '+stamp(s.started)+' · '+s.host))
			confirm.append(txt(!s?'Вы останетесь в панели. В других браузерах и на других устройствах потребуется войти заново.':
				s.current?'В этом браузере потребуется войти заново.':'В выбранном браузере потребуется войти заново.'))
			const submit=bt(s?.current?'Выйти':'Завершить',s?.current?logout:()=>task(async()=>{
				const result=await api(s?{op:'session_end',ref:s.ref}:{op:'session_end_others'})
				activeSessions(result)
			},'Завершаю сеансы…'),'mp-danger-fill')
			editorButtons(submit,()=>activeSessions())
		}
		function draw(data){
			const top=list.scrollTop,focused=document.activeElement
			const nodes=[]
			count.textContent='Открыто · '+data.sessions.length
			others.hidden=data.sessions.length<2
			for(const s of data.sessions){
				const item=make('div','mp-session')
				item.setAttribute('role','listitem')
				const device=make('strong','',s.device)
				const elapsed=Math.max(0,data.now-s.seen)
				const label=elapsed<60?'Сейчас':elapsed<3600?Math.floor(elapsed/60)+' мин назад':stamp(s.seen)
				const state=make('span','mp-session-seen',label)
				state.title='Последнее действие · '+stamp(s.seen)
				state.classList.toggle('recent',elapsed<300)
				const heading=make('div','mp-session-device')
				heading.append(device)
				if(s.current)heading.append(make('span','','Вы'))
				const end=bt(s.current?'Выйти':'Завершить',()=>confirmEnd(s),'mp-session-end')
				end.setAttribute('aria-label',(s.current?'Выйти':'Завершить сеанс')+' · '+s.device+' · '+s.ip)
				end.dataset.session=s.ref
				const addr=make('div','mp-session-address')
				addr.append(make('span','',s.ip||'IP неизвестен'),state)
				const times=make('div','mp-session-times')
				times.append(make('span','','Вход '+stamp(s.started)),make('span','','До '+stamp(s.expires)))
				item.append(heading,end,addr,times)
				nodes.push(item)
			}
			list.replaceChildren(...nodes)
			list.scrollTop=top
			if(focused?.dataset.session){
				const button=[...list.querySelectorAll('button')].find(b=>b.dataset.session===focused.dataset.session)
				const target=button||refresh
				target.focus({preventScroll:true})
			}
			note.textContent=''
		}
		function schedule(){
			if(editor.open&&list.isConnected)timer=setTimeout(()=>read(true),30000)
		}
		async function read(background){
			if(request)return
			clearTimeout(timer)
			if(background&&(document.hidden||loading))return schedule()
			request=new AbortController()
			const timeout=setTimeout(()=>request.abort(),8000)
			refresh.disabled=true
			try{
				const data=await api(background?{op:'session_list',background:true}:{op:'session_list'},'/api/manage',request.signal)
				if(editor.open&&list.isConnected)draw(data)
			}catch(e){
				if(!list.childElementCount)count.textContent='Нет данных'
				note.textContent=request.signal.aborted?'Не удалось обновить список. Повторите попытку.':e.message
			}finally{
				clearTimeout(timeout)
				request=null
				refresh.disabled=false
				schedule()
			}
		}
		others.hidden=true
		if(initial){draw(initial);schedule()}
		else{count.textContent='Загружаю…';read(false)}
	}
	function changePassword(status){
		const body=openEditor('Сменить пароль','Другие сеансы MyProxy завершатся.')
		const current=adminPassword('Текущий пароль',body)
		const form=current.form
		form.id='mpl-change-password'
		form.action='/api/login'
		current.name='current-password'
		current.required=true
		function newField(label,name){
			const field=input(label,'','password',192,form)
			field.id='mpl-'+name
			field.name=name
			field.autocomplete='new-password'
			field.required=true
			return field
		}
		const password=newField('Новый пароль','new-password')
		password.placeholder='От 15 до 192 символов'
		const repeat=newField('Повторите новый пароль','confirm-password')
		const save=make('button','mp-mainbtn','Сменить пароль')
		save.type='submit'
		const actions=make('div','mp-editor-buttons')
		actions.append(bt('Отмена',closeEditor,'mp-editor-cancel'),save)
		form.append(actions)
		editor.addEventListener('close',()=>form.reset(),{once:true})
		function invalid(field,message){
			notice('editor-error',message)
			field.focus()
		}
		form.onsubmit=event=>{
			event.preventDefault()
			if(loading||!editor.open)return
			if([...password.value].length<15||!password.value.trim())
				return invalid(password,'Введите новый пароль длиной от 15 до 192 символов.')
			if(password.value===current.value)return invalid(password,'Новый пароль совпадает с текущим.')
			if(repeat.value!==password.value)return invalid(repeat,'Пароли не совпадают.')
			task(async()=>{
				const reply=await api({action:'change_password',current:current.value,password:password.value,confirm:repeat.value},'/api/login')
				if(reply?.ok!==true||reply.change_required!==false)throw Error('Панель не подтвердила смену пароля.')
				form.reset()
				closeEditor()
				status.textContent='Изменён'
				setTimeout(()=>{status.textContent=''},5000)
			},'Меняю пароль…')
		}
		current.focus({preventScroll:true})
	}
	// Keep the action and help as separate controls, including on narrow screens.
	function preference(symbol,label,action,help,value='',tone=''){
		const line=make('div','mp-pref-row')
		const button=bt('',action,'mp-pref-action')
		button.append(icon(symbol),make('span','',label))
		button.disabled=!action
		if(!action)line.classList.add('mp-pref-locked')
		if(tone==='danger')line.classList.add('mp-pref-danger')
		const status=make('span','mp-pref-value '+tone,value)
		if(value){
			status.id='mpl-pref-status-'+symbol
			button.setAttribute('aria-describedby',status.id)
		}
		const arrow=icon(action?'down':'lock')
		arrow.classList.add('mp-pref-arrow')
		line.append(button,optionHelp(label,help),status,arrow)
		fields.append(line)
		return status
	}
	function endpointSummary(a){
		if(!a)return 'Нет адреса'
		const vpn=a.host+':'+a.port
		const lines=[]
		if(a.site&&a.site!==a.host)lines.push('Панель · '+a.site)
		if(a.domain&&a.domain!==a.host&&a.domain!==a.site)
			lines.push(a.domain+(a.useSite?' · проверьте HTTPS':' · не используется'))
		return lines.length?[...lines,'VPN · '+vpn].join('\n'):vpn
	}
	function transfer(){
		screen('Настройки',location.hostname,false,{page:'settings'})
		themeSettings()
		const d=db.domainRouting,a=db.endpoint,t=db.telegram
		fields.append(make('h2','mp-pref-title','На этом сервере'))
		preference('path','Маршрутизация',()=>domainEditor(),
			'Выберите выходы для доменов и IP. Списков — '+(d?.lists?.length||0)+', правил — '+(d?.rules?.length||0)+'.',
			d?.enabled?'Вкл.':'Выкл.',d?.enabled?'on':'')
		const absent=absentOwners()
		if(absent.length)preference('unlink-icon','Назначения без клиента',()=>cleanupExits(absent),
			'Проверьте и удалите устаревшие привязки к выходам. Привязки существующих клиентов сохранятся.',String(absent.length),'warn')
		const orphan=db.xray?.some(s=>!xrayOwner(s))
		preference('link','Подписки Xray',()=>xrayList(),
			'Управляйте ссылками для Happ и других приложений с поддержкой полного JSON Xray. Сохранено подписок — '+(db.xray?.length||0)+'.'+
			(orphan?' Есть подписки без привязки. Выберите для них клиента.':''),
			orphan?'Без привязки':String(db.xray?.length||0),orphan?'warn':'')
		preference('globe','Домен и порт',addresses,a?
			'Адрес VPN — '+a.host+':'+a.port+'. Панель открывается по '+(a.site||'IP')+'. Здесь можно сменить домен и внешний порт VPN (UDP).':
			'Настройте домен панели и адрес VPN. Сейчас адрес входа определить не удалось.',
			endpointSummary(a),a?'':'warn')
		preference('bell','Уведомления в Telegram',()=>telegramSettings(),
			'Получайте сообщения о сбоях и восстановлении серверов.'+(t?.enabled?
				(t.watch?' Выбрано серверов — '+t.watch.length+'.':' Отслеживаются все включённые серверы.')+(t.error?' '+t.error:''):''),
			t?.enabled?(t.error?'Ошибка':'Вкл.'):'Выкл.',t?.enabled?(t.error?'warn':'on'):'')
		fields.append(make('h2','mp-pref-title','Резервные копии и перенос'))
		preference('download','Скачать резервную копию',()=>migration('export'),
			'Сохраните настройки, маршруты, подписки Xray, клиентов и ключи в архиве с паролем или в открытом JSON.')
		preference('users','Восстановить клиентов',()=>migration('clients'),
			'Верните выбранные профили Amnezia из копии. Уже подключённые устройства сохранятся.')
		const configured=Object.keys(db.nodes).length||db.pending||db.xray?.length||db.telegram
		if(db.nodes['0'])detail('Для старого туннеля awg-link доступен перенос на новый сервер.')
		else preference('restore','Восстановить настройки',()=>migration('settings'),
			'Выберите, что вернуть из копии — тему, Telegram, серверы, выходы, назначения клиентов или правила для сайтов. Клиенты Amnezia сохранятся.')
		const blocked=configured||db.clients.length>1
		preference('server','Переезд на другой сервер',blocked?null:()=>migration('move'),blocked?
			'Откройте настройки на новом сервере сразу после установки MyProxy. Перенос вместе с клиентами доступен только на чистой установке.':
			'Перенесутся маршруты и отмеченные профили Amnezia. Тестовый профиль заменится.')
		fields.append(make('h2','mp-pref-title','Система'))
		preference('refresh-icon','Проверить обновления',refreshUpdate,
			'Показывает доступную версию и описание изменений. Загрузка начнётся только после нажатия «Установить».',db.version)
		preference('devices','Активные сеансы',()=>activeSessions(),
			'Здесь видны устройства, с которых вошли в панель, и время последнего действия. Можно завершить один сеанс или все сеансы, кроме текущего. VPN продолжит работать.')
		const result=preference('lock','Сменить пароль',()=>changePassword(result),
			'Введите текущий пароль администратора и дважды новый. Вы останетесь в панели. На других устройствах и в других браузерах потребуется войти заново.','','on')
		result.setAttribute('role','status')
		if(!db.nodes['0']&&(configured||Object.keys(db.rules).length||d))preference('bin','Очистить настройки',resetSettings,
			'MyProxy отключит выходы и удалит подписки Xray, доступы Keenetic, назначения клиентов и списки доменов и IP. Интернет через VPN перестанет работать. Потребуется подтверждение.','','danger')
	}
	function resetSettings(){
		screen('Очистить настройки MyProxy','Подтверждение',true)
		const names=Object.values(db.nodes).map(x=>x.name)
		summary((names.length?'Отключатся '+names.join(', ')+'. ':'')+'Будет удалено выходов — '+Object.keys(db.rules).length+'.')
		detail('Панель удалит импортированные выходы и ссылки подписок, ключи Xray, сохранённые доступы SSH, местные ключи туннелей, правила и списки доменов и IP. Выход по умолчанию снова будет заблокирован.'+(db.pending?' Открытое приглашение будет отменено.':'')+' Клиенты Amnezia, пароль администратора и настройки на выходных серверах сохранятся.')
		if(db.clients.some(c=>c.keenetic))detail('Сохранённые доступы Keenetic будут удалены из MyProxy. На самих роутерах токены останутся действующими.')
		if(db.telegram)detail('Токен бота и настройки уведомлений Telegram будут удалены из MyProxy.')
		fields.append(txt('Интернет через VPN будет заблокирован до настройки маршрутов. Если вы открыли панель через этот VPN, заранее проверьте доступ к ней по IP вне VPN.','mp-readout mp-block'))
		detail('Для возврата настроек понадобится копия MyProxy. Для файла .mpbackup сохраните и пароль архива.')
		fields.append(bt('Сначала проверить копию',()=>migration('settings')))
		const pass=adminPassword()
		const confirm=input('Введите ОЧИСТИТЬ для подтверждения')
		const submit=bt('Очистить настройки и отключить выходы',()=>task(async()=>{
			await api({op:'settings_reset',confirm:confirm.value.trim().toUpperCase(),pendingId:db.pending?.id||null,password:pass.value},'/api/transfer')
			pass.value=''
			db=await api({op:'state'})
			screen('Настройки очищены','MyProxy')
			summary('Клиенты Amnezia сохранены. Интернет через VPN закрыт до восстановления маршрутов.')
			main('Восстановить настройки',()=>migration('settings'))
		},'Закрываю выход и отключаю туннели…'),'mp-mainbtn mp-danger-fill')
		submit.disabled=true
		pass.oninput=confirm.oninput=()=>{submit.disabled=!pass.value||confirm.value.trim().toUpperCase()!=='ОЧИСТИТЬ'}
		fields.append(submit)
	}
	const restoreActions={same:'Уже есть',add:'Добавить',replace:'Заменить',metadata:'Вернуть настройки',access:'Вернуть доступ SSH'}
	const themeNames=new Map([...el('theme').content.querySelectorAll('[data-mode]')].map(b=>[b.dataset.mode,b.textContent]))
	function finishRestore(result,message){
		if(themeNames.has(result.theme))document.documentElement.dataset.theme=result.theme
		return load(result.themeWarning?message+' '+result.themeWarning:message)
	}
	const serverName=node=>node.name+' ('+node.ip+')'
	function ruleTotals(stats){
		const dns=autoDns(stats.dns)?' · автоматический резерв DNS':
			stats.dns.servers.length?' · серверов в резерве DNS — '+stats.dns.servers.length+' · переключение через '+stats.dns.delay/60+' мин':
			' · DNS только через основной сервер'
		return 'Списков — '+stats.lists+' · персональных правил — '+stats.personal+' · общих — '+stats.shared+(stats.rulesOff?' · выключено правил — '+stats.rulesOff:'')+dns
	}
	function resumeChoice(stats,checked=false){
		if(!stats?.enabled)return
		return toggle(stats.direct?'Включить правила и разрешить прямой выход':'Включить правила как в копии',
			(stats.direct?'Для части соединений разрешён прямой выход. При таком выходе сайты увидят IP вашего сервера. ':'')+
			'Без галочки маршрутизация останется выключенной. Состояние каждого правила сохранится.',checked)
	}
	function resumeOptions(box,stats){
		return box?.checked?{resumeRouting:true,allowDirect:stats.direct}:{}
	}
	function resolveNumbers(info,proceed,previous){
		screen('Совпадают номера серверов',info.live?'Текущая панель · Проверка':'Резервная копия · Проверка',true)
		const groups=info.numberConflicts, actions={},bindings={},names={}
		for(const group of groups){
			const box=pickerGroup(fields,'Номер '+group.number+(info.live?' на панели':' в копии'),
				'Выберите, за каким сервером оставить номер. Остальные могут получить свободные номера. Названия, адреса и привязки к выходам сохранятся.',
				info.live?'Действующие серверы сохранятся. Новый номер будет записан только после подтверждения.':'Пропуск исключает запись только из этого восстановления. Если сервер нужен для работы настроек, его можно перенумеровать. Сам файл копии останется прежним.')
			for(const node of group.servers){
				const title=serverName(node)
				names[node.key]=title
				const options=[['new','Выдать новый номер'],['keep','Оставить № '+group.number]]
				if(!node.uses.length)options.push(['skip','Пропустить'])
				const action=select(title,options,previous?.actions[node.key]||'new',box)
				actions[node.key]=action
				if(node.uses.length)box.append(txt('Используется · '+node.uses.join(', ')))
				action.onchange=()=>{
					if(action.value==='keep')for(const peer of group.servers){
						const other=actions[peer.key]
						if(other!==action&&other.value==='keep')other.value='new'
					}
					update()
				}
			}
		}
		if(Object.keys(info.references).length){
			const box=pickerGroup(fields,'Привязки серверов',
				'В этих настройках указан повторяющийся номер. Выберите, какой сервер должен использоваться для каждого подключения. Порядок резервных серверов не изменится.')
			for(const [ref,item] of Object.entries(info.references)){
				const options=[['','Выберите сервер'],...item.keys.map(k=>[k,names[k]])]
				const field=select(item.label,options,previous?.bindings[ref]||'',box)
				bindings[ref]=field
				field.onchange=update
			}
		}
		const hint=txt('','mp-readout')
		const next=bt('Проверить решение',()=>task(async()=>{
			const values=items=>Object.fromEntries(Object.entries(items).map(([key,item])=>[key,item.value]))
			await proceed({actions:values(actions),bindings:values(bindings)})
		},'Проверяю привязки…'),'mp-mainbtn')
		function update(){
			let counter=info.maximum,missing=''
			for(const group of groups){
				if(!group.servers.some(n=>actions[n.key].value==='keep'))missing||='Выберите, кому оставить № '+group.number+'.'
				for(const n of group.servers){
					const el=actions[n.key]
					el.options[0].text=el.value==='new'?'Выдать новый № '+(++counter):'Выдать новый номер'
				}
			}
			for(const [ref,field] of Object.entries(bindings)){
				const owner=bindings[info.references[ref].owner]?.value
				for(const option of field.options)if(option.value)option.disabled=actions[option.value].value==='skip'||option.value===owner
				if(field.value&&field.selectedOptions[0].disabled)field.value=''
				if(!field.value)missing||='Укажите сервер для каждой привязки.'
			}
			next.disabled=!!missing
			hint.hidden=!missing
			hint.textContent=missing
		}
		fields.append(hint,next,bt('Отменить',transfer))
		update()
	}
	function previewSettings(info,send,selected={servers:[],rules:[],default:false}){
		screen('Выберите настройки','2 из 3 · Выбор',true)
		fields.append(txt('Копия проверена. Пока ничего не изменилось.','mp-ready'))
		detail(info.origin+' · '+new Date(info.time*1000).toLocaleString('ru-RU'))
		detail('Профилей Amnezia в копии — '+info.clients+'. Чтобы вернуть удалённые профили, выберите в настройках «Восстановить клиентов».')
		if(info.reviseNumbers)fields.append(bt('Изменить выбор номеров',info.reviseNumbers))
		for(const [name,old,value] of info.renumber||[])summary(name+' · № '+old+' → № '+value)
		const controls=[],nodes=new Map(),routes=[],numberModes=new Map()
		const empty=!Object.keys(db.nodes).length&&!db.xray?.length
		const tools=make('div','mp-byline')
		fields.append(tools)
		function choice(group,id,title,hint,action,canSelect=false){
			const label=make('label','mp-choice')
			const box=make('input');box.type='checkbox'
			const body=make('span')
			const caption=make('b','',title),note=make('small','',hint)
			body.append(caption,note)
			label.append(box,body,make('em','',restoreActions[action]))
			label.dataset.action=action
			box.disabled=action==='same'
			box.checked=!box.disabled&&(id===null?!!selected[group]:selected[group]?.includes(id))
			box.onchange=refresh
			if(!box.disabled)controls.push({box,group,id,canSelect})
			fields.append(label)
			return {box,note}
		}
		if(themeNames.has(info.theme)){
			const current=document.documentElement.dataset.theme,same=current===info.theme
			choice('theme',null,'Тема панели',(same?'':themeNames.get(current)+' → ')+themeNames.get(info.theme),same?'same':'replace')
		}
		if(info.telegram)choice('telegram',null,'Уведомления в Telegram','Токен бота, ID чата, серверы и задержки. После восстановления проверьте чат и включите отправку.',db.telegram?'replace':'add',!db.telegram)
		fields.append(make('h2','mp-divider','Серверы · '+info.servers.length+(info.routing?.serversOff?' · выключено '+info.routing.serversOff:'')))
		for(const node of info.servers){
			const text=[serverCountry(node),node.ip,node.disabled?'выключен в копии':'включён в копии'].filter(Boolean)
			if(node.imported)text.push(importKind(node.imported)+(node.subscription?' · подписка':''))
			if(node.conflicts.length)text.push('Заменит '+node.conflicts.map(k=>serverName(db.nodes[k])).join(', '))
			if(node.differentKeys)text.push('Ключи туннеля изменятся')
			if(node.sshKind)text.push('SSH · '+sshKind(node.sshKind))
			if(['metadata','access'].includes(node.action)&&node.sshKind&&db.nodes[node.key]?.ssh)text.push('Заменит текущий доступ SSH')
			const action=node.action
			const item=choice('servers',node.key,node.name,text.join(' · '),action,action==='add')
			nodes.set(node.key,item.box)
			if(node.numberConflict){
				const conflict=node.numberConflict
				const box=pickerGroup(fields,'Номер '+conflict.number+' уже занят',
					'Новый номер сохранит сервер, который занимает этот номер. Замена удалит его после подтверждения. Если при этом занят сам сетевой канал, проверьте все замены на последнем шаге.')
				box.append(txt(conflict.name))
				const mode=select(node.name,[['skip','Пропустить'],['new','Выдать новый номер'],['replace','Заменить '+conflict.name]],
					selected.replaceNumbers?.includes(node.key)?'replace':'new',box)
				mode.onchange=()=>{item.box.checked=mode.value!=='skip';refresh()}
				numberModes.set(node.key,{mode,conflict,action})
			}
		}
		const rules=Object.entries(info.rules)
		fields.append(make('h2','mp-divider','Выходы · '+rules.length))
		for(const [p,serverId] of rules){
			const old=db.rules[p],v=info.exitProfiles[p],prev=db.exitProfiles[p]
			const same=info.sameExits?info.sameExits.includes(p):old===serverId&&prev?.name===v.name&&prev?.prefix===v.prefix
			const label=item=>item.name+(item.prefix?' · '+item.prefix+'-':'')
			const name=same?label(prev):prev&&label(prev)!==label(v)?label(prev)+' → '+label(v):label(v)
			const item=choice('rules',p,name,'',same?'same':old?'replace':'add',!old)
			routes.push({...item,serverId,old,id:p})
		}
		if(Object.keys(info.assignments||{}).length){
			fields.append(make('h2','mp-divider','Основные выходы клиентов'))
			for(const [ref,[user,from,to]] of Object.entries(info.assignments)){
				choice('assignments',ref,user,from+' → '+to,'replace')
			}
		}
		if(Object.keys(info.keenetic||{}).length){
			fields.append(make('h2','mp-divider','Доступ к роутерам Keenetic'))
			detail('Вернутся токены и привязки списков. Чтобы возобновить автосинхронизацию, откройте раздел «Синхронизация» в карточке клиента и подтвердите настройки.')
			for(const [ref,[name,url,exists]] of Object.entries(info.keenetic)){
				choice('keenetic',ref,name,url+(exists?' · Заменит сохранённый токен.':' · Вернёт токен из копии.'),exists?'replace':'add',!exists)
			}
		}
		if(info.xrayCount){
			fields.append(make('h2','mp-divider','Подписки Xray'))
			choice('xray',null,'Вернуть подписки и ключи · '+info.xrayCount,
				(db.xray?.length?'Заменит все текущие подписки. ':'')+'Подписки заработают у своих клиентов. Если клиента нет, доступ останется закрыт.',
				db.xray?.length?'replace':'add',!db.xray?.length)
		}
		let domains,resume
		if(Number.isInteger(info.domains)){
			fields.append(make('h2','mp-divider','Списки доменов и IP'))
			const counts=info.routing?ruleTotals(info.routing):'Списков — '+info.domains
			domains=choice('domains',null,'Восстановить списки и правила',counts+
				(db.domainRouting?'. Заменит текущие списки и правила.':'.')+
				(info.routing?.enabled?'': ' В копии маршрутизация выключена.'),db.domainRouting?'replace':'add',!db.domainRouting).box
			resume=resumeChoice(info.routing,!!selected.resumeRouting)
		}
		fields.append(make('h2','mp-divider','Выход по умолчанию'))
		const sameDefault=db.default===info.default&&skipCommon('')===skipCommon('',info)
		const item=choice('default',null,'Выход по умолчанию','',sameDefault?'same':'replace',empty)
		routes.push({...item,serverId:info.default,old:db.default,id:''})
		const hint=txt('','mp-readout')
		const submit=bt('Проверить выбор',()=>task(async()=>{
			const selection={servers:[],rules:[],assignments:[],default:false}
			for(const {box,group,id} of controls)if(box.checked){
				if(id===null)selection[group]=true
				else (selection[group]??=[]).push(id)
			}
			if(selection.domains)Object.assign(selection,resumeOptions(resume,info.routing))
			const replace=selection.servers.filter(k=>numberModes.get(k)?.mode.value==='replace')
			if(replace.length)selection.replaceNumbers=replace
			const plan=await send('settings_plan',{selection})
			reviewSettings(info,send,selection,plan)
		},'Проверяю выбранные настройки…'),'mp-mainbtn')
		function refresh(){
			if(resume){
				resume.parentElement.hidden=!domains.checked
				if(!domains.checked)resume.checked=false
			}
			for(const [key,{mode,conflict,action}] of numberModes){
				const input=nodes.get(key)
				const freed=info.servers.some(s=>s.conflicts.includes(conflict.key)&&nodes.get(s.key).checked)
				if(!input.checked)mode.value='skip'
				else if(mode.value==='skip'||freed)mode.value='new'
				mode.options[1].text=freed?'Оставить № '+conflict.number:'Выдать новый номер'
				mode.options[2].disabled=freed
				input.parentElement.querySelector('em').textContent=!input.checked?'Пропустить':mode.value==='replace'?'Заменить':restoreActions[action]
			}
			let missing=false
			for(const {box,note,serverId,old,id} of routes){
				const absent=[]
				const names=gatewayIds(serverId).map(id=>{
					const saved=info.servers.find(s=>s.key===id)
					const to=saved&&nodes.get(id).checked?saved:saved&&['same','metadata','access'].includes(saved.action)?serverById(id):null
					if(!to)absent.push(saved?.name||id)
					return to?serverWithStatus(to):'Нет сервера'
				})
				const destination=(serverId?names.join(' → ')+waitLabel(serverId):'Блокировка')+(skipCommon(id,info)?' · Без общих правил':'')
				const was=gatewayLabel(old)+exitPolicy(id)
				const before=old===undefined||was===destination?'':was+' → '
				note.textContent=before+destination+(absent.length?' · Отметьте «'+absent.join('», «')+'»':'')
				note.classList.toggle('mp-block',!!absent.length&&box.checked)
				if(absent.length&&box.checked)missing=true
			}
			const count=controls.filter(c=>c.box.checked).length+(info.renumber?.length||0)
			hint.textContent=missing?'Отметьте связанный сервер из копии.':count?'Выбрано пунктов — '+count+'. На следующем шаге проверьте изменения.':controls.length?'Отметьте только то, что хотите восстановить.':'Все настройки из копии уже есть на этом сервере.'
			submit.disabled=!count||missing
		}
		if(controls.length){
			const pick=b=>{for(const x of controls)x.box.checked=b&&((empty&&x.group!=='domains')||x.canSelect);refresh()}
			if(empty||controls.some(c=>c.canSelect))tools.append(bt(empty?'Выбрать всё':'Выбрать недостающие',()=>pick(true)))
			tools.append(bt('Снять выбор',()=>pick(false)))
		}else tools.remove()
		fields.append(hint)
		if(controls.length||info.renumber?.length)fields.append(submit)
		fields.append(bt('Закрыть без изменений',transfer))
		refresh()
	}
	function reviewSettings(info,send,selection,plan){
		screen('Проверьте изменения','3 из 3 · Подтверждение',true)
		const back=()=>previewSettings(info,send,selection)
		say('back','← Изменить выбор')
		el('back').onclick=back
		const pair=(title,hint)=>{
			const d=make('div','mp-details')
			d.append(make('strong','',title),make('small','',hint))
			fields.append(d)
		}
		for(const [name,old,value] of plan.renumber||[])pair(name,'Номер на панели · '+old+' → '+value)
		if(plan.theme)pair('Тема панели',themeNames.get(plan.theme))
		if(plan.telegram)pair('Уведомления в Telegram','Вернутся настройки и токен из копии. Отправку нужно включить вручную.')
		if(plan.keeneticHold)pair('Синхронизация Keenetic','Автосинхронизация приостановится, пока вы не проверите списки в карточке клиента.')
		for(const [name,url,exists] of plan.keenetic||[]){
			pair('Keenetic · '+name,url+' · '+(exists?'Заменится сохранённый токен.':'Токен будет восстановлен.')+' Чтобы возобновить автосинхронизацию, подтвердите настройки в карточке клиента.')
		}
		for(const entry of plan.servers){
			pair(restoreActions[entry.action]+' · '+entry.name+(entry.number!=null?' · № '+entry.number:''),(['access','metadata'].includes(entry.action)?'Туннель не изменится':entry.replaced.length?'Будут отключены местные туннели — '+entry.replaced.join(', '):entry.disabled?'Сервер будет выключен':'Сервер будет включён')+
				(entry.replaced.length&&entry.disabled?'. Сервер останется выключенным после восстановления':'')+
				(entry.sshKind?'. Восстановится доступ SSH из копии ('+sshKind(entry.sshKind)+').':''))
		}
		for(const [label,change] of plan.connections||[])pair(label,change)
		if(plan.xrayCount)pair('Подписки Xray · '+plan.xrayCount,'Вернутся привязки и ключи из копии. Текущие подписки будут заменены. Ссылки v1.5.0 нужно привязать к клиентам.')
		for(const [label,old,to] of plan.routes)pair(label,old+' → '+to)
		for(const change of plan.affected){
			fields.append(txt(change.before+' → '+change.after+
				(change.rules.length?'. Изменится выход для '+change.rules.join(', ')+'.':''),'mp-readout mp-block'))
		}
		if(!plan.numbersOnly&&!plan.themeOnly&&!plan.keeneticOnly&&!plan.telegramOnly)detail('Текущие клиенты Amnezia и пароль панели сохранятся. Соединения на изменённых маршрутах могут прерваться. После восстановления проверьте связь с выходами.')
		main('Восстановить выбранное',()=>task(async()=>{
			const result=await send('settings_restore',{selection,token:plan.token,confirm:true})
			await finishRestore(result,plan.themeOnly?'Тема панели восстановлена.':
				plan.telegramOnly?'Настройки восстановлены. Проверьте получателя и включите уведомления в Telegram.':
				plan.keeneticOnly?'Доступы Keenetic восстановлены. Проверьте подключение в карточке клиента.':
				'Выбранные настройки восстановлены. '+(selection.domains?'Маршрутизация по доменам и IP '+(selection.resumeRouting?'включена. ':'выключена. '):'')+'Проверьте связь с выходами.')
		},'Восстанавливаю выбранные настройки…'))
		fields.append(bt('Отменить',transfer))
	}
	function chooseProfiles(info,moving,apply){
		screen('Выберите клиентов','2 из 3 · Выбор',true)
		detail(moving?'На новом сервере появятся только отмеченные клиенты. Местный тестовый профиль заменится.':'Панель добавит только отсутствующих клиентов. Занятые адреса, действующие ключи и маршруты сохранятся.')
		if(info.reviseNumbers)fields.append(bt('Изменить выбор номеров',info.reviseNumbers))
		const controls=[]
		const tools=make('div','mp-byline')
		fields.append(tools)
		const reasons={same:'Уже есть',occupied:'IP занят другим клиентом',key:'Ключ уже используется',unnamed:'Нет имени в копии',add:moving?'Перенести':'Вернуть'}
		for(const profile of info.profiles){
			const label=make('label','mp-choice')
			const box=make('input');box.type='checkbox'
			const body=make('span')
			body.append(make('b','',profile.name),make('small','',profile.address))
			if(profile.action==='add'&&profile.keenetic)body.append(make('small','','С токеном Keenetic · '+profile.keenetic))
			box.disabled=profile.action!=='add'
			label.dataset.action=box.disabled?'same':'add'
			if(!box.disabled)controls.push({box,profile})
			box.onchange=refresh
			label.append(box,body,make('em','',reasons[profile.action]))
			fields.append(label)
		}
		const hint=txt('','mp-readout')
		const next=bt('Проверить выбор',()=>{
			const picked=controls.filter(c=>c.box.checked).map(c=>c.profile)
			screen(moving?'Подтвердите перенос':'Вернуть клиентов','3 из 3 · Подтверждение',true)
			for(const profile of picked)if(profile.keenetic)detail('Восстановится токен Keenetic · '+profile.name+' · '+profile.keenetic)
			say('back','← Изменить выбор')
			el('back').onclick=()=>{
				chooseProfiles(info,moving,apply)
				const boxes=fields.querySelectorAll('input[type=checkbox]:enabled')
				controls.forEach(({box},i)=>{if(box.checked)boxes[i].click()})
			}
			summary('Выбрано клиентов — '+picked.length+' из '+info.profiles.length+'.')
			detail(picked.map(c=>c.name+' ('+c.address+')').join(', ')||'В копии нет клиентов.')
			let confirm,keepPort,resume
			const decisions=new Map()
			if(moving){
				detail('Перенесутся все маршруты и настройки сервера AmneziaWG. Профилей на новом входе под замену — '+info.replace+'. Серверы — '+(info.servers.join(', ')||'нет')+'.')
				if(info.theme)detail('Тема панели · '+themeNames.get(info.theme))
				if(info.routing?.serversOff)detail('В копии выключено серверов — '+info.routing.serversOff+'. Они останутся выключенными.')
				if(info.xrayCount)detail('Подписок Xray — '+info.xrayCount+'. При смене адреса панели добавьте в приложение ссылки с новым адресом.')
				if(info.sshCount)detail('Сохранённых доступов SSH — '+info.sshCount+'. Переключение выходов на новый вход подтверждается отдельно.')
				if(info.telegram)detail('Перенесутся настройки Telegram и токен бота. На новом сервере проверьте получателя и включите уведомления.')
				if(info.routing?.lists!==undefined){
					detail(ruleTotals(info.routing)+(info.routing.enabled?'.':'. В копии маршрутизация выключена.'))
					resume=resumeChoice(info.routing)
				}
				if(info.canKeep)keepPort=toggle('Сохранить порт из копии · '+info.oldport,'Разрешите этот UDP-порт у хостинга. Основной порт новой установки '+info.port+' продолжит работать.',true)
				const line=txt('','mp-readout'),hint=txt('')
				fields.append(line,hint)
				const show=()=>{
					const port=keepPort?.checked?info.oldport:info.port
					line.textContent='Адрес подключения на устройствах · '+info.origin+':'+info.oldport+' → '+info.target+':'+port
					hint.textContent=info.oldport===port?'Порт сохранился. В профилях с IP обновите только адрес входа.':'Укажите на устройствах новый порт UDP '+port+' и адрес '+info.target+'.'
				}
				if(keepPort)keepPort.onchange=show
				show()
				if(info.oldDomain)detail('Домен из копии · '+info.oldDomain+'. Перенаправьте запись A на '+info.target+' и включите домен в настройках нового входа.')
				detail('После смены адреса откройте «Переезд» у каждого выхода. Подтвердите переключение по SSH или выполните команду вручную.')
				confirm=input('Введите IP нового входа '+info.target)
			}else{
				summary('Адрес для выбранных устройств · '+info.target+':'+info.port)
				const label=(id,separator=' · ')=>exitName(id)+separator+gatewayLabel(exitTarget(id))+exitPolicy(id)
				for(const profile of picked){
					if(!profile.chooseExit){
						const id=profile.exitId??autoExit(profile.name)
						detail(profile.name+' · '+(profile.exitId===undefined?'Автоматически · ':'')+label(id,' → '))
						continue
					}
					summary(profile.name+' · В копии — '+profile.savedExit)
					detail('Выход изменился или удалён. Выберите маршрут только для этого клиента. Остальные назначения сохранятся.')
					const items=[['choose','Выберите выход'],['auto','Автоматически · '+label(autoExit(profile.name))],
						...exitOptions().map(([id])=>[id,label(id)])]
					decisions.set(profile.id,select('Выход для '+profile.name,items,'choose'))
				}
				detail('Выбранные устройства с сохранёнными ключами снова получат доступ к VPN. Не возвращайте отозванные профили, если больше не доверяете устройствам.')
			}
			const submit=bt(moving?'Перенести настройки и выбранных клиентов':'Восстановить выбранных клиентов',()=>task(()=>{
				const extra=resumeOptions(resume,info.routing)
				if(decisions.size)extra.exitChoices=Object.fromEntries([...decisions].map(([ref,sel])=>[ref,sel.value==='auto'?null:sel.value]))
				return apply(picked.map(c=>c.id),moving?confirm.value.trim():true,!!keepPort?.checked,extra)
			},'Восстанавливаю профили…'),'mp-mainbtn')
			const validate=()=>{submit.disabled=[...decisions.values()].some(sel=>sel.value==='choose')}
			for(const sel of decisions.values())sel.onchange=validate
			validate()
			fields.append(submit)
			fields.append(bt('Отменить',transfer))
		},'mp-mainbtn')
		function refresh(){
			const n=controls.filter(c=>c.box.checked).length
			next.disabled=!n&&(!moving||info.profiles.length>0)
			hint.textContent=!info.profiles.length?'В копии нет клиентов.':!controls.length?'Нет доступных профилей для добавления.':'Выбрано клиентов — '+n+' из '+info.profiles.length+'.'
		}
		if(controls.length){
			const pick=value=>{for(const c of controls)c.box.checked=value;refresh()}
			if(moving)tools.append(bt('Выбрать всех доступных',()=>pick(true)))
			tools.append(bt('Снять выбор',()=>pick(false)))
		}else tools.remove()
		fields.append(hint)
		if(controls.length||(moving&&!info.profiles.length))fields.append(next)
		fields.append(bt('Закрыть без изменений',transfer))
		refresh()
	}
	function migration(mode){
		const local=mode==='settings',clients=mode==='clients',restore=mode!=='export'
		screen(local?'Восстановить настройки':clients?'Клиенты Amnezia':restore?'Перенос с клиентами':'Скачать копию',restore?'1 из 3 · Проверка':'Резервная копия',true)
		let file,repeat,plain=false,ready,formats
		const note=txt('','mp-info')
		if(restore){
			if(local)detail('Выберите копию с этого сервера. Проверка файла не меняет настройки и не отключает VPN.')
			else if(clients)detail('Выберите копию с теми же ключами сервера Amnezia. На следующем шаге отметьте, кому вернуть доступ.')
			else detail('На новом сервере нужна чистая установка AmneziaWG с той же подсетью. Проверка файла ничего не меняет.')
			file=input('Файл резервной копии','','file')
			file.accept='.mpbackup,.json,application/json,application/octet-stream'
		}else{
			detail('Оба формата сохраняют тему панели, серверы, страны, выходы, назначения клиентов, префиксы, списки, правила, резерв, DNS и ECH. Выключенные серверы и правила тоже входят в копию вместе с профилями, подписками, ключами и доступом SSH.')
			formats=make('div','mp-backup-formats')
			formats.setAttribute('role','radiogroup')
			formats.setAttribute('aria-label','Формат резервной копии')
			for(const [value,title,ext] of [['encrypted','С паролем','.mpbackup'],['json','Без шифрования','.json']]){
				const label=make('label'),radio=make('input')
				radio.type='radio';radio.name='mp-backup-format';radio.value=value
				radio.checked=value==='encrypted'
				radio.setAttribute('aria-label',title)
				radio.onchange=()=>showFormat(value==='json')
				const text=make('span')
				text.append(make('b','',title),make('small','',ext))
				label.append(radio,text);formats.append(label)
			}
			fields.append(formats)
		}
		fields.append(note)
		const pass=adminPassword()
		const key=separatePassword('Отдельный пароль архива от 15 символов',256)
		if(!restore)repeat=separatePassword('Повторите пароль архива',256)
		function showFormat(open){
			plain=open
			for(const field of [key,repeat])if(field){
				field.value=''
				field.parentElement.hidden=plain||(restore&&!ready)
				field.disabled=field.parentElement.hidden
			}
			note.className=plain?'mp-backup-warning':'mp-info'
			if(restore)note.textContent=!ready?'Подойдут файлы MyProxy .mpbackup и .json.':
				plain?'Открытый JSON. Пароль архива не нужен. Восстанавливайте только свою копию из надёжного источника.':'Зашифрованная копия. Введите пароль, заданный при её создании.'
			else{
				const count=Object.values(db.nodes).filter(s=>s.ssh).length
				note.textContent=plain?'В JSON видны конфиги выходов, ссылки подписок, ключи Xray, пароли и закрытые ключи SSH, ключи Amnezia и туннелей. Получив файл, другой человек может войти на ваши серверы. Не пересылайте его.':
					(count?'В копию войдут данные для входа по SSH. Серверов — '+count+'. ':'Сохранённых подключений SSH нет. ')+'Храните пароль архива отдельно от файла.'
				note.textContent+=plain?' Сохранённые токены Keenetic будут видны целиком и дадут доступ к роутерам.':' Сохранённые токены Keenetic войдут в зашифрованную копию.'
				if(db.telegram)note.textContent+=plain?' Токен бота Telegram тоже будет виден целиком.':' В копию войдут настройки и токен бота Telegram.'
				submit.textContent=plain?'Скачать открытый JSON':'Создать и скачать'
			}
		}
		const send=(op,extra={})=>api({op,password:pass.value,...(plain?{format:'json'}:{phrase:key.value}),...extra},'/api/transfer')
		const submit=bt(restore?'Проверить файл':'Создать и скачать',()=>task(async()=>{
			if(!plain&&(key.value.length<15||key.value===pass.value))throw Error('Укажите отдельный пароль архива от 15 символов.')
			if(restore){
				const f=file.files[0]
				if(!f||f!==ready)throw Error('Выберите файл резервной копии.')
				const archive=(await f.text()).trim()
				if(plain!==archive.startsWith('{'))throw Error('Выберите файл заново.')
				if(utf8(JSON.stringify(archive)).length>11.8*1024*1024)throw Error('Файл слишком велик для панели.')
				const prompts={}
				const preview=async (choices={})=>{
					const fileArgs={archive,...choices}
					const info=await send(local?'settings_preview':clients?'clients_preview':'preview',fileArgs)
					const revise=key=>resolveNumbers(prompts[key],answer=>preview(key==='liveChoices'?
						{liveChoices:answer}:{...choices,numberChoices:answer}),choices[key])
					if(info.numberConflicts){
						const key=info.live?'liveChoices':'numberChoices'
						prompts[key]=info
						return revise(key)
					}
					if(prompts.liveChoices||prompts.numberChoices)info.reviseNumbers=()=>revise(prompts.liveChoices?'liveChoices':'numberChoices')
					if(local){
						previewSettings(info,async(op,extra)=>{
							const result=await send(op,{...fileArgs,...extra})
							if(op==='settings_restore'){pass.value='';key.value=''}
							return result
						})
						return
					}
					chooseProfiles(info,!clients,async(ids,confirm,keepPort,routing)=>{
						const result=await send(clients?'clients_restore':'restore',{...fileArgs,confirm,clients:ids,token:info.token,keepPort,...routing})
						pass.value='';key.value=''
						if(clients)await load('Добавлено клиентов Amnezia — '+result.added+'. Проверьте их маршруты.')
						else await finishRestore(result,'Перенесено клиентов — '+result.clients+'. Адрес подключения — '+info.target+':'+(result.port||info.port)+'. Проверьте «Переезд» у выходов.')
					})
				}
				await preview()
			}else{
				if(!plain&&key.value!==repeat.value)throw Error('Пароли архива не совпадают.')
				const info=await send('export')
				key.value='';pass.value='';repeat.value=''
				if((info.format||'encrypted')!==(plain?'json':'encrypted'))throw Error('Обновите страницу и повторите скачивание.')
				const url=URL.createObjectURL(new Blob([info.archive],{type:plain?'application/json;charset=utf-8':'application/octet-stream'}))
				const link=make('a')
				link.download='myproxy-'+new Date().toISOString().slice(0,10)+(plain?'-open.json':'.mpbackup')
				link.href=url;fields.append(link);link.click();link.remove()
				setTimeout(()=>URL.revokeObjectURL(url),60000)
				screen('Копия создана','Резервная копия',true)
				summary(link.download)
				if(info.routing){
					detail('Клиентов — '+info.clients+' · серверов — '+info.routing.servers+' · выходов — '+(info.routing.exits??info.routing.prefixes)+' · ручных назначений — '+(info.routing.assignments||0))
					if(info.routing.serversOff)detail('Выключено серверов — '+info.routing.serversOff+'.')
					if(info.routing.lists!==undefined)detail((info.routing.enabled?'Маршрутизация включена. ':'Маршрутизация выключена. ')+ruleTotals(info.routing))
				}
				detail('Серверов с сохранённым доступом SSH — '+info.sshCount+'.')
				if(info.keeneticCount)detail('Роутеров Keenetic с токеном — '+info.keeneticCount+'.'+(plain?' Полные токены находятся в разделе keenetic, поле token.':''))
				if(info.telegram)detail('Настройки Telegram сохранены.'+(plain?' Полный токен бота находится в разделе telegram, поле token.':''))
				if(plain)fields.append(txt('В начале файла есть сводка overview. В разделе ssh поле secret содержит пароль или закрытый ключ. Не пересылайте этот файл.','mp-backup-warning'))
				else detail('Для восстановления понадобится пароль архива.')
				if(!db.nodes['0'])main('Проверить копию',()=>migration('settings'))
			}
		},restore?'Проверяю архив…':'Подготавливаю копию…'),'mp-mainbtn')
		fields.append(submit)
		showFormat(false)
		if(restore){
			submit.disabled=true
			file.onchange=async()=>{
				const f=file.files[0]
				ready=null;submit.disabled=true;showFormat(false)
				if(!f)return
				if(!f.size||f.size>12*1024*1024){note.textContent='Выберите непустой файл до 12 МиБ.';return}
				let start
				try{start=(await f.slice(0,512).text()).trimStart()}catch{note.textContent='Не удалось прочитать файл.';return}
				if(file.files[0]!==f)return
				if(!start.startsWith('{')&&!start.startsWith(btoa('MyProxy-transfer-1').slice(0,24))){
					note.textContent='Выберите резервную копию MyProxy в формате .mpbackup или .json.';return
				}
				ready=f
				showFormat(start.startsWith('{'))
				submit.disabled=false
			}
		}
	}
	el('new-client').onclick=()=>clientEditor()
	el('transfer').onclick=transfer
	el('domains').onclick=siteRules
	root.addEventListener('click',event=>{
		const trigger=event.target.closest('.mp-question')
		if(!trigger)return
		const description=document.getElementById(trigger.getAttribute('aria-controls'))
		description.hidden=!description.hidden
		trigger.setAttribute('aria-expanded',String(!description.hidden))
	})
	el('logout').onclick=logout
	for(const id of ['refresh','client-refresh']){
		el(id).onclick=()=>task(async()=>{
			el(id).setAttribute('aria-busy','true')
			try{await load('',true)}finally{el(id).removeAttribute('aria-busy')}
		})
	}
	el('add-exit').onclick=()=>editExit()
	el('update').onclick=openUpdate
	el('add').onclick=()=>onboard()
	// A second tab may have extended the idle deadline or ended this session.
	// Ask the server without keeping the session alive, even in an open editor.
	let checkingSession=false
	async function checkIdle(){
		if(loading||checkingSession||document.hidden)return
		const now=Date.now()
		if(now-sessionChecked<25000&&now<sessionUntil)return
		checkingSession=true
		const request=new AbortController(),timer=setTimeout(()=>request.abort(),6000)
		try{await api({op:'session_check'},'/api/manage',request.signal)}
		catch{
			if(sessionUntil&&Date.now()>=sessionUntil){unsaved=null;location.replace('/#login')}
		}finally{
			clearTimeout(timer)
			checkingSession=false
		}
	}
	setInterval(checkIdle,15000)
	setInterval(pollServers,10000)
	document.addEventListener('visibilitychange',()=>{
		if(document.hidden){clearTimeout(recentTimer);return stopStatus()}
		checkIdle()
		markRecent()
		pollServers()
		pollRelease()
	})
	window.addEventListener('pagehide',stopStatus)
	window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
	task(async()=>{
		const saved=history.state
		await load()
		// Only the signed release description is requested in the background.
		if(updating(db.update))return trackUpdate(db.update)
		restoreView(saved)
		latestRelease().catch(()=>{})
	})
})();

/* qrcode-generator 1.4.4 · https://github.com/kazuhikoarase/qrcode-generator
 * Copyright (c) 2009 Kazuhiko Arase
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
var qrcode=function(){var t=function(t,r){var e=t,n=g[r],o=null,i=0,a=null,u=[],f={},c=function(t,r){o=function(t){for(var r=new Array(t),e=0;e<t;e+=1){r[e]=new Array(t);for(var n=0;n<t;n+=1)r[e][n]=null}return r}(i=4*e+17),l(0,0),l(i-7,0),l(0,i-7),s(),h(),d(t,r),e>=7&&v(t),null==a&&(a=p(e,n,u)),w(a,r)},l=function(t,r){
for(var e=-1;e<=7;e+=1)if(!(t+e<=-1||i<=t+e))for(var n=-1;n<=7;n+=1)r+n<=-1||i<=r+n||(o[t+e][r+n]=0<=e&&e<=6&&(0==n||6==n)||0<=n&&n<=6&&(0==e||6==e)||2<=e&&e<=4&&2<=n&&n<=4)},h=function(){for(var t=8;t<i-8;t+=1)null==o[t][6]&&(o[t][6]=t%2==0);for(var r=8;r<i-8;r+=1)null==o[6][r]&&(o[6][r]=r%2==0)},s=function(){for(var t=B.getPatternPosition(e),r=0;r<t.length;r+=1)for(var n=0;n<t.length;n+=1){var i=t[r],a=t[n]
;if(null==o[i][a])for(var u=-2;u<=2;u+=1)for(var f=-2;f<=2;f+=1)o[i+u][a+f]=-2==u||2==u||-2==f||2==f||0==u&&0==f}},v=function(t){for(var r=B.getBCHTypeNumber(e),n=0;n<18;n+=1){var a=!t&&1==(r>>n&1);o[Math.floor(n/3)][n%3+i-8-3]=a}for(n=0;n<18;n+=1){a=!t&&1==(r>>n&1);o[n%3+i-8-3][Math.floor(n/3)]=a}},d=function(t,r){for(var e=n<<3|r,a=B.getBCHTypeInfo(e),u=0;u<15;u+=1){var f=!t&&1==(a>>u&1);u<6?o[u][8]=f:u<8?o[u+1][8]=f:o[i-15+u][8]=f}
for(u=0;u<15;u+=1){f=!t&&1==(a>>u&1);u<8?o[8][i-u-1]=f:u<9?o[8][15-u-1+1]=f:o[8][15-u-1]=f}o[i-8][8]=!t},w=function(t,r){for(var e=-1,n=i-1,a=7,u=0,f=B.getMaskFunction(r),c=i-1;c>0;c-=2)for(6==c&&(c-=1);;){for(var g=0;g<2;g+=1)if(null==o[n][c-g]){var l=!1;u<t.length&&(l=1==(t[u]>>>a&1)),f(n,c-g)&&(l=!l),o[n][c-g]=l,-1==(a-=1)&&(u+=1,a=7)}if((n+=e)<0||i<=n){n-=e,e=-e;break}}},p=function(t,r,e){
for(var n=A.getRSBlocks(t,r),o=b(),i=0;i<e.length;i+=1){var a=e[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var u=0;for(i=0;i<n.length;i+=1)u+=n[i].dataCount;if(o.getLengthInBits()>8*u)throw"code length overflow. ("+o.getLengthInBits()+">"+8*u+")";for(o.getLengthInBits()+4<=8*u&&o.put(0,4);o.getLengthInBits()%8!=0;)o.putBit(!1);for(;!(o.getLengthInBits()>=8*u||(o.put(236,8),
o.getLengthInBits()>=8*u));)o.put(17,8);return function(t,r){for(var e=0,n=0,o=0,i=new Array(r.length),a=new Array(r.length),u=0;u<r.length;u+=1){var f=r[u].dataCount,c=r[u].totalCount-f;n=Math.max(n,f),o=Math.max(o,c),i[u]=new Array(f);for(var g=0;g<i[u].length;g+=1)i[u][g]=255&t.getBuffer()[g+e];e+=f;var l=B.getErrorCorrectPolynomial(c),h=k(i[u],l.getLength()-1).mod(l);for(a[u]=new Array(l.getLength()-1),g=0;g<a[u].length;g+=1){
var s=g+h.getLength()-a[u].length;a[u][g]=s>=0?h.getAt(s):0}}var v=0;for(g=0;g<r.length;g+=1)v+=r[g].totalCount;var d=new Array(v),w=0;for(g=0;g<n;g+=1)for(u=0;u<r.length;u+=1)g<i[u].length&&(d[w]=i[u][g],w+=1);for(g=0;g<o;g+=1)for(u=0;u<r.length;u+=1)g<a[u].length&&(d[w]=a[u][g],w+=1);return d}(o,n)};f.addData=function(t,r){var e=null;switch(r=r||"Byte"){case"Numeric":e=M(t);break;case"Alphanumeric":e=x(t);break;case"Byte":e=m(t);break
;case"Kanji":e=L(t);break;default:throw"mode:"+r}u.push(e),a=null},f.isDark=function(t,r){if(t<0||i<=t||r<0||i<=r)throw t+","+r;return o[t][r]},f.getModuleCount=function(){return i},f.make=function(){if(e<1){for(var t=1;t<40;t++){for(var r=A.getRSBlocks(t,n),o=b(),i=0;i<u.length;i++){var a=u[i];o.put(a.getMode(),4),o.put(a.getLength(),B.getLengthInBits(a.getMode(),t)),a.write(o)}var g=0;for(i=0;i<r.length;i++)g+=r[i].dataCount
;if(o.getLengthInBits()<=8*g)break}e=t}c(!1,function(){for(var t=0,r=0,e=0;e<8;e+=1){c(!0,e);var n=B.getLostPoint(f);(0==e||t>n)&&(t=n,r=e)}return r}())},f.createTableTag=function(t,r){t=t||2;var e="";e+='<table style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: "+(r=void 0===r?4*t:r)+"px;",e+='">',e+="<tbody>";for(var n=0;n<f.getModuleCount();n+=1){e+="<tr>"
;for(var o=0;o<f.getModuleCount();o+=1)e+='<td style="',e+=" border-width: 0px; border-style: none;",e+=" border-collapse: collapse;",e+=" padding: 0px; margin: 0px;",e+=" width: "+t+"px;",e+=" height: "+t+"px;",e+=" background-color: ",e+=f.isDark(n,o)?"#000000":"#ffffff",e+=";",e+='"/>';e+="</tr>"}return e+="</tbody>",e+="</table>"},f.createSvgTag=function(t,r,e,n){var o={};"object"==typeof arguments[0]&&(t=(o=arguments[0]).cellSize,r=o.margin,
e=o.alt,n=o.title),t=t||2,r=void 0===r?4*t:r,(e="string"==typeof e?{text:e}:e||{}).text=e.text||null,e.id=e.text?e.id||"qrcode-description":null,(n="string"==typeof n?{text:n}:n||{}).text=n.text||null,n.id=n.text?n.id||"qrcode-title":null;var i,a,u,c,g=f.getModuleCount()*t+2*r,l="";for(c="l"+t+",0 0,"+t+" -"+t+",0 0,-"+t+"z ",l+='<svg version="1.1" xmlns="http://www.w3.org/2000/svg"',l+=o.scalable?"":' width="'+g+'px" height="'+g+'px"',
l+=' viewBox="0 0 '+g+" "+g+'" ',l+=' preserveAspectRatio="xMinYMin meet"',l+=n.text||e.text?' role="img" aria-labelledby="'+y([n.id,e.id].join(" ").trim())+'"':"",l+=">",l+=n.text?'<title id="'+y(n.id)+'">'+y(n.text)+"</title>":"",l+=e.text?'<description id="'+y(e.id)+'">'+y(e.text)+"</description>":"",l+='<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>',l+='<path d="',a=0;a<f.getModuleCount();a+=1)for(u=a*t+r,
i=0;i<f.getModuleCount();i+=1)f.isDark(a,i)&&(l+="M"+(i*t+r)+","+u+c);return l+='" stroke="transparent" fill="black"/>',l+="</svg>"},f.createDataURL=function(t,r){t=t||2,r=void 0===r?4*t:r;var e=f.getModuleCount()*t+2*r,n=r,o=e-r;return I(e,e,(function(r,e){if(n<=r&&r<o&&n<=e&&e<o){var i=Math.floor((r-n)/t),a=Math.floor((e-n)/t);return f.isDark(a,i)?0:1}return 1}))},f.createImgTag=function(t,r,e){t=t||2,r=void 0===r?4*t:r
;var n=f.getModuleCount()*t+2*r,o="";return o+="<img",o+=' src="',o+=f.createDataURL(t,r),o+='"',o+=' width="',o+=n,o+='"',o+=' height="',o+=n,o+='"',e&&(o+=' alt="',o+=y(e),o+='"'),o+="/>"};var y=function(t){for(var r="",e=0;e<t.length;e+=1){var n=t.charAt(e);switch(n){case"<":r+="&lt;";break;case">":r+="&gt;";break;case"&":r+="&amp;";break;case'"':r+="&quot;";break;default:r+=n}}return r};return f.createASCII=function(t,r){
if((t=t||1)<2)return function(t){t=void 0===t?2:t;var r,e,n,o,i,a=1*f.getModuleCount()+2*t,u=t,c=a-t,g={"██":"█","█ ":"▀"," █":"▄","  ":" "},l={"██":"▀","█ ":"▀"," █":" ","  ":" "},h="";for(r=0;r<a;r+=2){for(n=Math.floor((r-u)/1),o=Math.floor((r+1-u)/1),e=0;e<a;e+=1)i="█",u<=e&&e<c&&u<=r&&r<c&&f.isDark(n,Math.floor((e-u)/1))&&(i=" "),u<=e&&e<c&&u<=r+1&&r+1<c&&f.isDark(o,Math.floor((e-u)/1))?i+=" ":i+="█",h+=t<1&&r+1>=c?l[i]:g[i];h+="\n"}
return a%2&&t>0?h.substring(0,h.length-a-1)+Array(a+1).join("▀"):h.substring(0,h.length-1)}(r);t-=1,r=void 0===r?2*t:r;var e,n,o,i,a=f.getModuleCount()*t+2*r,u=r,c=a-r,g=Array(t+1).join("██"),l=Array(t+1).join("  "),h="",s="";for(e=0;e<a;e+=1){for(o=Math.floor((e-u)/t),s="",n=0;n<a;n+=1)i=1,u<=n&&n<c&&u<=e&&e<c&&f.isDark(o,Math.floor((n-u)/t))&&(i=0),s+=i?g:l;for(o=0;o<t;o+=1)h+=s+"\n"}return h.substring(0,h.length-1)},
f.renderTo2dContext=function(t,r){r=r||2;for(var e=f.getModuleCount(),n=0;n<e;n++)for(var o=0;o<e;o++)t.fillStyle=f.isDark(n,o)?"black":"white",t.fillRect(n*r,o*r,r,r)},f};t.stringToBytes=(t.stringToBytesFuncs={default:function(t){for(var r=[],e=0;e<t.length;e+=1){var n=t.charCodeAt(e);r.push(255&n)}return r}}).default,t.createStringToBytes=function(t,r){var e=function(){for(var e=S(t),n=function(){var t=e.read();if(-1==t)throw"eof";return t
},o=0,i={};;){var a=e.read();if(-1==a)break;var u=n(),f=n()<<8|n();i[String.fromCharCode(a<<8|u)]=f,o+=1}if(o!=r)throw o+" != "+r;return i}(),n="?".charCodeAt(0);return function(t){for(var r=[],o=0;o<t.length;o+=1){var i=t.charCodeAt(o);if(i<128)r.push(i);else{var a=e[t.charAt(o)];"number"==typeof a?(255&a)==a?r.push(a):(r.push(a>>>8),r.push(255&a)):r.push(n)}}return r}};var r,e,n,o,i,a=1,u=2,f=4,c=8,g={L:1,M:0,Q:3,H:2
},l=0,h=1,s=2,v=3,d=4,w=5,p=6,y=7,B=(r=[[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90],[6,28,50,72,94],[6,26,50,74,98],[6,30,54,78,102],[6,28,54,80,106],[6,32,58,84,110],[6,30,58,86,114],[6,34,62,90,118],[6,26,50,74,98,122],[6,30,54,78,102,126],[6,26,52,78,104,130],[6,30,56,82,108,134],[6,34,60,86,112,138],[6,30,58,86,114,142],[6,34,62,90,118,146],[6,30,54,78,102,126,150],[6,24,50,76,102,128,154],[6,28,54,80,106,132,158],[6,32,58,84,110,136,162],[6,26,54,82,110,138,166],[6,30,58,86,114,142,170]],
e=1335,n=7973,i=function(t){for(var r=0;0!=t;)r+=1,t>>>=1;return r},(o={}).getBCHTypeInfo=function(t){for(var r=t<<10;i(r)-i(e)>=0;)r^=e<<i(r)-i(e);return 21522^(t<<10|r)},o.getBCHTypeNumber=function(t){for(var r=t<<12;i(r)-i(n)>=0;)r^=n<<i(r)-i(n);return t<<12|r},o.getPatternPosition=function(t){return r[t-1]},o.getMaskFunction=function(t){switch(t){case l:return function(t,r){return(t+r)%2==0};case h:return function(t,r){return t%2==0};case s:
return function(t,r){return r%3==0};case v:return function(t,r){return(t+r)%3==0};case d:return function(t,r){return(Math.floor(t/2)+Math.floor(r/3))%2==0};case w:return function(t,r){return t*r%2+t*r%3==0};case p:return function(t,r){return(t*r%2+t*r%3)%2==0};case y:return function(t,r){return(t*r%3+(t+r)%2)%2==0};default:throw"bad maskPattern:"+t}},o.getErrorCorrectPolynomial=function(t){
for(var r=k([1],0),e=0;e<t;e+=1)r=r.multiply(k([1,C.gexp(e)],0));return r},o.getLengthInBits=function(t,r){if(1<=r&&r<10)switch(t){case a:return 10;case u:return 9;case f:case c:return 8;default:throw"mode:"+t}else if(r<27)switch(t){case a:return 12;case u:return 11;case f:return 16;case c:return 10;default:throw"mode:"+t}else{if(!(r<41))throw"type:"+r;switch(t){case a:return 14;case u:return 13;case f:return 16;case c:return 12;default:
throw"mode:"+t}}},o.getLostPoint=function(t){for(var r=t.getModuleCount(),e=0,n=0;n<r;n+=1)for(var o=0;o<r;o+=1){for(var i=0,a=t.isDark(n,o),u=-1;u<=1;u+=1)if(!(n+u<0||r<=n+u))for(var f=-1;f<=1;f+=1)o+f<0||r<=o+f||0==u&&0==f||a==t.isDark(n+u,o+f)&&(i+=1);i>5&&(e+=3+i-5)}for(n=0;n<r-1;n+=1)for(o=0;o<r-1;o+=1){var c=0;t.isDark(n,o)&&(c+=1),t.isDark(n+1,o)&&(c+=1),t.isDark(n,o+1)&&(c+=1),t.isDark(n+1,o+1)&&(c+=1),0!=c&&4!=c||(e+=3)}
for(n=0;n<r;n+=1)for(o=0;o<r-6;o+=1)t.isDark(n,o)&&!t.isDark(n,o+1)&&t.isDark(n,o+2)&&t.isDark(n,o+3)&&t.isDark(n,o+4)&&!t.isDark(n,o+5)&&t.isDark(n,o+6)&&(e+=40);for(o=0;o<r;o+=1)for(n=0;n<r-6;n+=1)t.isDark(n,o)&&!t.isDark(n+1,o)&&t.isDark(n+2,o)&&t.isDark(n+3,o)&&t.isDark(n+4,o)&&!t.isDark(n+5,o)&&t.isDark(n+6,o)&&(e+=40);var g=0;for(o=0;o<r;o+=1)for(n=0;n<r;n+=1)t.isDark(n,o)&&(g+=1);return e+=Math.abs(100*g/r/r-50)/5*10},o),C=function(){
for(var t=new Array(256),r=new Array(256),e=0;e<8;e+=1)t[e]=1<<e;for(e=8;e<256;e+=1)t[e]=t[e-4]^t[e-5]^t[e-6]^t[e-8];for(e=0;e<255;e+=1)r[t[e]]=e;var n={glog:function(t){if(t<1)throw"glog("+t+")";return r[t]},gexp:function(r){for(;r<0;)r+=255;for(;r>=256;)r-=255;return t[r]}};return n}();function k(t,r){if(void 0===t.length)throw t.length+"/"+r;var e=function(){for(var e=0;e<t.length&&0==t[e];)e+=1
;for(var n=new Array(t.length-e+r),o=0;o<t.length-e;o+=1)n[o]=t[o+e];return n}(),n={getAt:function(t){return e[t]},getLength:function(){return e.length},multiply:function(t){for(var r=new Array(n.getLength()+t.getLength()-1),e=0;e<n.getLength();e+=1)for(var o=0;o<t.getLength();o+=1)r[e+o]^=C.gexp(C.glog(n.getAt(e))+C.glog(t.getAt(o)));return k(r,0)},mod:function(t){if(n.getLength()-t.getLength()<0)return n
;for(var r=C.glog(n.getAt(0))-C.glog(t.getAt(0)),e=new Array(n.getLength()),o=0;o<n.getLength();o+=1)e[o]=n.getAt(o);for(o=0;o<t.getLength();o+=1)e[o]^=C.gexp(C.glog(t.getAt(o))+r);return k(e,0).mod(t)}};return n}var A=function(){
var t=[[1,26,19],[1,26,16],[1,26,13],[1,26,9],[1,44,34],[1,44,28],[1,44,22],[1,44,16],[1,70,55],[1,70,44],[2,35,17],[2,35,13],[1,100,80],[2,50,32],[2,50,24],[4,25,9],[1,134,108],[2,67,43],[2,33,15,2,34,16],[2,33,11,2,34,12],[2,86,68],[4,43,27],[4,43,19],[4,43,15],[2,98,78],[4,49,31],[2,32,14,4,33,15],[4,39,13,1,40,14],[2,121,97],[2,60,38,2,61,39],[4,40,18,2,41,19],[4,40,14,2,41,15],[2,146,116],[3,58,36,2,59,37],[4,36,16,4,37,17],[4,36,12,4,37,13],[2,86,68,2,87,69],[4,69,43,1,70,44],[6,43,19,2,44,20],[6,43,15,2,44,16],[4,101,81],[1,80,50,4,81,51],[4,50,22,4,51,23],[3,36,12,8,37,13],[2,116,92,2,117,93],[6,58,36,2,59,37],[4,46,20,6,47,21],[7,42,14,4,43,15],[4,133,107],[8,59,37,1,60,38],[8,44,20,4,45,21],[12,33,11,4,34,12],[3,145,115,1,146,116],[4,64,40,5,65,41],[11,36,16,5,37,17],[11,36,12,5,37,13],[5,109,87,1,110,88],[5,65,41,5,66,42],[5,54,24,7,55,25],[11,36,12,7,37,13],[5,122,98,1,123,99],[7,73,45,3,74,46],[15,43,19,2,44,20],[3,45,15,13,46,16],[1,135,107,5,136,108],[10,74,46,1,75,47],[1,50,22,15,51,23],[2,42,14,17,43,15],[5,150,120,1,151,121],[9,69,43,4,70,44],[17,50,22,1,51,23],[2,42,14,19,43,15],[3,141,113,4,142,114],[3,70,44,11,71,45],[17,47,21,4,48,22],[9,39,13,16,40,14],[3,135,107,5,136,108],[3,67,41,13,68,42],[15,54,24,5,55,25],[15,43,15,10,44,16],[4,144,116,4,145,117],[17,68,42],[17,50,22,6,51,23],[19,46,16,6,47,17],[2,139,111,7,140,112],[17,74,46],[7,54,24,16,55,25],[34,37,13],[4,151,121,5,152,122],[4,75,47,14,76,48],[11,54,24,14,55,25],[16,45,15,14,46,16],[6,147,117,4,148,118],[6,73,45,14,74,46],[11,54,24,16,55,25],[30,46,16,2,47,17],[8,132,106,4,133,107],[8,75,47,13,76,48],[7,54,24,22,55,25],[22,45,15,13,46,16],[10,142,114,2,143,115],[19,74,46,4,75,47],[28,50,22,6,51,23],[33,46,16,4,47,17],[8,152,122,4,153,123],[22,73,45,3,74,46],[8,53,23,26,54,24],[12,45,15,28,46,16],[3,147,117,10,148,118],[3,73,45,23,74,46],[4,54,24,31,55,25],[11,45,15,31,46,16],[7,146,116,7,147,117],[21,73,45,7,74,46],[1,53,23,37,54,24],[19,45,15,26,46,16],[5,145,115,10,146,116],[19,75,47,10,76,48],[15,54,24,25,55,25],[23,45,15,25,46,16],[13,145,115,3,146,116],[2,74,46,29,75,47],[42,54,24,1,55,25],[23,45,15,28,46,16],[17,145,115],[10,74,46,23,75,47],[10,54,24,35,55,25],[19,45,15,35,46,16],[17,145,115,1,146,116],[14,74,46,21,75,47],[29,54,24,19,55,25],[11,45,15,46,46,16],[13,145,115,6,146,116],[14,74,46,23,75,47],[44,54,24,7,55,25],[59,46,16,1,47,17],[12,151,121,7,152,122],[12,75,47,26,76,48],[39,54,24,14,55,25],[22,45,15,41,46,16],[6,151,121,14,152,122],[6,75,47,34,76,48],[46,54,24,10,55,25],[2,45,15,64,46,16],[17,152,122,4,153,123],[29,74,46,14,75,47],[49,54,24,10,55,25],[24,45,15,46,46,16],[4,152,122,18,153,123],[13,74,46,32,75,47],[48,54,24,14,55,25],[42,45,15,32,46,16],[20,147,117,4,148,118],[40,75,47,7,76,48],[43,54,24,22,55,25],[10,45,15,67,46,16],[19,148,118,6,149,119],[18,75,47,31,76,48],[34,54,24,34,55,25],[20,45,15,61,46,16]],r=function(t,r){
var e={};return e.totalCount=t,e.dataCount=r,e},e={};return e.getRSBlocks=function(e,n){var o=function(r,e){switch(e){case g.L:return t[4*(r-1)+0];case g.M:return t[4*(r-1)+1];case g.Q:return t[4*(r-1)+2];case g.H:return t[4*(r-1)+3];default:return}}(e,n);if(void 0===o)throw"bad rs block @ typeNumber:"+e+"/errorCorrectionLevel:"+n;for(var i=o.length/3,a=[],u=0;u<i;u+=1)for(var f=o[3*u+0],c=o[3*u+1],l=o[3*u+2],h=0;h<f;h+=1)a.push(r(c,l));return a
},e}(),b=function(){var t=[],r=0,e={getBuffer:function(){return t},getAt:function(r){var e=Math.floor(r/8);return 1==(t[e]>>>7-r%8&1)},put:function(t,r){for(var n=0;n<r;n+=1)e.putBit(1==(t>>>r-n-1&1))},getLengthInBits:function(){return r},putBit:function(e){var n=Math.floor(r/8);t.length<=n&&t.push(0),e&&(t[n]|=128>>>r%8),r+=1}};return e},M=function(t){var r=a,e=t,n={getMode:function(){return r},getLength:function(t){return e.length},
write:function(t){for(var r=e,n=0;n+2<r.length;)t.put(o(r.substring(n,n+3)),10),n+=3;n<r.length&&(r.length-n==1?t.put(o(r.substring(n,n+1)),4):r.length-n==2&&t.put(o(r.substring(n,n+2)),7))}},o=function(t){for(var r=0,e=0;e<t.length;e+=1)r=10*r+i(t.charAt(e));return r},i=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);throw"illegal char :"+t};return n},x=function(t){var r=u,e=t,n={getMode:function(){return r},
getLength:function(t){return e.length},write:function(t){for(var r=e,n=0;n+1<r.length;)t.put(45*o(r.charAt(n))+o(r.charAt(n+1)),11),n+=2;n<r.length&&t.put(o(r.charAt(n)),6)}},o=function(t){if("0"<=t&&t<="9")return t.charCodeAt(0)-"0".charCodeAt(0);if("A"<=t&&t<="Z")return t.charCodeAt(0)-"A".charCodeAt(0)+10;switch(t){case" ":return 36;case"$":return 37;case"%":return 38;case"*":return 39;case"+":return 40;case"-":return 41;case".":return 42
;case"/":return 43;case":":return 44;default:throw"illegal char :"+t}};return n},m=function(r){var e=f,n=t.stringToBytes(r),o={getMode:function(){return e},getLength:function(t){return n.length},write:function(t){for(var r=0;r<n.length;r+=1)t.put(n[r],8)}};return o},L=function(r){var e=c,n=t.stringToBytesFuncs.SJIS;if(!n)throw"sjis not supported.";!function(){var t=n("友");if(2!=t.length||38726!=(t[0]<<8|t[1]))throw"sjis not supported."}()
;var o=n(r),i={getMode:function(){return e},getLength:function(t){return~~(o.length/2)},write:function(t){for(var r=o,e=0;e+1<r.length;){var n=(255&r[e])<<8|255&r[e+1];if(33088<=n&&n<=40956)n-=33088;else{if(!(57408<=n&&n<=60351))throw"illegal char at "+(e+1)+"/"+n;n-=49472}n=192*(n>>>8&255)+(255&n),t.put(n,13),e+=2}if(e<r.length)throw"illegal char at "+(e+1)}};return i},D=function(){var t=[],r={writeByte:function(r){t.push(255&r)},
writeShort:function(t){r.writeByte(t),r.writeByte(t>>>8)},writeBytes:function(t,e,n){e=e||0,n=n||t.length;for(var o=0;o<n;o+=1)r.writeByte(t[o+e])},writeString:function(t){for(var e=0;e<t.length;e+=1)r.writeByte(t.charCodeAt(e))},toByteArray:function(){return t},toString:function(){var r="";r+="[";for(var e=0;e<t.length;e+=1)e>0&&(r+=","),r+=t[e];return r+="]"}};return r},S=function(t){var r=t,e=0,n=0,o=0,i={read:function(){for(;o<8;){
if(e>=r.length){if(0==o)return-1;throw"unexpected end of file./"+o}var t=r.charAt(e);if(e+=1,"="==t)return o=0,-1;t.match(/^\s$/)||(n=n<<6|a(t.charCodeAt(0)),o+=6)}var i=n>>>o-8&255;return o-=8,i}},a=function(t){if(65<=t&&t<=90)return t-65;if(97<=t&&t<=122)return t-97+26;if(48<=t&&t<=57)return t-48+52;if(43==t)return 62;if(47==t)return 63;throw"c:"+t};return i},I=function(t,r,e){for(var n=function(t,r){var e=t,n=r,o=new Array(t*r),i={
setPixel:function(t,r,n){o[r*e+t]=n},write:function(t){t.writeString("GIF87a"),t.writeShort(e),t.writeShort(n),t.writeByte(128),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(0),t.writeByte(255),t.writeByte(255),t.writeByte(255),t.writeString(","),t.writeShort(0),t.writeShort(0),t.writeShort(e),t.writeShort(n),t.writeByte(0);var r=a(2);t.writeByte(2);for(var o=0;r.length-o>255;)t.writeByte(255),t.writeBytes(r,o,255),
o+=255;t.writeByte(r.length-o),t.writeBytes(r,o,r.length-o),t.writeByte(0),t.writeString(";")}},a=function(t){for(var r=1<<t,e=1+(1<<t),n=t+1,i=u(),a=0;a<r;a+=1)i.add(String.fromCharCode(a));i.add(String.fromCharCode(r)),i.add(String.fromCharCode(e));var f,c,g,l=D(),h=(f=l,c=0,g=0,{write:function(t,r){if(t>>>r!=0)throw"length over";for(;c+r>=8;)f.writeByte(255&(t<<c|g)),r-=8-c,t>>>=8-c,g=0,c=0;g|=t<<c,c+=r},flush:function(){c>0&&f.writeByte(g)}})
;h.write(r,n);var s=0,v=String.fromCharCode(o[s]);for(s+=1;s<o.length;){var d=String.fromCharCode(o[s]);s+=1,i.contains(v+d)?v+=d:(h.write(i.indexOf(v),n),i.size()<4095&&(i.size()==1<<n&&(n+=1),i.add(v+d)),v=d)}return h.write(i.indexOf(v),n),h.write(e,n),h.flush(),l.toByteArray()},u=function(){var t={},r=0,e={add:function(n){if(e.contains(n))throw"dup key:"+n;t[n]=r,r+=1},size:function(){return r},indexOf:function(r){return t[r]},
contains:function(r){return void 0!==t[r]}};return e};return i}(t,r),o=0;o<r;o+=1)for(var i=0;i<t;i+=1)n.setPixel(i,o,e(i,o));var a=D();n.write(a);for(var u=function(){var t=0,r=0,e=0,n="",o={},i=function(t){n+=String.fromCharCode(a(63&t))},a=function(t){if(t<0);else{if(t<26)return 65+t;if(t<52)return t-26+97;if(t<62)return t-52+48;if(62==t)return 43;if(63==t)return 47}throw"n:"+t};return o.writeByte=function(n){for(t=t<<8|255&n,r+=8,
e+=1;r>=6;)i(t>>>r-6),r-=6},o.flush=function(){if(r>0&&(i(t<<6-r),t=0,r=0),e%3!=0)for(var o=3-e%3,a=0;a<o;a+=1)n+="="},o.toString=function(){return n},o}(),f=a.toByteArray(),c=0;c<f.length;c+=1)u.writeByte(f[c]);return u.flush(),"data:image/gif;base64,"+u};return t}();qrcode.stringToBytesFuncs["UTF-8"]=function(t){return function(t){for(var r=[],e=0;e<t.length;e++){var n=t.charCodeAt(e)
;n<128?r.push(n):n<2048?r.push(192|n>>6,128|63&n):n<55296||n>=57344?r.push(224|n>>12,128|n>>6&63,128|63&n):(e++,n=65536+((1023&n)<<10|1023&t.charCodeAt(e)),r.push(240|n>>18,128|n>>12&63,128|n>>6&63,128|63&n))}return r}(t)},function(t){"function"==typeof define&&define.amd?define([],t):"object"==typeof exports&&(module.exports=t())}((function(){return qrcode}));
