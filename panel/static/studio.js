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
  // The password page is isolated from sign-in, including session resumption.
  // All labels describing the contents arrive only with the successful reply.
  if(el('access')){
    const box=el('access'), form=el('open'), pass=el('pass'), go=el('go'), eye=el('reveal')
    const unavailable='Ссылка недействительна. Попросите отправителя создать новую.'
    let left=false
    function stop(message){
      pass.value=''
      form.hidden=true
      if(location.hash)try{history.replaceState(null,'',location.pathname)}catch{}
      say('title','Доступ закрыт')
      notice('error',message)
    }
    function show(data,value){
      form.remove()
      say('title',data.title)
      const warning=make('p','mp-access-warning',data.warning)
      const content=make('textarea','mp-copy')
      content.readOnly=true
      content.autocomplete='off'
      content.spellcheck=false
      content.setAttribute('aria-label',data.title)
      content.value=value
      content.rows=5
      const copy=make('button','mp-mainbtn',data.copy)
      const hint=make('p','mp-info',data.hint)
      hint.setAttribute('role','status')
      copy.onclick=async()=>{
        try{
          await navigator.clipboard.writeText(content.value)
          copy.textContent='Скопировано'
          hint.textContent=data.hint
        }catch{
          content.focus()
          content.select()
          hint.textContent='Текст выделен. Выберите «Скопировать» в меню устройства.'
        }
      }
      box.append(warning,content,copy,hint)
      box.classList.add('mp-opened')
      copy.focus({preventScroll:true})
    }
    // Following a second link in the same tab can change just the fragment.
    // Never submit the previous key or keep the previous text on that page.
    window.addEventListener('hashchange',()=>{
      left=true
      box.replaceChildren()
      location.reload()
    })
    const fragment=location.hash.slice(1)
    if(!/^[a-f0-9]{64}$/.test(fragment))return stop(unavailable)
    if(!window.isSecureContext||!crypto.subtle)return stop('Откройте ссылку в современном браузере по HTTPS.')
    const raw=Uint8Array.from(fragment.match(/../g),s=>parseInt(s,16))
    go.disabled=false
    eye.onclick=()=>{
      pass.type=pass.type==='password'?'text':'password'
      eye.textContent=pass.type==='password'?'Показать':'Скрыть'
    }
    window.addEventListener('pagehide',()=>{
      left=true
      pass.value=''
      raw.fill(0)
      const content=box.querySelector('textarea')
      if(content)content.value=''
      box.replaceChildren(make('p','mp-info','Страница закрыта.'))
    })
    window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
    form.onsubmit=async e=>{
      e.preventDefault()
      if(go.disabled||left||!pass.value)return
      go.disabled=pass.disabled=eye.disabled=true
      go.textContent='Проверяю…'
      notice('error','')
      let received=false
      try{
        const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt'])
        const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',raw))
        const token=Array.from(hash,b=>b.toString(16).padStart(2,'0')).join('')
        if(left)return
        const reply=await fetch('/api/transfer',{method:'PUT',mode:'same-origin',credentials:'omit',
          cache:'no-store',redirect:'error',referrerPolicy:'strict-origin',
          headers:{'Content-Type':'application/json','X-MP':'1'},
          body:JSON.stringify({token,passcode:pass.value})})
        if(left)return
        if(reply.status===410)return stop(unavailable)
        if(reply.status===403){
          pass.value=''
          return notice('error','Неверный пароль. Попробуйте ещё раз.')
        }
        if(reply.status===429)return notice('error','Слишком много попыток. Подождите минуту.')
        if(!reply.ok)throw Error()
        received=true
        pass.value=''
        const data=await reply.json()
        const bytes=Uint8Array.from(atob(data.sealed.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))
        const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12)},key,bytes.slice(12))
        if(left)return
        raw.fill(0)
        try{history.replaceState(null,'',location.pathname)}catch{}
        show(data,new TextDecoder('utf-8',{fatal:true}).decode(clear))
      }catch{
        if(left)return
        if(received)stop('Не удалось открыть данные. Попросите отправителя создать новую ссылку.')
        else notice('error','Не удалось получить ответ. Повторите попытку.')
      }finally{
        go.disabled=pass.disabled=eye.disabled=false
        go.textContent='Открыть'
        if(!left&&form.isConnected&&!form.hidden)pass.focus()
      }
    }
    return
  }
  const state={art:true,model:0,material:0}
  const canvas = el('sculpt')
  const swatches = [...root.querySelectorAll('.mp-swatch')]
  const design = {radius:16,ribs:true}
  let yaw = -.25, pitch = .24, drag, frame = 0
  function draw() {
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    const {cos,sin,PI,max,min,exp,hypot} = Math
    const w = drag ? 430 : 860, h = drag ? 368 : 736
    if (canvas.width !== w) { canvas.width = w; canvas.height = h }
    const image = ctx.createImageData(w,h), pix = image.data
    const depth = new Float32Array(w*h).fill(-Infinity)
    const style = getComputedStyle(swatches[state.material].firstElementChild)
    ctx.fillStyle = style.backgroundColor
    ctx.fillRect(0,0,1,1)
    const base = ctx.getImageData(0,0,1,1).data
    const cy = cos(yaw), sy = sin(yaw), cx = cos(pitch), sx = sin(pitch)
    const rotate = (x,y,z) => {
      const q = z*cy-x*sy
      return [cy*x+sy*z,cx*y-sx*q,sx*y+cx*q]
    }
    const norm = (x,y,z) => {
      const d = hypot(x,y,z) || 1
      return [x/d,y/d,z/d]
    }
    const path = t => {
      if (state.model === 1) return [2.55*cos(t),1.58*sin(t),1.24*sin(3*t+.32)]
      if (state.model === 2) return [(2+.74*cos(5*t))*cos(2*t),(2+.74*cos(5*t))*sin(2*t),1.06*sin(5*t)]
      return [sin(t)+2*sin(2*t),cos(t)-2*cos(2*t),-sin(3*t)]
    }
    const radius = [.67,.72,.42][state.model]
    const count = drag ? 276 : 552, sides = drag ? 32 : 56
    const points = []
    let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity
    const band = (t,s) => exp(-s*t*t)
    for (let i=0;i<count;i++) {
      const t = 2*PI*i/count
      const p = path(t), l = path(t-.001), r = path(t+.001)
      const [tx,ty,tz] = norm(r[0]-l[0],r[1]-l[1],r[2]-l[2])
      const [ux,uy] = norm(ty,-tx,0)
      const vx = -tz*uy, vy = tz*ux, vz = tx*uy-ty*ux
      const ridge = design.ribs ? .009*cos(92*t) : 0
      const tilt = design.ribs ? .107*sin(92*t) : 0
      const rad = radius*(1+ridge+(state.model === 1 ? .19*sin(3*t) : 0))
      for (let j=0;j<sides;j++) {
        const u = 2*PI*j/sides, a = cos(u), b = sin(u)
        const dx = ux*a+vx*b, dy = uy*a+vy*b, dz = vz*b
        const [x,y,z] = rotate(p[0]+rad*dx,p[1]+rad*dy,p[2]+rad*dz)
        x0 = min(x,x0); y0 = min(y,y0); x1 = max(x,x1); y1 = max(y,y1)
        const [nx,ny,nz] = rotate(...norm(dx+tx*tilt,dy+ty*tilt,dz+tz*tilt))
        const rx = 2*nx*nz, ry = 2*ny*nz, rz = 2*nz*nz-1
        const key = max(0,-nx*.38-ny*.67+nz*.56)
        const diffuse = .21+.84*key+.24*max(0,.81*nx+.23*ny+.34*nz)
        const fresnel = (1-max(0,nz))**3
        const ice = .79*band(ry+.29*rx+.57,57)*max(0,.58-.48*rx+.34*rz)
        const strip = .71*band(rx-.85+.21*ry,180)*max(0,rz+.39)
        const floor = .28*band(ry+.25*rx-.74,36)
        const glint = 248*(ice+strip+floor+.5*fresnel)
        const shade = .87+.095*z
        const tone = diffuse*shade*(1-.45*band(ry+.36*rx+.09,22)*max(0,rz))
        points.push([x,y,z,base[0]*tone+glint,base[1]*tone+glint*.997,base[2]*tone+glint*.981,nz])
      }
    }
    const scale = .91*min(w/(x1-x0),h/(y1-y0))
    for (const p of points) {
      p[0] = w*.5+scale*(p[0]-(x0+x1)*.5)
      p[1] = h*.5+scale*(p[1]-(y0+y1)*.5)
    }
    function face(a,b,c) {
      if (a[6]<-.13 && b[6]<-.13 && c[6]<-.13) return
      const xa = a[0], ya = a[1], bx = b[0]-xa, by = b[1]-ya, cx1 = c[0]-xa, cy1 = c[1]-ya
      const det = bx*cy1-by*cx1
      if (Math.abs(det)<.000001) return
      const d = 1/det
      const minX = Math.ceil(min(xa,b[0],c[0])), maxX = Math.floor(max(xa,b[0],c[0]))
      const minY = Math.ceil(min(ya,b[1],c[1])), maxY = Math.floor(max(ya,b[1],c[1]))
      for (let y=minY;y<=maxY;y++) {
        let k = y*w+minX
        for (let x=minX;x<=maxX;x++,k++) {
          const v = ((x-xa)*cy1-(y-ya)*cx1)*d
          if (v<-.000001 || v>1.000001) continue
          const t = ((y-ya)*bx-(x-xa)*by)*d, u = 1-v-t
          if (t<-.000001 || u<-.000001) continue
          const z = u*a[2]+v*b[2]+t*c[2]
          if (depth[k]>=z) continue
          depth[k]=z
          const offset = k*4
          pix[offset]=u*a[3]+v*b[3]+t*c[3]
          pix[offset+1]=u*a[4]+v*b[4]+t*c[4]
          pix[offset+2]=u*a[5]+v*b[5]+t*c[5]
          pix[offset+3]=255
        }
      }
    }
    for (let i=0;i<count;i++) {
      const r1 = i*sides, r2 = ((i+1)%count)*sides
      for (let j=0;j<sides;j++) {
        const n = (j+1)%sides
        face(points[r1+j],points[r2+j],points[r1+n])
        face(points[r2+j],points[r2+n],points[r1+n])
      }
    }
    ctx.putImageData(image,0,0)
  }
  const studio = () => {
    say('no','Объект 0'+(state.model+1)+' / 03')
    say('model',['Трилистник','Волна','Орбита'][state.model])
    swatches.forEach((b,i)=>press(b,i===state.material))
    if (state.art) draw()
  }
  swatches.forEach((b,i)=>{ b.onclick = () => { state.material = i; studio() } })
  function step(delta) {
    state.model = (state.model+delta+3)%3
    yaw = -.25; pitch = .24
    studio()
  }
  el('prev').onclick = () => step(-1)
  el('next').onclick = () => step(1)
  canvas.onpointerdown = e => {
    if (drag || e.button !== 0) return
    drag = {x:e.clientX,y:e.clientY,yaw,pitch,id:e.pointerId}
    canvas.setPointerCapture(e.pointerId)
  }
  canvas.onpointermove = e => {
    if (!drag || drag.id!==e.pointerId) return
    yaw = drag.yaw + (e.clientX-drag.x)*.013
    pitch = drag.pitch - (e.clientY-drag.y)*.013
    if (!frame) frame = requestAnimationFrame(()=>{ frame = 0; if (state.art) draw() })
  }
  canvas.onpointercancel = canvas.onpointerup = canvas.onlostpointercapture = e => {
    if (!drag || drag.id!==e.pointerId) return
    drag = null
    if (state.art) draw()
  }
  const loginHint=document.cookie.split(';').some(v=>v.trim()==='__Host-mp-show-login=1')
  const loginOnOpen=location.hash==='#login'||loginHint
  const clearHint=()=>{document.cookie='__Host-mp-show-login=; Path=/; Max-Age=0; Secure; SameSite=Strict'}
  if(loginHint)clearHint()
  if(!loginOnOpen)studio()
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change',()=>{ if (state.art) draw() })
  let changing=false
  if (location.hash) history.replaceState(null,'','/')
  let attempt=0
  async function waitForSite(id,reason){
    // Повторяем только проверку веб-службы. Пароль и cookie в неё не попадают.
    for(let i=0;i<6;i++){
      await new Promise(resolve=>setTimeout(resolve,5000))
      if(id!==attempt||!el('art').hidden)return
      if(document.hidden)continue
      const request=new AbortController()
      const timer=setTimeout(()=>request.abort(),3000)
      try{
        const r=await fetch('/private/admin.js',{method:'HEAD',credentials:'omit',mode:'same-origin',
          cache:'no-store',redirect:'error',signal:request.signal})
        if(r.status===401){
          if(id===attempt)notice('error',reason+' Сайт снова отвечает. Нажмите «Войти», чтобы повторить вход.')
          return
        }
      }catch{}finally{clearTimeout(timer)}
    }
    if(id===attempt)notice('error',reason+' Проверьте соединение и состояние службы сайта.')
  }
  async function login(data) {
    const request=new AbortController()
    const timeout=setTimeout(()=>request.abort(),15000)
    let r,j
    try {
      r=await fetch('/api/login',{method:'POST',mode:'same-origin',referrerPolicy:'strict-origin',redirect:'error',headers:{'Content-Type':'application/json','X-MP':'1'},body:JSON.stringify(data),signal:request.signal})
      if(r.status!==429){
        j=await r.json()
        if(!j||typeof j!=='object'||(r.ok&&j.ok!==true))throw Error()
      }
    } catch {
      if(changing){
        changeMode(false)
        throw Error('Не удалось подтвердить смену пароля. Через минуту попробуйте войти с новым паролем.')
      }
      if(r&&r.status===500)throw Error('Ошибка службы входа (HTTP 500). Проверьте журнал сайта.')
      if(r&&![502,503,504].includes(r.status))throw Error('Сайт вернул неожиданный ответ при входе (HTTP '+r.status+').')
      const reason=r?'Служба входа временно недоступна (HTTP '+r.status+').':
        request.signal.aborted?'Сайт не ответил за 15 секунд.':'Браузер не получил ответ от сайта.'
      waitForSite(attempt,reason)
      throw Error(reason+' Проверяю связь…')
    } finally { clearTimeout(timeout) }
    if(r.status===429) throw Error('Слишком много попыток. Повторите позже.')
    if(!r.ok) {
      if (changing && r.status===401) changeMode(false)
      if(r.status>=500&&r.status!==503)throw Error('Ошибка службы входа (HTTP '+r.status+'). Проверьте журнал сайта.')
      throw Error(j.error||'Проверьте данные входа.')
    }
    return j
  }
  let resumeInterrupted=false
  async function resume() {
    if(changing||el('login').hidden||el('enter').disabled)return
    const id=++attempt
    resumeInterrupted=false
    // WebKit applies the document's no-referrer policy to this POST and
    // sends Origin: null. Use the same policy as the password login.
    for(const limit of [4000,8500]){
      const request=new AbortController()
      const timer=setTimeout(()=>request.abort(),limit)
      try{
        const r=await fetch('/api/manage',{method:'POST',mode:'same-origin',referrerPolicy:'strict-origin',
          redirect:'error',signal:request.signal,headers:{'Content-Type':'application/json','X-MP':'1'},
          body:JSON.stringify({op:'session_resume'})})
        if(id!==attempt)return
        if(r.status===401){
          clearHint()
          el('password').focus()
          return
        }
        if(r.ok&&(await r.json())?.ok===true){
          if(id===attempt)location.replace('/private/admin.html')
          return
        }
        if(r.status<500)break
      }catch{}finally{clearTimeout(timer)}
      if(id!==attempt)return
    }
    if(id===attempt){
      resumeInterrupted=true
      notice('error','Не удалось проверить сохранённый сеанс. Откройте вход ещё раз.')
    }
  }
  function show() {
    el('art').hidden=true
    el('login').hidden=false
    state.art=false
    window.scrollTo(0,0)
    // Only check on explicit entry. The public home page stays public.
    resume()
  }
  const rememberInfo=el('remember-info')
  if(rememberInfo){
    el('remember-help').onclick=()=>rememberInfo.showModal()
    rememberInfo.querySelector('button').onclick=()=>rememberInfo.close()
  }
  el('entrance').onclick=show
  el('close').onclick=()=>{attempt++;location.replace('/')}
  if(loginOnOpen)show()
  function retryResume(){
    if(!resumeInterrupted||changing||el('password').value||el('login').hidden)return
    notice('error','')
    resume()
  }
  window.addEventListener('online',retryResume)
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)retryResume()})
  window.addEventListener('hashchange',()=>{
    if(location.hash!=='#login')return
    history.replaceState(null,'','/')
    if(el('login').hidden)show()
    else retryResume()
  })
  function changeMode(on) {
    changing=on
    el('password').value=el('repeat').value=''
    el('userlabel').hidden=on
    el('hint').hidden=el('confirm').hidden=el('repeat').disabled=!on
    el('repeat').required=on
    el('password').autocomplete=on?'new-password':'current-password'
    el('password').minLength=on?15:10
    say('title',on?'Смена пароля':'Вход в панель')
    say('caption',on?'Новый пароль':'Пароль')
    say('enter',on?'Сохранить и войти':'Войти')
    el('password').focus()
  }
  el('form').onsubmit=async e=>{
    e.preventDefault()
    if(el('enter').disabled)return
    attempt++
    resumeInterrupted=false
    notice('error','')
    const pass=el('password').value
    if(changing && pass!==el('repeat').value) return notice('error','Пароли не совпадают.')
    el('enter').disabled=true
    say('enter',changing?'Сохраняю пароль…':'Проверяю вход…')
    try{
      const data=changing?{action:'change',password:pass,confirm:el('repeat').value}
                         :{username:el('user').value.trim(),password:pass}
      if(el('remember')?.checked)data.remember=true
      const result=await login(data)
      if(result.change_required) return changeMode(true)
      el('form').reset()
      location.replace('/private/admin.html')
    }catch(e){notice('error',e.message||'Не удалось войти.')}
    finally{
      el('enter').disabled=false
      say('enter',changing?'Сохранить и войти':'Войти')
    }
  }
})()
