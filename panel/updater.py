"""Signed panel updates. No caller-provided URLs, paths, archives or commands."""
import fcntl,hashlib,json,os,re,socket,subprocess as sp,sys,tempfile,time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE=Path('/opt/myproxy-panel')
RUN=Path('/run/myproxy-control')
STAGED=RUN/'verified.mpupdate'
STATE=Path('/etc/myproxy-panel/update-state.json')
LOCK=Path('/run/myproxy-install.lock')
UNIT='myproxy-update.service'
SOURCE='https://github.com/itnos/myproxy/releases/latest/download/panel.mpupdate'
KEY='c97fd58502f8d7e810ac7e37220aac75485cb0801ac679e176d2034e8b320cc5'
MAGIC=b'MyProxy panel update 1\n'
FILE_LIMIT=1024*1024
LIMIT=4*1024*1024
FILES="""control.py exit_install.py exit_profile.py fetch_tools.py ingress.py network.py
relay.py reverse.py reverse_exit.py sshops.py transfer.py updater.py web.py
static/admin.html static/admin.js static/studio.css static/studio.html static/studio.js
repository.json""".split()
BUSY=('queued','running')
class UpdateError(Exception):pass
def require(ok,msg):
    if not ok:raise UpdateError(msg)
def version(v):
    require(isinstance(v,str) and re.fullmatch(r'v(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}',v),'Неизвестный формат версии.')
    return tuple(map(int,v[1:].split('.')))
def current():
    value=json.loads((BASE/'repository.json').read_text())['ref']
    version(value)
    return value
def identify(data):return hashlib.sha256(data).hexdigest()
def verify(data):
    require(len(data)>64,'Неполный пакет обновления.')
    require(len(data)<=LIMIT,'Пакет обновления превышает 4 МиБ.')
    try:Ed25519PublicKey.from_public_bytes(bytes.fromhex(KEY)).verify(data[:64],MAGIC+data[64:])
    except (ValueError,InvalidSignature):raise UpdateError('Подпись выпуска не совпала. Установка отменена.') from None
    try:
        info=json.loads(data[64:])
        require(info['format']==1 and info['repo']=='itnos/myproxy','Этот пакет не подходит для панели.')
        version(info['version'])
        require(isinstance(info['notes'],str) and len(info['notes'])<=1200,'Проверьте описание выпуска.')
        files=info['files']
        require(isinstance(files,dict) and set(files)==set(FILES),'Этой версии требуется полный установщик.')
        for name,body in files.items():
            require(isinstance(body,str) and body,'Повреждён файл обновления.')
            require(len(body.encode())<=FILE_LIMIT,'Файл обновления превышает 1 МиБ.')
            if name.endswith('.py'):compile(body,name,'exec')
        meta=json.loads(files['repository.json'])
        require(meta['ref']==info['version'] and meta['repo']==info['repo'] and re.fullmatch('[a-f0-9]{64}',meta['sha256']),'Версия пакета не совпадает с описанием.')
    except (KeyError,TypeError,ValueError,SyntaxError,RecursionError):
        raise UpdateError('Не удалось проверить содержимое обновления.') from None
    return info
def replace(path,data,mode=0o600):
    fd,name=tempfile.mkstemp(prefix='.mp-update-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode)
            f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(name,path)
    finally:Path(name).unlink(missing_ok=True)
def record(phase,target,token,message):
    item=dict(phase=phase,target=target,token=token,message=message,at=int(time.time()))
    replace(STATE,json.dumps(item,ensure_ascii=False).encode())
    return item
def status():
    if not STATE.is_file():return None
    item=json.loads(STATE.read_text())
    if item['phase'] in BUSY and time.time()-item['at']>240:
        item.update(phase='failed',message='Истекло время обновления. Проверьте версию и повторите проверку.')
    return item
def running():return (status() or {}).get('phase') in BUSY
def download():
    try:
        return sp.run(['/usr/bin/curl','-q','--noproxy','*','--proto','=https','--proto-redir','=https',
                       '-fsSL','--max-redirs','4','--connect-timeout','7','--max-time','35','--max-filesize',str(LIMIT),SOURCE],
                      stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=40,check=True).stdout
    except (OSError,sp.SubprocessError):
        raise UpdateError('Не удалось получить выпуск с GitHub. Проверьте доступ к GitHub и повторите проверку.') from None
def check():
    data=download()
    info=verify(data)
    installed=current()
    newer=version(info['version'])>version(installed)
    if newer:replace(STAGED,data)
    else:STAGED.unlink(missing_ok=True)
    return dict(installed=installed,available=info['version'],newer=newer,token=identify(data),notes=info['notes'])
def candidate(target,token):
    require(STAGED.is_file() and 0<=time.time()-STAGED.stat().st_mtime<=900,'Повторите проверку обновлений.')
    data=STAGED.read_bytes()
    require(identify(data)==token,'Выпуск изменился. Повторите проверку.')
    info=verify(data)
    require(target==info['version'] and version(target)>version(current()),'Версия уже установлена или устарела. Повторите проверку.')
    return info['files']
def start(q):
    require(set(q)=={'op','rev','target','token'},'Проверьте запрос обновления.')
    require(not running(),'Установка уже выполняется.')
    target,token=q['target'],q['token']
    candidate(target,token)
    item=record('queued',target,token,'Подготовка обновления…')
    try:
        sp.run(['systemctl','start','--no-block',UNIT],check=True,timeout=8,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    except (OSError,sp.SubprocessError):
        msg='Не удалось запустить службу обновления. Проверьте установку панели.'
        record('failed',target,token,msg)
        raise UpdateError(msg) from None
    return dict(update=item)
def control_ready(expected):
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(1);s.connect(str(RUN/'manage.sock'))
            s.sendall(b'{"op":"update_status"}\n')
            reply=json.loads(s.makefile('rb').readline(4096))
        return isinstance(reply,dict) and reply.get('version')==expected
    except (OSError,ValueError):return False
def restart(services,expected,attempted):
    if 'control' in services:
        attempted.add('control')
        sp.run(['systemctl','restart','myproxy-control.service'],check=True,timeout=35)
    if 'web' in services:
        # При совместном restart systemd останавливает сайт до запуска контроллера.
        # Если тот завис ещё до запуска Python, оставляем действующую форму входа.
        deadline=time.monotonic()+8
        ready=False
        for _ in range(12):
            if time.monotonic()>=deadline:break
            ready=control_ready(expected)
            if ready:break
            time.sleep(0.5)
        require(ready,'Служба управления не отвечает. Перезапуск сайта отменён.')
        attempted.add('web')
        sp.run(['systemctl','restart','myproxy-web.service'],check=True,timeout=35)
def health(expected):
    deadline=time.monotonic()+12
    for attempt in range(12):
        if time.monotonic()>=deadline:break
        try:
            if control_ready(expected):
                code=sp.check_output(['/usr/bin/curl','-q','--noproxy','*','-s','-o','/dev/null','-w','%{http_code}',
                                      '--max-time','2','http://127.0.0.1:18787/private/admin.html'],timeout=3)
                if code==b'401':return True
        except (OSError,ValueError,sp.SubprocessError):pass
        time.sleep(0.5)
    return False
def install(files,target):
    previous=current()
    require((BASE/'static').is_dir() and not (BASE/'static').is_symlink(),'Проверьте каталог панели.')
    for name in FILES:
        path=BASE/name
        require(path.is_file() and not path.is_symlink(),'Установка панели неполная. Используйте полный установщик.')
    original={name:(BASE/name).read_bytes() for name in FILES}
    changes=[name for name in FILES if original[name]!=files[name].encode()]
    services={'web' if n=='web.py' else 'control' for n in changes if n.endswith('.py')}
    attempted=set()
    written=[]
    try:
        for name in changes:
            replace(BASE/name,files[name].encode(),0o644)
            written.append(name)
        restart(services,target,attempted)
        require(health(target),'Проверка панели не прошла.')
    except Exception:
        try:
            for name in reversed(written):replace(BASE/name,original[name],0o644)
            restart(attempted,previous,set())
            if not health(previous):raise RuntimeError()
        except Exception:raise UpdateError('Обновление прервано. Не удалось подтвердить восстановление панели. Проверьте её через консоль.') from None
        raise UpdateError('Обновление не прошло проверку. Восстановлена версия '+previous+'.') from None
def worker():
    item=status()
    if not item or item.get('phase')!='queued':return
    target,token=item['target'],item['token']
    with LOCK.open('a') as lock:
        try:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:raise UpdateError('Уже запущен установщик. Повторите позже.') from None
            files=candidate(target,token)
            record('running',target,token,'Устанавливаю '+target+'…')
            install(files,target)
            record('done',target,token,'Панель обновлена до '+target+'.')
        except UpdateError as exc:record('failed',target,token,str(exc))
        except Exception:record('failed',target,token,'Не удалось завершить обновление. Проверьте версию панели.')
if __name__=='__main__':
    if sys.argv[1:]!=['apply'] or os.geteuid()!=0:raise SystemExit(2)
    os.umask(0o077)
    worker()
