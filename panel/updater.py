"""Signed panel updates. No caller-provided URLs, paths, archives or commands."""
import fcntl,hashlib,http.client,json,os,re,socket,subprocess as sp,sys,tempfile,threading,time
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE=Path('/opt/myproxy-panel')
RUN=Path('/run/myproxy-control')
STAGED=RUN/'verified.mpupdate'  # Only setup.sh --update stages an already downloaded package.
STATE=Path('/etc/myproxy-panel/update-state.json')
LOCK=Path('/run/myproxy-install.lock')
UNIT='myproxy-update.service'
RELEASES='https://github.com/itnos/myproxy/releases'
SOURCE=RELEASES+'/latest/download/panel.mpupdate'
MANIFEST=RELEASES+'/latest/download/panel.manifest.json'
KEY='c97fd58502f8d7e810ac7e37220aac75485cb0801ac679e176d2034e8b320cc5'
MAGIC=b'MyProxy panel update 1\n'
MANIFEST_MAGIC=b'MyProxy panel manifest 1\n'
MANIFEST_LIMIT=8192
_check_lock=threading.Lock()
_latest=None
_check_error=None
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
def build_number(value):
    require(type(value) is int and 0<value<2**31,'Неверный номер сборки.')
    return value
def installed_release():
    meta=json.loads((BASE/'repository.json').read_text())
    version(meta['ref'])
    return meta['ref'],build_number(meta['versionCode']) if 'versionCode' in meta else 0
def current():return installed_release()[0]
def newer_release(info,installed,code):
    # Numeric ordering is authoritative. Never allow contradicting public labels.
    newer=info['versionCode']>code
    require(newer==(version(info['version'])>version(installed)) and
            (info['versionCode']==code)==(info['version']==installed),
            'Номер сборки не соответствует версии выпуска. Повторите проверку.')
    return newer
def identify(data):return hashlib.sha256(data).hexdigest()
def manifest_fields(info,digest):
    return dict(format=1,repo='itnos/myproxy',version=info['version'],versionCode=info['versionCode'],
                notes=info['notes'],sha256=digest)
def manifest_bytes(info):
    return json.dumps(info,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def verify_manifest(data):
    require(0<len(data)<=MANIFEST_LIMIT,'Неверный размер описания выпуска.')
    try:
        info=json.loads(data)
        if not isinstance(info,dict) or manifest_bytes(info)!=data:raise ValueError()
        signature=bytes.fromhex(info.pop('signature'))
        version(info['version'])
        build_number(info['versionCode'])
        if (type(info['format']) is not int or info!=manifest_fields(info,info['sha256'])
            or not isinstance(info['notes'],str) or len(info['notes'])>1200
            or not re.fullmatch('[a-f0-9]{64}',info['sha256'])):raise ValueError()
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(KEY)).verify(signature,MANIFEST_MAGIC+manifest_bytes(info))
        return info
    except InvalidSignature:
        raise UpdateError('Подпись описания выпуска не совпала. Повторите проверку.') from None
    except (KeyError,TypeError,ValueError,RecursionError):
        raise UpdateError('Не удалось проверить описание выпуска.') from None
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
        info['versionCode']=build_number(meta['versionCode']) if 'versionCode' in meta else 0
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
def record(phase,target,token,message,*,download_code=None):
    item=dict(phase=phase,target=target,token=token,message=message,at=int(time.time()))
    if download_code is not None:item['downloadCode']=download_code
    replace(STATE,json.dumps(item,ensure_ascii=False).encode())
    return item
def status():
    if not STATE.is_file():return None
    item=json.loads(STATE.read_text())
    if item['phase'] in BUSY and time.time()-item['at']>240:
        item.update(phase='failed',message='Истекло время обновления. Проверьте версию и повторите проверку.')
    return item
def running():return (status() or {}).get('phase') in BUSY
def _fetch(url,limit,seconds):
    try:
        return sp.run(['/usr/bin/curl','-q','--noproxy','*','--proto','=https','--proto-redir','=https',
                       '-fsSL','--max-redirs','4','--connect-timeout','7','--max-time',str(seconds),'--max-filesize',str(limit),url],
                      stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=seconds+5,check=True).stdout
    except (OSError,sp.SubprocessError):
        if url==MANIFEST:
            raise UpdateError('Не удалось проверить версию на GitHub. Повторите проверку в настройках.') from None
        raise UpdateError('Не удалось получить выпуск с GitHub. Проверьте доступ к GitHub и повторите проверку.') from None
def download(target=None):
    if target is None:return _fetch(SOURCE,LIMIT,35)
    version(target)
    return _fetch(RELEASES+'/download/'+target+'/panel.mpupdate',LIMIT,35)
def download_manifest():
    return _fetch(MANIFEST,MANIFEST_LIMIT,12)
def _release_info(refresh):
    # A short success cache combines automatic checks from multiple tabs.
    global _latest,_check_error
    since=time.monotonic()
    with _check_lock:
        cached=_latest
        if not _check_error and cached and (cached[0]>=since or (not refresh and since-cached[0]<30)):
            return cached[1],None
        if not _check_error or (_check_error[0]<since and (refresh or since-_check_error[0]>=10)):
            try:data=download_manifest()
            except UpdateError as exc:_check_error=(time.monotonic(),str(exc))
            else:
                _check_error=None
                info=verify_manifest(data)
                _latest=(time.monotonic(),info)
                return info,None
        # An outage must not hide an already verified offer or extend its lifetime.
        if not refresh and cached and time.monotonic()-cached[0]<900:
            return cached[1],_check_error[1]
        raise UpdateError(_check_error[1])
def check(refresh=False):
    info,warning=_release_info(refresh)
    installed,code=installed_release()
    newer=newer_release(info,installed,code)
    if warning and not newer:raise UpdateError(warning)
    return dict(installed=installed,available=info['version'],newer=newer,token=info['sha256'],notes=info['notes'],warning=warning)
def verified_files(data,target,token,code=None):
    require(identify(data)==token,'Выпуск изменился. Повторите проверку.')
    info=verify(data)
    require(code is None or info['versionCode']==code,'Номер сборки в пакете не совпал с описанием.')
    require(target==info['version'] and newer_release(info,*installed_release()),'Версия уже установлена или устарела. Повторите проверку.')
    return info['files']
def candidate(target,token):
    require(STAGED.is_file() and 0<=time.time()-STAGED.stat().st_mtime<=900,'Повторите проверку обновлений.')
    return verified_files(STAGED.read_bytes(),target,token)
def start(q):
    require(set(q)=={'op','rev','target','token'} and q['op']=='update_install','Проверьте запрос обновления.')
    require(not running(),'Установка уже выполняется.')
    target,token=q['target'],q['token']
    require(version(target)>version(current()),'Версия уже установлена или устарела. Повторите проверку.')
    require(isinstance(token,str) and re.fullmatch('[a-f0-9]{64}',token),'Проверьте запрос обновления.')
    cached=_latest
    staged=STAGED.is_file() and 0<=time.time()-STAGED.stat().st_mtime<=900 and identify(STAGED.read_bytes())==token
    if staged:candidate(target,token)
    else:
        require(cached and time.monotonic()-cached[0]<=900 and cached[1]['version']==target
                and cached[1]['sha256']==token,'Сведения о выпуске изменились или устарели. Повторите проверку.')
        require(newer_release(cached[1],*installed_release()),'Версия уже установлена или устарела. Повторите проверку.')
    item=record('queued',target,token,'Подготовка обновления…',download_code=None if staged else cached[1]['versionCode'])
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
    # The existing systemd job has 210 seconds, including download, health
    # probes, and a possible second pair of service restarts during rollback.
    if 'control' in services:
        attempted.add('control')
        sp.run(['systemctl','restart','myproxy-control.service'],check=True,timeout=25)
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
        sp.run(['systemctl','restart','myproxy-web.service'],check=True,timeout=25)
def web_ready(expected):
    site=http.client.HTTPConnection('127.0.0.1',18787,timeout=2)
    try:
        site.request('GET','/private/admin.html')
        reply=site.getresponse()
        return reply.status==401 and reply.getheader('X-MyProxy-Version')==expected
    finally:site.close()
def health(expected):
    deadline=time.monotonic()+12
    for attempt in range(12):
        if time.monotonic()>=deadline:break
        try:
            if control_ready(expected) and web_ready(expected):return True
        except (OSError,ValueError,http.client.HTTPException):pass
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
    attempted=set()
    written=[]
    try:
        for name in changes:
            replace(BASE/name,files[name].encode(),0o644)
            written.append(name)
        # Both services cache shared Python modules and the release at startup.
        restart({'control','web'},target,attempted)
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
            if 'downloadCode' in item:
                record('running',target,token,'Загружаю '+target+' с GitHub…')
                data=download(target)
                record('running',target,token,'Проверяю подпись и содержимое обновления…')
                files=verified_files(data,target,token,item['downloadCode'])
            else:
                files=candidate(target,token)
                STAGED.unlink(missing_ok=True)
            record('running',target,token,'Устанавливаю '+target+'…')
            install(files,target)
            record('done',target,token,'Панель обновлена до '+target+'.')
        except UpdateError as exc:record('failed',target,token,str(exc))
        except Exception:record('failed',target,token,'Не удалось завершить обновление. Проверьте версию панели.')
if __name__=='__main__':
    if sys.argv[1:]!=['apply'] or os.geteuid()!=0:raise SystemExit(2)
    os.umask(0o077)
    worker()
