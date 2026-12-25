"""Unprivileged, pinned SSH transport. No private key files or SSH agent."""
import base64, hashlib, hmac, io, ipaddress, json, re, socket, sys, paramiko, logging
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa,ec,ed25519
from pathlib import Path
logging.disable(logging.CRITICAL)
here=Path(__file__).resolve().parent
class BadKey(Exception):pass

def log_ports(message):
    # stdout is the controller RPC. Only local, fixed-format diagnostics
    # belong in the service journal, never SSH output or credentials.
    if sys.platform.startswith('linux'):
        import syslog
        syslog.syslog(syslog.LOG_INFO,'MyProxy · обратный IPv4 · '+message)

def private_key(value,phrase):
    # Parse only in memory. Never try a rejected key or a public certificate as a password.
    value=value.strip()
    if not value.startswith('-----BEGIN '):
        raise BadKey('Для SSH нужен закрытый ключ. Файла .pub или сертификата без ключа недостаточно.')
    match=re.fullmatch(r'(-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----\s.+?-----END \2-----)(?:\s+([^\r\n]+))?',value,re.S)
    if not match:raise BadKey('Вставьте весь закрытый SSH-ключ, включая строки BEGIN и END.')
    try:
        raw=(match[1]+'\n').encode()
        load=ser.load_ssh_private_key if match[2].startswith('OPENSSH ') else ser.load_pem_private_key
        secret=load(raw,password=phrase.encode() if phrase else None)
        types={ed25519.Ed25519PrivateKey:paramiko.Ed25519Key,rsa.RSAPrivateKey:paramiko.RSAKey,ec.EllipticCurvePrivateKey:paramiko.ECDSAKey}
        cls=next(v for k,v in types.items() if isinstance(secret,k))
        decoded=secret.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.OpenSSH,ser.NoEncryption())
        key=cls.from_private_key(io.StringIO(decoded.decode()))
        if match[3]:
            cert=paramiko.pkey.PublicBlob.from_string(match[3])
            if cert.key_type!=key.get_name()+'-cert-v01@openssh.com':raise ValueError()
            key.public_blob=cert
        return key
    except Exception:
        raise BadKey('Не удалось прочитать SSH-ключ. Проверьте формат, пароль ключа и сертификат, если он указан.') from None

def key_like(value):
    return bool(re.search(r'[\r\n]|PRIVATE KEY|^\s*(?:-+BEGIN|PuTTY-User-Key-File-|(?:ssh|ecdsa|sk)-\S+\s+AAAA)',value))

def authenticate(tr,req):
    value=req.pop('password')
    phrase=req.pop('keyPass','')
    if key_like(value):
        key=private_key(value,phrase)
        tr.auth_publickey(req['user'],key)
        kind='certificate' if key.public_blob else 'key'
    else:
        if phrase or not 0<len(value)<=512:raise BadKey('Проверьте пароль или вставьте закрытый ключ SSH целиком.')
        tr.auth_password(req['user'],value,fallback=False)
        kind='password'
    if not tr.is_authenticated():raise paramiko.AuthenticationException()
    return kind

def amnezia_key(value):
    # The app imports the original bytes. Successful conversion to a Paramiko
    # key is insufficient, e.g. OpenSSH can contain RSA as well as Ed25519.
    message='Для AmneziaVPN нужен закрытый ключ ED25519 в OpenSSH или RSA в PEM без парольной фразы.'
    try:key=private_key(value,'')
    except BadKey:raise BadKey(message) from None
    if key.public_blob:raise BadKey('SSH-сертификат для этого профиля не поддерживается.')
    kind=key.get_name()
    header=value.strip().splitlines()[0]
    if kind not in ('ssh-ed25519','ssh-rsa'):raise BadKey(message)
    if header=='-----BEGIN OPENSSH PRIVATE KEY-----' and kind=='ssh-rsa':
        raise BadKey('Ключ RSA в формате OpenSSH. Для AmneziaVPN выберите RSA в формате PEM.')
    expected='OPENSSH' if kind=='ssh-ed25519' else 'RSA'
    if header not in ('-----BEGIN PRIVATE KEY-----',f'-----BEGIN {expected} PRIVATE KEY-----'):
        raise BadKey(message)
    return key

def check_admin(tr,req):
    # No agent, implicit fallback, certificate or passphrase in this profile.
    if req['kind']=='key':
        tr.auth_publickey(req['user'],amnezia_key(req.pop('password')))
    else:
        value=req.pop('password')
        if req['kind']!='password' or not 0<len(value)<=512 or key_like(value):
            raise BadKey('Проверьте пароль SSH или выберите закрытый ключ.')
        tr.auth_password(req['user'],value,fallback=False)
    if not tr.is_authenticated():raise paramiko.AuthenticationException()
    # Fixed read-only probe. No command text, paths or arguments from the UI.
    command='/usr/bin/id -u' if req['user']=='root' else "/usr/bin/sudo -n -- /bin/sh -c '/usr/bin/id -u'"
    with tr.open_session(timeout=5) as chan:
        chan.settimeout(5)
        chan.exec_command(command)
        chan.shutdown_write()
        if chan.makefile('rb').read(64)!=b'0\n' or chan.recv_exit_status()!=0:
            return {'error':'Нужен доступ root или пользователь с полными правами sudo без запроса пароля.'}
    return {'adminVerified':True}

def remote(tr,payload,sudo=False,timeout=380):
    with tr.open_session(timeout=10) as chan:
        chan.settimeout(timeout)
        command='python3 -IB -c \'import sys,json;payload=json.load(sys.stdin);exec(payload.pop("bootstrap"))\''
        repair='repair' in payload
        if repair:command=command.replace('json.load(sys.stdin)','json.loads(sys.stdin.readline())')
        chan.exec_command(('sudo -n ' if sudo else '')+command)
        chan.sendall(json.dumps(payload).encode()+b'\n')
        if not repair:chan.shutdown_write()
        output=b''
        progress='probe' in payload
        while len(output)<4096:
            piece=chan.recv(4096)
            if not piece:break
            output+=piece
            if progress and b'\n' in output:
                progress=False
                line,_,rest=output.partition(b'\n')
                match=re.fullmatch(rb'MP-RETRY ([1-9][0-9]{0,2})',line)
                if match and int(match[1]) in payload['slots']:
                    import exit_profile as E
                    log_ports(E.retry_message(int(match[1])))
                    output=rest
            if repair and b'\n' in output:
                line,_,rest=output.partition(b'\n')
                if line==b'ERROR':return dict(repairFailed=True)
                data=json.loads(line)
                if data.get('ready') is True:
                    if set(data)!={'ready','slot','proof','pub'} or len(line)>512:return None
                    print(json.dumps(data),flush=True)
                    response=sys.stdin.readline(1024)
                    if not response:return None
                    chan.sendall(response.encode())
                    chan.shutdown_write()
                    output=rest
                repair=False
        if len(output)>2048 or chan.recv_exit_status()!=0:return None
        return json.loads(output)

def connect(req,connected=None):
    address=str(ipaddress.ip_address(req['host']))
    # A descriptor supplied by the controller is already connected and
    # pinned to its VPN interface. Never reconnect it via the default route.
    automatic=req.get('via')=='direct-auto'
    try:
        stream=connected if connected is not None else socket.create_connection((address,req['port']),timeout=9)
    except OSError:
        if automatic:return {'retry':True}
        raise
    with stream as sock:
        if connected is not None:
            if sock.getpeername()[:2]!=(address,req['port']):raise ValueError()
            sock.settimeout(9)
        with paramiko.Transport(sock) as tr:
            tr.banner_timeout=9; tr.auth_timeout=12
            try:
                tr.start_client(timeout=12)
                key=tr.get_remote_server_key()
            except (paramiko.SSHException,EOFError,OSError):
                # Only the handshake can be retried. A mismatch, authentication
                # failure or interrupted installer is always terminal.
                if connected is not None or automatic:return {'retry':True}
                raise
            fp='SHA256:'+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
            if req['op']=='verify_admin':
                if not any(hmac.compare_digest(fp,pin) for pin in req['hostPins']):
                    return {'error':'Ключ SSH не совпадает с ключом входного VPS. Данные для входа не отправлены.'}
                return check_admin(tr,req)
            if req['op']=='fingerprint':
                return {'fingerprint':fp,'algorithm':key.get_name()}
            if not hmac.compare_digest(fp,req['fingerprint']):
                return {'error':'Ключ SSH изменился. Привязка остановлена.'}
            kind=authenticate(tr,req)
            if req['op']=='check':return {'kind':kind}
            payload=req['payload']
            bootstrap=(here/'exit_install.py').read_text()
            if req['op']=='add' and 'peer4' not in payload:
                # One pinned connection. Check as the SSH user before setup or key transfer.
                diagnostic=dict(diagnose=True,peer6=payload['peer6'],bootstrap=bootstrap)
                if 'occupied' in req:diagnostic['addresses']=True
                result=remote(tr,diagnostic,timeout=40)
                status=result.get('status') if isinstance(result,dict) else 'check_failed'
                if status!='ok' and not (status in ('no_reply','no_ping') and req.get('allowUnverified') is True):
                    return {'ipv6':status}
                if 'occupied' in req:
                    pair=[str(ipaddress.IPv4Address(result['v4'])),str(ipaddress.IPv6Address(result['v6']))]
                    if any(a in req['occupied'] for a in pair):
                        return {'error':'Подключение по IPv6 с таким адресом уже существует.'}
                    if address not in pair:return {'error':'Адрес SSH не совпадает с адресами выходного VPS.'}
                    payload['expected']=pair
            payload.update(host=address,relay=(here/'relay.py').read_text(),profile=(here/'exit_profile.py').read_text())
            if req['op']=='repair':
                payload['repair']=(here/'reverse_exit.py').read_text()
                payload['bootstrap']=bootstrap
                data=remote(tr,payload,sudo=req['user']!='root')
                if data and data.get('noPair'):return {'error':'Нет двусторонней связи на свободных UDP-портах. Порты не изменены.'}
                if data and data.get('tunnelUp'):return {'error':'Туннель уже отвечает. Порты не изменены.'}
                if data and data.get('repairFailed'):return {'error':'Связь по SSH установлена. Выход не подтвердил смену портов. Проверьте состояние туннеля.'}
                if not data or not data.get('applied'):return {'error':'Не удалось подтвердить восстановление. Проверьте туннель и журнал службы.'}
                return dict(kind=kind,ok=True)
            if req['op']=='move':
                payload['move']=(here/'reverse_exit.py').read_text()
            else:
                payload['bin']={n:base64.b64encode((here/'bin'/n).read_bytes()).decode() for n in ('musl','awg','amneziawg-go')}
            payload['bootstrap']=bootstrap
            if req['op']=='add' and 'peer4' in payload:
                # Only after host key verification and login. The UDP path
                # always connects the two VPS, even when SSH uses a relay.
                import exit_profile as E
                try:offer=E.PortOffer(payload['peer4'],address,payload['slots'],390)
                except RuntimeError:return {'error':E.NO_SLOT}
                try:
                    data=remote(tr,{**payload,**offer.params()},sudo=req['user']!='root')
                    if data is not None and data.get('error') in (E.NO_PAIR,E.NO_SLOT,E.PORT_TIMEOUT):
                        log_ports(data['error'])
                    if data is not None and 'error' not in data and not offer.confirmed(data.get('n'),data.pop('proof',None)):
                        return {'error':'Выходной VPS не подтвердил обмен UDP. Проверьте установку перед повтором.'}
                finally:offer.close()
            else:data=remote(tr,payload,sudo=req['user']!='root')
            if data is None:
                if req['op']=='move':return {'error':'Не удалось подтвердить переезд. Проверьте канал, адреса и права root или sudo -n на выходе.'}
                return {'error':'Установка не завершилась. Проверьте root или sudo -n, TUN и наличие свободного канала.'}
            return dict(data,kind=kind)
if __name__=='__main__':
    try:
        stream=socket.socket(fileno=int(sys.argv[1])) if len(sys.argv)==2 else None
        print(json.dumps(connect(json.loads(sys.stdin.readline()),stream)))
    except BadKey as e: print(json.dumps({'error':str(e)}))
    except paramiko.AuthenticationException: print(json.dumps({'error':'Сервер отклонил вход SSH. Проверьте логин, пароль или ключ.'}))
    except Exception: print(json.dumps({'error':'Нет связи по SSH или VPS не поддерживает установку. Проверьте адрес, порт и доступность SSH.'}))
