"""Unprivileged SSH transport. Server key must match before password authentication."""
import base64, hashlib, hmac, ipaddress, json, os, socket, sys, paramiko, logging
from pathlib import Path
logging.disable(logging.CRITICAL)
here=Path(__file__).resolve().parent
def connect(req):
    address=str(ipaddress.ip_address(req['host']))
    with socket.create_connection((address,req['port']),timeout=9) as sock:
        with paramiko.Transport(sock) as tr:
            tr.banner_timeout=9; tr.auth_timeout=12
            tr.start_client(timeout=12)
            key=tr.get_remote_server_key()
            fp='SHA256:'+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
            if req['op']=='fingerprint':
                return {'fingerprint':fp,'algorithm':key.get_name()}
            if not hmac.compare_digest(fp,req['fingerprint']):
                return {'error':'Ключ SSH изменился. Привязка остановлена.'}
            tr.auth_password(req['user'],req.pop('password'),fallback=False)
            payload=req['payload']
            payload.update(host=address,relay=(here/'relay.py').read_text(),profile=(here/'exit_profile.py').read_text(),
              bin={n:base64.b64encode((here/'bin'/n).read_bytes()).decode() for n in ('musl','awg','amneziawg-go')})
            payload['bootstrap']=(here/'exit_install.py').read_text()
            with tr.open_session(timeout=10) as chan:
                chan.settimeout(380)
                command='python3 -c \'import sys,json;payload=json.load(sys.stdin);exec(payload.pop("bootstrap"))\''
                if req['user']!='root': command='sudo -n '+command
                chan.exec_command(command)
                chan.sendall(json.dumps(payload).encode())
                chan.shutdown_write()
                output=b''
                while len(output)<4096:
                    piece=chan.recv(4096)
                    if not piece: break
                    output+=piece
                if len(output)>2048 or chan.recv_exit_status()!=0:
                    return {'error':'Установка не завершилась. Проверьте root или sudo -n, IPv6, TUN и наличие свободного канала.'}
                return json.loads(output)
if __name__=='__main__':
    try: print(json.dumps(connect(json.load(sys.stdin))))
    except paramiko.AuthenticationException: print(json.dumps({'error':'Сервер отклонил вход SSH. Проверьте логин и пароль.'}))
    except Exception: print(json.dumps({'error':'Нет доступа по SSH или сервер несовместим. При блокировке IPv4 укажите IPv6.'}))
