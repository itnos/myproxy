"""Только для изолированных сетевых тестов. HTTPS с проверкой сертификата."""
import contextlib,http.server,socket,ssl,subprocess,threading
from unittest.mock import patch
import network as N

@contextlib.contextmanager
def site(base,address):
    site=base/'nginx.conf'
    gateway=base/'gateway'
    crt=base/'panel.crt'
    key=base/'panel.key'
    domain='panel.example'
    assert not site.exists() and not gateway.exists()
    N.cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN='+domain,
          '-addext','subjectAltName=IP:'+address+',DNS:'+domain,'-keyout',key,'-out',crt,'-days','1')
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt,key)
    hits=[]
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.server.server_port,self.path))
            self.send_response(401 if self.path.startswith('/private/') else 200)
            self.send_header('Content-Length','5')
            self.end_headers()
            self.wfile.write(b'panel')
        def log_message(self,*args):pass
    def request(expected,*,via=(),host=domain,port=443,path='/',proxy=None,source=None):
        args=['--noproxy','*','--resolve',f'{domain}:{port}:{address}']
        if proxy:args=['--noproxy','','--socks5-hostname','127.0.0.1:'+str(19000+proxy)]
        if source:args+=['--interface',source]
        before=len(hits)
        r=subprocess.run([*via,'curl','-q','--silent','--show-error','--max-time','2',
            '--cacert',str(crt),*args,'--write-out','%{http_code}',f'https://{host}:{port}{path}'],
            capture_output=True,text=True,timeout=5)
        if expected:
            assert not r.returncode and r.stdout=='panel'+str(expected),(via,host,port,proxy,r.stdout,r.stderr)
            assert hits[before:]==[(port,path)]
        else:
            assert r.returncode and len(hits)==before,(via,host,port,proxy,r.stdout,r.stderr)
    with contextlib.ExitStack() as stack,patch.object(N,'ROOT',base),patch.object(N,'PANEL_SITE',site):
        for port in (443,22,18787,18789):
            server=stack.enter_context(http.server.ThreadingHTTPServer((address,port),Page))
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            threading.Thread(target=server.serve_forever,args=(.05,),daemon=True).start()
            stack.callback(server.shutdown)
            request(200,port=port)
        assert N.panel_address() is None
        def configure(ip):
            gateway.write_text(ip+'\n')
            site.write_text('# myproxy-ip '+ip+'\nserver {\n    listen 443 ssl default_server;\n}\n')
        try:
            configure('8.8.8.8')
            assert N.panel_address() is None
            configure(address)
            gateway.write_text('127.0.0.1\n')
            assert N.panel_address() is None
            gateway.write_text(address+'\n')
            assert N.panel_address()==address
            yield request
        finally:
            gateway.unlink(missing_ok=True)
            site.unlink(missing_ok=True)

def routed(st,owner,address):
    # Общий выход для всех адресов. У одного клиента запрет и по имени, и по IP.
    policy=dict(st['domainRouting'],enabled=True,default='direct',unknown='client',ech=True,
        lists=[dict(id='local',name='Panel',domains=[address,'panel.example'],subdomains=False)],
        rules=[dict(list='local',target='block',client=owner)])
    return dict(st,domainRouting=policy)

def amnezia(base,st,cs,ns,wan,external):
    address='9.9.9.1'
    with site(base,address) as request:
        def check(client,expected,**kwargs):
            request(expected,via=cs,source='10.8.1.'+str(client),**kwargs)
        request(200,via=wan)
        # Сторонняя сеть должна остаться в покое.
        N.cmd('ip','route','add','blackhole','10.222.222.0/30')
        try:
            assert N.panel_link(int(ns[2]),ns,address) is None
            assert N.cmd('ip','link','show',N.a(N.PANEL),soft=True) is None
        finally:N.cmd('ip','route','del','blackhole','10.222.222.0/30')
        plain=dict(st,domainRouting=dict(st['domainRouting'],enabled=False))
        for state in (plain,routed(st,'1'*24,address)):
            N.apply(state)
            external(2,'1.1.1.1','CZ 10.221.1.1',True)
            if N.domain_enabled(state):external(2,'example.com','entry 9.9.9.1',True)
            check(2,200)
            check(2,200,host=address)
            check(2,401,path='/private/admin.html')
            check(3,None)
            check(4,None)
            for port in (22,18787,18789):check(2,None,port=port)
            if N.domain_enabled(state):
                check(1,None)
                check(1,None,host=address)
            else:check(1,200)
            request(200,via=wan)
            print('PASS HTTPS Amnezia, IP, домен, внешний вход, запреты и закрытые порты',N.domain_enabled(state))
        # Неизвестное имя заблокировано. Видимый домен по-прежнему разрешён.
        N.apply(dict(st,domainRouting=dict(st['domainRouting'],default='client',unknown='block')))
        check(2,200)
        check(2,None,host=address)
        # Даже прямое обращение из пространства имён контейнера не даёт доступа к службам.
        request(200,via=ns,source=N.stub(N.PANEL))
        request(None,via=ns,source=N.stub(N.PANEL),port=22)
        with contextlib.closing(socket.socket(socket.AF_INET,socket.SOCK_DGRAM)) as sock:
            sock.bind((address,443))
            N.cmd(*ns,'python3','-c',f'import socket;s=socket.socket(2,2);s.bind(("{N.stub(N.PANEL)}",0));s.sendto(b"udp",("{address}",443))')
            sock.settimeout(.25)
            try:sock.recv(10)
            except socket.timeout:pass
            else:raise AssertionError('UDP 443')
        print('PASS фильтр доступа от контейнера, TCP 22 и UDP 443')
    N.apply(plain)

def xray(base,st,rows,peers,start,external):
    address='8.8.9.9'
    with site(base,address) as request:
        for state in (dict(st,domainRouting=dict(st['domainRouting'],enabled=False)),routed(st,'a'*24,address)):
            raw,bindings=N.xray_config(state,rows,peers,N.panel_address())
            assert bindings[N.PANEL][0]=='lo'
            N.nft(N.xray_guard(bindings))
            try:
                raw=N.http_start([],raw,bindings=bindings)
                N._xray_proc=start(base/'entry.json',raw)
                assert external(2,'8.8.4.2')=='2/2'
                request(200,proxy=2)
                request(200,proxy=2,host=address)
                request(401,proxy=2,path='/private/admin.html')
                request(None if N.domain_enabled(state) else 200,proxy=1,host=address)
                request(None if N.domain_enabled(state) else 200,proxy=1)
                for port in (22,18787,18789):request(None,proxy=2,host=address,port=port)
                print('PASS HTTPS Xray, DNS, IP, запреты по владельцу и закрытые порты',N.domain_enabled(state))
            finally:N.stop_xray()
