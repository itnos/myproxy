"""Optional VLESS + DNS and ECH integration test. Only under unshare -n in an offline container."""
import json,os,socket,ssl,sys,subprocess,tempfile,time,uuid
import http.client,types
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N
from network import cmd
if not __debug__ or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):
    raise SystemExit('Run with unshare -n in a disposable offline test container.')
assert not cmd('ip','route','show','default')
assert all(x['ifname']=='lo' or x['operstate']=='DOWN' for x in json.loads(cmd('ip','-j','link')))
S='/usr/local/bin/sing-box'
children=[]
def run(args,**opts):
    p=subprocess.Popen(args,**opts)
    children.append(p)
    return p
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.wait()

# The same name yields a different IP at each exit. The HTTP response
# includes both the actual web exit and the last octet returned by DNS.
responder="""import socket,threading,http.server,sys
tag=sys.argv[1]
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind(('1.1.1.1',53))
def answer():
    while True:
        msg,addr=sock.recvfrom(4096)
        with open(sys.argv[2],'a') as f:f.write(tag)
        q=msg[12:msg.index(b'\\0',12)+5]
        if q[-4:]!=bytes.fromhex('00010001'):continue
        data=msg[:2]+bytes.fromhex('81800001000100000000')+q+bytes.fromhex('c00c000100010000003c0004')+socket.inet_aton('8.8.9.9' if q.startswith(b'\\x05panel\\x07example\\x00') else '8.8.4.'+tag)
        sock.sendto(data,addr)
threading.Thread(target=answer,daemon=True).start()
def tls():
    while True:
        conn,_=listener.accept()
        with conn:
            conn.settimeout(3)
            try:
                # Return the exit and resolved IP plus the original record.
                # No TLS session or certificate is needed for this probe.
                with conn.makefile('rb') as f:
                    head=f.read(5)
                    if len(head)!=5:continue
                    body=f.read(int.from_bytes(head[3:5],'big'))
                    conn.sendall((tag+'/'+conn.getsockname()[0].split('.')[-1]).encode()+head+body)
            except OSError:pass
listener=socket.create_server(('',443))
threading.Thread(target=tls,daemon=True).start()
class HTTP(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def do_GET(self):
        data=(tag+'/'+self.connection.getsockname()[0].split('.')[-1]).encode()
        self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers()
        self.wfile.write(data)
    def log_message(self,*args):pass
s=http.server.ThreadingHTTPServer(('',80),HTTP)
print('ready',flush=True)
s.serve_forever()
"""
def create(n,log):
    child=run(['unshare','-n','sleep','150'])
    for _ in range(60):
        if os.readlink('/proc/'+str(child.pid)+'/ns/net')!=os.readlink('/proc/self/ns/net'):break
        time.sleep(.02)
    ns=['nsenter','-t',str(child.pid),'-n']
    dev=N.ifname(n)
    cmd('ip','link','add',dev,'type','veth','peer','name','peer')
    cmd('ip','link','set','peer','netns',child.pid)
    for prefix,name,addr in [([],dev,N.src(n)),(ns,'peer',N.other(n))]:
        cmd(*prefix,'ip','addr','add',addr+'/30','dev',name)
        cmd(*prefix,'ip','link','set',name,'up')
        cmd(*prefix,'sysctl','-qw','net.ipv4.conf.'+name+'.rp_filter=2')
    cmd(*ns,'ip','link','set','lo','up')
    for ip in ['1.1.1.1','8.8.4.1','8.8.4.2','8.8.4.3']:
        cmd(*ns,'ip','addr','add',ip+'/32','dev','lo')
    if n==3:
        cmd('ip','addr','add','8.8.9.9/32','dev',dev)
        cmd(*ns,'ip','route','add','8.8.9.9/32','via',N.src(n),'dev','peer')
        cmd('ip','route','add','default','via',N.other(n),'dev',dev)
    else:
        N.host_policy(n)
        cmd('ip','route','add','default','via',N.other(n),'dev',dev,'table',49000+n)
    p=run(ns+['python3','-u','-c',responder,str(n),str(log)],stdout=subprocess.PIPE,text=True)
    assert p.stdout.readline().strip()=='ready'

def start(path,raw):
    path.write_text(raw)
    p=run([S,'run','-c',str(path)])
    time.sleep(.45)
    assert p.poll() is None
    return p

def request(i,host='example.org'):
    p=subprocess.run(['curl','-q','--noproxy','','--socks5-hostname','127.0.0.1:'+str(19000+i),
                      '--max-time','3','-fs','http://'+host+'/'],stdout=subprocess.PIPE,text=True)
    return p.stdout if not p.returncode else None

def hello(mode):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    output=ssl.MemoryBIO()
    name=None if mode=='no-sni' else 'example.org'
    tls=ctx.wrap_bio(ssl.MemoryBIO(),output,server_hostname=name)
    try:tls.do_handshake()
    except ssl.SSLWantReadError:pass
    packet=bytearray(output.read())
    read=lambda i:int.from_bytes(packet[i:i+2],'big')
    assert packet[0]==22 and packet[5]==1 and len(packet)==5+read(3)
    if mode=='ech':
        # Add an outer ECH extension with dummy ciphertext.
        i=44+packet[43]
        i+=2+read(i)
        i+=1+packet[i]
        assert i+2+read(i)==len(packet)
        body=bytes.fromhex('0000010001010020')+os.urandom(32)+bytes.fromhex('0020')+os.urandom(32)
        packet+=bytes.fromhex('fe0d')+len(body).to_bytes(2,'big')+body
        packet[3:5]=(len(packet)-5).to_bytes(2,'big')
        packet[6:9]=(len(packet)-9).to_bytes(3,'big')
        packet[i:i+2]=(len(packet)-i-2).to_bytes(2,'big')
    return bytes(packet)

def tls_request(i,host,mode):
    packet=hello(mode)
    domain=host.encode('ascii')
    dest=(b'\x03'+bytes([len(domain)])+domain if host=='example.org' else b'\x01'+socket.inet_aton(host))
    with socket.create_connection(('127.0.0.1',19000+i),timeout=4) as sock,sock.makefile('rb') as stream:
        sock.sendall(b'\x05\x01\x00')
        assert stream.read(2)==b'\x05\x00'
        sock.sendall(b'\x05\x01\x00'+dest+(443).to_bytes(2,'big'))
        response=stream.read(4)
        assert response[:3]==b'\x05\x00\x00',response
        size=stream.read(1)[0] if response[3]==3 else {1:4,4:16}[response[3]]
        assert len(stream.read(size+2))==size+2
        sock.sendall(packet)
        answer=stream.read(3+len(packet))
        assert answer[3:]==packet,(i,host,mode,len(answer))
        return answer[:3].decode()

def live_switch(base,st,rows,peers):
    # Меняется только маршрут первого клиента. Второй продолжает обмен
    # через тот же TCP-сокет. Повторное соединение здесь скрыло бы обрыв.
    tick=[0]
    cfg=dict(st,xray=True,rules={'CZ':'chain:1,2','IL':'2'})
    def apply(t):
        tick[0]=t
        for i in (1,2):
            node=cfg['nodes'][str(i)]
            N.health.record(i,node,t==0 or i==2)
            N.dns_health.record(i,node,True)
        snap=N.snapshot(cfg)
        N.sync_xray(snap,peers)
        N._applied=N.routing_health(snap)
    with patch.multiple(N,ROOT=base,B=Path(S).parent,panel_address=lambda:None,_applied={},
                        history=N.TrafficHistory(base/'traffic.sqlite3'),
                        health=N.ExitHealth(lambda:tick[0]),dns_health=N.ExitHealth(lambda:tick[0])), \
         patch.dict(sys.modules,transfer=types.SimpleNamespace(open_xray=lambda s:rows)):
        try:
            apply(0)
            process=N._xray_proc
            assert process and N._xray_plan and request(1)=='1/1'
            with socket.create_connection(('127.0.0.1',19002),timeout=5) as sock:
                sock.sendall(bytes.fromhex('050100'))
                assert sock.recv(2,socket.MSG_WAITALL)==bytes.fromhex('0500')
                sock.sendall(bytes.fromhex('05010001')+socket.inet_aton('8.8.4.2')+bytes.fromhex('0050'))
                status=sock.recv(4,socket.MSG_WAITALL)
                assert status[:2]==bytes.fromhex('0500')
                count={1:4,4:16}[status[3]]+2
                assert len(sock.recv(count,socket.MSG_WAITALL))==count
                conn=http.client.HTTPConnection('8.8.4.2',80,timeout=5)
                conn.sock=sock
                for t in (0,30,89,90):
                    if t:apply(t)
                    assert process is N._xray_proc and conn.sock is sock
                    conn.request('GET','/')
                    assert conn.getresponse().read()==b'2/2'
                    assert request(1)==('1/1' if t<90 else '2/2')
        finally:N.stop_xray()
        N.history.flush()
        def volume(client,node):
            key=N.traffic_keys(st)['exit'+str(node)]
            return sum(sum(b) for b in N.history.chart('hour',client*24,key)['bins'] if b)
        assert volume('a',1)>0 and volume('a',2)>0
        assert volume('b',1)==0 and volume('b',2)>0
        print('PASS график Xray, смена выхода первого клиента при непрерывной работе второго')
    print('PASS резерв Xray без переподключения второго клиента',flush=True)

def test(base):
    log=base/'dns'
    log.touch()
    cmd('ip','link','set','lo','up')
    for n in (1,2,3):create(n,log)
    assert N.dns_probe(1) and N.dns_probe(2)
    assert log.read_text()=='12'
    policy=dict(enabled=True,default='client',unknown='client',rules=[],lists=[],dns=dict(servers=[2],delay=60))
    st=N.server_routes(dict(active={'CZ':1,'IL':2},rules={'CZ':'CZ','IL':'IL'},default=None,
            nodes={'1':dict(uid='one'),'2':dict(uid='two')},domainRouting=policy))
    peers={'10.8.1.1':('CZ-One','a'*24),'10.8.1.2':('IL-Two','b'*24)}
    rows={};outs=[];ins=[];rules=[]
    for i,(_,owner) in enumerate(peers.values(),1):
        tag=str(i)*24
        key=str(uuid.uuid4())
        rows[tag]=dict(client=owner,uuid=key,paused=False)
        ins.append(dict(type='socks',tag='in'+tag,listen='127.0.0.1',listen_port=19000+i))
        outs.append(dict(type='vless',tag='out'+tag,server='127.0.0.1',server_port=N.XRAY_PORT,
                         uuid=key,transport=dict(type='ws',path='/xray/v1/connect')))
        rules.append(dict(inbound=['in'+tag],action='route',outbound='out'+tag))
    start(base/'client.json',json.dumps(dict(log=dict(disabled=True),inbounds=ins,outbounds=outs,route=dict(rules=rules))))
    clock=[0]
    N.dns_health=N.ExitHealth(lambda:clock[0])
    def record(good):
        for n in (1,2):N.dns_health.record(n,st['nodes'][str(n)],n in good)
    def stage(expected,ip_exit='1/2'):
        raw,bindings=N.xray_config(st,rows,peers)
        N.nft(N.xray_guard(bindings))
        server=start(base/'entry.json',raw)
        log.write_text('')
        for i,want in enumerate(expected,1):
            got=request(i)
            assert got==want,(i,want,got,log.read_text())
        assert log.read_text()==''.join(x[-1] for x in expected if x),log.read_text()
        assert request(1,'8.8.4.2')==ip_exit
        stop(server)
        print('PASS VLESS, HTTP/DNS exits',expected,flush=True)
    record([])
    stage([None,None])
    clock[0]=6
    record([1,2]);stage(['1/1','2/2'])
    original=st
    with patch.object(N,'health',N.ExitHealth()):
        for n in (1,2):N.health.record(n,st['nodes'][str(n)],True)
        shared=dict(list='web',client='',target='node:2')
        isolated=dict(policy,default='node:2',unknown='block',
                      lists=[dict(id='web',name='Web',subdomains=True,domains=['example.org'])],rules=[shared])
        st=N.with_skip_common(dict(original,domainRouting=isolated),'CZ',True)
        stage(['1/1','2/2'])
        isolated['rules']=[shared,dict(shared,client='a'*24)]
        stage(['2/1','2/2'])
        # Проверка DNS на первом сервере не проходит, а HTTP работает.
        # Вне группы резерв запрещён, внутри неё меняется только DNS.
        with patch.object(N,'dns_health',N.ExitHealth(lambda:0)),patch.object(N,'_applied',{}):
            record([2])
            st=N.with_skip_common(dict(original,domainRouting=dict(policy,dns={'mode':'auto'})),'CZ',True)
            stage([None,'2/2'])
            st=dict(st,rules={'CZ':'chain:1,2','IL':'2'})
            stage(['1/2','2/2'])
            record([1,2])
            stage(['1/1','2/2'])
            print('PASS Xray, изоляция и резерв DNS без смены сервера HTTP',flush=True)
        st=original
    print('PASS Xray, выход без общих правил и персональное исключение при прежнем DNS',flush=True)
    st=N.with_exit(N.with_exit(st,'a'*24,'IL'),'b'*24,'CZ')
    stage(['2/2','1/1'],'2/2')
    st=N.with_exit(N.with_exit(st,'a'*24,None),'b'*24,None)
    stage(['1/1','2/2'])
    st=original
    print('PASS Xray · ручной выход и возврат по префиксу для HTTP и DNS')
    live_switch(base,st,rows,peers)
    print('PASS первый ответ DNS после запуска сразу разрешает трафик Xray',flush=True)
    # Оба клиента начинают с одного сервера. У первого выход по умолчанию,
    # у второго префикс. Сверяем источник HTTP и путь DNS в отдельных сетях.
    saved=st
    st=dict(saved,default='chain:1,2',rules={'IL':'chain:1,2@180'})
    ticks=[0]
    N.health=N.ExitHealth(lambda:ticks[0])
    for t in (0,30,90,150,210,240,300,360):
        ticks[0]=t
        for n in (1,2):N.health.record(n,st['nodes'][str(n)],n==2 or t==0 or t>=240)
        if t==0:N._applied=N.routing_health(N.snapshot(st))
        if t in (90,210,300,360):
            stage(['2/2' if t<360 else '1/1','2/2' if 210<=t<360 else '1/1'],
                  '2/2' if t<360 else '1/2')
            N._applied.update(N.routing_health(N.snapshot(st)))
    print('PASS VLESS с одним счётчиком, разными порогами для клиентов и возвратом после сбоя',flush=True)
    st=saved
    # Static availability without a background probe loop. The failover
    # clock in the preceding test is deliberately independent.
    N.health=N.ExitHealth(lambda:0)
    N._applied.clear()
    # Both credentials stay bound to their own clients. A suspended client
    # gateway has no influence on an explicitly ordered site rule.
    for n in (1,2):N.health.record(n,st['nodes'][str(n)],True)
    custom=dict(policy,lists=[dict(id='site',name='Site',domains=['example.org'],subdomains=True)],
                rules=[dict(list='site',client='',target='chain:1,2@300')])
    large=dict(custom,lists=[dict(custom['lists'][0],domains=[
        *(f'd{i:05d}.test' for i in range(9_999)),'example.org'])],
        rules=[*custom['rules'],dict(list='site',client='b'*24,target='block')])
    raw,bindings=N.xray_config(dict(st,domainRouting=large),rows,peers)
    assert raw.count('d09998.test')==1
    N.nft(N.xray_guard(bindings))
    server=start(base/'entry.json',raw)
    for _ in range(40):
        if request(1)=='1/1':break
        time.sleep(.1)
    else:raise AssertionError('VLESS did not use the shared rule')
    assert request(2) is None and request(1)=='1/1'
    stop(server)
    print('PASS 10 000 names, VLESS shared exit and personal block',flush=True)
    st['domainRouting']=custom
    for disabled,want in (([],['1/1','1/2']),([1],['2/2','2/2']),([1,2],[None,None]),([],['1/1','1/2'])):
        for n in (1,2):st['nodes'][str(n)]['disabled']=n in disabled
        raw,bindings=N.xray_config(st,rows,peers)
        assert not set(bindings).intersection(disabled)
        N.nft(N.xray_guard(bindings))
        server=start(base/'entry.json',raw)
        assert [request(1),request(2)]==want
        assert request(1,'8.8.4.2')==(None if 1 in disabled else '1/2')
        stop(server)
    st['domainRouting']=policy
    print('PASS VLESS independent switch, immediate fallback, DNS, all off and re-enable',flush=True)
    N.R.route=lambda *_:('mpawg3','8.8.9.9')
    import panel_https
    panel_https.xray(base,st,rows,peers,start,request)
    direct=dict(st,domainRouting=dict(policy,default='direct',unknown='direct'))
    # The hand-off makes the final decision on the other side of sing-box.
    # A shared rule must still keep both owners and both directions separate.
    with patch.multiple(N,ROOT=base,B=Path(S).parent,panel_address=lambda:None,
                        history=N.TrafficHistory(base/'guard.sqlite3')), \
         patch.dict(sys.modules,transfer=types.SimpleNamespace(open_xray=lambda s:rows)):
        try:
            N.sync_xray(dict(direct,xray=True),peers)
            assert request(1)=='3/1' and tls_request(2,'example.org','ech')=='2/2'
            def get(owner,via):
                return sum(sum(v) for v in N.history.chart('hour',owner*24,via)['bins'] if v)
            key=N.traffic_keys(st)['exit2']
            for _ in range(60):
                time.sleep(.05)
                N.history.flush()
                if get('a','direct') and get('b',key):break
            assert get('a','direct') and get('b',key)
            assert get('b','direct')==0 and get('a',key)==0
            assert get('a','')==get('a','direct') and get('b','')==get('b',key)
            print('PASS Xray, прямой выход и защищённый путь по клиентам без двойного учёта')
        finally:N.stop_xray()
    raw,bindings=N.xray_config(direct,rows,peers)
    N.nft(N.xray_guard(bindings))
    try:
        raw=N.http_start([],raw,direct_unknown=True,bindings=bindings)
        assert N._xray_http is not None
        N._xray_proc=start(base/'entry.json',raw)
        for i in (1,2):
            for host,octet in [('example.org',i),('8.8.4.2',2)]:
                log.write_text('')
                for mode in ('http','plain','ech','no-sni'):
                    via=3 if mode in ('http','plain') else i
                    got=request(i,host) if mode=='http' else tls_request(i,host,mode)
                    assert got==f'{via}/{octet}',(i,host,mode,got,log.read_text())
                assert log.read_text()==(str(i)*4 if host=='example.org' else ''),log.read_text()
                print('PASS VLESS, HTTP/visible SNI direct, ECH/no SNI via gateway',i,host,flush=True)
    finally:N.stop_xray()
    fallback=dict(custom,default='chain:4,direct',confirmed='client',rules=[
        dict(list='site',client='a'*24,target='block',enabled=False),
        dict(list='site',client='',target='node:2')])
    state=dict(st,nodes={**st['nodes'],'4':dict(disabled=True)},domainRouting=fallback)
    for n in (1,2):N.health.record(n,state['nodes'][str(n)],True)
    for personal,shared,expected in [(False,True,['2/1','2/2']),(False,False,['3/1','3/2']),(True,False,[None,'3/2'])]:
        fallback['rules'][0]['enabled']=personal
        fallback['rules'][1]['enabled']=shared
        raw,bindings=N.xray_config(state,rows,peers)
        N.nft(N.xray_guard(bindings))
        try:
            raw=N.http_start([],raw,direct_unknown=False,bindings=bindings)
            N._xray_proc=start(base/'entry.json',raw)
            assert [request(1),request(2)]==expected
            if not (personal or shared):
                assert tls_request(1,'example.org','ech')=='1/1'
                assert request(2,'8.8.4.2')=='2/2'
        finally:N.stop_xray()
    print('PASS Xray, выключение правил, прямой резерв, ECH и независимый DNS',flush=True)
    for t in (30,60,90):clock[0]=t;record([2])
    stage(['1/2','2/2'])
    for t in (120,150,180):clock[0]=t;record([])
    stage([None,None])
    for t in (210,240,270,300,330):clock[0]=t;record([1])
    stage(['1/1',None])
    # Automatic mode allows the second owner's DNS to use exit 1 without
    # changing either HTTP path. This also covers upgrade from an empty list.
    del policy['dns']
    stage(['1/1','2/1'])
    policy['dns']=dict(mode='auto')
    stage(['1/1','2/1'])
    for t in (360,390,420):clock[0]=t;record([])
    stage([None,None])

try:
    with tempfile.TemporaryDirectory() as temp:test(Path(temp))
finally:
    for p in reversed(children):stop(p)
