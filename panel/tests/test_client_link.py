"""Disposable AWG client integration test in a dedicated offline container only."""
import base64,hashlib,json,os,re,subprocess as sp,sys,tempfile,time,zlib
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base))
import network as N, control as C, transfer as T, reverse as P
R=N.R
assert __debug__ and Path('/.dockerenv').exists() and not R.cmd('ip','route','show','default')
assert set(line.split(':')[1].strip() for line in R.cmd('ip','-o','link','show','up').splitlines())=={'lo'}
B=base/'bin'
for f,digest in R.HASH.items():assert hashlib.sha256((B/f).read_bytes()).hexdigest()==digest
awg=(B/'musl',B/'awg')
procs=[]
def start(name):
    proc=sp.Popen([B/'amneziawg-go','-f',name],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    procs.append(proc)
    for i in range(100):
        if R.cmd(*awg,'show',name,'public-key',soft=True) is not None:break
        time.sleep(.05)
    assert proc.poll() is None
    R.cmd('ip','link','set',name,'up')
def apply(name,config):
    text='\n'.join(line for line in config.splitlines() if not line.startswith(('Address = ','DNS = ')))+'\n'
    R.cmd(*awg,'setconf',name,'/dev/stdin',data=text,masked=True)
def execute(*args,**kw):
    if args[0]!='docker':return R.cmd(*args,**kw)
    body=args[3:] if args[2]==N.CT else args[4:]
    return R.cmd(*(awg+body[1:] if body[0]=='awg' else body),**kw)
def test(temp):
    N.CT='amnezia-awg2';N.AWGIF='mpserver';N.CONFNAME='awg0.conf';N.FOLDER=str(temp)
    N.ROOT=temp;N.CONF=temp/'routes.json';N.LEG=temp/'none';N.B=B;N.OUTSIDE=N.INSIDE=51829
    N.cmd=T.cmd=execute
    N.apply=lambda st:N.read_peers()
    C.U.running=lambda:False
    R.D=temp
    R.put(temp/'awg',f'#!/bin/sh\nexec "{awg[0]}" "{awg[1]}" "$@"\n',0o700)
    os.environ['PATH']=str(temp)+':'+os.environ['PATH']
    R.put(temp/'gateway','127.0.0.1')
    N.save(dict(rev=1,nodes={},rules={},active={},default=None,next=1))
    sk,pk=P.keypair()
    R.put(temp/'private',sk)
    shared=P.shared()
    head=R.render(dict(port=N.INSIDE,transport='reverse4',role='ru'),pk,shared).split('[Peer]')[0]
    conf=head+'Address = 10.8.1.0/24\n'
    for f,text in zip(T.FILES,[conf,'[]',sk,pk,shared.splitlines()[0]]):R.put(temp/f,text)
    start(N.AWGIF)
    apply(N.AWGIF,conf)
    def request(op,**q):return C.run(dict(rev=N.settings()['rev'],op=op,**q))
    profile=request('client_add',name='CZ-Tablet')
    item=N.client_rows(N.settings())[0]
    assert item['name']=='CZ-Tablet' and item['address']=='10.8.1.1'
    def handshake(iface,conf):
        start(iface)
        apply(iface,conf)
        for i in range(150):
            if int(R.cmd(*awg,'show',N.AWGIF,'latest-handshakes').split()[-1])>0:break
            time.sleep(.05)
        else:raise AssertionError('no handshake')
    handshake('mpclient',profile['conf'])
    print('PASS genuine AWG handshake using newly generated router .conf')
    args=dict(ref=item['ref'],previous=item['name'],address=item['address'])
    renewed=request('client_prepare',**args)
    assert [N._ref(k) for k in T.runtime_profiles()]==[item['ref']]
    payload=base64.urlsafe_b64decode(renewed['vpn'][6:]+'===')
    config=json.loads(zlib.decompress(payload[4:]))['containers'][0]['awg']
    guest=json.loads(config['last_config'])
    request('client_rotate',confirm=item['name'],**args,**renewed['replacement'])
    assert T.runtime_profiles()=={guest['client_pub_key']:item['address']}
    handshake('mpnext',guest['config'])
    print('PASS same-address rotation, genuine AWG handshake with config decoded from vpn URL')
    args.update(ref=N._ref(guest['client_pub_key']))
    request('client_delete',confirm=item['name'],**args)
    assert not T.runtime_profiles() and not N.client_rows(N.settings())
    print('PASS removal from active AWG interface, file and shared Amnezia table')
try:
    with tempfile.TemporaryDirectory() as tmp:test(Path(tmp))
finally:
    for p in procs:
        if p.poll() is None:p.terminate();p.wait(timeout=4)
