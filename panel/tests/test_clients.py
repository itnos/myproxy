"""Offline checks for shared Amnezia peers, both formats, HTTPS and port rules."""
import base64,copy,json,os,struct,tempfile,zlib
from pathlib import Path
from unittest.mock import patch
import test_settings as lab
import ingress as I
N,P,T,C=lab.N,lab.P,lab.T,lab.C
read_peers=N.read_peers

def load_lab(root):
    st,events,clients,files=lab.fixture(root)
    I.ROOT=root;I.NGINX=root/'nginx'
    (I.NGINX/'conf.d').mkdir(parents=True)
    N.CT='amnezia-awg2';N.INSIDE=50501;N.OUTSIDE=51001
    base=Path(__file__).resolve().parents[1]
    content=(base/'nginx-ip.in').read_text().replace('@IP@',P.gateway())
    (I.NGINX/'conf.d/myproxy-ip.conf').write_text('# myproxy-ip '+P.gateway()+'\nserver { listen 80; }\n'+content)
    params=('Jc = 4\nJmin = 10\nJmax = 32\nS1 = 11\nS2 = 20\nS3 = 12\nS4 = 15\n'
            'H1 = 2101-2111\nH2 = 3101-3111\nH3 = 4101-4111\nH4 = 5101-5111\n'
            'HeaderProtectionKey = '+lab.key()+'\nRekeyAfterTime = 120\nRekeyTimeout = 4\n'
            'RejectAfterTime = 180\nKeepaliveTimeout = 10\nMaxHandshakeAttempts = 8\n'
            'RandomTrailers = true\nDisableCookies = false\n# I1 = <b 0x012a>\n')
    files[T.FILES[0]]=files[T.FILES[0]].replace('[Peer]',params+'[Peer]',1)
    current=[files]
    T.live_files=lambda:copy.deepcopy(current[0])
    active=lab.profile_lab(current)
    N.FOLDER='/opt/amnezia/awg';N.CONFNAME='awg0.conf'
    N.read_peers=read_peers
    def read(*args,**kwargs):
        if args[0]!='docker':return None
        if args[3:6]==('sh','-c',N._READ_PEERS):
            allowed=T.cmd('docker','exec',N.CT,'awg','show',N.AWGIF,'allowed-ips',masked=True)
            return current[0]['clientsTable']+'\0'+allowed+'\0ok'
        if args[3:6]==('sh','-c',N._READ_STATS):return '\0'.join(['','0','','0'])
        raise AssertionError('unexpected call')
    N.cmd=read
    return current,active,events

def request(op,**kw):
    return C.run(dict(op=op,rev=N.settings()['rev'],**kw))
def decode(payload):
    return base64.urlsafe_b64decode(payload+'='*(-len(payload)%4))
def check_profile(result,files):
    assert result['vpn'].startswith('vpn://')
    parts=[]
    for i,part in enumerate(result['qr']):
        chunk=decode(part)
        assert struct.unpack('>hBBI',chunk[:8])==(1984,len(result['qr']),i,len(chunk)-8)
        assert 0<len(chunk)-8<=850
        parts.append(chunk[8:])
    data=decode(result['vpn'][6:])
    assert data==b''.join(parts)
    raw=zlib.decompress(data[4:])
    assert struct.unpack('>I',data[:4])[0]==len(raw)
    info=json.loads(raw)
    assert info['format_version']==1 and info['defaultContainer']==info['containers'][0]['container']=='amnezia-awg2'
    assert not {'userName','password','port','credentials','privateKey'}.intersection(info)
    protocol=info['containers'][0]['awg'];client=json.loads(protocol['last_config'])
    assert protocol['protocol_version']=='3.1' and protocol['I1']==client['I1']=='<b 0x012a>'
    assert protocol['HeaderProtectionKey']==T.fields(files[T.FILES[0]])['HeaderProtectionKey']
    assert client['config']==result['conf'] and client['client_ip']==result['address']
    assert all(x in result['conf'] for x in ['I1 = <b 0x012a>','AllowedIPs = 0.0.0.0/0, ::/0','PersistentKeepalive = 25-35'])
    assert client['server_pub_key']==files[T.FILES[3]].strip() and client['psk_key']==files[T.FILES[4]].strip()
    assert str(client['port'])==protocol['port'] and client['hostName']==info['hostName']
    assert result['endpoint']==info['hostName']+':'+protocol['port']
    assert 'Endpoint = '+result['endpoint']+'\n' in result['conf']
    assert lab.public(client['client_priv_key'])==client['client_pub_key']==client['clientId']
    assert files[T.FILES[2]].strip() not in raw.decode() and files[T.FILES[2]].strip() not in result['conf']
    assert client['client_priv_key'] not in json.dumps(files) and client['client_priv_key'] not in json.dumps(N.settings())
    return client
def rejected(fn,*args,**kwargs):
    try:fn(*args,**kwargs)
    except (I.Stop,P.PairError,C.Reject):return
    raise AssertionError('expected refusal')

def full_access(root):
    files,runtime,events=load_lab(root)
    before=(T.live_files(),N.settings(),copy.deepcopy(runtime))
    gateway=P.gateway()
    secret='synthetic-'+os.urandom(20).hex()
    req=dict(op='amnezia_admin',expectedIP=gateway,rev=N.settings()['rev'],port=2222,user='root',
             kind='password',credential=secret)
    def docker(*args,**kw):
        assert args[:3]==('docker','exec',N.CT) and kw['masked']
        if args[3]=='awk':
            assert args[-1]==T.destination(T.FILES[0])
            return files[0][T.FILES[0]].split('[Peer]')[0]
        assert args[3:]==('awg','show',N.AWGIF,'listen-port')
        return '50501'
    def verify(ssh):
        assert ssh==dict(op='verify_admin',host=gateway,port=2222,user='root',
                         kind='password',password=secret,hostPins=['local'])
        return {'adminVerified':True}
    with patch.object(C,'local_ssh_pins',return_value=['local']) as pins, \
         patch.object(C,'ssh_attempt',side_effect=verify) as attempt,patch.object(T,'cmd',side_effect=docker) as read, \
         patch.object(C,'user_ssh',side_effect=AssertionError('unexpected SSH fallback')):
        for change in [dict(expectedIP='1.1.1.1'),dict(host='1.1.1.1'),dict(rev=0),dict(port=True),
                       dict(credential=''),dict(user='root;'),dict(via='auto'),dict(hostPins=['other']),dict(kind='agent')]:
            rejected(C.run,dict(req,**change))
        pins.assert_not_called()
        attempt.assert_not_called()
        attempt.side_effect=C.Reject('denied')
        rejected(C.run,dict(req))
        attempt.assert_called_once()
        read.assert_not_called()
        attempt.side_effect=verify
        result=C.run(dict(req))
        assert set(result)=={'hostName','container','awg','userName','port'}
        assert result['hostName']==gateway and result['userName']=='root' and result['port']==2222
        awg=result['awg']
        assert result['container']=='amnezia-awg2' and awg['port']=='51001' and awg['protocol_version']=='3.1'
        assert awg['subnet_address']=='10.8.1.0' and awg['subnet_cidr']=='24' and awg['I1']=='<b 0x012a>'
        assert all(x not in json.dumps(result) for x in (secret,'last_config','PrivateKey','[Peer]',files[0][T.FILES[2]],files[0][T.FILES[4]]))
        with patch.object(N,'CT','custom-container'):rejected(C.run,dict(req))
        with patch.object(N,'INSIDE',50502):rejected(C.run,dict(req))
        with patch.object(N,'settings',side_effect=[before[1],dict(before[1],rev=req['rev']+1)]):
            rejected(C.run,dict(req))
    assert (T.live_files(),N.settings(),runtime)==before and not events
    assert not any(secret.encode() in path.read_bytes() for path in root.rglob('*') if path.is_file())
    with patch.dict(os.environ,MP_IP=gateway),patch.object(C,'cmd',return_value='[]') as config:
        rejected(C.local_ssh_pins,gateway,2222)
        config.assert_called_once_with('ip','-j','-4','addr','show',timeout=4)
    interface=json.dumps([{'addr_info':[{'local':gateway}]}])
    with patch.object(C,'cmd',side_effect=[interface,'port 2222\nhostkey /tmp/not-trusted']*2):
        rejected(C.local_ssh_pins,gateway,22)
        rejected(C.local_ssh_pins,gateway,2222)
    public=os.urandom(32)
    with patch.object(C,'cmd',side_effect=[interface,'port 2222\nhostkey /etc/ssh/ssh_host_ed25519_key']), \
         patch.object(C,'Path') as path:
        pub=path.return_value
        pub.is_symlink.return_value=False
        pub.stat.return_value=os.stat_result((0o100644,0,0,1,0,0,100,0,0,0))
        pub.read_bytes.return_value=b'ssh-ed25519 '+base64.b64encode(public)+b' comment'
        assert C.local_ssh_pins(gateway,2222)==['SHA256:'+base64.b64encode(C.hashlib.sha256(public).digest()).decode().rstrip('=')]
        path.assert_called_once_with('/etc/ssh/ssh_host_ed25519_key.pub')
    print('PASS Amnezia full access uses the ingress only, requires verified login, no peer, credential, routing or disk changes')
    # Simulate the independent peer added by the app on the first connection.
    # MyProxy must observe it, keep the existing peers and allocate the next IP.
    key=lab.public(lab.key())
    files[0][T.FILES[0]]+=f'[Peer]\nPublicKey = {key}\nAllowedIPs = 10.8.1.5/32\n'
    rows=json.loads(files[0]['clientsTable'])
    rows.append(dict(clientId=key,userData=dict(clientName='Phone')))
    files[0]['clientsTable']=json.dumps(rows)
    runtime[key]='10.8.1.5'
    assert any(r['ref']==N._ref(key) for r in N.client_rows(N.settings()))
    guest=request('client_add',name='CZ-Another')
    assert guest['address']=='10.8.1.6'
    assert runtime=={**before[2],key:'10.8.1.5',check_profile(guest,files[0])['client_pub_key']:'10.8.1.6'}
    assert json.loads(files[0]['clientsTable'])[:-1]==rows
    archive=request('export',format='json')['archive']
    assert secret not in archive and key in archive
    print('PASS independent Amnezia peer, next free IP, unchanged earlier clients, no admin SSH secret in backup')

def clients(root):
    files,runtime,events=load_lab(root)
    before=T.live_files()
    assert len(N.client_rows(N.settings()))==4
    assert all(row['entry'] is None for row in N.client_rows(N.settings()))
    rejected(request,'client_add',name='IL-A')
    rejected(request,'client_add',name='Name\n[Peer]')
    assert before==T.live_files()
    created=request('client_add',name='CZ-Tablet')
    client=check_profile(created,files[0])
    assert created['endpoint']==P.gateway()+':51001' and created['address']=='10.8.1.5'
    key=client['client_pub_key']
    row=json.loads(files[0]['clientsTable'])[-1]
    assert row['clientId']==key and row['userData']['clientName']=='CZ-Tablet' and row['userData']['creationDate']
    assert runtime[key]==client['client_ip']
    item=N.client_rows(N.settings())[-1]
    assert item['serverId']=='3' and item['ref']==N._ref(key)
    assert item['entry']==created['endpoint']
    print('PASS shared table, new /32, key pair, guest-only vpn URL, QR sequence, router configuration and AWG fields')
    # Simulate a change made in the official app while the browser was open.
    q=dict(ref=item['ref'],previous=item['name'],address=item['address'])
    domains=dict(enabled=False,default='client',unknown='client',
                 lists=[dict(id='test',name='Test',domains=['example.org'],subdomains=True)],
                 rules=[dict(client=q['ref'],list='test',target='node:1')])
    N.save(dict(N.settings(),domainRouting=domains))
    rows=json.loads(files[0]['clientsTable'])
    rows[-1]['userData'].update(clientName='IL-Changed',extra='keep')
    files[0]['clientsTable']=json.dumps(rows)
    rejected(request,'client_pause',**q)
    q['previous']='IL-Changed'
    assert N.client_rows(N.settings())[-1]['serverId']=='1'
    assert N.client_rows(N.settings())[-1]['entry']==created['endpoint']
    conf=files[0][T.FILES[0]]
    request('client_rename',name='CZ-New',**q)
    q['previous']='CZ-New'
    assert N.settings()['domainRouting']==domains
    assert json.loads(files[0]['clientsTable'])[-1]['userData']['extra']=='keep'
    assert N.assignments(N.settings(),N.read_peers())[q['address']]==3
    request('client_pause',**q)
    assert N.client_rows(N.settings())[-1]['paused']
    assert N.assignments(N.settings(),N.read_peers())[q['address']] is None and key in runtime
    assert q['address'] not in N.classifier(N.assignments(N.settings(),N.read_peers()))
    data=T.serial(N.settings())
    restored=T.with_client_state({},data,[q['ref']])
    assert restored['paused']==[q['ref']] and T.with_client_state({},data,[])=={}
    assert restored['clientEntries']=={q['ref']:created['endpoint']}
    request('client_resume',**q)
    assert N.assignments(N.settings(),N.read_peers())[q['address']]==3
    assert conf==files[0][T.FILES[0]]
    request('client_pause',**q)
    prev=T.live_files()
    N.save(dict(N.settings(),endpoint=dict(domain='new.example.com',useVPN=True)))
    preview=request('client_prepare',**q)
    assert preview['endpoint']=='new.example.com:51001'
    assert N.client_rows(N.settings())[-1]['entry']==created['endpoint']
    changed=check_profile(preview,prev)
    token=preview['replacement']
    assert changed['client_pub_key']==token['public'] and changed['client_priv_key']!=client['client_priv_key']
    assert changed['client_ip']==item['address'] and key in runtime and T.live_files()==prev
    confirm=dict(q,confirm=q['previous'],**token)
    for bad in [dict(public=lab.public(lab.key())),dict(token='x'),dict(until=0),dict(confirm='')]:
        rejected(request,'client_rotate',**dict(confirm,**bad))
    with patch.object(N,'save',side_effect=OSError('disk full')):
        rejected(request,'client_rotate',**confirm)
    assert T.live_files()==prev and key in runtime and token['public'] not in runtime
    assert N.settings()['clientEntries']=={q['ref']:created['endpoint']}
    request('client_rotate',**confirm)
    rejected(request,'client_rotate',**confirm)
    assert key not in runtime and len(runtime)==5
    key=token['public']
    assert runtime[key]==q['address'] and N.client_rows(N.settings())[-1]['paused']
    q['ref']=N._ref(key)
    assert N.settings()['domainRouting']['rules'][0]['client']==q['ref']
    assert N.settings()['clientEntries']=={q['ref']:preview['endpoint']}
    request('client_resume',**q)
    assert N.assignments(N.settings(),N.read_peers())[q['address']]==3
    print('PASS inactive replacement, tamper/expiry checks, same address, preserved pause, rollback and replay rejection')
    rejected(request,'client_delete',confirm='wrong',**q)
    old=T.live_files()
    with patch.object(N,'save',side_effect=OSError('disk full')):
        rejected(request,'client_delete',confirm='CZ-New',**q)
    assert T.live_files()==old and key in runtime
    request('client_delete',confirm='CZ-New',**q)
    assert N.settings()['domainRouting']==dict(domains,rules=[])
    assert not N.settings().get('clientEntries')
    assert key not in runtime and len(runtime)==4 and key not in json.dumps(T.live_files())
    assert T.profile_parts(T.live_files())[1].keys()==T.profile_parts(before)[1].keys()
    assert T.protocol('S3 = 0\nH4 = 120-150\n')[1]=='2'
    assert T.protocol('# I1 = <r 5>\n')[1]=='1.5'
    print('PASS app edits, stale data, rename without private key, pause/resume, delete confirmation and rollback')
    assert len(events)>0

def live_stats(root):
    load_lab(root)
    peers=N.read_peers()
    addr,(name,ref)=next(iter(peers.items()))
    key=N._named_peers()[addr][1]
    rev=N.settings()['rev']
    roster=(rev,C.time.monotonic(),peers)
    meter=N.ClientUsage()
    with patch.object(N,'usage',meter),patch.object(C,'_client_roster',roster),patch.object(N,'status',return_value=None):
        def read():
            return request('server_status',includeClients=True)
        assert read()['clientStats'] is None
        assert 'clientStats' not in request('server_status')
        assert 'clientStats' not in C.run(dict(op='server_status',rev=rev-1,includeClients=True))
        meter.amnezia(ref,(60,90),100)
        with patch.object(N,'_peer_stats',return_value=({key:(80,120)},{key:(101,)})):
            meter.poll()
        meter.xray(ref,5,6,119)
        with patch.object(N,'_named_peers') as names,patch.object(meter,'poll') as poll,patch.object(N,'apply') as apply:
            status=read()
            data=status['clientStats'][ref]
            assert data['name']==name and data['address']==addr
            assert data['uploadBytes']==85 and data['downloadBytes']==126
            for k in ('today','month'):
                part=data['periods'][k]
                assert part['uploadBytes']==25 and part['downloadBytes']==36
                assert part['amnezia']['downloadBytes']==30 and part['xray']['downloadBytes']==6
            assert data['lastSeen']==119 and data['amnezia']['lastSeen']==101 and data['xray']['lastSeen']==119
            assert status['clientsAt']<=status['observedAt'] and key not in json.dumps(status)
            assert read()['clientStats']==status['clientStats']
            with patch.object(C,'_client_roster',(rev,C.time.monotonic()-40,peers)):
                assert read()['clientStats'] is None
            with patch.object(C,'_client_roster',(rev,C.time.monotonic(),{})):
                assert read()['clientStats']=={}
            with patch.object(meter,'latest',(status['observedAt']-40,meter.latest[1])):
                assert read()['clientStats'] is None
            assert not names.called and not poll.called and not apply.called
    print('PASS обновление клиентов по снимку, Amnezia и Xray, устаревшие данные, без повторного опроса и изменения маршрутов')

def issued(root):
    files,runtime,events=load_lab(root)
    st=N.settings()
    old=copy.deepcopy(files)
    items=N.client_rows(st)
    item=items[0]
    q=dict(ref=item['ref'],previous=item['name'],address=item['address'])
    initial=P.gateway()+':51001'
    st['endpoint']=dict(domain='vpn.example.com',useVPN=True)
    N.save(st)
    entry='vpn.example.com:51001'
    assert not any(c['entry'] for c in N.client_rows(st))
    with patch.object(N,'apply',side_effect=AssertionError('must not apply routes')), \
         patch.object(T,'live_files',side_effect=AssertionError('must not read private files')):
        for bad in [dict(ref=items[1]['ref']),dict(previous='wrong'),dict(address=items[1]['address']),
                    dict(endpoint=initial),dict(endpoint='other.example.com:51001')]:
            rejected(request,'client_issued',**dict(dict(q,endpoint=entry),**bad))
        request('client_issued',**q,endpoint=entry)
        with patch.object(N,'save',side_effect=AssertionError('duplicate')):
            request('client_issued',**q,endpoint=entry)
        assert N.settings()['rev']==st['rev']
        assert N.settings()['clientEntries']=={item['ref']:entry}
        N.save(dict(N.settings(),endpoint=dict(domain='vpn.example.com',useSite=True,useVPN=False)))
        assert N.client_rows(N.settings())[0]['entry']==entry
        rejected(request,'client_issued',**q,endpoint=entry)
        request('client_issued',**q,endpoint=initial)
        assert N.client_rows(N.settings())[0]['entry']==initial
        assert files==old
    other=items[1]['ref']
    data=dict(routes=dict(clientEntries={item['ref']:entry,other:initial}))
    assert T.with_client_state({},data,[other])['clientEntries']=={other:initial}
    assert T.with_client_state({},dict(routes={}),[other])=={}
    assert T.with_client_state(data['routes'],dict(routes={}),[other])['clientEntries']=={item['ref']:entry}
    for bad in ['x',None,'https://vpn.example.com:53','example.com:0','vpn.example.com:65536','1.2.3.999:8000']:
        data['routes']['clientEntries'][other]=bad
        rejected(T.with_client_state,{},data,[other])
    print('PASS per-key endpoints, unknown existing profiles, local export, no private files or route changes, validated restore')

def sites(root):
    files,active,events=load_lab(root)
    I.WEBROOT=root/'webroot';I.WEBROOT.mkdir()
    gateway=P.gateway()
    name='vpn.example.com'
    for bad in ('1.2.3.4','localhost','-example.org','foo.','bad.example;','xn--.org','a.b/','a..b','a.example:443','*.example.org','a.пример'):
        rejected(I.domain_name,bad)
    assert I.domain_name('VPN.Example.com.')==name
    with patch.object(I.socket,'getaddrinfo',return_value=[(0,0,0,0,(gateway,0))]) as resolver:
        I.verify_dns(name,gateway)
        resolver.return_value.append((0,0,0,0,('::1',0)))
        rejected(I.verify_dns,name,gateway)
    for port in (0,53201,65536,False,22):rejected(I.port_number,port,51001)
    assert 'ip daddr '+gateway+' fib daddr type local udp dport 51821 counter dnat to 172.16.0.2:50501' in I.port_rules(gateway,51821,'172.16.0.2',50501)
    before=(I.NGINX/'conf.d/myproxy-ip.conf').read_bytes()
    issued=[];wrong=False
    def system(*args,**kwargs):
        if args[0]=='nft':return None
        if args[0]=='docker':return json.dumps({'50501/udp':[dict(HostPort='51001',HostIp='0.0.0.0')]})
        if args[0]=='systemd-run':
            assert args[-2]=='--site-sync'
            I.configure_site('' if args[-1]=='-' else args[-1])
        elif args[0]=='curl':
            if args[-1].startswith('http://'):
                if wrong:return 'Welcome to nginx!'
                token=I.WEBROOT/args[-1].split('/',3)[3]
                assert token.stat().st_mode&0o004 and token.parent.stat().st_mode&0o001
                return token.read_text()
        else:
            assert args[0]=='/opt/myproxy-acme/bin/certbot'
            host=args[-1]
            assert I.site_name()==host or I.challenge_path().read_text()==I.http_site(host,True)
            assert not list((I.WEBROOT/'.well-known/acme-challenge').iterdir())
            issued.append(host)
        return ''
    def save(site,vpn,port=51001):
        return request('addresses',domain=name if site or vpn else '',useSite=site,useVPN=vpn,port=port)
    with patch.object(I,'cmd',side_effect=system),patch.object(I,'verify_dns'),patch.object(I,'port_free'),patch.object(I.time,'sleep'),patch.object(I,'reload_site'):
        wrong=True
        original=N.settings()
        rejected(save,True,False)
        assert not issued and not I.site_name() and not I.challenge_path().exists()
        assert N.settings()==original and not list((I.WEBROOT/'.well-known/acme-challenge').iterdir())
        wrong=False
        save(True,False)
        assert issued==[name] and not I.challenge_path().exists()
        I.configure_site(name)
        assert issued==[name,name] and not I.challenge_path().exists()
        assert I.site_name()==name and I.endpoint()['host']==gateway
        body=I.site_path().read_text()
        assert 'proxy_set_header Host '+name+';' in body and 'default_server' not in body and 'limit_req_zone' not in body
        assert '/live/mp-web-'+name+'/privkey.pem' in body and 'location = /api/transfer' in body
        wrong=True
        rejected(I.configure_site,'next.example.com')
        assert I.site_path().read_text()==body and not I.challenge_path().exists()
        wrong=False
        I.challenge_path().write_text('foreign config')
        rejected(I.configure_site,'next.example.com')
        assert I.challenge_path().read_text()=='foreign config'
        I.challenge_path().unlink()
        print('PASS exact HTTP-01 token before issuance, previous host, renewal, rollback and foreign site protection')
        with patch.object(I,'reload_site',side_effect=[I.Stop('nginx'),None]):
            rejected(save,False,False)
        assert I.site_name()==name and I.site_path().read_text()==body
        save(False,True,51821)
        assert not I.site_name() and I.endpoint()['host']==name
        assert any('dnat to 172.16.0.2:50501' in str(event) for event in events)
        rejected(request,'client_add',name='CZ-Offline')
        with patch.object(I,'probe',return_value='chain mp_vpn_entry { ip daddr '+gateway+' udp dport 51821 counter }'):
            new=request('client_add',name='IL-Router')
            check_profile(new,files[0])
            assert new['endpoint']==name+':51821'
        save(True,True)
        assert I.endpoint()['site']==I.endpoint()['host']==name
        save(False,False)
        assert I.endpoint()['host']==gateway and not I.site_path().exists()
        assert before==(I.NGINX/'conf.d/myproxy-ip.conf').read_bytes()
        I.site_path().write_text('other')
        rejected(save,True,False)
    print('PASS independent site/VPN switches, DNS, port and HTTPS checks, simulated certificate, rollback and IP fallback')

def move(root):
    files,active,events=load_lab(root)
    st=N.settings()
    st['endpoint']=dict(domain='vpn.example.com',useVPN=True,useSite=True,port=51826)
    st['clientEntries']={r['ref']:'old.example.com:51826' for r in N.client_rows(st)}
    N.save(st)
    password=lab.secrets.token_urlsafe(24)
    archive=request('export',phrase=password)['archive']
    request('settings_reset',confirm='ОЧИСТИТЬ')
    fresh=N.settings()
    assert fresh.pop('endpoint')==st['endpoint']
    assert fresh.pop('clientEntries')==st['clientEntries']
    N.save(fresh)
    key=lab.key()
    files[0]=dict(zip(T.FILES,[f'[Interface]\nAddress = 10.8.1.0/24\nListenPort = 50501\nPrivateKey = {key}\n',
                              '[]',key,lab.public(key),lab.key()]))
    T.write_files=lambda data:files.__setitem__(0,copy.deepcopy(data))
    P.candidates=lambda st:list(range(1,221))
    q=dict(archive=archive,phrase=password)
    with patch.object(I,'set_port',side_effect=I.Stop('occupied')):
        a=request('preview',**q)
        assert not a['canKeep'] and a['oldport']==51826
        rejected(request,'restore',**q,confirm=P.gateway(),token=a['token'],clients=[a['profiles'][0]['id']],keepPort=True)
    with patch.object(I,'set_port') as port:
        a=request('preview',**q)
        assert a['canKeep'] and a['oldDomain']==st['endpoint']['domain']
        reply=request('restore',**q,confirm=P.gateway(),token=a['token'],clients=[a['profiles'][0]['id']],keepPort=True)
        assert reply['port']==51826 and port.call_args.args==(51826,)
        assert N.settings()['endpoint']==dict(domain='vpn.example.com',useSite=False,useVPN=False,port=51826)
        assert N.settings()['clientEntries']=={a['profiles'][0]['id']:'old.example.com:51826'}
    print('PASS migration with optional previous UDP port, conflict refusal, domain off until DNS is ready')

if __name__=='__main__':
    for test in (full_access,clients,live_stats,issued,sites,move):
        with tempfile.TemporaryDirectory() as tmp:test(Path(tmp))
