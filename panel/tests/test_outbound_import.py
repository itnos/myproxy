"""Offline import checks using only synthetic profiles, test addresses and fake HTTPS."""
import base64,copy,json,os,secrets,socket,subprocess,sys,tempfile,uuid,zlib
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import exit_profile as E

def rejected(fn,value):
    try:fn(value)
    except ValueError as exc:
        assert 'private-string' not in str(exc) and '://' not in str(exc)
    else:raise AssertionError('unsafe or incompatible input accepted')

def b64(value):
    return base64.b64encode(value).decode()

def url_b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')

def awg():
    conf=f'''# test
[Interface]
Address = 10.9.1.30/24, fd00::2/128
PrivateKey = {b64(secrets.token_bytes(32))}
DNS = 1.1.1.1
MTU = 1350
Jc = 4
Jmin = 32
Jmax = 700
H1 = 44-78
RandomTrailers = on
HeaderProtectionKey = {b64(secrets.token_bytes(32))}
ContentPaddingAddition = 8-80
I1 = <b 0x0102><r 8><rc 4><rd 10><t>
[Peer]
PublicKey = {b64(secrets.token_bytes(32))}
PresharedKey = {b64(secrets.token_bytes(32))}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.org:51820
PersistentKeepalive = 25-35
'''
    rec,=E.parse_outbounds(conf)
    assert rec['kind']=='awg' and rec['port']==51820 and rec['config']['address']=='10.9.1.30'
    assert not {'DNS','Address','MTU'} & rec['config']['interface'].keys()
    assert rec['config']['peer']['AllowedIPs']=='0.0.0.0/0'
    assert 'Endpoint' not in rec['config']['peer']
    assert E.parse_outbounds(conf.replace('vpn.example.org','[2606:4700:4700::1111]'))[0]['host']=='2606:4700:4700::1111'
    assert E.parse_outbounds(conf.replace('0.0.0.0/0','0.0.0.0/1,128.0.0.0/1'))
    for invalid in (conf+'[Peer]\n',conf+'PostUp = private-string\n',conf+'Table = main\n',
                    conf.replace('Jmin = 32','Jmin = -4'),conf.replace('<r 8>','<r 90000>'),
                    conf.replace('0.0.0.0/0','0.0.0.0/1'),conf.replace('vpn.example.org','127.0.0.1')):
        rejected(E.parse_outbounds,invalid)
    bad=copy.deepcopy(rec)
    bad['config']['interface']['PreUp']='private-string'
    rejected(E.validate_outbound,bad)
    bad=copy.deepcopy(rec)
    bad['config']['peer']['PersistentKeepalive']='5\nPostUp = private-string'
    rejected(E.validate_outbound,bad)
    raw=json.dumps(dict(description='Тест',containers=[dict(awg=dict(last_config=json.dumps(dict(config=conf))))])).encode()
    packed=len(raw).to_bytes(4,'big')+zlib.compress(raw)
    other,=E.parse_outbounds('vpn://'+url_b64(packed))
    assert other['label']=='Тест' and other['config']==rec['config']
    rejected(E.parse_outbounds,'vpn://'+url_b64(packed+b'x'))
    rejected(E.parse_outbounds,'vpn://'+url_b64((24).to_bytes(4,'big')+zlib.compress(b'a'*500000)))
    print('PASS WG, AWG, vpn://, no hooks, second peer, narrower routes or inflated payload')

def xray():
    key=str(uuid.uuid4())
    other=str(uuid.uuid4())
    pk=url_b64(secrets.token_bytes(32))
    vless=f'vless://{key}@vpn.example.org:443?security=tls&type=ws&host=ws.example.org&path=%2Fx&fp=chrome#WS'
    reality=f'vless://{key}@r.example.org:443?security=reality&flow=xtls-rprx-vision&sni=ws.example.org&pbk={pk}&sid=0123#Reality'
    trojan='trojan://private-string@grpc.example.org:443?type=grpc&serviceName=Tunnel#Test'
    http='trojan://private-string@up.example.org:443?type=httpupgrade&path=%2Fws#Upgrade'
    vmess='vmess://'+b64(json.dumps(dict(v='2',ps='VM',add='vpn.example.org',port='443',id=key,aid='0',
                                              net='ws',type='none',host='ws.example.org',path='/ws',tls='tls')).encode())
    ss='ss://'+url_b64(b'aes-256-gcm:private-string')+'@ss.example.org:8388#SS'
    legacy='ss://'+url_b64(b'aes-256-gcm:private-string@ss.example.org:8388')+'#SS'
    links='\r\n'.join([vless,reality,trojan,http,vmess,ss,legacy])
    rows=E.parse_outbounds(links)
    assert len(rows)==6
    assert E.parse_outbounds(b64(links.encode()))==rows
    assert E.parse_outbounds(vless.replace(key,other))[0]['uid']==rows[0]['uid']
    assert rows[0]['config']['transport']==dict(type='ws',path='/x',headers=dict(Host='ws.example.org'))
    assert rows[1]['config']['tls']['reality']['public_key']==pk
    assert rows[2]['config']['transport']['service_name']=='Tunnel'
    assert rows[-1]['config']['method']=='aes-256-gcm'
    for value in (vless.replace('tls','none'),vless.replace('ws&host','xhttp&host'),
                  vless.replace('tls','tls&allowInsecure=1'),vless.replace('vpn.example.org','localhost'),
                  vless.replace('vpn.example.org','10.1.0.1'),vless.replace('vpn.example.org','[::ffff:127.0.0.1]'),
                  vless.replace('vpn.example.org','0x7f000001'),vless.replace('vpn.example.org','127.1'),
                  reality.replace('0123','01234'),reality.replace(pk,'no-key'),ss.replace('#','?plugin=evil#'),
                  trojan.replace('Tunnel','Tunnel%0aHeader'),vless+'\n'+vless.replace(key,other)):
        rejected(E.parse_outbounds,value)
    for extra in ({'bind_interface':'eth0'},{'detour':'direct'},{'server':'127.0.0.1'},{'type':'direct'}):
        bad=copy.deepcopy(rows[0])
        bad['config'].update(extra)
        rejected(E.validate_outbound,bad)
    bad=copy.deepcopy(rows[0])
    bad['config']['tls']['certificate_path']='/etc/private-string'
    rejected(E.validate_outbound,bad)
    first=dict(protocol='vless',tag='first',settings=dict(vnext=[
        dict(address='ws.example.org',port=443,users=[dict(id=key,encryption='none')])]),
        streamSettings=dict(network='ws',security='tls',wsSettings=dict(path='/ws',host='ws.example.org'),
                            tlsSettings=dict(serverName='ws.example.org',alpn=['http/1.1'])))
    second=dict(protocol='trojan',tag='second',settings=dict(servers=[
        dict(address='vpn.example.org',port=443,password='private-string')]),
        streamSettings=dict(network='tcp',security='tls'))
    chained=copy.deepcopy(first)
    chained['streamSettings']['sockopt']=dict(dialerProxy='proxygpt-loop')
    blocked=copy.deepcopy(first)
    blocked['streamSettings']['tlsSettings']['allowInsecure']=True
    raw=dict(remarks='Выход',routing={'rules':[{'outboundTag':'direct'}]},inbounds=[dict(listen='0.0.0.0')],
             outbounds=[first,second,chained,dict(first,tag='proxygpt'),dict(first,tag='mp-receiver'),
                        dict(protocol='loopback'),dict(protocol='freedom'),dict(protocol='blackhole'),blocked])
    parsed=E.parse_outbounds(json.dumps([raw]))
    assert [r['label'] for r in parsed]==['Выход · first','Выход · second']
    assert all(not {'inbounds','routing','outbounds','listen','dialerProxy'} & r['config'].keys() for r in parsed)
    for bad in (chained,blocked,dict(protocol='freedom')):rejected(E.parse_outbounds,json.dumps(bad))
    print('PASS Xray URI, base64, JSON, multi-server ProxyGPT, identity, untrusted restore')
    return rows+parsed

def https():
    for url in ('http://vpn.example.org','https://user@vpn.example.org/','https://[::1]/','https://1.1.1.1:99',
                'https://127.0.0.1/','https://vpn.example.org/#fragment','https://vpn.example.org\\#'):
        rejected(E.subscription_url,url)
    url='https://vpn.example.org/private-string'
    def answers(*addrs):
        return [(socket.AF_INET,socket.SOCK_STREAM,6,'',(addr,0)) for addr in addrs]
    with patch.object(E,'_local_ips',return_value={E.ip.ip_address('8.8.8.8')}):
        for addr in ('127.0.0.1','169.254.169.254','10.1.0.1','8.8.8.8','224.0.0.1','::1','fd00::1','::ffff:127.0.0.1'):
            with patch.object(socket,'getaddrinfo',return_value=answers('1.1.1.1',addr)),patch.object(socket,'socket') as sock:
                rejected(E.subscription_text,url)
                sock.assert_not_called()
        with patch.object(socket,'getaddrinfo',return_value=answers('1.1.1.1')) as dns, \
             patch.object(socket,'socket') as sock, patch('http.client.HTTPSConnection') as https:
            conn=https.return_value
            def request(method,path,headers):conn._create_connection((),4)
            conn.request.side_effect=request
            response=conn.getresponse.return_value.__enter__.return_value
            response.length=None
            response.status=200
            response.getheader.return_value='identity'
            response.read1.side_effect=[b'input',b'']
            assert E.subscription_text(url)=='input'
            https.assert_called_once_with('vpn.example.org',443,timeout=8)
            sock.return_value.connect.assert_called_once_with(('1.1.1.1',443))
            assert dns.call_count==1
            response.status=302
            response.getheader.return_value='http://127.0.0.1/'
            rejected(E.subscription_text,url)
            assert dns.call_count==2
            response.status=200
            response.getheader.return_value='identity'
            response.length=E._MAX_SOURCE+1
            rejected(E.subscription_text,url)
    print('PASS pinned public HTTPS, redirects, mixed DNS, local hosts and size limits')

def binary_check(records):
    binary=os.environ.get('MYPROXY_TEST_SING_BOX')
    if not binary:return
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'test.json'
        outs=[dict(r['config'],server='1.1.1.1',tag='node'+str(i)) for i,r in enumerate(records)]
        path.write_text(json.dumps(dict(outbounds=outs)))
        subprocess.run([binary,'check','-c',str(path)],check=True)
        print('PASS sing-box check',len(outs),'synthetic outbounds')

if __name__=='__main__':
    awg()
    rows=xray()
    https()
    binary_check(rows)
