"""Offline, synthetic TLS and QUIC handshakes. No traffic or stored client data."""
import asyncio,json,os,sys,uuid
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
import hmac
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import network as N

def number(n,size=2):return n.to_bytes(size,'big')
def vector(data,size=2):return number(len(data),size)+data
def hello(ext=b'',name=b'front.example'):
    sni=number(0)+vector(vector(b'\0'+vector(name))) if name else b''
    body=b'\x03\x03'+bytes(32)+b'\0'+vector(b'\x13\x01')+b'\x01\0'+vector(sni+ext)
    return b'\x01'+vector(body,3)
def record(body):return b'\x16\x03\x03'+vector(body)
ech=number(0xfe0d)+vector(b'\0'+bytes(12))
plain=hello()
masked=hello(ech)
bad=[hello(name=None),hello(name=b'192.0.2.1'),hello(name=b'x..test'),hello(name=b'bad\0.example'),
     hello(b'\xff\xce\0\0'),hello(ech),hello(ech+b'\0\x10\0\0'),hello(b'\x00\x00\x00\x00'),
     hello(b'\x00\x0a\x00\x05abc'),hello(b'\x44'),plain+b'\0',plain[:-1],masked[:-1],b'',b'\x02'+plain[1:]]
assert N.clear_hello(plain) and N.clear_hello(hello(b'\x0a\x0a\0\0'))
assert not any(map(N.clear_hello,bad))
assert not any(N.clear_hello(masked[:i]) for i in range(len(masked)))

async def test_reader():
    for msg in [plain,*bad]:
        cut=len(msg)//2
        for packet in (record(msg),record(msg[:cut])+record(msg[cut:])):
            reader=asyncio.StreamReader()
            for b in packet:reader.feed_data(bytes([b]))
            reader.feed_eof()
            ok,buffer=await N.inspect_stream(reader)
            assert ok==(msg==plain) and buffer+await reader.read()==packet
    for packet in (b'',b'\x16\x03',record(masked)[:-3],b'\x16\x03\x03\xff\xff',b'GET /',b'SSH-2.0 local\r\n'):
        reader=asyncio.StreamReader()
        reader.feed_data(packet);reader.feed_eof()
        ok,buffer=await N.inspect_stream(reader)
        assert not ok and buffer+await reader.read()==packet
    reader=asyncio.StreamReader()
    reader.feed_data(record(masked)[:15])
    ok,buffer=await N.inspect_stream(reader)
    reader.feed_data(record(masked)[15:]);reader.feed_eof()
    assert not ok and buffer+await reader.read()==record(masked)
asyncio.run(test_reader())

def initial(body,v2=False,ack=None):
    # Use an independent HKDF implementation to construct a client Initial.
    version=0x6b3343cf if v2 else 1
    salt=bytes.fromhex('0dede3def700a6db819381be6e269dcbf9bd2ed9' if v2 else '38762cf7f55934b34d179ae6a4c80cadccbb7f0a')
    dcid=b'abcdefgh'
    def expand(secret,name,size):
        info=number(size)+vector(b'tls13 '+name,1)+b'\0'
        return HKDFExpand(algorithm=hashes.SHA256(),length=size,info=info).derive(secret)
    secret=expand(hmac.digest(salt,dcid,'sha256'),b'client in',32)
    def key(name,size):return expand(secret,(b'quicv2 ' if v2 else b'quic ')+name,size)
    raw=ack if ack is not None else b'\x06\0'+number(0x4000+len(body))+body
    payload=raw.ljust(1180,b'\0')
    header=(b'\xd1' if v2 else b'\xc1')+number(version,4)+vector(dcid if ack is None else b'new-id',1)+b'\0\0'+number(0x4000+len(payload)+18)+number(7)
    nonce=number(int.from_bytes(key(b'iv',12),'big')^7,12)
    encrypted=AESGCM(key(b'key',16)).encrypt(nonce,payload,header)
    mask=Cipher(algorithms.AES(key(b'hp',16)),modes.ECB()).encryptor().update(encrypted[2:18])
    return bytes([header[0]^(mask[0]&15)])+header[1:-2]+bytes([mask[1],mask[2]^7])+encrypted
for v2 in (False,True):
    good=initial(plain,v2)
    assert N.clear_quic(good)
    assert N.quic_candidate(good)
    greased=bytes([good[0]^0x40])+good[1:]
    assert N.quic_candidate(greased) and not N.clear_quic(greased)
    ack=initial(None,v2,b'\x02\0\0\0\0')
    handshake=(b'\xf0' if v2 else b'\xe0')+ack[1:5]+b'\0\0\x19'+bytes(25)
    assert not N.clear_quic(ack) and N.clear_quic(ack,good)
    assert N.clear_quic(ack+handshake,good)
    assert not N.clear_quic(ack+initial(masked,v2),good)
    assert not N.clear_quic(initial(masked,v2),good)
    assert not N.clear_quic(ack[:-1]+bytes([ack[-1]^1]),good)
    assert not N.clear_quic(initial(None,v2,b'\x03\0\0\xff'),good)
    assert not any(N.clear_quic(initial(b,v2)) for b in bad)
    for broken in (good[:-1],good+b'\0',good[:-1]+bytes([good[-1]^1]),b'\xc0'+bytes(1300)):
        assert not N.clear_quic(broken)

owners={'10.8.1.1':('CZ-One','a'*24),'10.8.1.2':('IL-Two','b'*24)}
links={owner:dict(client=owner,uuid=str(uuid.uuid4()),paused=False) for _,owner in owners.values()}
d=dict(enabled=True,default='direct',unknown='direct',lists=[dict(id='x',name='X',domains=['front.example','1.1.1.1'],subdomains=True)],
       rules=[dict(list='x',client='',target='direct')],dns=dict(servers=[],delay=60))
st=dict(nodes={'1':{},'2':{}},active=dict(CZ=1,IL=2),rules=dict(CZ='CZ',IL='IL'),default=None,domainRouting=d)
for val in ('true',0,1,None,{},[]):
    try:N.domain_settings(dict(d,ech=val))
    except N.DomainError:pass
    else:raise AssertionError('Invalid switch')
for flag in (None,True,False):
    if flag is not None:d['ech']=flag
    with patch.object(N.R,'route',return_value=('wan','8.8.4.4')):
        xr,bindings=N.xray_config(st,links,owners)
        assert set(bindings)=={1,2,N.DIRECT}
    for text,field in ((N.domain_config(st,owners)[0],'source_ip_cidr'),(xr,'auth_user')):
        model=json.loads(text)
        rules=[r for r in model['route']['rules'] if r.get('action')=='route' and r.get('port')!=53]
        assert rules
        if flag is False:
            assert all(r['outbound']=='exit221' for r in rules)
        else:
            assert all(r['outbound'].startswith('ech-') for r in rules)
            for i,(addr,(_,owner)) in enumerate(owners.items(),1):
                value=addr+'/32' if field=='source_ip_cidr' else owner
                assert {r['outbound'] for r in rules if value in r[field]}=={'ech-221-'+str(i),'ech-unknown-221-'+str(i)}
            assert not any(o['tag']=='exit221' for o in model['outbounds'])
print('PASS TLS fragmentation, timeout, SNI, ECH, QUIC v1/v2, malformed inputs, both owners, IP rules and opt-out')
