"""Offline browser/API delivery tests with disposable peers and an isolated web DB."""
import base64, hashlib, io, json, os, secrets, tempfile, threading, time
from contextlib import contextmanager
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from test_clients import C, N, T, I, load_lab, request
os.environ['MP_IP']='8.8.8.8'
import web as W
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST='https://panel.example.org'
HEAD={'Origin':HOST,'X-MP':'1','Sec-Fetch-Site':'same-origin'}
ADMIN=secrets.token_urlsafe(24)

@contextmanager
def lab():
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        _,_,events=load_lab(root)
        C.ROOT=root
        N.BASE=Path(__file__).resolve().parents[1]
        I.site_name=lambda:'panel.example.org'
        I.ensure_xray=lambda:None
        N.domain_binary=lambda **kw:None
        N.check_xray_port=lambda:None
        N.sync_xray=lambda *args:None
        N.apply_domains=lambda *args:None
        C.U.status=lambda:{}
        N.status=lambda *args:0
        W.DB=root/'web'
        W.DB.mkdir()
        W.set_password(ADMIN)
        W.write_theme('dark')
        W.app.testing=True
        profile=request('client_add',name='CZ-Test')
        subscription=request('xray_save',client=profile['ref'],name='Xray Test',
                             url='https://example.org/provider-only')['ref']
        assert profile['ref']==N.read_peers()[profile['address']][1]
        yield profile,subscription,events

class OfflineSocket:
    """Exercise send_control's real endpoint checks and strict socket envelope."""
    def __init__(self,*args):pass
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def settimeout(self,seconds):pass
    def connect(self,path):assert path==W.SOCKET
    def sendall(self,packet):
        q=C.read_request(io.BytesIO(packet))
        if W.request.endpoint=='open_once':assert q['op']=='share_check'
        assert not {'passcode','sealed','password'}.intersection(q)
        try:self.reply=C.run(q)
        except C.Reject as e:self.reply=dict(error=str(e))
    def makefile(self,mode):return io.BytesIO(json.dumps(self.reply).encode()+b'\n')

def packet(kind,ref,value,bind=None,ttl=3600):
    key=secrets.token_bytes(32)
    iv=secrets.token_bytes(12)
    blob=iv+AESGCM(key).encrypt(iv,value.encode(),None)
    return key,dict(op='share_create',kind=kind,ref=ref,rev=1,ttl=ttl,passcode=secrets.token_urlsafe(18),
                    stamp=W.digest(bind or value),token=hashlib.sha256(key).hexdigest(),
                    sealed=base64.urlsafe_b64encode(blob).decode().rstrip('='))

def check_delivery(reply,key,value):
    assert reply.status_code==200 and 'no-store' in reply.headers['Cache-Control']
    assert 'Не закрывайте и не обновляйте' in reply.json['warning']
    assert not reply.headers.get('Set-Cookie') and not reply.headers.get('X-MP-Session-TTL')
    data=base64.urlsafe_b64decode(reply.json['sealed']+'==')
    assert AESGCM(key).decrypt(data[:12],data[12:],None).decode()==value
    assert 'provider-only' not in reply.get_data(as_text=True) and value not in reply.get_data(as_text=True)

def test_links():
    with lab() as (profile,xref,events),patch.object(W.socket,'socket',OfflineSocket):
        user=W.app.test_client()
        anon=W.app.test_client(use_cookies=False)
        path='/api/transfer'
        def call(endpoint,data,client=user):
            return client.post('/api/'+endpoint,base_url=HOST,headers=HEAD,json=data)
        def deliver(q,**extra):
            data=dict(token=q['token'],passcode=q['passcode'])
            return anon.put(path,base_url=HOST,headers=HEAD,json={**data,**extra})
        def create(q,**extra):return call('transfer',dict(q,**extra))
        def status(q):
            info=call('manage',dict(op='share_status',kind=q['kind'],ref=q['ref'],background=True))
            assert info.status_code==200 and q['token'] not in info.get_data(as_text=True) and 'sealed' not in info.get_data(as_text=True)
            return info.json['share']
        def revoke(q,handle):
            return call('manage',dict(op='share_revoke',kind=q['kind'],ref=q['ref'],handle=handle))
        assert call('login',dict(username='admin',password=ADMIN)).status_code==200
        bind='\n'.join(profile[k] for k in ('ref','address','endpoint'))
        am=lambda ttl=3600:packet('amnezia',profile['ref'],profile['vpn'],bind,ttl)
        key,q=am()
        db=W.DB/'shares.sqlite3'
        assert call('transfer',q,anon).status_code==401
        assert call('manage',q).status_code==403
        assert call('manage',dict(op='share_status',ref=q['ref'],kind=q['kind']),anon).status_code==401
        assert call('manage',dict(op='share_check',ref=q['ref'],stamp=q['stamp'],kind=q['kind'])).status_code==403
        assert not db.exists() and status(q) is None and deliver(q).status_code==410
        for bad in [dict(extra=''),dict(ttl=1),dict(ttl=True),dict(ref=[]),dict(sealed='vpn://test'),
                    dict(token='abc'),dict(kind='other'),dict(passcode='short'),dict(passcode=ADMIN),
                    dict(passcode='  '+ADMIN),dict(passcode='a'*129),dict(stamp=123)]:
            assert create(q,**bad).status_code==400
        assert create(q,stamp='0'*64).status_code==409 and not db.exists()
        original=N.CONF.read_bytes()
        baseline=len(events)
        reply=create(q)
        assert reply.status_code==200 and status(q)['state']=='pending'
        assert create(q).status_code==409
        assert db.stat().st_mode&0o777==0o600
        for secret in (key.hex(),profile['vpn'],q['passcode'],q['sealed'],q['token']):
            assert secret.encode() not in db.read_bytes() and secret not in reply.get_data(as_text=True)
        for method in ('GET','HEAD','GET'):
            preview=anon.open(path,base_url=HOST,method=method,headers={'User-Agent':'TelegramBot'})
            assert preview.status_code==200 and 'no-store' in preview.headers['Cache-Control']
            assert 'Set-Cookie' not in preview.headers and 'nosnippet' in preview.headers['X-Robots-Tag']
            for word in ('конфиг','amnezia','xray','myproxy','vpn','подписк',profile['name'].lower()):
                assert word not in preview.get_data(as_text=True).lower()
        assert status(q)['state']=='pending'
        assert anon.get(path+'?x=test',base_url=HOST).status_code==404
        data=dict(token=q['token'],passcode=q['passcode'])
        for change in [{'Origin':'https://other.example'},{'X-MP':'0'},{'Sec-Fetch-Site':'cross-site'},
                       {'Cookie':'a=b'},{'Content-Encoding':'gzip'}]:
            assert anon.put(path,base_url=HOST,headers={**HEAD,**change},json=data).status_code==403
        assert anon.put(path,base_url=W.ORIGIN,headers={**HEAD,'Origin':W.ORIGIN},json=data).status_code==410
        assert user.put(path,base_url=HOST,headers=HEAD,json=data).status_code==403
        assert deliver(q,op='state').status_code==400
        assert deliver(q,passcode=None).status_code==400
        assert deliver(q,token='a'*64).status_code==410
        with patch.object(W,'send_control',side_effect=AssertionError('No RPC before a valid password')):
            assert deliver(q,passcode='wrong').status_code==403
        with patch.object(W,'send_control',return_value=({},503)):
            assert deliver(q).status_code==503 and status(q)['state']=='pending'
        check_delivery(deliver(q),key,profile['vpn'])
        assert deliver(q).status_code==410 and status(q)['state']=='received'
        assert N.CONF.read_bytes()==original and baseline==len(events)
        with W.share_store() as con:
            assert tuple(con.execute('SELECT token,packed FROM shares').fetchone())==(None,None)
        print('PASS Amnezia, neutral previews, wrong password, no storage of plaintext, no routing changes')
        for ttl in (900,3600,86400):
            _,q=am(ttl)
            r=create(q).json['share']
            assert r['expires']==r['changed']+ttl
            with patch.object(W.time,'time',return_value=r['expires']):
                assert deliver(q).status_code==410
            assert status(q)['state']=='expired'
        _,q=am()
        old=create(q).json['share']['handle']
        for n in range(5):
            assert deliver(q,passcode='wrong').status_code==(403 if n<4 else 410)
        assert status(q)['state']=='locked' and deliver(q).status_code==410
        _,q=am()
        current=create(q).json['share']['handle']
        assert revoke(q,old).status_code==409 and status(q)['state']=='pending'
        assert revoke(q,current).json['share']['state']=='revoked' and deliver(q).status_code==410
        print('PASS all TTLs, five-error lock, explicit revocation and stale handle rejection')
        # Simulate concurrent gunicorn workers with independent admission slots.
        key,q=am()
        assert create(q).status_code==200
        barrier=threading.Barrier(2)
        perform=W.check_source
        def race(row):
            valid=perform(row)
            barrier.wait(6)
            return valid
        with patch.object(W,'_share_slot',threading.BoundedSemaphore(2)),patch.object(W,'check_source',race),\
                ThreadPoolExecutor(2) as pool:
            results=list(pool.map(deliver,[q,q]))
        assert sorted(r.status_code for r in results)==[200,410]
        check_delivery(next(r for r in results if r.status_code==200),key,profile['vpn'])
        _,q=am()
        handle=create(q).json['share']['handle']
        started,done=threading.Event(),threading.Event()
        def delayed(row):
            started.set()
            assert done.wait(8)
            return True
        with patch.object(W,'check_source',delayed),ThreadPoolExecutor(1) as pool:
            pending=pool.submit(deliver,q)
            assert started.wait(8)
            assert revoke(q,handle).status_code==200
            done.set()
            assert pending.result().status_code==410
        print('PASS one winner across two workers and revocation during opening')
        link=request('xray_link',ref=xref)['link']
        key,x=packet('xray',xref,link)
        _,q=am()
        assert create(q).status_code==create(x).status_code==200
        grouped=dict(op='share_status',kind='amnezia',ref=q['ref'],linked=[xref],background=True)
        assert call('manage',grouped).json['share']['ref']==xref
        assert call('manage',dict(grouped,linked=[{}])).status_code==400
        assert call('manage',dict(grouped,linked=[xref]*129)).status_code==400
        assert call('manage',dict(grouped,op='share_revoke',handle=status(x)['handle'])).status_code==400
        for fmt in [dict(format='json'),dict(phrase=secrets.token_urlsafe(24))]:
            archive=request('export',theme='dark',**fmt)['archive']
            document=json.dumps(T.read_archive(dict(archive=archive,**fmt)))
            for secret in (q['sealed'],q['passcode'],x['sealed'],x['passcode'],x['token'],profile['vpn']):
                assert secret not in document
        check_delivery(deliver(x),key,link)
        assert call('manage',grouped).json['share']['ref']==q['ref']
        assert request('xray_link',ref=xref)['link']==link and deliver(x).status_code==410
        assert status(q)['state']=='pending' and status(x)['state']=='received'
        _,x=packet('xray',xref,link)
        assert create(x).status_code==200
        request('xray_rotate',ref=xref)
        assert deliver(x).status_code==410 and status(x)['state']=='revoked'
        who=dict(ref=q['ref'],address=profile['address'],previous=profile['name'])
        preview=request('client_prepare',**who)
        request('client_rotate',**who,**preview['replacement'],confirm=profile['name'])
        assert deliver(q).status_code==410 and status(q)['state']=='revoked'
        print('PASS Xray subscription survives opening, both backups exclude deliveries, key changes invalidate links')
        _,x=packet('xray',xref,request('xray_link',ref=xref)['link'])
        assert create(x).status_code==200
        request('xray_pause',ref=xref)
        assert deliver(x).status_code==410 and create(x).status_code==409
        request('xray_resume',ref=xref)
        _,x=packet('xray',xref,request('xray_link',ref=xref)['link'])
        assert create(x).status_code==200
        db.chmod(0o644)
        assert deliver(x).status_code==503 and call('manage',dict(op='session_check')).status_code==200
        db.chmod(0o600)
        assert status(x)['state']=='pending'
        W.set_password(secrets.token_urlsafe(24))
        assert deliver(x).status_code==410
        print('PASS paused profile and admin password change, no public access after invalidation')

if __name__=='__main__':test_links()
