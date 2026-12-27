"""Offline updater integration with a disposable signing key and fake services."""
import fcntl,json,sys,tempfile,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import updater as U

def refused(func,*args):
    try:func(*args)
    except U.UpdateError:return
    raise AssertionError('Should have refused this update')
def package(key,v,extra=None):
    files={n:'pass\n' for n in U.FILES}
    files.update({'repository.json':json.dumps(dict(ref=v,repo='itnos/myproxy',versionCode=9 if v=='v1.2.9' else 11 if v=='v1.2.11' else 10,sha256='e'*64)),
                  'static/admin.js':'release '+v,'control.py':'# '+v+'\n'})
    if extra:files.update(extra)
    body=json.dumps(dict(repo='itnos/myproxy',version=v,format=1,files=files,notes='test'),ensure_ascii=False).encode()
    return key.sign(U.MAGIC+body)+body
def description(key,payload,**overrides):
    info=U.manifest_fields(U.verify(payload),U.identify(payload))
    info.update(overrides)
    info['signature']=key.sign(U.MANIFEST_MAGIC+U.manifest_bytes(info)).hex()
    return U.manifest_bytes(info)
def check_limits(key):
    assert U.FILE_LIMIT==1024**2 and U.LIMIT==4*1024**2
    with patch.object(U.sp,'run') as curl:
        U.download()
        args=curl.call_args.args[0]
        assert args[args.index('--max-filesize')+1]==str(U.LIMIT)
        assert args[-1]==U.SOURCE
        target='v1.2.10'
        U.download(target)
        assert curl.call_args.args[0][-1]=='https://github.com/itnos/myproxy/releases/download/v1.2.10/panel.mpupdate'
        refused(U.download,'../v1.2.10')
        U.download_manifest()
        args=curl.call_args.args[0]
        assert args[-1]=='https://github.com/itnos/myproxy/releases/latest/download/panel.manifest.json'
        assert args[args.index('--max-filesize')+1]=='8192'
    # Проверяем байты UTF-8, включая границу ровно в 1 МиБ.
    js='Я'*(U.FILE_LIMIT//2)
    assert len(js.encode())==U.FILE_LIMIT
    refused(U.verify,package(key,'v1.2.10',{'static/admin.js':js+'x'}))
    extra={'static/admin.js':js,'static/studio.js':'a'*U.FILE_LIMIT,
           'static/studio.css':'b'*U.FILE_LIMIT,'static/admin.html':''}
    remaining=U.LIMIT-len(package(key,'v1.2.10',extra))
    assert 0<remaining<U.FILE_LIMIT
    extra['static/admin.html']='c'*remaining
    good=package(key,'v1.2.10',extra)
    assert len(good)==U.LIMIT and U.verify(good)['files']['static/admin.js']==js
    extra['static/admin.html']+='c'
    large=package(key,'v1.2.10',extra)
    assert len(large)==U.LIMIT+1
    refused(U.verify,large)
    print('PASS лимиты загрузки, 1 МиБ на файл и 4 МиБ на пакет, превышение на один байт')
    return good
def check_running_versions():
    with patch.object(U.http.client,'HTTPConnection') as connect,patch.object(U,'control_ready',return_value=True) as control,\
            patch.object(U.time,'sleep'):
        site=connect.return_value
        reply=site.getresponse.return_value
        reply.status=401
        for value in (None,'v1.2.9'):
            reply.getheader.return_value=value
            assert not U.health('v1.2.10')
        reply.getheader.return_value='v1.2.10'
        reply.status=503
        assert not U.health('v1.2.10')
        reply.status=401
        control.return_value=False
        assert not U.health('v1.2.10')
        control.return_value=True
        site.getresponse.side_effect=[ConnectionRefusedError(),U.http.client.BadStatusLine(''),reply]
        assert U.health('v1.2.10')
        connect.assert_called_with('127.0.0.1',18787,timeout=2)
        site.request.assert_called_with('GET','/private/admin.html')
        reply.getheader.assert_called_with('X-MyProxy-Version')
        assert site.close.call_count==connect.call_count
    print('PASS обе службы должны отвечать из установленной версии')
def main():
    check_running_versions()
    key=Ed25519PrivateKey.generate()
    U.KEY=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
    old=package(key,'v1.2.9')
    good=check_limits(key)
    refused(U.verify,package(Ed25519PrivateKey.generate(),'v1.2.10'))
    refused(U.verify,good[:-1]+b'!')
    refused(U.verify,package(key,'v1.3.0',{'../file':'test'}))
    refused(U.verify,package(key,'v1.3.0',{'network.py':'bad syntax !'}))
    refused(U.verify,package(key,'v1.3.0;bad'))
    with tempfile.TemporaryDirectory() as d:
        U.BASE=Path(d)
        U.STATE=U.BASE/'status'
        U.LOCK=U.BASE/'installer.lock'
        U.STAGED=U.BASE/'cache'
        (U.BASE/'static').mkdir()
        for name,body in U.verify(old)['files'].items():(U.BASE/name).write_text(body)
        (U.BASE/'routes.json').write_bytes(b'keep')
        # В ОС служба может числиться запущенной ещё до появления сокета.
        release=dict(U.verify(old)['files'],**{'control.py':'# control 10','web.py':'# web 10',
            'repository.json':U.verify(good)['files']['repository.json']})
        with patch.object(U.sp,'run') as system,patch.object(U,'control_ready',return_value=False),\
                patch.object(U,'health',return_value=True) as probe,patch.object(U.time,'sleep'):
            refused(U.install,release,'v1.2.10')
            assert [c.args[0][-1] for c in system.call_args_list]==['myproxy-control.service']*2
            probe.assert_called_once_with('v1.2.9')
            assert all((U.BASE/n).read_text()==v for n,v in U.verify(old)['files'].items())
        with patch.object(U.sp,'run') as system,patch.object(U,'control_ready',side_effect=[False,True,True]) as ready,\
                patch.object(U,'health',side_effect=[False,True]),patch.object(U.time,'sleep'):
            refused(U.install,release,'v1.2.10')
            assert [c.args[0][-1] for c in system.call_args_list]==['myproxy-control.service','myproxy-web.service']*2
            assert [c.args[0] for c in ready.call_args_list]==['v1.2.10','v1.2.10','v1.2.9']
            assert U.current()=='v1.2.9'
        print('PASS сайт остаётся запущенным при сбое контроллера, очерёдность и откат обеих служб')
        # A release can change a shared validator or only static assets while web.py is unchanged.
        units=['myproxy-control.service','myproxy-web.service']
        for name in ('ingress.py','static/admin.js'):
            candidate=dict(U.verify(old)['files'])
            candidate[name]+='\n'
            candidate['repository.json']=release['repository.json']
            with patch.object(U.sp,'run') as system,patch.object(U,'control_ready',return_value=True),\
                    patch.object(U,'web_ready',side_effect=lambda ref:ref=='v1.2.9'),patch.object(U.time,'sleep'):
                refused(U.install,candidate,'v1.2.10')
                assert [c.args[0] for c in system.call_args_list]==[['systemctl','restart',s] for s in units*2]
                assert all((U.BASE/n).read_text()==v for n,v in U.verify(old)['files'].items())
        print('PASS изменение общего модуля или интерфейса, откат при старой версии сайта')
        manifest=description(key,good)
        assert json.loads(manifest)['versionCode']==10 and json.loads(manifest)['version']=='v1.2.10'
        assert U.installed_release()==('v1.2.9',9)
        assert U.newer_release(U.verify_manifest(manifest),'v1.2.9',9)
        assert not U.newer_release(U.verify_manifest(manifest),'v1.2.10',10)
        for v,c in [('v1.2.9',10),('v1.2.10',9),('v1.2.11',8)]:
            refused(U.newer_release,U.verify_manifest(manifest),v,c)
        for bad in [False,0,-1,2**31,'10',10.5]:
            refused(U.verify_manifest,description(key,old,versionCode=bad))
        refused(U.verify_manifest,manifest.replace(b'"test"',b'"oops"'))
        refused(U.verified_files,good,'v1.2.10',U.identify(good),11)
        refused(U.verify_manifest,manifest[:-1]+b'!')
        refused(U.verify_manifest,b'x'*(U.MANIFEST_LIMIT+1))
        for change in (dict(version='v1.2.10/other'),dict(notes='x'*1201),dict(repo='other'),
                       dict(sha256='-'),dict(format=True),dict(url='other')):
            refused(U.verify_manifest,description(key,old,**change))
        refused(U.verify_manifest,old)
        refused(U.verify,manifest)
        with patch.object(U,'download_manifest',return_value=manifest) as meta, \
                patch.object(U,'download',return_value=good) as fetch,patch.object(U.sp,'run') as system, \
                patch.object(U,'control_ready',return_value=True),patch.object(U,'health',return_value=True) as health:
            initial=set(U.BASE.iterdir())
            with ThreadPoolExecutor(10) as pool:
                offers=list(pool.map(lambda _:U.check(),range(10)))
            info=U.check()
            assert all(item==info for item in offers) and meta.call_count==1
            assert U.check(refresh=True)==info and meta.call_count==2
            assert not fetch.called and not U.STAGED.exists() and initial==set(U.BASE.iterdir())
            assert info['notes']=='test' and info['token']==U.identify(good)
            assert info['newer'] and U.current()=='v1.2.9' and not system.called
            req=dict(op='update_install',target=info['available'],token=info['token'],rev=1)
            refused(U.start,dict(req,url='other'))
            refused(U.start,dict(req,op='update_check'))
            refused(U.start,dict(req,target='v1.2.11'))
            refused(U.start,dict(req,token='0'*64))
            with patch.object(U.time,'monotonic',return_value=time.monotonic()+920):refused(U.start,req)
            meta.return_value=description(key,package(key,'v1.2.11'))
            U.check(refresh=True)
            refused(U.start,req)
            meta.return_value=manifest
            U.check(refresh=True)
            with patch.object(U,'download_manifest',side_effect=U.UpdateError('offline')):
                refused(U.check,True)
                last=U._latest
                assert U.check()==dict(info,warning='offline')
                with patch.object(U.time,'monotonic',return_value=last[0]+901):
                    refused(U.check)
                    refused(U.start,req)
                assert U._latest==last
            U._check_error=None
            assert U.check(refresh=True)==info
            assert not fetch.called and not system.called
            print('PASS repeated checks, explicit refresh, offline and changed release without package download')
            U.start(req)
            refused(U.start,req)
            assert system.call_args.args[0]==['systemctl','start','--no-block',U.UNIT]
            fetch.assert_not_called()
            fetch.return_value=good[:-1]+b'?'
            U.worker()
            fetch.assert_called_once_with('v1.2.10')
            assert U.status()['phase']=='failed' and U.current()=='v1.2.9'
            fetch.side_effect=U.UpdateError('offline')
            U.start(req);U.worker()
            assert U.status()['phase']=='failed' and U.status()['message']=='offline'
            fetch.side_effect=None
            fetch.return_value=good
            U.check();U.start(req)
            with U.LOCK.open('a') as f:
                fcntl.flock(f,fcntl.LOCK_EX)
                U.worker()
            assert U.status()['phase']=='failed' and U.current()=='v1.2.9'
            U.start(req);health.side_effect=[False,True];U.worker()
            assert U.status()['phase']=='failed' and 'Восстановлена' in U.status()['message']
            assert U.current()=='v1.2.9' and (U.BASE/'static/admin.js').read_text()=='release v1.2.9'
            # The SSH installer stages its own package. Never fetch it a second time.
            U.STAGED.write_bytes(good)
            health.side_effect=[False,True]
            fetch.reset_mock()
            U.start(req);U.worker()
            fetch.assert_not_called()
            assert not U.STAGED.exists() and U.status()['phase']=='failed' and U.current()=='v1.2.9'
            health.side_effect=None
            with patch.object(U,'record',wraps=U.record) as status:
                U.start(req);U.worker()
            fetch.assert_called_once_with('v1.2.10')
            assert [call.args[0] for call in status.call_args_list]==['queued','running','running','running','done']
            assert not U.STAGED.exists()
            assert [c.args[0] for c in system.call_args_list[-2:]]==[['systemctl','restart',s] for s in units]
            assert U.status()['phase']=='done' and U.current()=='v1.2.10' and not U.running()
            assert (U.BASE/'static/admin.js').stat().st_size==U.FILE_LIMIT
            assert (U.BASE/'routes.json').read_bytes()==b'keep'
            assert not U.check()['newer']
            meta.return_value=description(key,old)
            assert not U.check(refresh=True)['newer']
            with patch.object(U,'download_manifest',side_effect=U.UpdateError('offline')):
                refused(U.check,True)
                refused(U.check)
            fetch.assert_called_once_with('v1.2.10')
            refused(U.start,req)
    print('PASS signed updates, explicit approval, lock, tamper checks, rollback, version order, no downgrade')
if __name__=='__main__':main()
