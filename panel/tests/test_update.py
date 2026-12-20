"""Offline updater integration with a disposable signing key and fake services."""
import fcntl,json,sys,tempfile,time
from pathlib import Path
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
    files.update({'repository.json':json.dumps(dict(ref=v,repo='itnos/myproxy',sha256='e'*64)),
                  'static/admin.js':'release '+v,'control.py':'# '+v+'\n'})
    if extra:files.update(extra)
    body=json.dumps(dict(repo='itnos/myproxy',version=v,format=1,files=files,notes='test'),ensure_ascii=False).encode()
    return key.sign(U.MAGIC+body)+body
def check_limits(key):
    assert U.FILE_LIMIT==1024**2 and U.LIMIT==4*1024**2
    with patch.object(U.sp,'run') as curl:
        U.download()
        args=curl.call_args.args[0]
        assert args[args.index('--max-filesize')+1]==str(U.LIMIT)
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
def main():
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
        with patch.object(U,'download',return_value=good) as fetch,patch.object(U.sp,'run') as system,patch.object(U,'health',return_value=True) as health:
            info=U.check()
            assert info['newer'] and U.current()=='v1.2.9' and not system.called
            req=dict(op='update_install',target=info['available'],token=info['token'],rev=1)
            refused(U.start,dict(req,url='other'))
            refused(U.start,dict(req,target='v1.2.11'))
            refused(U.start,dict(req,token='0'*64))
            with patch.object(U.time,'time',return_value=time.time()+920):refused(U.start,req)
            U.start(req)
            refused(U.start,req)
            assert system.call_args.args[0]==['systemctl','start','--no-block',U.UNIT]
            U.STAGED.write_bytes(good[:-1]+b'?')
            U.worker()
            assert U.status()['phase']=='failed' and U.current()=='v1.2.9'
            U.check();U.start(req)
            with U.LOCK.open('a') as f:
                fcntl.flock(f,fcntl.LOCK_EX)
                U.worker()
            assert U.status()['phase']=='failed' and U.current()=='v1.2.9'
            U.start(req);health.side_effect=[False,True];U.worker()
            assert U.status()['phase']=='failed' and 'Восстановлена' in U.status()['message']
            assert U.current()=='v1.2.9' and (U.BASE/'static/admin.js').read_text()=='release v1.2.9'
            health.side_effect=None
            U.start(req);U.worker()
            assert system.call_args.args[0]==['systemctl','restart','myproxy-control.service']
            assert U.status()['phase']=='done' and U.current()=='v1.2.10' and not U.running()
            assert (U.BASE/'static/admin.js').stat().st_size==U.FILE_LIMIT
            assert (U.BASE/'routes.json').read_bytes()==b'keep'
            assert not U.check()['newer']
            fetch.return_value=old
            assert not U.check()['newer']
            refused(U.start,req)
    print('PASS signed updates, explicit approval, lock, tamper checks, rollback, version order, no downgrade')
if __name__=='__main__':main()
