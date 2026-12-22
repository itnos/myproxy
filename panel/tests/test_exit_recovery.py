"""Неполные настройки, удаление вне панели и обе копии. Только временная установка."""
import json,secrets,tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from test_exits import C,N,T,P,lab,client,new_exit,choice,refused,request

def archive(plain=True):
    args=dict(format='json') if plain else dict(phrase=secrets.token_urlsafe(24))
    return dict(args,archive=request('export',**args)['archive'])

def restore_client(args,who,**kw):
    info=request('clients_preview',**args)
    return request('clients_restore',clients=[who['ref']],token=info['token'],confirm=True,**args,**kw)

def client_return(files,active,plain):
    one,two=client(0),client(1)
    key=new_exit(servers=[3,1],delay=60)
    for c in (one,two):request('client_exit',exitId=key,**c)
    request('client_pause',**one)
    backup=archive(plain)
    def edit(ids=(3,1),delay=60,skip=False):
        request('exit_save',exitId=key,name='Офис',prefix='',servers=list(ids),delay=delay,skipCommonRules=skip)
    edit()
    def remove():request('client_delete',**one,confirm=one['previous'])
    remove()
    restore_client(backup,one)
    ref=one['ref']
    assert N.settings()['clientExits'][ref]==key and ref in N.settings()['paused']
    remove()
    for change in ('общие правила','порог','порядок','выключен','нет выхода'):
        edit([1,3] if change=='порядок' else [3,1],180 if change=='порог' else 60,change=='общие правила')
        if change=='выключен':
            st=N.settings()
            st['nodes']['1']['disabled']=True
            N.save(st)
        if change=='нет выхода':
            request('exit_delete',exitId=key,confirm='Офис',affected=[two['ref']],replacement='CZ')
        info=request('clients_preview',**backup)
        row=next(c for c in info['profiles'] if c['id']==ref)
        assert row['chooseExit'] and 'Дом' in row['savedExit']
        before=N.settings()
        for bad in ({},{ref:'missing'},{two['ref']:''},{ref:False}):
            refused(request,'clients_restore',clients=[ref],token=info['token'],confirm=True,
                    exitChoices=bad,**backup)
        assert before==N.settings() and one['address'] not in N.read_peers()
        pick={'общие правила':key,'порог':key,'порядок':'','выключен':'CZ','нет выхода':None}[change]
        request('clients_restore',clients=[ref],token=info['token'],confirm=True,exitChoices={ref:pick},**backup)
        fresh=N.settings()
        assert fresh['clientExits'].get(ref)==pick and ref in fresh['paused']
        assert fresh['clientExits'][two['ref']]==before['clientExits'][two['ref']]
        for field in ('exitProfiles','rules','default','nodes','skipCommonRules'):assert before.get(field)==fresh.get(field)
        if change=='общие правила':
            assert 'Без общих правил' not in row['savedExit'] and N.skip_common(fresh,key)
            marked=archive(plain)
            remove()
            edit()
            row=next(c for c in request('clients_preview',**marked)['profiles'] if c['id']==ref)
            assert row['chooseExit'] and 'Без общих правил' in row['savedExit']
            restore_client(marked,one,exitChoices={ref:key})
            assert not N.skip_common(N.settings(),key)
        remove()
    print('PASS возврат после переименования, явный выбор при смене порога, порядка, отключении и удалении выхода')

def after_downgrade(files,active):
    # 1.6.29 могла удалить выход, оставив неизвестное ей поле в routes.json.
    st=N.settings()
    gone='e0123456789abcdef'
    for keep in ([],['','CZ']):
        stale=dict(st,skipCommonRules=[gone,*keep])
        N.save(stale)
        local=N.settings()
        assert local.get('skipCommonRules',[])==keep and bool(keep)==('skipCommonRules' in local)
        assert N.runtime_routes(stale)==local and stale['skipCommonRules']==[gone,*keep]
        N.check_targets(local)
        assert json.loads(N.CONF.read_text())==stale
        backup=archive()
        assert T.read_archive(backup)['routes'].get('skipCommonRules',[])==keep
        request('exit_save',exitId='CZ',name='Чехия',prefix='CZ',id=3)
        assert json.loads(N.CONF.read_text()).get('skipCommonRules',[])==keep
        # Во входящей копии чужие идентификаторы по-прежнему запрещены.
        refused(N.check_exits,stale)
        old=json.loads(backup['archive'])
        old['routes']['skipCommonRules']=[gone,*keep]
        del old['sha256']
        old['sha256']=T.snapshot_hash(old)
        backup['archive']=json.dumps(old)
        assert T.read_archive(backup)['routes']['skipCommonRules']==[gone,*keep]
        refused(request,'clients_preview',**backup)
    print('PASS после отката убирается только отметка удалённого выхода, старый файл меняется при сохранении')

def automatic(files,active,plain):
    who=client(1)
    args=archive(plain)
    data=T.read_archive(args)
    assert data['routes']['clientExits']=={} and 'clientExits' not in N.settings()
    data['routes'].pop('clientExits')
    legacy=dict(args,archive=T.plain_copy(data) if plain else T.seal(data,args['phrase']))
    for backup in (args,legacy):
        request('client_exit',exitId='',**who)
        info=request('settings_preview',**backup)
        assert info['assignments'][who['ref']][1:]==['По умолчанию','Автоматически']
        sel=dict(choice(),assignments=[who['ref']])
        plan=request('settings_plan',selection=sel,**backup)
        assert N.settings()['clientExits'][who['ref']]==''
        request('settings_restore',selection=sel,token=plan['token'],confirm=True,**backup)
        assert who['ref'] not in N.settings()['clientExits']
        assert N.assignments(N.settings(),N.read_peers())[who['address']]==3
    print('PASS возврат к автоматическому выбору из первой и старой копии')

def old_names(files,active):
    args=archive()
    st=N.settings()
    st['nodes']['3']['name']='Новое имя'
    N.save(st)
    info=request('settings_preview',**args)
    assert 'CZ' in info['sameExits']
    refused(request,'settings_plan',selection=choice(rules=['CZ']),**args)
    request('client_exit',exitId='',**client(0))
    st=N.settings()
    label=st['exitProfiles']['CZ']['name']
    info=request('settings_preview',**args)
    assert 'CZ' in info['sameExits'] and info['exitProfiles']['CZ']['name']==label
    st['exitProfiles']['CZ']['name']='Офис'
    st['rules']['CZ']='1'
    N.save(st)
    info=request('settings_preview',**args)
    assert 'CZ' not in info['sameExits'] and info['exitProfiles']['CZ']['name']=='Офис'
    sel=choice(rules=['CZ'])
    plan=request('settings_plan',selection=sel,**args)
    request('settings_restore',selection=sel,token=plan['token'],confirm=True,**args)
    assert N.settings()['rules']['CZ']=='3' and N.exit_profiles(N.settings())['CZ']['name']=='Офис'
    print('PASS старые и смешанные форматы, восстановление маршрута с сохранением собственного названия')

def rollback(files,active):
    who=client(0)
    ref=who['ref']
    args=archive()
    st=N.settings()
    st['rules']['WORK']='8'
    st['default']='3'
    N.save(st)
    refused(request,'settings_plan',selection=choice(default=True),**args)
    assert not T.journal().exists() and N.settings()==st
    st['rules']['WORK']='3'
    st['clientExits']={ref:'lost'}
    N.save(st)
    info=request('settings_preview',**args)
    assert info['assignments'][ref][1:]==['Выход не найден','Автоматически']
    sel=dict(choice(),assignments=[ref])
    token=request('settings_plan',selection=sel,**args)['token']
    def restore():return request('settings_restore',selection=sel,token=token,confirm=True,**args)
    original=N.apply
    def fail_once(routes,force=False):
        if not force:raise RuntimeError('Сбой применения')
        assert N.assignments(routes,N.read_peers())[who['address']] is None
        return original(routes,force=force)
    with patch.object(N,'apply',side_effect=fail_once) as apply:
        refused(restore)
        assert apply.call_count==2
    assert N.settings()==st and not T.journal().exists()
    with patch.object(N,'apply',side_effect=KeyboardInterrupt):
        try:restore()
        except KeyboardInterrupt:pass
        else:raise AssertionError('Ожидалось прерывание восстановления')
    assert T.journal().exists()
    with patch.object(N,'apply',side_effect=fail_once):T.recover(N.settings())
    assert not T.journal().exists() and N.settings()==st
    assert request('settings_preview',**args)['assignments']==info['assignments']
    restore()
    assert not T.journal().exists() and not N.settings()['clientExits'] and N.settings()['default']=='3'
    print('PASS отказ до записи журнала, безопасный откат, запуск после прерывания и возврат из копии')

def repeated_server(files,active):
    args=archive()
    st=N.settings()
    st['rules'].update(WORK='8',CZ='8')
    st['default']='8'
    d=dict(enabled=False,default='node:8',unknown='client',confirmed='client',
           dns=dict(servers=[8],delay=60),lists=[],rules=[])
    st['domainRouting']=d
    name=st['nodes']['3']['name']
    st['nodes']['3']['name']='Другая подпись'
    N.save(st)
    sel=choice(servers=['3'])
    with patch.object(N,'apply',side_effect=AssertionError('Изменение имени не меняет маршруты')):
        plan=request('settings_plan',selection=sel,**args)
        request('settings_restore',selection=sel,token=plan['token'],confirm=True,**args)
    assert N.settings()['nodes']['3']['name']==name and not T.journal().exists()
    assert N.settings()['rules']==st['rules'] and N.settings()['domainRouting']==d
    refused(request,'exit_save',exitId='CZ',name='Работа',prefix='CZ',id=8)
    refused(request,'default',id=8)
    with patch.object(N,'apply',wraps=N.apply) as apply:
        request('exit_save',exitId='CZ',name='Работа',prefix='CZ',id=1)
        snap=apply.call_args.args[0]
        assert snap['default'] is None and snap['rules']['WORK'] is None
        assert snap['_dnsClosed'] and snap['domainRouting']['default']=='block'
        assert N.settings()['rules']['WORK']=='8' and N.settings()['default']=='8'
        assert list(N.assignments(snap,N.read_peers()).values())==[1,1,None,None]
        request('default',id=None)
        assert apply.call_args.args[0]['rules']['WORK'] is None
        request('exit_save',exitId='WORK',name='Офис',prefix='WORK',id=1)
        assert apply.call_args.args[0]['_dnsClosed']
        assert N.settings()['domainRouting']==d and '_dnsClosed' not in N.settings()
    request('domains',config=dict(d,default='client',dns=dict(servers=[],delay=60)))
    N.check_targets(N.settings())
    print('PASS восстановление подписи без применения, один потерянный сервер в двух выходах, общем маршруте, правилах и DNS')

def derived_label(files,active):
    args=archive()
    st=N.settings()
    st['rules']['WORK']='1'
    N.save(st)
    sel=choice(rules=['WORK'])
    plan=request('settings_plan',selection=sel,**args)
    request('settings_restore',selection=sel,token=plan['token'],confirm=True,**args)
    assert 'exitProfiles' not in N.settings()
    assert plan['routes'][0][2].startswith(N.exit_profiles(N.settings())['WORK']['name']+' · ')
    print('PASS подпись старого выхода в плане совпадает с применённой')

def broken(files,active):
    a,b=client(0),client(1)
    key=new_exit(id=3)
    st=N.settings()
    st['clientExits']={a['ref']:'lost',b['ref']:'lost'}
    st['rules'][key]='8'
    st['paused']=[b['ref']]
    N.save(st)
    with ExitStack() as box:
        for mod,attr,value in [(C,'xray_public',[]),(N,'xray_ready',False),(C.I,'endpoint',None),
                (P,'view',None),(C.U,'status',{}),(C,'ingress6',None),(P,'command',''),
                (N,'namespace',(0,[],[],0)),(N,'guard_legacy',None),(C,'cmd','')]:
            box.enter_context(patch.object(mod,attr,return_value=value))
        box.enter_context(patch.object(C,'server_status',return_value=dict(observedAt=0,nodes={k:{} for k in st['nodes']})))
        info=request('state')
        assert 'назначен' in info['routeIssue'].lower() and len(info['clients'])==4
        assert 'Дом' in info['routeIssue'] and key not in info['routeIssue']
        for op,params in [('server_switch',dict(id=1,enabled=False)),
                          ('client_delete',dict(a,confirm=a['previous'])),
                          ('client_rename',dict(a,name='Новое имя'))]:
            with patch.object(N,'apply',side_effect=AssertionError('Лишняя смена маршрута')):
                try:request(op,**params)
                except N.DomainError as err:assert 'потерянные назначения' in str(err)
                else:raise AssertionError('Ожидался отказ до изменения данных')
            assert N.settings()==st
        with patch.object(N,'apply',wraps=N.apply) as apply:
            request('client_exit',**a,exitId='CZ')
            runtime=apply.call_args.args[0]
            N.check_targets(runtime)
            assert list(N.assignments(runtime,N.read_peers()).values())==[3,None,1,1]
        assert N.settings()['paused']==[b['ref']] and N.settings()['clientExits'][b['ref']]=='lost'
        request('client_exit',**b,exitId=None)
        warning=request('state')['routeIssue']
        assert 'Дом' in warning and key not in warning
        assert N.settings()['rules'][key]=='8' and '_suspended' not in N.settings()
        request('exit_save',exitId=key,name='Дом',prefix='',id=3)
        assert not request('state').get('routeIssue')
        assert N.settings()['paused']==[b['ref']]
    print('PASS предупреждение с именем выхода и поочерёдное исправление потерянных назначений')

def outside(files,active):
    a,b=client(0),client(1)
    key=new_exit(id=3)
    for who in (a,b):request('client_exit',exitId=key,**who)
    ref=a['ref']
    head,items=T.profile_parts(files)
    gone=items.pop(ref)
    args=dict(exitId=key,confirm='Дом',affected=[b['ref']],removed=[ref],replacement='CZ')
    files[T.FILES[1]]=json.dumps([v['row'] for v in items.values()])
    refused(request,'exit_delete',**args)
    files[T.FILES[0]]=T.ordered(head,items.values())
    refused(request,'exit_delete',**args)
    active.pop(gone['key'])
    assert T.read_archive(archive())['routes']['clientExits']=={b['ref']:key}
    refused(request,'exit_delete',**dict(args,removed=[]))
    request('exit_delete',**args)
    assert N.settings()['clientExits']=={b['ref']:'CZ'}
    print('PASS удаление в Amnezia, неполный список, проверка актуальности и очистка без переназначения')

def stale_only(files,active):
    a,b=client(0),client(1)
    key=new_exit(id=3)
    request('client_exit',exitId=key,**a)
    request('client_exit',exitId='',**b)
    head,items=T.profile_parts(files)
    for who in (a,b):active.pop(items.pop(who['ref'])['key'])
    files[T.FILES[0]]=T.ordered(head,items.values())
    refused(request,'exit_cleanup',removed=[b['ref']])
    files[T.FILES[1]]=json.dumps([v['row'] for v in items.values()])
    before=N.settings()
    current=files.copy()
    with patch.object(T,'live_files',side_effect=[current,dict(current,changed=True)]):
        refused(request,'exit_cleanup',removed=[b['ref']])
    assert N.settings()==before
    request('exit_cleanup',removed=[b['ref']])
    assert N.settings()['clientExits']=={a['ref']:key}
    refused(C.run,dict(op='exit_cleanup',removed=[a['ref']],rev=before['rev']))
    request('exit_delete',exitId=key,confirm='Дом',affected=[],removed=[a['ref']])
    assert not N.settings()['clientExits'] and key not in N.settings()['rules']
    assert files==current and N.settings()['default']==before['default']
    print('PASS очистка настроек, повторная сверка списка и удаление выхода без действующих клиентов')

def several(files,active):
    a,b,c=map(client,range(3))
    key=new_exit(id=3)
    for who in (a,b):request('client_exit',exitId=key,**who)
    request('client_exit',exitId='',**c)
    args=archive()
    for who in (a,b):request('client_delete',**who,confirm=who['previous'])
    request('exit_save',exitId=key,name='Офис',prefix='',id=1)
    info=request('clients_preview',**args)
    refs=[a['ref'],b['ref']]
    assert {p['id'] for p in info['profiles'] if p.get('chooseExit')}==set(refs)
    choices={a['ref']:'CZ',b['ref']:None}
    def restore(picks,token):
        request('clients_restore',clients=refs,token=token,confirm=True,exitChoices=picks,**args)
    refused(restore,{a['ref']:'CZ'},info['token'])
    request('exit_save',exitId=key,name='Новое имя',prefix='',id=1)
    refused(restore,choices,info['token'])
    assert not set(refs).intersection(T.profile_parts(files)[1])
    restore(choices,request('clients_preview',**args)['token'])
    assert N.settings()['clientExits']=={a['ref']:'CZ',c['ref']:''}
    print('PASS разные решения при возврате двух клиентов, отказ при неполном выборе и устаревшем подтверждении')

if __name__=='__main__':
    for fn in (broken,rollback,old_names,repeated_server,derived_label,outside,stale_only,several,after_downgrade,automatic,client_return):
        for arg in (([True],[False]) if fn in (automatic,client_return) else ([],)):
            with tempfile.TemporaryDirectory() as tmp,patch.object(N,'health',N.ExitHealth()),patch.object(N,'dns_health',N.ExitHealth()),patch.object(N,'_applied',{}):
                files,active,_=lab.load_lab(Path(tmp))
                for n,node in N.settings()['nodes'].items():N.health.record(int(n),node,True)
                fn(files[0],active,*arg)
