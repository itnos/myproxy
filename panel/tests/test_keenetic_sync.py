"""Offline Keenetic RCI and client-card tests. No change to a real router."""
import copy, json, secrets, unittest
from unittest.mock import patch
import test_keenetic as base
C,N,T,P,I,lab=base.C,base.N,base.T,base.P,base.I,base.lab
clone=copy.deepcopy

def group(title,*values):
    return dict(description=title,include=[dict(address=v) for v in values])

def route(key,idx):
    return dict(group=key,index=f'{idx:032x}',interface='Wireguard1',auto=True,reject=True,comment='')

def sources(ref,other):
    names=['Shared','Custom','Other','Disabled','Unused']
    groups=[dict(id=str(i),name=name,subdomains=i!=1,domains=[name.lower()+'.example'])
            for i,name in enumerate(names)]
    groups[0]['domains']+=['manual.example','user.example','router.example.org','1.1.1.1','8.8.8.8','9.9.9.0/24']
    groups[1]['domains']+=['shared.example','a.manual.example','4.4.4.0/24']
    rules=[dict(list=str(i),client=client,enabled=i!=3,target=target) for i,client,target in
           ((0,'','client'),(1,'','block'),(2,other,'client'),(1,ref,'direct'),(3,ref,'client'))]
    return N.domain_settings(dict(enabled=True,default='client',unknown='block',lists=groups,rules=rules))

class Router:
    def __init__(self,address,peer,server):
        self.interface=dict(id='Wireguard1',address=address,description='Home',link='up',connected='yes',
            wireguard={'public-key':peer,'peer':[{'public-key':server}]})
        self.rc=({'user':group('MyProxy 01','manual.example','child.user.example','4.4.4.1'),
                  'test':group('MyProxy-Test','test.example')},[route('test',1)],{})
        self.sc=clone(self.rc)
        self.original=clone(self.rc)
        self.writes=[]
        self.seq=100
        self.reads=0
        self.lose=None
        self.before_write=None
    def call(self,cmds):
        if cmds==[{'show':{'interface':{}}}]:
            return [{'show':{'interface':{'Wireguard1':clone(self.interface)}}}]
        if 'show' in cmds[0]:
            self.reads+=1
            out=[]
            for cmd in cmds:
                ((view,data),)=cmd['show'].items()
                ((name,part),)=data.items()
                field,=part
                index=[('object-group','fqdn'),('dns-proxy','route'),('ip','policy')].index((name,field))
                out.append({'show':{view:{name:{field:clone(getattr(self,view)[index])}}}})
            if self.before_write:self.before_write(self)
            return out
        groups,routes,policies=self.rc
        for cmd in cmds:
            if 'object-group' in cmd:
                change=cmd['object-group']['fqdn']
                if type(change) is list:
                    k=change[0]['name']
                    assert change==[dict(name=k,no=True)] and all(r['group']!=k for r in routes)
                    del groups[k]
                else:
                    ((k,delta),)=change.items()
                    if 'description' in delta:
                        assert k not in groups
                        groups[k]=group(delta['description'])
                    rows=groups[k]['include']
                    for x in delta['include']:
                        item=dict(address=x['address'])
                        if x.get('no'):rows.remove(item)
                        else:
                            assert item not in rows and len(rows)<300
                            rows.append(item)
            elif 'dns-proxy' in cmd:
                row=cmd['dns-proxy']['route']
                if isinstance(row,list):
                    k=next(r['group'] for r in routes if r['index']==row[0]['index'])
                    assert row==[dict(index=row[0]['index'],no=True)]
                    routes[:]=[r for r in routes if r['group']!=k]
                else:
                    k=row['group']
                    assert k in groups and not any(r['group']==k for r in routes)
                    assert row in (dict(group=k,auto=True,reject=True,interface='Wireguard1'),
                                   dict(group=k,auto=True,interface='Wireguard1'))
                    self.seq+=1
                    result=route(k,self.seq)
                    if 'reject' not in row:del result['reject']
                    routes.append(result)
            else:
                assert cmd=={'system':{'configuration':{'save':{}}}}
                self.sc=clone(self.rc)
                k=None
            assert k is None or k.startswith('mp-')
            self.writes.append(clone(cmd))
            if self.lose==len(self.writes):raise I.Stop('Потерян ответ')
        return [{} for cmd in cmds]
    def worker(self,job):
        return I.ks_sync(self.call,dict(job,hosts=job['hosts']+['router.example.org']))
    def managed(self):
        return {k:I.ks_addresses(v) for k,v in self.rc[0].items() if k not in self.original[0]}

class Sync(unittest.TestCase):
    state=base.Access.state
    save=base.Access.save
    forget=base.Access.forget
    def setUp(self):
        base.Access.setUp(self)
        self.save()
        self.addr=self.first['address']
        server=self.files[0][T.FILES[3]].strip()
        self.router=Router(self.addr,N._named_peers()[self.addr][1],server)
        for stub in (patch.object(C,'cmd',return_value=server),patch.object(C,'ks_worker',self.router.worker),
                     patch.object(I.time,'sleep',return_value=None)):
            stub.start()
            self.addCleanup(stub.stop)
        C._ks_status.clear()
        self.change(sources(self.ref,self.second['ref']))
    def change(self,d):
        st=N.settings()
        st['domainRouting']=d
        st['rev']+=1
        N.save(st)
    def sync(self):
        return N.settings()['keenetic'][self.ref]['sync']
    def preview(self,clear=False):
        return lab.request('keenetic_preview',**self.first,clear=clear)['plan']
    def apply(self,clear=False,auto=False,plan=None):
        plan=plan or self.preview(clear)
        return lab.request('keenetic_apply',**self.first,clear=clear,auto=auto,ticket=plan['ticket'],exclusive=plan['exclusive'])
    def check_foreign(self):
        g,r,p=self.router.original
        self.assertEqual({k:self.router.rc[0][k] for k in g},g)
        self.assertEqual(self.router.rc[1][:len(r)],r)
        self.assertEqual(self.router.rc[2],p)
        self.assertEqual(self.router.rc,self.router.sc)
    def test_preview_selects_exact_client_and_protects_manual(self):
        st=N.settings()
        plan=self.preview()
        self.assertEqual(plan['ip'],self.addr)
        self.assertEqual(plan['gateway'],P.gateway())
        self.assertEqual([s['name'] for s in plan['sources']],['Custom','Shared'])
        self.assertTrue(plan['sources'][0]['wider'] and plan['sources'][0]['personal'])
        self.assertEqual((plan['domains'],plan['ips']),(6,4))
        for other in ('manual','MyProxy-Test','MyProxy 01','child.user.example'):
            self.assertNotIn(other,json.dumps(plan))
        self.assertEqual(plan['access'],['8.8.8.8','router.example.org'])
        self.assertEqual([x['name'] for x in plan['parts']],['MyProxy 02','MyProxy 03'])
        self.assertEqual(st,N.settings())
        self.assertFalse(self.router.writes)
        self.assertNotIn(self.token,json.dumps(plan))
        lab.rejected(lab.request,'keenetic_preview',**self.first,clear=False,interface='Wireguard2')
        lab.rejected(lab.request,'keenetic_preview',**self.second,clear=False)
        lab.rejected(lab.request,'keenetic_apply',**self.first,clear=False,auto=1,exclusive=True,ticket=plan['ticket'])
        lab.rejected(self.apply,plan=dict(plan,ticket='f'*64))
        self.assertFalse(self.router.writes)
        self.apply(auto=True,plan=plan)
        self.check_foreign()
        self.assertEqual(list(self.router.managed().values()),[
            ['a.manual.example','custom.example','manual.example','router.example.org','shared.example','user.example'],
            ['1.1.1.1','4.4.4.0/24','8.8.8.8','9.9.9.0/24']])
        self.assertTrue(self.sync()['auto'])
        self.assertEqual(C.routing_stamp(st),C.routing_stamp(N.settings()))
        public=self.state()
        self.assertNotIn(self.token,json.dumps(public))
        self.assertNotIn(self.sync()['scope'],json.dumps(public))
        self.assertEqual(public['clients'][0]['keeneticSync']['count'],2)
        self.router.writes.clear()
        self.assertFalse(self.preview()['changed'])
        self.apply()
        self.assertFalse(self.router.writes)
        self.assertFalse(self.sync()['auto'])
        self.apply(clear=True)
        self.assertNotIn('sync',N.settings()['keenetic'][self.ref])
        self.assertEqual(self.router.original,self.router.rc)
        self.check_foreign()
    def test_split_stable_replacement_and_shrink(self):
        d=N.settings()['domainRouting']
        d['rules']=d['rules'][:1]
        entries=[f'site{i:03d}.example' for i in range(601)]
        for n,sizes in ((300,[300]),(301,[300,1]),(601,[300,300,1]),(300,[300])):
            d['lists'][0]['domains']=entries[:n]
            self.change(d)
            self.apply()
            self.assertEqual(list(map(len,self.router.managed().values())),sizes)
            self.check_foreign()
            self.assertFalse(self.preview()['changed'])
        d['lists'][0]['domains'][0]='new.example'
        self.change(d)
        self.router.writes.clear()
        self.apply()
        self.assertEqual([next(iter(cmd)) for cmd in self.router.writes],
                         ['object-group','dns-proxy','dns-proxy','object-group','system'])
        self.assertEqual(set(next(iter(self.router.managed().values()))),set(d['lists'][0]['domains']))
        self.check_foreign()
    def test_no_writes_on_drift(self):
        plan=self.preview()
        self.router.rc[0]['test']['description']='edited'
        lab.rejected(self.apply,plan=plan)
        self.router.sc=clone(self.router.rc)
        lab.rejected(self.apply,plan=plan)
        interface=self.router.interface
        for field,value in (('link','down'),('id','Bridge1'),('address','10.8.1.15'),
                            ('wireguard',{'public-key':'wrong','peer':[]})):
            with patch.dict(interface,{field:value}):lab.rejected(self.preview)
        self.assertFalse(self.router.writes)
        self.router.sc=self.router.rc=clone(self.router.original)
        self.apply()
        k=next(iter(self.router.managed()))
        saved=clone(self.router.rc)
        self.router.writes.clear()
        for edit in (lambda g,r,p:g[k].update(description='owner'),
                     lambda g,r,p:g[k]['include'].append({'address':'owner.example'}),
                     lambda g,r,p:r[-2].update(reject=False),
                     lambda g,r,p:r[-2].update(index='0'*32),
                     lambda g,r,p:p.update(owner={'route':k}),
                     lambda g,r,p:r.pop(-2),lambda g,r,p:g.pop(k)):
            self.router.rc=clone(saved)
            edit(*self.router.rc)
            self.router.sc=clone(self.router.rc)
            lab.rejected(self.preview)
            lab.rejected(self.preview,True)
        self.assertFalse(self.router.writes)


    def test_auto_refresh_immediate_pause_and_empty(self):
        self.apply(auto=True)
        self.router.writes.clear()
        schedule={}
        self.assertEqual(C.ks_due(N.settings(),schedule,0),self.ref)
        d=N.settings()['domainRouting']
        d['lists'][0]['domains'].append('added.example')
        self.change(d)
        self.assertEqual(C.ks_due(N.settings(),schedule,4),self.ref)
        d['lists'][0]['domains'].remove('shared.example')  # Still used by another active rule.
        self.change(d)
        self.assertEqual(C.ks_due(N.settings(),schedule,7),self.ref)
        self.assertEqual(C.ks_due(N.settings(),schedule,11),self.ref)
        self.assertEqual(C.ks_due(N.settings(),schedule,12),self.ref)
        rev=N.settings()['rev']
        C.ks_tick(schedule)
        self.assertEqual(N.settings()['rev'],rev)
        self.assertTrue(self.sync()['auto'])
        self.assertEqual(set(next(iter(self.router.managed().values()))),
                         {'custom.example','shared.example','added.example','a.manual.example',
                          'manual.example','router.example.org','user.example'})
        self.check_foreign()
        self.router.writes.clear()
        schedule[self.ref]=(schedule[self.ref][0],0)
        C.ks_tick(schedule)
        self.assertFalse(self.router.writes)
        self.assertGreater(schedule[self.ref][1],I.time.monotonic()+280)
        d['lists'][1]['domains'].remove('shared.example')
        self.change(d)
        C.ks_due(N.settings(),schedule,0)
        C.ks_tick(schedule)
        self.assertNotIn('shared.example',next(iter(self.router.managed().values())))
        self.check_foreign()
        d['enabled']=False
        self.change(d)
        self.router.writes.clear()
        C.ks_due(N.settings(),schedule,0)
        C.ks_tick(schedule)
        self.assertFalse(self.preview()['canApply'])
        self.assertTrue(self.state()['clients'][0]['keeneticSync']['error'])
        self.assertFalse(self.router.writes)
        with patch.object(C,'ks_worker',side_effect=AssertionError('no remote access')):
            lab.request('keenetic_pause',**self.first)
            self.assertFalse(self.sync()['auto'])
            C.ks_tick(schedule)
            self.assertFalse(schedule)
        self.apply(True)
        self.assertEqual(self.router.rc,self.router.original)
    def test_save_wakes_sync_only_after_success_and_unlock(self):
        d=N.settings()['domainRouting']
        d['lists'][0]['domains'].append('changed.example')
        signals=[]
        with patch.object(N,'domain_config'),patch.object(N,'domain_binary'),patch.object(N,'rollback'), \
             patch.object(C,'apply_edit',return_value=None) as edit, \
             patch.object(C._ks_changed,'set',side_effect=lambda:signals.append((C.busy.locked(),N.settings()['rev']))):
            lab.request('domain_preview',config=d,ref=self.ref,host='changed.example')
            lab.rejected(lab.request,'domains',config=d,allowDirect=False)
            edit.side_effect=C.Reject('failed apply')
            lab.rejected(lab.request,'domains',config=d,allowDirect=True)
            self.assertFalse(signals)
            edit.side_effect=None
            saved=lab.request('domains',config=d,allowDirect=True)
            self.assertEqual(signals,[(False,saved['rev'])])
        self.assertEqual(N.settings()['domainRouting'],d)
    def test_one_edit_refreshes_all_affected_routers(self):
        from concurrent.futures import ThreadPoolExecutor
        second=self.second
        addr=second['address']
        router=Router(addr,N._named_peers()[addr][1],self.files[0][T.FILES[3]].strip())
        lab.request('keenetic_store',**second,url='https://second.example.org',credential=self.token)
        devices={self.ref:self.router,second['ref']:router}
        schedule,running={},{}
        def cycle():
            self.assertTrue(C.ks_tick(schedule,pool,running))
            dispatched={ref for ref,_,f in running.values()}
            for ref,_,f in running.values():f.result(timeout=5)
            C.ks_tick(schedule,pool,running)
            self.assertFalse(running)
            return dispatched
        with patch.object(C,'ks_worker',side_effect=lambda job:devices[job['ref']].worker(job)), \
             ThreadPoolExecutor(max_workers=4) as pool:
            self.apply(auto=True)
            plan=lab.request('keenetic_preview',**second,clear=False)['plan']['alternate']
            lab.request('keenetic_apply',**second,auto=True,exclusive=False,clear=False,ticket=plan['ticket'])
            self.assertEqual(cycle(),set(devices))
            self.assertFalse(cycle())
            d=N.settings()['domainRouting']
            d['lists'][0]['domains'].append('both.example')
            self.change(d)
            self.assertEqual(cycle(),set(devices))
            for key,device in devices.items():
                self.assertIn('both.example',{x for rows in device.managed().values() for x in rows})
                self.assertEqual(device.sc,device.rc)
                self.assertTrue(all(r.get('reject',False)==(key==self.ref) for r in device.rc[1][1:]))
            d['lists'][2]['domains']=['personal.example']
            self.change(d)
            self.assertEqual(cycle(),{second['ref']})
            self.assertIn('personal.example',{x for rows in router.managed().values() for x in rows})
            self.assertNotIn('personal.example',{x for rows in self.router.managed().values() for x in rows})
            d['lists'][0]['domains'].remove('both.example')
            self.change(d)
            self.assertEqual(cycle(),set(devices))
            for device in devices.values():
                self.assertNotIn('both.example',{x for rows in device.managed().values() for x in rows})
        self.check_foreign()
    def test_earlier_manifest_defaults_to_exclusive(self):
        self.apply(auto=True)
        st=N.settings()
        sync=st['keenetic'][self.ref]['sync']
        del sync['exclusive']
        for part in sync['parts'].values():del part['exclusive']
        N.save(st)
        self.router.writes.clear()
        self.assertTrue(self.preview()['exclusive'])
        self.apply(auto=True)
        self.assertTrue(self.sync()['exclusive'])
        self.assertFalse(self.router.writes)
    def test_pending_recovery(self):
        for fail in (1,2,3,4,5):
            self.router.lose=fail
            lab.rejected(self.apply,auto=True)
            self.assertTrue(self.sync()['pending'])
            self.assertIsNone(C.ks_due(N.settings(),{},0))
            self.router.lose=None
            self.apply(auto=True)
            self.assertFalse(self.sync()['pending'])
            self.assertTrue(self.sync()['auto'])
            self.assertEqual(len(self.router.managed()),2)
            self.check_foreign()
            self.apply(clear=True)
            self.router.writes.clear()
    def test_wait_for_first_rule_and_last_rule_guard(self):
        d=N.settings()['domainRouting']
        self.change(dict(d,rules=[]))
        self.assertTrue(self.preview()['waiting'])
        self.apply(auto=True)
        self.assertFalse(self.router.writes)
        schedule={}
        C.ks_due(N.settings(),schedule,0)
        self.change(d)
        C.ks_due(N.settings(),schedule,1)
        C.ks_tick(schedule)
        self.assertEqual(len(self.router.managed()),2)
        self.router.writes.clear()
        self.change(dict(d,rules=[]))
        C.ks_due(N.settings(),schedule,2)
        C.ks_tick(schedule)
        self.assertEqual(self.router.rc,self.router.original)
        self.assertTrue(self.sync()['auto'])
        self.assertFalse(self.sync()['parts'])
        self.check_foreign()
        self.change(d)
        C.ks_tick(schedule)
        self.assertEqual(len(self.router.managed()),2)
    def test_auto_read_does_not_block_a_pause(self):
        self.apply(auto=True)
        self.router.writes.clear()
        d=N.settings()['domainRouting']
        d['lists'][0]['domains'].append('new.example')
        self.change(d)
        schedule={}
        C.ks_due(N.settings(),schedule,0)
        def stop_during_preview(job):
            self.assertFalse(C.busy.locked())
            lab.request('keenetic_pause',**self.first)
            return self.router.worker(job)
        with patch.object(C,'ks_worker',side_effect=stop_during_preview) as check:
            C.ks_tick(schedule)
            check.assert_called_once()
        self.assertFalse(self.sync()['auto'])
        self.assertFalse(self.router.writes)
        self.assertFalse(C.busy.locked())
    def test_user_can_remove_overlapping_routes_and_lists_after_first_sync(self):
        d=N.settings()['domainRouting']
        domains=['manual.example','child.user.example','4.4.4.1','a.manual.example','4.4.4.0/24']
        d['lists'][0]['domains']=domains
        d['rules']=d['rules'][:1]
        self.change(d)
        self.router.rc[1].append(route('user',2))
        self.router.sc=clone(self.router.rc)
        with patch.object(I,'ks_conflicts',side_effect=AssertionError('comparison must be opt-in')):
            plan=self.preview()
            self.assertEqual(plan['sources'][0]['count'],len(domains))
            self.assertEqual(plan['ips']+plan['domains'],len(domains))
            self.assertFalse(self.router.writes)
            self.apply(auto=True,plan=plan)
        managed=self.router.managed()
        self.assertEqual({x for rows in managed.values() for x in rows},set(domains))
        self.assertEqual(self.router.rc[0]['user'],self.router.original[0]['user'])
        self.assertEqual(self.router.rc[1][1],route('user',2))
        self.router.writes.clear()
        conflicts=lab.request('keenetic_compare',**self.first)
        self.assertEqual(conflicts['total'],1)
        self.assertEqual(conflicts['matches'][0]['name'],'MyProxy 01')
        self.assertEqual(set(conflicts['matches'][0]['values']),{'manual.example','child.user.example','4.4.4.1'})
        self.assertNotIn(self.token,json.dumps(conflicts))
        # The owner removes their entries, with no need to wait for a second sync.
        del self.router.rc[0]['user']
        self.router.rc[1].pop(1)
        self.router.sc=clone(self.router.rc)
        self.assertEqual(self.router.managed(),managed)
        self.assertEqual(set(managed),{r['group'] for r in self.router.rc[1][1:]})
        self.assertEqual(lab.request('keenetic_compare',**self.first)['total'],0)
        self.assertFalse(self.preview()['changed'])
        C.ks_tick({})
        self.assertFalse(self.router.writes)
    def test_exclusive_mode_ticket_and_safe_change(self):
        plan=self.preview()
        self.assertTrue(plan['exclusive'])
        lab.rejected(lab.request,'keenetic_apply',**self.first,clear=False,auto=True,exclusive=False,ticket=plan['ticket'])
        lab.rejected(lab.request,'keenetic_apply',**self.first,clear=False,auto=True,exclusive=1,ticket=plan['ticket'])
        self.assertFalse(self.router.writes)
        self.apply(auto=True,plan=plan['alternate'])
        self.assertFalse(self.sync()['exclusive'])
        self.assertFalse(any('reject' in r for r in self.router.rc[1][1:]))
        self.assertFalse(self.preview()['changed'])
        self.check_foreign()
        d=N.settings()['domainRouting']
        d['lists'][0]['domains']=[f'd{i}.example' for i in range(301)]
        self.change(d)
        C.ks_tick({})
        self.assertFalse(any('reject' in r for r in self.router.rc[1][1:]))
        self.assertFalse(self.state()['clients'][0]['keeneticSync']['exclusive'])
        self.router.writes.clear()
        plan=self.preview()['alternate']
        self.assertTrue(plan['exclusive'] and plan['changed'])
        self.apply(plan=plan,auto=True)
        self.assertTrue(all(r.get('reject') for r in self.router.rc[1][1:]))
        routes=[cmd['dns-proxy']['route'] for cmd in self.router.writes if 'dns-proxy' in cmd]
        self.assertTrue(routes and isinstance(routes[0],dict) and isinstance(routes[-1],list))
        self.assertFalse(self.preview()['changed'])
        self.check_foreign()
    def test_lost_reply_changing_route_mode(self):
        self.apply()
        self.router.lose=len(self.router.writes)+3
        lab.rejected(self.apply,plan=self.preview()['alternate'])
        self.assertTrue(self.sync()['pending'])
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.apply()
        self.assertFalse(self.sync()['exclusive'])
        self.assertTrue(all('reject' not in r for r in self.router.rc[1][1:]))
        self.check_foreign()
    def test_no_blind_retry_after_interrupted_delete_or_foreign_edit(self):
        self.apply(auto=True)
        self.router.writes.clear()
        self.router.lose=3
        lab.rejected(self.apply,clear=True)
        self.assertTrue(self.sync()['pending'])
        self.router.rc[0]['test']['description']='changed'
        lab.rejected(self.apply,clear=True)
        self.assertEqual(len(self.router.writes),3)
        self.router.rc[0]['test']['description']='MyProxy-Test'
        self.apply(clear=True)
        self.check_foreign()
        self.assertEqual(self.router.rc,self.router.original)
    def test_backup_restore_both_formats_and_selected_clients(self):
        self.apply(auto=True,plan=self.preview()['alternate'])
        self.router.writes.clear()
        before=self.sync()
        self.save()
        self.assertEqual(self.sync(),before) # A token rotation keeps the binding.
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(20))):
            params['archive']=lab.request('export',**params)['archive']
            data=T.read_archive(params)
            record=data['keenetic'][self.ref]
            self.assertEqual(record['sync'],self.sync())
            self.assertEqual(record['token'],self.token)
            self.assertEqual(self.token in params['archive'],'format' in params)
            self.assertNotIn('keenetic',data['routes'])
            self.forget()
            with patch.object(C,'ks_worker',side_effect=AssertionError('do not contact router')):
                selection=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
                plan=lab.request('settings_plan',**params,selection=selection)
                lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
                self.assertEqual(self.sync(),dict(before,hold=True))
                self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
                self.assertIsNone(C.ks_due(N.settings(),{},0))
                self.assertFalse(T.with_client_state({},data,[self.second['ref']]).get('keenetic'))
                self.assertEqual(T.with_client_state({},data,[self.ref])['keenetic'][self.ref]['sync'],
                                 dict(before,hold=True))
                self.assertNotIn(self.token,json.dumps(plan))
            self.assertFalse(self.preview()['changed'])
            self.apply(auto=True)
            self.assertFalse(self.sync()['hold'])
            before=self.sync()
            self.assertFalse(self.router.writes)
    def test_invalid_backup_and_changed_router(self):
        self.apply(auto=True)
        original=json.loads(lab.request('export',format='json')['archive'])
        for wrong in ({'exclusive':1},{'exclusive':False},{'interface':'ISP'}, {'scope':'0'*16},{'parts':{'user':{}}},
                      {'auto':1},{'pending':'text'},{'hold':None},{'extra':True}):
            bad=clone(original)
            bad['keenetic'][self.ref]['sync'].update(wrong)
            del bad['sha256']
            bad['sha256']=T.snapshot_hash(bad)
            lab.rejected(T.unpack,json.dumps(bad))
        lab.rejected(lab.request,'keenetic_store',**self.first,url='https://other.example.org',credential=self.token)
        self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
        st=N.settings()
        del st['domainRouting'] # Use the client fixture without a live domain service.
        N.save(st)
        lab.request('client_pause',**self.first)
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        lab.rejected(self.preview)
        change=lab.request('client_prepare',**self.first)['replacement']
        lab.request('client_rotate',**self.first,**change,confirm=self.first['previous'])
        ref=N._ref(change['public'])
        self.assertTrue(N.settings()['keenetic'][ref]['sync']['hold'])
        self.assertNotIn(self.ref,N.settings()['keenetic'])
    def test_restore_rules_alone_stops_auto_until_review(self):
        self.apply(auto=True)
        params=dict(format='json',archive=lab.request('export',format='json')['archive'])
        d=N.settings()['domainRouting']
        d['lists'][0]['domains'].append('new.example')
        self.change(d)
        selection=dict(servers=[],rules=[],default=False,domains=True)
        plan=lab.request('settings_plan',**params,selection=selection)
        self.assertTrue(plan['keeneticHold'])
        self.assertFalse(self.sync()['hold'])
        self.router.writes.clear()
        lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
        self.assertTrue(self.sync()['hold'])
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.assertFalse(self.router.writes)
    def test_recover_with_new_saved_baseline(self):
        self.router.lose=5
        lab.rejected(self.apply,auto=True)
        self.assertTrue(self.sync()['pending'])
        self.router.rc[0]['test']['description']='changed'
        lab.rejected(self.preview)
        self.router.sc=clone(self.router.rc)
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.router.writes.clear()
        self.apply(auto=True)
        self.assertFalse(self.sync()['pending'])
        self.assertEqual(self.router.rc[0]['test']['description'],'changed')
        self.assertEqual(self.router.rc,self.router.sc)
    def test_race_immediately_before_write(self):
        plan=self.preview()
        def edit(router):
            if router.reads==3:router.rc[0]['test']['description']='changed'
        self.router.before_write=edit
        lab.rejected(self.apply,plan=plan)
        self.assertFalse(self.router.writes)
    def test_change_inside_write_window_stops_before_route_and_save(self):
        plan=self.preview()
        def edit(router):
            if router.reads==4:router.rc[0]['test']['description']='changed'
        self.router.before_write=edit
        lab.rejected(self.apply,plan=plan)
        self.assertTrue(self.sync()['pending'])
        self.assertTrue(all('object-group' in cmd for cmd in self.router.writes))
        self.assertEqual(self.router.rc[0]['test']['description'],'changed')
        self.assertEqual(self.router.sc,self.router.original)
    def test_legacy_disabled_and_paused(self):
        d=N.settings()['domainRouting']
        d['ipPolicy']=dict(confirmed='client',uncertain='client')
        d['rules'][0]['target']='direct'
        self.assertEqual([s['name'] for s in C.ks_sources({'domainRouting':d},self.ref)],['Custom'])
        del d['ipPolicy']
        d['confirmed']='client'
        d['rules'][0]['target']='paused'
        self.assertEqual([s['name'] for s in C.ks_sources({'domainRouting':d},self.ref)],['Custom'])

if __name__=='__main__':unittest.main()
