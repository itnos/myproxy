"""Offline Keenetic RCI and client-card tests. No change to a real router."""
import copy, json, secrets, unittest
import ipaddress
from unittest.mock import Mock, patch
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
        self.version={}
        self.extra_groups={}
        self.ip_limit=300
        self.health=dict(cpuload=8,memfree=22000,memory='80000/131072',uptime=86400)
    def call(self,cmds):
        if cmds==I.KS_LOAD_QUERY:return [{'show':{'system':clone(self.health)}}]
        if cmds==I.KS_GROUPS_QUERY:
            return [{'show':{'rc':{'object-group':dict(self.extra_groups,fqdn=clone(self.rc[0]))}}}]
        if cmds==[{'show':{'interface':{}}},{'show':{'version':{}}}]:
            return self.call(cmds[:1])+[{'show':{'version':clone(self.version)}}]
        if cmds==[{'show':{'interface':{}}}]:
            return [{'show':{'interface':{'Wireguard1':clone(self.interface)}}}]
        if 'object-group' in cmds[0].get('show',{}):
            key=cmds[0]['show']['object-group']['fqdn']['group']
            assert len(cmds)==1 and key in self.managed() and I.ks_kind(key)=='i'
            enabled=any(r['group']==key for r in self.rc[1])
            entries=[dict(fqdn=v,type='config') for v in self.managed()[key]] if enabled else []
            row={'group-name':key,'enabled':enabled,'entry':entries,'ipv4-addresses-count':len(entries)}
            return [{'show':{'object-group':{'fqdn':{'policy':[{'group':[row]}]}}}}]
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
                            assert item not in rows and len(rows)<(self.ip_limit if I.ks_kind(k)=='i' else 300)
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

class Projection(unittest.TestCase):
    def test_pacing_only_around_expensive_router_reads(self):
        events=[]
        reply=object()
        def read(q):
            events.append(q)
            return reply
        paced=I.ks_paced_reads(read)
        ip=[{'show':{'object-group':{'fqdn':{'group':'test'}}}}]
        write=[{'object-group':{'fqdn':{'test':{'include':[]}}}}]
        link=[{'dns-proxy':{'route':{'group':'test'}}}]
        save=[{'system':{'configuration':{'save':{}}}}]
        with patch.object(I.time,'sleep',side_effect=events.append):
            for q in (I.KS_VIEW_QUERY,I.KS_GROUPS_QUERY,ip,write,I.KS_LOAD_QUERY,link,save):
                self.assertIs(paced(q),reply)
        self.assertEqual(events,[1.5,I.KS_VIEW_QUERY,2.2,1.5,I.KS_GROUPS_QUERY,2.2,
                                 1.1,ip,0.6,write,I.KS_LOAD_QUERY,link,save])
        self.assertAlmostEqual(I.ks_ip_wait(5)-I.ks_ip_wait(5,paced=False),17)

    def test_exact_collapse_preserves_manual_and_large_blocks(self):
        fixed={'11.0.0.0/8','12.0.0.1'}
        rows=fixed|{'11.22.33.44','12.0.0.0','12.0.0.2/31','13.0.0.0/9','13.128.0.0/9'}
        result,extra=I.ks_cover(rows,fixed,set(),4)
        self.assertEqual(result,fixed|{'12.0.0.0/30','13.0.0.0/8'})
        self.assertEqual(extra,[])

    def test_partial_last_merge_and_reproducibility(self):
        required={'11.0.0.'+str(v) for v in (1,3,5,7)}
        result,extra=I.ks_cover(required,set(),set(),3)
        self.assertEqual(len(result),3)
        self.assertEqual(sum(hi-lo for lo,hi in extra),2)
        self.assertEqual((result,extra),I.ks_cover(set(reversed(sorted(required))),set(),set(),3))
        self.assertTrue(required<={str(v) for row in result for v in ipaddress.IPv4Network(row)})

    def test_never_skip_or_expand_a_protected_range(self):
        required={'11.0.0.1','11.0.0.2'}
        for forbidden in ('11.0.0.0','11.0.0.3','11.0.0.2/31','11.0.0.0/24'):
            with self.subTest(forbidden=forbidden),self.assertRaises(I.Stop):
                I.ks_cover(required,set(),{forbidden},1)
        for rows,pins in ((required,required),({'11.0.0.0/25','11.0.1.0/25'},set()),
                          ({'11.0.0.1','11.0.0.254'},set())):
            with self.assertRaises(I.Stop):I.ks_cover(rows,pins,set(),1)

    def test_profiles_and_other_groups(self):
        groups={'a':group('a','one.example')}
        def call(cmd):
            self.assertEqual(cmd,I.KS_GROUPS_QUERY)
            return [{'show':{'rc':{'object-group':{'ip':{'b':{}},'fqdn':groups}}}}]
        self.assertEqual(I.ks_capacity(call,groups),dict(slots=63))
        with self.assertRaises(I.Stop):I.ks_capacity(call,{})

    def test_manual_and_excluded_service(self):
        selected=['11.0.%d.%d'%(i//128,(i%128)*2) for i in range(1200)]
        job=dict(sources=[dict(domains=selected,manual=[0]),dict(domains=['11.5.0.1'])],
                 protect=['11.0.0.3'],ips=['11.0.0.1'],sync=None,ipLimit=300,capacity=dict(slots=4))
        wanted,info,confirm=I.ks_projection(job,{'another':group('Other','11.0.0.5')},{})
        self.assertTrue({'11.0.0.0','11.5.0.1'}<=wanted['i'])
        expanded={str(v) for row in wanted['i'] for v in ipaddress.IPv4Network(row)}
        self.assertFalse(expanded & {'11.0.0.1','11.0.0.3','11.0.0.5'})
        self.assertTrue(set(selected)<=expanded)
        self.assertEqual(info['extra'],len(expanded)-1201)
        self.assertTrue(confirm)
        exact,info,confirm=I.ks_projection(dict(job,ipLimit=1000),{'another':group('Other','11.0.0.5')},{})
        self.assertEqual(exact['i'],set(selected)|{'11.5.0.1'})
        self.assertFalse(info or confirm)
        _,info,confirm=I.ks_projection(dict(job,ipLimit=350),{'another':group('Other','11.0.0.5')},{})
        self.assertTrue(confirm)
        self.assertEqual(info['limit'],350)
        self.assertLessEqual(info['rows'],1050)

    def test_active_count_must_match_entries_in_the_same_enabled_policy(self):
        k='mp-'+'1'*16+'-v01'
        values=['11.0.0.1','12.0.0.0/8']
        entries=[dict(fqdn=v,type='config') for v in values]
        ok={'group-name':k,'enabled':True,'entry':entries,'ipv4-addresses-count':2}
        expected=set(map(ipaddress.IPv4Network,values))
        def check(*rows):
            call=lambda q:[{'show':{'object-group':{'fqdn':{'policy':[{'group':[r]} for r in rows]}}}}]
            return I.ks_ips_ready(call,k,expected)
        self.assertTrue(check(ok))
        for n in [0,1,3,None,'2',True]:
            self.assertFalse(check(dict(ok,**{'ipv4-addresses-count':n})))
        self.assertFalse(check(dict(ok,enabled=False),dict(ok,entry=[])))
        self.assertFalse(check(dict(ok,entry=[entries[0]]*2),dict(ok,**{'group-name':'other'})))
        self.assertFalse(check({k:v for k,v in ok.items() if k!='ipv4-addresses-count'}))

    def test_300_for_every_source_even_with_stale_capacity(self):
        for n in (301,1000,1001,1286,2001):
            rows=['11.3.%d.%d'%divmod(i,256) for i in range(n)]
            for pins in (None,[],[0,len(rows)-1]):
                source=dict(domains=rows)
                if pins is not None:source['manual']=pins
                job=dict(sources=[source],ipLimit=300,capacity=dict(slots=50,limit=1000))
                wanted,info,confirm=I.ks_projection(job,{}, {})
                self.assertEqual(info,{})
                self.assertEqual(wanted['i'],set(rows))
                self.assertFalse(confirm)
            old={str(i):rows[i:i+1000] for i in range(0,n,1000)}
            keep,new=I.ks_split(set(rows),old,I.ks_ip_limit(job))
            groups=list(keep.values())+new
            self.assertCountEqual([v for g in groups for v in g],rows)
            self.assertCountEqual(list(map(len,groups)),[300]*(n//300)+([n%300] if n%300 else []))

class Sync(unittest.TestCase):
    state=base.Access.state
    save=base.Access.save
    forget=base.Access.forget
    def setUp(self,ip_limit=300):
        base.Access.setUp(self)
        self.save()
        # Keep exercising the smaller router profile, independently of defaults.
        if ip_limit is not None:
            st=N.settings()
            st['keenetic'][self.ref]['ipLimit']=ip_limit
            N.save(st)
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
    def test_device_refreshed_by_automatic_check_without_routing_changes(self):
        self.router.version=dict(model='Viva (KN-1910)',title='5.2.2',serial='secret')
        result=self.apply(auto=True)
        self.assertEqual(result['status']['device'],dict(model='Viva (KN-1910)',version='5.2.2'))
        before=N.CONF.read_bytes()
        self.router.writes.clear()
        self.router.version['title']='5.2.3'
        C.ks_tick({})
        self.assertEqual(lab.request('keenetic_progress',**self.first)['status']['device']['version'],'5.2.3')
        self.router.version={}
        C.ks_tick({})
        self.assertEqual(lab.request('keenetic_progress',**self.first)['status']['device']['version'],'5.2.3')
        self.assertFalse(self.router.writes)
        self.assertEqual(N.CONF.read_bytes(),before)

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
        self.assertEqual([(x['name'],x['kind']) for x in plan['parts']],[('MyProxy 02','d'),('MyProxyIP 03','i')])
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
        self.assertEqual(public['clients'][0]['keeneticSync']['synced'],dict(domains=6,ips=4))
        self.router.writes.clear()
        self.assertFalse(self.preview()['changed'])
        self.apply()
        self.assertFalse(self.router.writes)
        self.assertFalse(self.sync()['auto'])
        self.apply(clear=True)
        self.assertNotIn('sync',N.settings()['keenetic'][self.ref])
        self.assertNotIn('synced',C.ks_status(N.settings(),self.ref))
        self.assertEqual(self.router.original,self.router.rc)
        self.check_foreign()
    def test_merge_preserves_router_lists_routes_and_dns(self):
        mixed=N.settings()['domainRouting']
        split=clone(mixed)
        for g in split['lists'][:2]:
            key=g['id']
            ips=[v for v in g['domains'] if N.is_ipv4_item(v)]
            g['domains']=[v for v in g['domains'] if not N.is_ipv4_item(v)]
            split['lists'].append(dict(g,id=key+'ip',name=g['name']+' · IP',domains=ips))
            split['rules']+=[dict(r,list=key+'ip') for r in split['rules'] if r['list']==key]
        self.change(N.domain_settings(split))
        self.apply(auto=True)
        before=C.ks_dns_domains(C.ks_sources(N.settings(),self.ref))
        self.assertEqual(len(self.preview()['sources']),4)
        original=clone(self.router.rc)
        self.router.writes.clear()
        self.change(mixed)
        self.assertEqual(C.ks_dns_domains(C.ks_sources(N.settings(),self.ref)),before)
        plan=self.preview()
        self.assertEqual([row['name'] for row in plan['sources']],['Custom','Shared'])
        self.assertEqual((plan['domains'],plan['ips']),(6,4))
        self.assertFalse(plan['changed'])
        C.ks_tick({})
        self.assertFalse(self.router.writes)
        self.assertEqual(self.router.rc,original)
        self.check_foreign()
    def test_counts_use_saved_entries_not_drafts_or_dns(self):
        def status():return lab.request('keenetic_progress',**self.first)['status']
        self.preview()
        self.assertNotIn('synced',status())
        self.large_policy(['9.9.9.0/24','8.8.8.8','8.8.8.8/32'])
        self.assertEqual(self.apply()['status']['synced'],dict(domains=0,ips=2))
        self.assertNotIn('dns',status())
        self.large_policy(['site.test'])
        self.assertEqual(self.preview()['domains'],1)
        C._ks_status.clear()
        with patch.object(C,'ks_worker',side_effect=AssertionError('progress must not contact router')):
            self.assertEqual(status()['synced'],dict(domains=0,ips=2))
        self.assertEqual(self.apply()['status']['synced'],dict(domains=1,ips=0))
        self.check_foreign()
    def test_older_bindings_recover_counts_without_writing(self):
        for auto in (True,False):
            self.apply(auto=auto)
            st=N.settings()
            del st['keenetic'][self.ref]['synced']
            N.save(st)
            C._ks_status.clear()
            self.router.writes.clear()
            self.assertNotIn('synced',C.ks_status(st,self.ref))
            if auto:C.ks_tick({})
            else:
                self.large_policy(['future.example'])
                st=N.settings()
                self.assertTrue(self.preview()['changed'])
            self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=6,ips=4))
            self.assertEqual(st,N.settings())
            self.assertFalse(self.router.writes)
            if auto:
                lab.request('keenetic_pause',**self.first)
                self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=6,ips=4))
    def test_bad_counter_metadata_cannot_be_shown_as_verified(self):
        self.apply()
        st=N.settings()
        for value in (None,[],dict(ips=4),dict(domains=True,ips=4),dict(domains=0,ips=4),
                      dict(domains=6,ips=301),dict(domains=6,ips=4,extra=1)):
            st['keenetic'][self.ref]['synced']=value
            self.assertNotIn('synced',C.ks_status(st,self.ref))
    def test_ip_names_skip_foreign_groups_and_detect_renames(self):
        self.router.rc[0]['manual-ip']=group('MyProxyIP 03','8.8.8.8')
        self.router.rc[1].append(route('manual-ip',2))
        self.router.original=clone(self.router.rc)
        self.router.sc=clone(self.router.rc)
        self.apply()
        self.check_foreign()
        key=next(k for k in self.router.managed() if k.endswith('-v04'))
        self.assertEqual(self.router.sc[0][key]['description'],'MyProxyIP 04')
        self.assertIn('8.8.8.8',self.router.managed()[key])
        self.router.writes.clear()
        for snap in (self.router.rc,self.router.sc):
            snap[0][key]['description']='MyProxy 04'
        lab.rejected(self.preview)
        self.assertFalse(self.router.writes)
    def test_existing_ip_name_and_route_survive_upgrade(self):
        self.apply(auto=True)
        st=N.settings()
        parts=st['keenetic'][self.ref]['sync']['parts']
        new=next(k for k in parts if k.endswith('-v03'))
        old=new[:-3]+'i03'
        parts[old]=parts.pop(new)
        for groups,routes,_ in (self.router.rc,self.router.sc):
            groups[old]=groups.pop(new)
            groups[old]['description']='MyProxy 03'
            next(r for r in routes if r['group']==new)['group']=old
        N.save(st)
        self.router.writes.clear()
        plan=self.preview()
        self.assertFalse(plan['changed'])
        self.assertEqual(plan['parts'][1]['name'],'MyProxy 03')
        self.apply(auto=True,plan=plan)
        self.assertFalse(self.router.writes)
        previous=clone(self.router.rc[1])
        d=N.settings()['domainRouting']
        d['lists'][0]['domains'].append('8.8.4.4')
        self.change(d)
        self.apply(auto=True)
        self.assertIn('8.8.4.4',self.router.managed()[old])
        self.assertEqual(self.router.rc[0][old]['description'],'MyProxy 03')
        self.assertEqual(self.router.rc[1],previous)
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
    def large_policy(self,values):
        group=dict(id='large',name='Large',subdomains=True,domains=values)
        self.change(N.domain_settings(dict(enabled=True,default='client',unknown='block',
            lists=[group],rules=[dict(list='large',client='',target='client')])))
    def check_large(self,values):
        self.check_foreign()
        parts=self.router.managed()
        self.assertFalse(self.sync()['pending'])
        self.assertEqual(set(parts),set(self.sync()['parts']))
        self.assertTrue(all(0<len(row)<=300 for row in parts.values()))
        self.assertCountEqual([v for row in parts.values() for v in row],values)
        self.assertFalse(self.preview()['changed'])
    @patch.object(I,"KS_GROUPS",200)  # synthetic journal stress beyond physical capacity
    def test_large_preview_mode_and_background_replacement(self):
        names=[f'd{i:05d}.example' for i in range(10000)]
        for n,mixed,parts in ((9600,False,32),(9601,False,33),(9302,True,33),(10000,False,34),(10000,True,35)):
            with self.subTest(total=n,mixed=mixed):
                values=names[:n]
                if mixed:values[-1]='8.8.8.8'
                self.large_policy(values)
                self.apply(auto=True)
                self.assertEqual(len(self.sync()['parts']),parts)
                self.check_large(values)
                self.router.writes.clear()
                alternate=self.preview()['alternate']
                self.assertFalse(self.router.writes)
                self.assertEqual(len(alternate['parts']),2*parts)
                self.apply(auto=True,plan=alternate)
                self.assertFalse(self.sync()['exclusive'])
                self.check_large(values)
                if n==10000:
                    # Replacing even one row in each full part may require
                    # staging all replacements before deleting the originals.
                    remove={row[0] for row in self.router.managed().values() if len(row)==300}
                    newer=[v for v in values if v not in remove]+['added.example']
                    self.large_policy(newer)
                    self.router.writes.clear()
                    C.ks_tick({})
                    self.assertFalse(self.router.writes)
                    self.assertTrue(self.preview()['load']['review'])
                    self.apply(auto=True)
                    self.check_large(newer)
                    newer=['new'+v for v in names]
                    self.large_policy(newer)
                    self.router.writes.clear()
                    C.ks_tick({})
                    self.assertFalse(self.router.writes)
                    self.assertTrue(self.preview()['load']['review'])
                    self.apply(auto=True)
                    self.check_large(newer)
                self.apply(clear=True)
                self.assertEqual(self.router.rc,self.router.original)
    @patch.object(I,"KS_GROUPS",200)  # synthetic journal stress beyond physical capacity
    def test_large_interrupted_mode_and_restored_journal(self):
        entries=[f's{i:05d}.test' for i in range(9999)]+['1.1.1.1']
        self.large_policy(entries)
        self.apply(auto=True)
        self.router.writes.clear()
        # Lose a reply after all replacements exist and some routes are linked.
        self.router.lose=39
        lab.rejected(self.apply,auto=True,plan=self.preview()['alternate'])
        self.router.lose=None
        pending=self.sync()
        self.assertTrue(pending['pending'])
        self.assertEqual(len(pending['parts']),70)
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.router.writes.clear()
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(20))):
            before=self.sync()
            params['archive']=lab.request('export',**params)['archive']
            self.assertEqual(T.read_archive(params)['keenetic'][self.ref]['sync'],before)
            self.forget()
            with patch.object(C,'ks_worker',side_effect=AssertionError('router accessed during restore')):
                choice=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
                plan=lab.request('settings_plan',**params,selection=choice)
                lab.request('settings_restore',**params,selection=choice,token=plan['token'],confirm=True)
                self.assertEqual(self.sync(),dict(pending,hold=True))
                self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.assertFalse(self.router.writes)
        self.apply(auto=True)
        self.assertFalse(self.sync()['exclusive'] or self.sync()['hold'])
        self.check_large(entries)
    def test_same_mode_recovery_keeps_one_copy_of_each_address(self):
        names=[f'd{i:05d}.example' for i in range(400)]
        self.large_policy(names)
        self.apply(auto=True)
        wanted=names[1:]+['new.example']
        self.large_policy(wanted)
        self.router.writes.clear()
        self.router.lose=2  # old full group and replacements now overlap
        lab.rejected(self.apply,auto=True)
        self.router.lose=None
        self.assertTrue(self.sync()['pending'])
        self.apply(auto=True)
        self.check_large(wanted)
        self.assertEqual(len(self.sync()['parts']),2)
    def test_retry_reuses_staged_partial_group(self):
        names=[f'd{i:05d}.example' for i in range(700)]
        self.large_policy(names)
        self.apply(auto=True)
        wanted=[v for i,v in enumerate(names) if i not in (0,300)]+['new.test','other.test']
        self.large_policy(wanted)
        self.router.writes.clear()
        self.router.lose=5  # the two replacements already have routes
        lab.rejected(self.apply,auto=True)
        self.router.lose=None
        plan=self.preview()
        self.assertCountEqual([p['action'] for p in plan['parts']],['keep']*3+['remove']*2)
        self.apply(auto=True,plan=plan)
        self.check_large(wanted)
        self.assertEqual(len(self.sync()['parts']),3)
    @patch.object(I,"KS_GROUPS",200)  # synthetic journal stress beyond physical capacity
    def test_repeated_interruptions_preserve_recovery_and_manual_entries(self):
        def names(prefix):return [f'{prefix}{i:05d}.example' for i in range(10000)]
        self.large_policy(names('a'))
        self.apply(auto=True)
        for prefix,count in (('b',68),('c',102)):
            self.large_policy(names(prefix))
            self.router.writes.clear()
            self.router.lose=67  # 34 staged, 33 linked
            lab.rejected(self.apply,auto=True)
            self.router.lose=None
            self.assertEqual(len(self.sync()['parts']),count)
            self.assertTrue(self.sync()['pending'])
        before=self.sync()
        self.router.writes.clear()
        self.large_policy(names('d'))
        with self.assertRaisesRegex(I.JournalFull,'Верните последние'):
            self.preview()
        self.assertEqual(self.sync(),before)
        self.assertTrue(self.preview(clear=True)['canApply'])
        # The last attempted policy still fits. Only changing its route
        # mode would need another 34 groups.
        self.large_policy(names('c'))
        plan=self.preview()
        self.assertIsNone(plan['alternate'])
        self.assertFalse(self.router.writes)
        lab.rejected(self.apply,auto=True,plan=dict(plan,exclusive=not plan['exclusive']))
        self.assertFalse(self.router.writes)
        self.apply(auto=True,plan=plan)
        self.check_large(names('c'))
        self.assertTrue(self.preview()['alternate']['changed'])
    def test_journal_budget_is_not_a_final_state_allowance(self):
        self.apply()
        state=self.sync()
        def manifest(count,pending):
            parts={f"mp-{state['scope']}-d{i:02d}":dict(hashes=['a'*64],index=f'{i:032x}',exclusive=True)
                   for i in range(1,count+1)}
            return dict(state,parts=parts,pending=pending)
        I.ks_validate(manifest(64,''))
        I.ks_validate(manifest(128,'b'*64))
        for count,pending in ((65,''),(129,'b'*64),(65,'bad')):
            with self.assertRaises(I.Stop):I.ks_validate(manifest(count,pending))
    def test_no_space_for_replacement_preserves_original(self):
        self.router.version=dict(model='Giga',hw_id='KN-1012',title='5.2.2')
        self.apply(auto=True)
        self.router.writes.clear()
        self.router.extra_groups={'ip':{'other%d'%i:{} for i in range(60)}}
        old=clone(self.router.rc)
        self.assertIsNone(self.preview()['alternate'])
        self.large_policy(['new%d.example'%i for i in range(601)])
        with self.assertRaises(I.StagingFull):self.preview()
        self.assertEqual(old,self.router.rc)
        self.assertEqual(old,self.router.sc)
        self.assertFalse(self.router.writes)
        self.apply(clear=True)
        self.assertEqual(self.router.rc,self.router.original)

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
    def test_save_waits_for_keenetic_then_preserves_its_commit(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        self.apply(auto=True)
        first=N.settings()['domainRouting']
        first['lists'][0]['domains'].append('first.example')
        self.change(first)
        rev=N.settings()['rev']
        second=clone(first)
        second['lists'][0]['domains'].append('second.example')
        writing,waiting,finish=Event(),Event(),Event()
        def worker(job):
            if job.get('ticket'):
                writing.set()
                assert finish.wait(5)
            return self.router.worker(job)
        real=C.busy
        class Observe:
            def acquire(self,*args,**kw):
                if 'timeout' in kw:waiting.set()
                return real.acquire(*args,**kw)
            release=real.release
            locked=real.locked
        with patch.object(C,'busy',Observe()),patch.object(C,'ks_worker',side_effect=worker), \
             patch.object(N,'domain_config'),patch.object(N,'domain_binary'), \
             patch.object(C,'apply_edit',return_value=None) as edit,ThreadPoolExecutor(max_workers=2) as pool:
            sync=pool.submit(C.ks_tick,{})
            try:
                self.assertTrue(writing.wait(3))
                self.assertTrue(self.sync()['pending'])
                save=pool.submit(C.run,dict(op='domains',rev=rev,config=second,allowDirect=True))
                self.assertTrue(waiting.wait(3))
                self.assertFalse(save.done())
                self.assertTrue(C._domain_waiter.locked())
                lab.rejected(lab.request,'domains',config=second,allowDirect=True)
                edit.assert_not_called()
            finally:finish.set()
            sync.result(timeout=5)
            self.assertEqual(save.result(timeout=5)['rev'],rev+1)
            edit.assert_called_once()
        self.assertEqual(N.settings()['domainRouting'],second)
        self.assertFalse(self.sync()['pending'])
        self.assertFalse(C.busy.locked() or C._domain_waiter.locked())
        C.ks_tick({})
        self.assertFalse(self.preview()['changed'])
        self.check_foreign()
    def test_save_timeout_and_stale_revision_do_not_write(self):
        st=N.settings()
        save=dict(op='domains',rev=st['rev'],config=st['domainRouting'],allowDirect=True)
        with patch.object(C,'apply_edit') as edit:
            with C.busy,C._ks_writer,patch.object(C,'DOMAIN_WAIT',0):
                with self.assertRaisesRegex(C.Reject,'Keenetic'):C.run(save)
                self.assertFalse(C._domain_waiter.locked())
                self.assertTrue(C.busy.locked())
            with self.assertRaises(C.RouteConflict):C.run(dict(save,rev=st['rev']-1))
            self.assertEqual(N.settings(),st)
            edit.assert_not_called()
            self.assertFalse(C.busy.locked() or C._domain_waiter.locked())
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
    def ip_expansion(self):
        # Same distribution as a small existing installation importing
        # another 1,128 individual IPv4s and CIDRs in one save.
        domains=[f's{i}.test' for i in range(287)]
        ips=[f'8.0.{i//256}.{i%256}' for i in range(306)]
        ips.extend(f'9.{i//256}.{i%256}.0/24' for i in range(980))
        self.large_policy(domains+ips[:158])
        self.apply(auto=True)
        self.router.writes.clear()
        self.large_policy(domains+ips)
        return domains+ips
    def test_large_ip_sync_confirms_in_batches_before_linking(self):
        wanted=self.ip_expansion()
        self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=287,ips=158))
        call=self.router.call
        batches=[]
        def check(cmds):
            if 'object-group' in cmds[0]:
                self.assertTrue(C.ks_status(N.settings(),self.ref)['applying'])
                self.assertNotIn('synced',C.ks_status(N.settings(),self.ref))
                batches.append(sum(len(next(iter(c['object-group']['fqdn'].values()))['include']) for c in cmds))
            if 'dns-proxy' in cmds[0]:
                self.assertEqual(len(cmds),1)
                k=cmds[0]['dns-proxy']['route']['group']
                self.assertIn(k,self.router.managed())
                self.assertTrue(set(self.router.managed()[k])<=set(wanted))
            return call(cmds)
        with patch.object(self.router,'call',side_effect=check):C.ks_tick({})
        self.assertEqual(sum(batches),1128)
        self.assertGreater(len(batches),1)
        self.assertLessEqual(max(batches),I.KS_LIMIT)
        self.assertEqual(sum('dns-proxy' in c for c in self.router.writes),4)
        self.assertEqual(len(self.sync()['parts']),6)
        self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=287,ips=1286))
        self.assertTrue(all(p['index'] for p in self.sync()['parts'].values()))
        self.assertNotIn('applying',C.ks_status(N.settings(),self.ref))
        self.check_large(wanted)
    def legacy_groups(self,ips,domains=()):
        # Simulate an installed binding with 1,000-row groups and saved counters.
        self.large_policy(list(domains)+ips)
        self.apply(auto=True)
        state=N.settings()
        sync=state['keenetic'][self.ref]['sync']
        parts=sync['parts']
        groups,routes,_=self.router.rc
        keys=sorted(k for k in parts if I.ks_kind(k)=='i')
        for i,k in enumerate(keys):
            values=ips[i*1000:(i+1)*1000]
            if values:
                groups[k]=group(I.ks_label(k),*values)
                parts[k]['hashes']=[I.ks_hash(sorted(values))]
            else:
                del groups[k],parts[k]
                routes[:]=[r for r in routes if r['group']!=k]
        sync['coverage']=dict(source=len(ips),rows=len(ips),limit=1000,extra=0)
        self.router.sc=clone(self.router.rc)
        I.ks_owned((self.router.rc,self.router.sc),I.ks_validate(sync))
        N.save(state)
        self.router.writes.clear()

    def test_no_repack_on_model_or_firmware_detection(self):
        ips=['11.7.%d.%d'%divmod(i,256) for i in range(3494)]
        domains=['n%d.example'%i for i in range(357)]
        self.large_policy(domains+ips)
        self.apply(auto=True)
        self.router.writes.clear()
        for model,version in [('KN-1012','5.2.2'),('KN-1910','5.2.2'),('KN-1910','5.2.3'),('','')]:
            self.router.version=dict(model=model,title=version)
            plan=self.preview()
            self.assertEqual(plan['ipLimit'],300)
            self.assertFalse(plan['changed'])
            C.ks_tick({})
            self.assertFalse(self.router.writes)
            self.assertCountEqual([p['count'] for p in plan['parts'] if p['kind']=='i'],[300]*11+[194])
            self.check_large(domains+ips)

    def test_giga_repack_3494_never_duplicates_the_full_table(self):
        self.router.version=dict(model='Giga',hw_id='KN-1012',title='5.2.2')
        ips=['11.7.%d.%d'%divmod(i,256) for i in range(3494)]
        domains=['n%d.example'%i for i in range(357)]
        self.legacy_groups(ips,domains)
        before=clone(self.router.rc)
        call=self.router.call
        expected=set(ips+domains)
        peaks=[]
        def watch(commands):
            result=call(commands)
            if 'show' in commands[0]:return result
            managed=self.router.managed()
            active={r['group'] for r in self.router.rc[1]}
            self.assertEqual({v for k,g in managed.items() if k in active for v in g},expected)
            self.assertTrue(all(len(g)<=300 for k,g in managed.items() if k not in before[0]))
            peaks.append(sum(len(v) for v in managed.values())-len(expected))
            return result
        C.ks_tick({})
        self.assertFalse(self.router.writes)
        self.assertIn('подтвердите',C.ks_status(N.settings(),self.ref)['error'])
        with patch.object(self.router,'call',side_effect=watch):
            self.apply(auto=True)
        self.assertGreater(max(peaks),0)
        self.assertLess(max(peaks),1300)
        self.assertEqual(sum('system' in cmd for cmd in self.router.writes),1)
        self.assertEqual(len(self.router.managed()),14)
        self.check_large(domains+ips)
        self.router.writes.clear()
        C.ks_tick({})
        self.assertFalse(self.router.writes)

    def test_interrupted_large_ip_repack_resumes_without_rewriting_old_routes(self):
        ips=['11.7.%d.%d'%divmod(i,256) for i in range(2010)]
        self.router.version=dict(model='Viva',hw_id='KN-1910',title='5.2.2')
        for interrupted in (1,5,9,10,11):
            with self.subTest(interrupted=interrupted):
                self.legacy_groups(ips)
                before=clone(self.router.sc)
                self.router.lose=interrupted
                lab.rejected(self.apply,auto=True)
                self.assertTrue(self.sync()['pending'])
                self.assertEqual(self.router.sc,before)
                active={r['group'] for r in self.router.rc[1]}
                self.assertEqual({v for k,g in self.router.managed().items() if k in active for v in g},set(ips))
                self.router.lose=None
                self.apply(auto=True)
                self.check_large(ips)

    def test_repack_manual_ips_both_models_and_restore(self):
        domains=['n%d.example'%i for i in range(301)]
        ips=['11.7.%d.%d'%divmod(i,256) for i in range(1200)]+['12.2.0.0/16']
        self.router.version=dict(model='KN-1012',title='5.2.2')
        self.legacy_groups(ips,domains)
        original=N.settings()['domainRouting']
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(24))):
            params['archive']=lab.request('export',**params)['archive']
            binding=T.read_archive(params)['keenetic'][self.ref]
            self.assertEqual(binding['sync'],self.sync())
            self.assertEqual(binding['sync']['coverage'],dict(source=1201,rows=1201,extra=0,limit=1000))
            self.forget()
            with patch.object(C,'ks_worker',side_effect=AssertionError('router accessed during restore')):
                choice=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
                plan=lab.request('settings_plan',**params,selection=choice)
                lab.request('settings_restore',**params,selection=choice,token=plan['token'],confirm=True)
                self.assertTrue(self.sync()['hold'])
                self.assertIsNone(C.ks_due(N.settings(),{},0))
            self.assertEqual(self.preview()['ipLimit'],300)
            self.apply(auto=True)
            self.check_large(domains+ips)
            self.assertNotIn('coverage',self.sync())
            self.assertEqual(N.settings()['domainRouting'],original)
            self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=301,ips=1201))
            self.assertCountEqual([len(v) for k,v in self.router.managed().items() if I.ks_kind(k)=='i'],[300]*4+[1])
            self.router.version=dict(model='KN-1910',title='5.2.2')
            self.legacy_groups(ips,domains)

    def test_viva_active_count_lags_and_can_drop_between_samples(self):
        self.router.version=dict(model='KN-1910',title='5.2.2')
        self.router.ip_limit=300
        self.large_policy(['11.7.%d.%d'%divmod(i,256) for i in range(300)])
        call=self.router.call
        reads=[]
        def lag(commands):
            reply=call(commands)
            if 'object-group' in commands[0].get('show',{}):
                row=reply[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]
                i=len(reads)
                if i==0:row['entry']=[]
                row['ipv4-addresses-count']=[0,0,300,0,300,300,300,300][i]
                reads.append(i)
            return reply
        with patch.object(self.router,'call',side_effect=lag):
            result=self.apply(auto=True)
        self.assertEqual(len(reads),8)
        self.assertFalse(result['status'].get('ipError'))
        self.assertEqual(result['status']['synced'],dict(domains=0,ips=300))
        self.assertEqual([next(iter(row)) for row in self.router.writes],['object-group','dns-proxy','system'])
        self.check_foreign()

    def test_unconfirmed_ip_count_after_save_is_rechecked_without_writes(self):
        self.router.version=dict(model='KN-1012',title='5.2.2')
        self.router.ip_limit=300
        self.large_policy(['11.8.%d.%d'%divmod(i,256) for i in range(301)])
        call=self.router.call
        reads={}
        def lag(commands):
            reply=call(commands)
            if 'object-group' in commands[0].get('show',{}):
                row=reply[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]
                size=len(row['entry'])
                reads[size]=reads.get(size,0)+1
                if size==300 and reads[size]>2:row['ipv4-addresses-count']=0
            return reply
        with patch.object(self.router,'call',side_effect=lag):
            status=self.apply(auto=True)['status']
            self.assertIn('активные IP',status['ipError'])
            self.assertEqual(reads[1],4)
            self.assertGreater(reads[300],3)
            self.assertFalse(self.sync()['pending'])
            self.router.writes.clear()
            schedule={}
            C.ks_tick(schedule)
            self.assertLessEqual(schedule[self.ref][1]-I.time.monotonic(),30)
            self.assertIn('активные IP',C.ks_status(N.settings(),self.ref)['ipError'])
        C.ks_tick({})
        self.assertFalse(C.ks_status(N.settings(),self.ref).get('ipError'))
        self.assertFalse(self.router.writes)
        self.check_foreign()

    def test_deadline_protects_old_routes_during_1000_to_300_migration(self):
        values=['11.7.%d.%d'%divmod(i,256) for i in range(1001)]
        self.router.version=dict(model='KN-1012',title='5.2.2')
        self.legacy_groups(values)
        before=clone(self.router.rc)
        call=self.router.call
        def lag(commands):
            reply=call(commands)
            if 'object-group' in commands[0].get('show',{}):
                row=reply[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]
                if len(row['entry'])==300:row['ipv4-addresses-count']=0
            return reply
        with patch.object(self.router,'call',side_effect=lag):C.ks_tick({})
        self.assertFalse(self.sync()['pending'])
        self.assertFalse(self.sync()['auto'])
        self.assertIn('Откат выполнен',C.ks_status(N.settings(),self.ref)['applyError'])
        self.assertEqual(self.router.rc,before)
        for r in before[1]:self.assertIn(r,self.router.rc[1])
        self.assertEqual(self.router.sc,before)
        for k,g in before[0].items():
            self.assertTrue(set(I.ks_addresses(g))<=set(I.ks_addresses(self.router.rc[0][k])))
        self.assertFalse(any('system' in cmd for cmd in self.router.writes))
        self.router.writes.clear()
        self.apply(auto=True)
        self.assertFalse(self.sync()['pending'])
        self.assertCountEqual(list(map(len,self.router.managed().values())),[300,300,300,101])
        self.assertCountEqual([a for g in self.router.managed().values() for a in g],values)
        self.assertEqual(sum('system' in x for x in self.router.writes),1)
        self.check_foreign()
    def test_explicit_save_even_when_views_match_and_retry_runtime_without_writing(self):
        self.ip_expansion()
        call=self.router.call
        saved=False
        def lag(cmds):
            nonlocal saved
            result=call(cmds)
            if 'system' in cmds[0]:saved=True
            if 'object-group' in cmds[0].get('show',{}):
                entry=result[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]['entry']
                if saved:entry[0]['fqdn']='8.8.8.8'
            else:self.router.sc=clone(self.router.rc)
            return result
        with patch.object(self.router,'call',side_effect=lag):C.ks_tick({})
        self.assertEqual(sum('system' in cmd for cmd in self.router.writes),1)
        self.assertIn('активные IP',C.ks_status(N.settings(),self.ref)['ipError'])
        self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=287,ips=1286))
        self.assertFalse(self.sync()['pending'])
        self.router.writes.clear()
        with patch.object(self.router,'call',side_effect=lag):C.ks_tick({})
        self.assertTrue(C.ks_status(N.settings(),self.ref)['ipError'])
        C.ks_tick({})
        self.assertFalse(C.ks_status(N.settings(),self.ref).get('ipError'))
        self.assertFalse(self.router.writes)
    def test_auto_recovers_only_exact_saved_groups_after_lost_add_reply(self):
        wanted=self.ip_expansion()
        self.router.lose=8  # existing slot, four new groups and three routes
        C.ks_tick({})
        self.assertTrue(self.sync()['pending'])
        self.assertEqual(len(self.router.writes),8)
        self.assertNotIn('synced',C.ks_status(N.settings(),self.ref))
        self.assertEqual([p['action'] for p in self.preview()['parts']].count('link'),1)
        self.assertNotIn('applying',C.ks_status(N.settings(),self.ref))
        self.router.lose=None
        self.router.writes.clear()
        current=clone(self.router.rc)
        def protected():
            C.ks_tick({})
            self.assertTrue(self.sync()['pending'])
            self.assertFalse(self.router.writes)
        protected()  # unsaved changes
        for change in ('foreign','manual','missing','previous_route'):
            self.router.rc=clone(current)
            groups,routes,_=self.router.rc
            new=next(k for k,v in self.sync()['parts'].items() if not v['index'])
            if change=='foreign':groups['test']['description']='another name'
            if change=='manual':groups[new]['include'][0]['address']='8.8.8.8'
            if change=='missing':del groups[new]
            if change=='previous_route':
                routes.remove(next(r for r in routes if self.sync()['parts'].get(r['group'],{}).get('index')))
            self.router.sc=clone(self.router.rc)
            protected()
        self.router.rc=clone(current)
        self.router.sc=clone(current)
        self.large_policy(wanted+['late.test'])
        protected()
        self.large_policy(wanted[:-1])
        protected()
        self.large_policy(wanted)
        C.ks_tick({})
        self.assertEqual([next(iter(c)) for c in self.router.writes],['dns-proxy','system'])
        self.check_large(wanted)
        self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=287,ips=1286))
        self.assertNotIn('error',C.ks_status(N.settings(),self.ref))
        self.router.writes.clear()
        C.ks_tick({})
        self.assertFalse(self.router.writes)
        # The next saved change must not require a new manual binding.
        updated=wanted[:-1]+['1.1.1.1']
        self.large_policy(updated)
        C.ks_tick({})
        self.check_large(updated)
        self.large_policy(wanted[:287])
        C.ks_tick({})
        self.assertIn('подтвердите',C.ks_status(N.settings(),self.ref)['error'])
        self.apply(auto=True)
        self.check_large(wanted[:287])
    def test_lost_ack_in_middle_requires_full_batch_and_does_not_resend(self):
        wanted=self.ip_expansion()
        call=self.router.call
        writes=[]
        def lose_second(cmds):
            result=call(cmds)
            if 'object-group' in cmds[0]:
                writes.extend(next(iter(c['object-group']['fqdn'])) for c in cmds)
                if len(writes)==4:raise I.WriteUnconfirmed('timeout')
            return result
        with patch.object(self.router,'call',side_effect=lose_second):C.ks_tick({})
        self.assertEqual(len(set(writes)),len(writes))
        self.check_large(wanted)
    def test_unconfirmed_incomplete_batch_never_gets_a_route(self):
        self.ip_expansion()
        call=self.router.call
        def partial(cmds):
            if 'object-group' in cmds[0]:
                self.assertEqual(len(cmds),1)
                broken=clone(cmds)
                next(iter(broken[0]['object-group']['fqdn'].values()))['include'].pop()
                call(broken)
                raise I.WriteUnconfirmed('timeout')
            return call(cmds)
        with patch.object(self.router,'call',side_effect=partial):C.ks_tick({})
        self.router.sc=clone(self.router.rc)
        C.ks_tick({})
        self.assertTrue(self.sync()['pending'])
        self.assertEqual(len(self.router.writes),1)
        self.assertIn('object-group',self.router.writes[0])
    def test_interrupted_manual_apply_does_not_resume_with_auto_disabled(self):
        self.ip_expansion()
        self.router.lose=5
        lab.rejected(self.apply,auto=False)
        self.router.sc=clone(self.router.rc)
        self.assertTrue(self.sync()['pending'])
        self.assertFalse(self.sync()['auto'])
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        self.router.writes.clear()
        C.ks_tick({})
        self.assertFalse(self.router.writes)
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
        self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=6,ips=4))
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(20))):
            params['archive']=lab.request('export',**params)['archive']
            data=T.read_archive(params)
            record=data['keenetic'][self.ref]
            self.assertCountEqual(T.overview(data)['Доступ Keenetic'][0]['Списки MyProxy'],['MyProxy 02','MyProxyIP 03'])
            self.assertEqual(record['sync'],self.sync())
            self.assertNotIn('synced',record)
            self.assertEqual(record['token'],self.token)
            self.assertEqual(self.token in params['archive'],'format' in params)
            self.assertNotIn('keenetic',data['routes'])
            self.forget()
            with patch.object(C,'ks_worker',side_effect=AssertionError('do not contact router')):
                selection=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
                plan=lab.request('settings_plan',**params,selection=selection)
                lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
                self.assertEqual(self.sync(),dict(before,hold=True))
                self.assertNotIn('synced',C.ks_status(N.settings(),self.ref))
                self.assertEqual(T.open_keenetic(N.settings(),self.ref),self.access)
                self.assertIsNone(C.ks_due(N.settings(),{},0))
                self.assertFalse(T.with_client_state({},data,[self.second['ref']]).get('keenetic'))
                self.assertEqual(T.with_client_state({},data,[self.ref])['keenetic'][self.ref]['sync'],
                                 dict(before,hold=True))
                self.assertNotIn(self.token,json.dumps(plan))
            self.assertFalse(self.preview()['changed'])
            self.apply(auto=True)
            self.assertFalse(self.sync()['hold'])
            self.assertEqual(C.ks_status(N.settings(),self.ref)['synced'],dict(domains=6,ips=4))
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

class ClientSizes(unittest.TestCase):
    def setUp(self):
        Sync.setUp(self,ip_limit=None)
        self.router.ip_limit=1000
    save,forget,large_policy,change=Sync.save,Sync.forget,Sync.large_policy,Sync.change
    check_foreign,preview,apply=Sync.check_foreign,Sync.preview,Sync.apply
    def rows(self,n):
        return [f'11.22.{i//256}.{i%256}' for i in range(n)]
    def plan(self,limit,owner=None):
        return lab.request('keenetic_preview',**(owner or self.first),clear=False,ipLimit=limit)['plan']
    def resize(self,limit,owner=None):
        plan=self.plan(limit,owner)
        return lab.request('keenetic_apply',**(owner or self.first),auto=True,exclusive=plan['exclusive'],
                           clear=False,ipLimit=limit,ticket=plan['ticket'])['status']
    def sizes(self,router,kind='i'):
        return sorted(len(items) for k,items in router.managed().items() if I.ks_kind(k)==kind)
    def test_default_and_minimum_for_new_client(self):
        self.large_policy(self.rows(1001))
        self.assertEqual(C.ks_status(N.settings(),self.ref)['ipLimit'],1000)
        self.assertEqual(self.preview()['ipLimit'],1000)
        self.apply(auto=True)
        self.assertEqual(self.sizes(self.router),[1,1000])
        self.assertEqual(self.resize(100)['ipLimit'],100)
        self.assertEqual(self.sizes(self.router),[1]+[100]*10)
        self.assertEqual(self.preview()['ipLimit'],100)
        self.assertFalse(self.preview()['changed'])
    def test_existing_unconfigured_router_reviews_consolidation(self):
        self.large_policy([f'd{i}.example' for i in range(375)]+self.rows(4169))
        self.resize(300)
        st=N.settings()
        del st['keenetic'][self.ref]['ipLimit']
        N.save(st)
        self.router.writes.clear()
        C.ks_background(st,self.ref)
        self.assertIn('подтвердите',C.ks_status(N.settings(),self.ref)['error'])
        plan=self.preview()
        self.assertEqual(plan['ipLimit'],1000)
        self.assertTrue(plan['load']['review'])
        self.assertEqual(plan['ticket'],self.plan(1000)['ticket'])
        self.assertFalse(self.router.writes)
        self.assertEqual(self.sizes(self.router),[269]+[300]*13)
        self.resize(1000)
        self.assertEqual(self.sizes(self.router),[169]+[1000]*4)
        self.assertEqual(self.sizes(self.router,'d'),[75,300])
        self.assertFalse(self.preview()['changed'])
    def test_paced_resize_skips_preview_and_keeps_overload_rollback(self):
        self.large_policy([f'd{i}.example' for i in range(375)]+self.rows(4169))
        self.resize(300)
        self.router.writes.clear()
        pauses=[]
        call=self.router.call
        hit=[]
        def overheat(q):
            if q==I.KS_LOAD_QUERY and len(self.router.writes)==16 and not hit:
                hit.append(len(pauses))
                return [{'show':{'system':dict(self.router.health,cpuload=95)}}]
            return call(q)
        with patch.object(I.time,'sleep',side_effect=pauses.append):
            self.assertTrue(self.plan(1000)['changed'])
            self.assertFalse(pauses)
            with patch.object(self.router,'call',side_effect=overheat):
                with self.assertRaisesRegex(C.Reject,'Откат выполнен'):self.resize(1000)
            self.assertTrue(hit)
            for segment in (pauses[:hit[0]],pauses[hit[0]:]):
                for delay in (1.5,2.2,1.1,0.6):self.assertIn(delay,segment)
            self.assertEqual(self.sizes(self.router),[269]+[300]*13)
            self.assertEqual(self.router.rc,self.router.sc)
            self.assertFalse(C.ks_status(N.settings(),self.ref)['auto'])
            pauses.clear()
            self.assertEqual(self.resize(1000)['synced'],dict(domains=375,ips=4169))
            self.assertIn(2.2,pauses)
            self.assertEqual(self.sizes(self.router),[169]+[1000]*4)
            self.assertEqual(self.router.rc,self.router.sc)
            self.check_foreign()

    def test_independent_limits_auto_sync_and_counters(self):
        addr=self.second['address']
        other=Router(addr,N._named_peers()[addr][1],self.files[0][T.FILES[3]].strip())
        lab.request('keenetic_store',**self.second,url='https://second.example.org',credential=self.token)
        devices={self.ref:self.router,self.second['ref']:other}
        self.router.ip_limit=other.ip_limit=1000
        domains=[f'd{i}.example' for i in range(375)]
        self.large_policy(domains+self.rows(1201))
        with patch.object(C,'ks_worker',side_effect=lambda job:devices[job['ref']].worker(job)):
            self.assertEqual(self.resize(1000)['synced'],dict(domains=375,ips=1201))
            first=clone(N.settings()['keenetic'][self.ref])
            self.assertEqual(self.plan(500,self.second)['ipLimit'],500)
            self.assertEqual(self.resize(500,self.second)['ipLimit'],500)
            self.assertEqual(first,N.settings()['keenetic'][self.ref])
            self.large_policy(domains+self.rows(1202))
            for ref in devices:C.ks_background(N.settings(),ref)
            self.assertEqual(self.sizes(self.router),[202,1000])
            self.assertEqual(self.sizes(other),[202,500,500])
            for ref,router in devices.items():
                self.assertEqual(self.sizes(router,'d'),[75,300])
                self.assertEqual(C.ks_status(N.settings(),ref)['synced'],dict(domains=375,ips=1202))
                self.assertEqual(router.rc,router.sc)
            self.assertEqual(self.preview()['ipLimit'],1000)
            self.assertFalse(self.preview()['changed'])
    def test_repack_both_directions_keeps_all_routes(self):
        domains=[f'd{i}.example' for i in range(375)]
        ips=self.rows(4169)
        self.large_policy(domains+ips)
        self.resize(300)
        original=N.settings()['domainRouting']
        call=self.router.call
        def watch(commands):
            answer=call(commands)
            if 'show' not in commands[0]:
                active={r['group'] for r in self.router.rc[1]}
                self.assertEqual({v for k,rows in self.router.managed().items() if k in active for v in rows},expected)
                peaks.append(sum(map(len,self.router.managed().values()))-len(expected))
            return answer
        expected=set(domains+ips)
        for limit,sizes in ((1000,[169]+[1000]*4),(300,[269]+[300]*13)):
            peaks=[]
            self.router.writes.clear()
            with patch.object(self.router,'call',side_effect=watch):
                plan=self.plan(limit)
                self.assertFalse(self.router.writes)
                self.assertEqual(plan['ips'],4169)
                self.assertFalse(plan.get('coverage'))
                self.assertEqual(self.resize(limit)['ipLimit'],limit)
            self.assertLess(max(peaks),1300)
            self.assertEqual(self.sizes(self.router),sizes)
            self.assertEqual(self.sizes(self.router,'d'),[75,300])
            self.assertEqual(N.settings()['domainRouting'],original)
            self.assertFalse(self.preview()['changed'])
            self.check_foreign()
    def test_ticket_and_validation_even_when_no_rows_change(self):
        self.apply(auto=True)
        self.router.writes.clear()
        before=N.settings()
        plan=self.plan(700)
        self.assertFalse(plan['changed'])
        self.assertNotEqual(plan['ticket'],self.plan(600)['ticket'])
        for bad in (False,True,0,-1,1,99,100.5,'500',None,1001,{},[]):
            lab.rejected(self.plan,bad)
            lab.rejected(lab.request,'keenetic_start',**self.first,auto=True,exclusive=True,ticket=plan['ticket'],ipLimit=bad)
        lab.rejected(lab.request,'keenetic_apply',**self.first,auto=True,exclusive=True,
                     clear=False,ticket=plan['ticket'],ipLimit=800)
        lab.rejected(lab.request,'keenetic_preview',**self.first,clear=True,ipLimit=500)
        self.assertEqual(N.settings(),before)
        lab.request('keenetic_start',**self.first,auto=True,exclusive=True,ticket=plan['ticket'],ipLimit=700)
        C.ks_submit(self.ref)
        self.assertEqual(self.preview()['ipLimit'],700)
        self.assertFalse(self.router.writes)
        self.apply(clear=True)
        self.assertEqual(self.preview()['ipLimit'],700)
    def test_failed_preview_and_rollback_keep_last_limit(self):
        self.large_policy(self.rows(1201))
        self.resize(1000)
        original=clone(self.router.rc)
        self.router.writes.clear()
        lab.rejected(self.plan,1)
        self.assertFalse(self.router.writes)
        call=self.router.call
        def missing(commands):
            result=call(commands)
            if 'object-group' in commands[0].get('show',{}):
                row=result[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]
                if len(row['entry'])==300:row['ipv4-addresses-count']=0
            return result
        with patch.object(self.router,'call',side_effect=missing):
            with self.assertRaisesRegex(C.Reject,'Откат выполнен'):self.resize(300)
        self.assertEqual(self.router.rc,original)
        self.assertEqual(self.router.sc,original)
        self.assertEqual(self.preview()['ipLimit'],1000)
        self.assertFalse(self.preview()['changed'])
    def test_lost_reply_during_resize_can_resume_or_undo(self):
        ips=self.rows(1464)
        self.large_policy(ips)
        self.resize(300)
        for undo in (True,False):
            self.router.writes.clear()
            self.router.lose=5
            lab.rejected(self.resize,1000)
            self.router.lose=None
            st=C.ks_status(N.settings(),self.ref)
            self.assertEqual(st['ipLimit'],300)
            self.assertTrue(st['pending'])
            self.assertTrue(st['rollback'])
            if undo:
                lab.request('keenetic_rollback',ticket=st['rollback'],**self.first)
                C.ks_submit(self.ref)
                self.assertEqual(self.preview()['ipLimit'],300)
                self.assertEqual(self.sizes(self.router),[264,300,300,300,300])
            else:
                self.assertEqual(self.resize(1000)['ipLimit'],1000)
                self.assertEqual(len(self.sizes(self.router)),2)
            self.assertFalse(self.preview()['changed'])
            self.assertCountEqual([v for group in self.router.managed().values() for v in group],ips)
            self.check_foreign()
    def test_saved_size_backup_restore_and_token_change(self):
        self.resize(735)
        self.save()
        self.assertEqual(self.preview()['ipLimit'],735)
        for params in (dict(format='json'),dict(phrase=secrets.token_urlsafe(22))):
            params['archive']=lab.request('export',**params)['archive']
            data=T.read_archive(params)
            self.assertEqual(data['keenetic'][self.ref]['ipLimit'],735)
            for invalid in (1,99,1001):
                bad=clone(data)
                bad['keenetic'][self.ref]['ipLimit']=invalid
                lab.rejected(T.validate_keenetic_copy,bad)
            self.forget()
            with patch.object(C,'ks_worker',side_effect=AssertionError('router accessed during restore')):
                selection=dict(servers=[],rules=[],default=False,keenetic=[self.ref])
                plan=lab.request('settings_plan',**params,selection=selection)
                lab.request('settings_restore',**params,selection=selection,token=plan['token'],confirm=True)
                state=C.ks_status(N.settings(),self.ref)
                self.assertTrue(state['hold'])
                self.assertEqual(state['ipLimit'],735)
            self.apply(auto=True)
            self.assertEqual(self.preview()['ipLimit'],735)
        # The peer fixture has no running domain router.
        st=N.settings()
        del st['domainRouting']
        N.save(st)
        change=lab.request('client_prepare',**self.first)['replacement']
        lab.request('client_rotate',**self.first,**change,confirm=self.first['previous'])
        migrated,=N.settings()['keenetic'].values()
        self.assertEqual(migrated['ipLimit'],735)
        self.assertTrue(migrated['sync']['hold'])

class Protection(unittest.TestCase):
    setUp=Sync.setUp
    state,save,change,large_policy=Sync.state,Sync.save,Sync.change,Sync.large_policy
    preview,apply,sync=Sync.preview,Sync.apply,Sync.sync
    check_foreign=Sync.check_foreign
    def status(self):
        return lab.request('keenetic_progress',**self.first)['status']
    def rows(self,n,octet=10):
        return [f'11.{octet}.{i//256}.{i%256}' for i in range(n)]
    def test_inline_http_uses_small_read_for_saved_lists_and_unsaved_rules(self):
        W=base.W
        st=N.settings()
        d=st['domainRouting']
        draft=dict(d,lists=[g['id'] for g in d['lists']],rules=d['rules'][:1])
        request=dict(op='domain_keenetic',rev=st['rev'],ref=self.ref,config=draft)
        with W.app.test_client() as web:
            for path in ('/api/manage','/api/transfer'):
                def post(q,origin=W.ORIGIN):
                    return web.post(path,base_url=W.ORIGIN,headers={'Origin':origin,'X-MP':'1'},json=q)
                self.assertEqual(post(request).status_code,401)
                with patch.object(W,'authorized',return_value=True),patch.object(W,'send_control',side_effect=C.run):
                    self.assertEqual(post(request,'https://example.com').status_code,403)
                    self.assertEqual(post(dict(request,ticket='extra')).status_code,400)
                    self.assertEqual(post(request).json,dict(source=3,rows=3))
                    self.assertEqual(post(dict(request,config=None)).json,dict(source=4,rows=4))
        with self.assertRaises(C.Reject):C.run(dict(request,rev=st['rev']-1))
        with self.assertRaises(C.Reject):C.run(dict(request,config=dict(draft,lists=['missing'])))
        with self.assertRaises(N.DomainError):lab.request('domains',config=draft)
        self.assertFalse(self.router.writes)
        self.assertEqual(st,N.settings())

    def test_inline_counter_active_rules_dedup_and_no_manual_reads(self):
        st=N.settings()
        config=clone(st['domainRouting'])
        def estimate():
            return lab.request('domain_keenetic',ref=self.ref,config=config)
        with patch.object(C,'ks_worker',side_effect=AssertionError('unexpected router read')):
            self.assertEqual(lab.request('domain_keenetic',ref=self.ref,config=None),dict(source=4,rows=4))
            config['lists'].append(dict(id='new',name='New',domains=self.rows(601)+['1.1.1.1'],subdomains=True))
            self.assertEqual(estimate(),dict(source=4,rows=4))
            config['rules'].append(dict(list='new',client=self.second['ref'],target='client'))
            self.assertEqual(estimate()['rows'],4)
            rule=config['rules'][-1]
            rule['client']=self.ref
            self.assertEqual(estimate(),dict(source=605,rows=605))
            rule['enabled']=False
            self.assertEqual(estimate()['rows'],4)
            config['enabled']=False
            self.assertEqual(estimate(),dict(status='paused'))
            with self.assertRaises(C.Reject):lab.request('domain_keenetic',ref=self.ref,config=config,ticket='x')
            with self.assertRaises(C.Reject):lab.request('domain_keenetic',ref=self.second['ref'],config=config)
            config['lists'][-1]['domains']=['127.0.0.1']
            with self.assertRaises(N.DomainError):estimate()
        self.assertEqual(st,N.settings())
        self.assertFalse(self.router.writes)
        self.check_foreign()

    def test_recheck_before_cutover_catches_lost_activation(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        old=clone(self.router.rc)
        key=next(iter(self.router.managed()))
        self.router.writes.clear()
        self.large_policy(self.rows(601,11))
        call=self.router.call
        def later(commands):
            answer=call(commands)
            if 'object-group' in commands[0].get('show',{}):
                row=answer[0]['show']['object-group']['fqdn']['policy'][0]['group'][0]
                if len(self.router.managed())>=4 and row['group-name']!=key and row['ipv4-addresses-count']==300:
                    row['ipv4-addresses-count']=0
            return answer
        with patch.object(self.router,'call',side_effect=later):
            with self.assertRaisesRegex(C.Reject,'Откат выполнен'):self.apply()
        self.assertEqual(old,self.router.rc)
        self.assertEqual(old,self.router.sc)
        self.assertFalse(self.sync()['auto'] or self.sync()['pending'])
        self.assertFalse(any('system' in q for q in self.router.writes))

    def test_one_group_then_two_confirmations_before_next(self):
        for model in ('Viva','Giga','Unknown'):
            with self.subTest(model=model):
                self.router.version={'model':model,'title':'5.2.2'} if model!='Unknown' else {}
                self.large_policy(self.rows(901))
                call=self.router.call
                linked=[];verified=[];samples=[];stages=[]
                def record(commands):
                    s=self.status()
                    if s.get('progress'):stages.append(s['progress'])
                    if commands==I.KS_LOAD_QUERY:samples.append(len(self.router.writes))
                    if 'object-group' in commands[0].get('show',{}):
                        verified.append(commands[0]['show']['object-group']['fqdn']['group'])
                    if 'show' not in commands[0]:
                        self.assertEqual(len(commands),1)
                        self.assertIn(len(self.router.writes),samples)
                        if 'object-group' in commands[0] or 'system' in commands[0]:
                            self.assertTrue(all(verified.count(k)>=2 for k in linked))
                        if 'dns-proxy' in commands[0]:linked.append(commands[0]['dns-proxy']['route']['group'])
                    return call(commands)
                with patch.object(self.router,'call',side_effect=record):
                    result=self.apply(auto=True)
                self.assertEqual(len(linked),4)
                self.assertEqual([next(iter(c)) for c in self.router.writes],['object-group','dns-proxy']*4+['system'])
                self.assertEqual(result['status']['synced'],dict(ips=901,domains=0))
                self.assertTrue(all(s['cpu']==8 and s['mem']==61 and s['free']==22000 for s in stages))
                self.assertEqual(stages[-1]['stage'],'save')
                self.assertEqual(stages[-1]['done'],8)
                self.assertNotIn('run',self.status())
                self.check_foreign()
                self.apply(clear=True)
                self.router.writes.clear()

    def test_preflight_rejects_invalid_or_critical_metrics_without_journal(self):
        baseline=N.settings()
        healthy=clone(self.router.health)
        plan=self.preview()
        for bad in (dict(cpuload=99),dict(memory='120000/131072'),dict(memfree='3000'),dict(uptime=-1),
                    dict(memory='0/0'),dict(cpuload=True),dict(memory='???'),dict(cpuload='invalid')):
            with self.subTest(bad=bad):
                self.router.health=dict(healthy,**bad)
                with self.assertRaisesRegex(C.Reject,'Изменения не записаны'):self.apply(plan=plan,auto=True)
                self.assertEqual(N.settings(),baseline)
                self.assertFalse(self.router.writes)
                self.assertFalse(self.status()['pending'])
        self.router.health=healthy
        self.apply(plan=plan)
        self.check_foreign()

    def test_spike_waits_and_slow_read_halts(self):
        ticks=[0]
        counts=[]
        call=self.router.call
        def model(commands):
            if commands==I.KS_LOAD_QUERY:
                counts.append(len(self.router.writes))
                if len(counts)==1:self.router.health['cpuload']=85
                else:self.router.health['cpuload']=15
                if len(self.router.writes)==2 and counts.count(2)<=2:ticks[0]+=4.2
            return call(commands)
        with patch.object(self.router,'call',side_effect=model),patch.object(I.time,'monotonic',lambda:ticks[0]):
            with self.assertRaisesRegex(C.Reject,'отклик 4200 мс.*Откат выполнен'):self.apply()
        self.assertGreaterEqual(counts.count(0),3)
        self.assertEqual(self.router.rc,self.router.original)
        self.assertFalse(any('system' in q for q in self.router.writes))
        self.assertFalse(self.status()['pending'])

    def test_rollback_during_each_step_and_after_old_group_removed(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.large_policy(self.rows(300,11))
        call=self.router.call
        for step in (1,2,3,4):
            self.router.writes.clear()
            hit=[]
            def hot(commands):
                if commands==I.KS_LOAD_QUERY and len(self.router.writes)==step and not hit:
                    hit.append(step)
                    return [{'show':{'system':dict(self.router.health,memfree=1024)}}]
                return call(commands)
            with self.subTest(step=step),patch.object(self.router,'call',side_effect=hot):
                with self.assertRaisesRegex(C.Reject,'Откат выполнен'):self.apply(auto=True)
                self.assertEqual(hit,[step])
                self.assertFalse(self.sync()['auto'] or self.sync()['pending'])
                self.assertEqual(self.status()['count'],1)
                self.assertEqual(set(next(iter(self.router.managed().values()))),set(self.rows(300)))
                self.assertEqual(len(self.router.rc[1]),2)
                self.check_foreign()
                self.preview()
        self.apply(auto=True)
        self.assertEqual(set(next(iter(self.router.managed().values()))),set(self.rows(300,11)))

    def test_cancel_run_id_and_stop_after_current_write(self):
        call=self.router.call
        seen=[]
        def cancel(commands):
            answer=call(commands)
            if 'dns-proxy' in commands[0] and not seen:
                status=self.status()
                self.assertTrue(status['applying'])
                self.assertIn('cpu',status['progress'])
                seen.append(status['run'])
                lab.rejected(lab.request,'keenetic_cancel',run='bad',**self.first)
                lab.rejected(lab.request,'keenetic_cancel',run=seen[0],**self.second)
                self.assertTrue(lab.request('keenetic_cancel',run=seen[0],**self.first)['status']['stopping'])
            return answer
        plan=self.preview()
        with patch.object(self.router,'call',side_effect=cancel):
            lab.request('keenetic_start',ticket=plan['ticket'],auto=True,exclusive=True,**self.first)
            C.ks_submit(self.ref)
        self.assertEqual(len(seen),1)
        self.assertIn('Откат выполнен',self.status()['applyError'])
        self.assertFalse(self.status()['pending'] or self.status()['auto'])
        self.assertEqual(self.router.rc,self.router.original)
        lab.rejected(lab.request,'keenetic_cancel',run=seen[0],**self.first)
        self.check_foreign()

    def test_disconnected_rollback_requires_original_saved_view(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.large_policy(self.rows(301,11))
        before=clone(self.router.rc)
        self.router.writes.clear()
        self.router.lose=2
        lab.rejected(self.apply,auto=True)
        self.router.lose=None
        self.assertEqual(self.router.sc,before)
        self.assertNotEqual(self.router.rc,before)
        self.assertTrue(self.status()['pending'])
        C._ks_results.clear()
        ticket=self.status()['rollback']
        lab.rejected(lab.request,'keenetic_rollback',ticket='b'*64,**self.first)
        lab.rejected(lab.request,'keenetic_rollback',ticket=ticket,commands=[],**self.first)
        self.router.writes.clear()
        for side in (self.router.rc,self.router.sc):
            side[0]['user']['description']='edited'
            lab.request('keenetic_rollback',ticket=ticket,**self.first)
            C.ks_submit(self.ref)
            self.assertTrue(self.status()['pending'])
            self.assertFalse(self.router.writes)
            side[0]['user']['description']=before[0]['user']['description']
        lab.request('keenetic_rollback',ticket=ticket,**self.first)
        C.ks_submit(self.ref)
        self.assertTrue(self.status()['recovered'])
        self.assertFalse(self.status()['pending'] or self.status()['auto'])
        self.assertNotIn('rollback',self.status())
        self.assertEqual(self.router.rc,before)
        self.assertEqual(self.status()['synced']['ips'],300)
        self.check_foreign()

    def test_interrupted_rollback_rechecks_restored_route_with_new_index(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.large_policy(self.rows(300,11))
        self.router.writes.clear()
        self.router.lose=4  # switched, original group already removed
        lab.rejected(self.apply)
        self.assertTrue(self.status()['pending'])
        self.router.lose=6  # reply lost when Keenetic allocated a fresh route index
        lab.request('keenetic_rollback',ticket=self.status()['rollback'],**self.first)
        C.ks_submit(self.ref)
        self.assertTrue(self.status()['pending'])
        self.assertEqual(len(self.router.writes),6)
        self.router.lose=None
        lab.request('keenetic_rollback',ticket=self.status()['rollback'],**self.first)
        C.ks_submit(self.ref)
        self.assertFalse(self.status()['pending'],self.status().get('applyError'))
        self.assertTrue(self.status()['recovered'])
        self.assertEqual(set(next(iter(self.router.managed().values()))),set(self.rows(300)))
        self.check_foreign()
        self.preview()

    def test_critical_load_stays_high_manual_recovery_after_reconnect(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.large_policy(self.rows(600))
        before=clone(self.router.rc)
        self.router.writes.clear()
        call=self.router.call
        def jam(cmds):
            if self.router.writes and cmds==I.KS_LOAD_QUERY:
                return [{'show':{'system':dict(self.router.health,cpuload=98)}}]
            return call(cmds)
        with patch.object(self.router,'call',side_effect=jam):C.ks_tick({})
        self.assertEqual(len(self.router.writes),1)
        self.assertTrue(self.status()['pending'])
        self.assertFalse(self.status()['auto'])
        self.assertIsNone(C.ks_due(N.settings(),{},0))
        lab.request('keenetic_rollback',ticket=self.status()['rollback'],**self.first)
        C.ks_submit(self.ref)
        self.assertEqual(self.router.rc,before)
        self.assertEqual(self.router.sc,before)
        self.assertFalse(self.status()['pending'])

    def test_overload_after_save_uses_only_verified_in_memory_baseline(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.large_policy(self.rows(300,11))
        call=self.router.call
        self.router.writes.clear()
        events=[]
        def late(cmds):
            if cmds==I.KS_LOAD_QUERY and not events and any('system' in c for c in self.router.writes):
                self.assertEqual(self.router.rc,self.router.sc)
                events.append('saved')
                return [{'show':{'system':dict(self.router.health,cpuload=96)}}]
            return call(cmds)
        with patch.object(self.router,'call',side_effect=late):
            with self.assertRaisesRegex(C.Reject,'Откат выполнен'):self.apply(auto=True)
        self.assertEqual(events,['saved'])
        self.assertEqual(sum('system' in c for c in self.router.writes),2)
        self.assertFalse(self.sync()['auto'] or self.sync()['pending'])
        self.assertEqual(set(next(iter(self.router.managed().values()))),set(self.rows(300)))
        self.check_foreign()

    def test_foreign_change_after_save_forbids_reversal(self):
        call=self.router.call
        def changed(cmds):
            if cmds==I.KS_LOAD_QUERY and any('system' in c for c in self.router.writes):
                self.router.rc[0]['user']['description']='Manual change'
                return [{'show':{'system':dict(self.router.health,cpuload=99)}}]
            return call(cmds)
        with patch.object(self.router,'call',side_effect=changed):
            with self.assertRaisesRegex(C.Reject,'Откат не подтверждён'):self.apply(auto=True)
        self.assertTrue(self.status()['pending'])
        self.assertNotIn('rollback',self.status())
        self.assertFalse(self.status()['auto'])
        self.assertEqual(self.router.rc[0]['user']['description'],'Manual change')
        self.assertEqual(self.router.writes[-1],{'system':{'configuration':{'save':{}}}})

    def test_loaded_preview_and_background_limits(self):
        self.large_policy(self.rows(300))
        self.apply(auto=True)
        self.router.writes.clear()
        self.large_policy(self.rows(1501))
        plan=self.preview()
        self.assertEqual(plan['load'],dict(steps=10,peakGroups=8,slots=64,peakIps=1501,review=True))
        C.ks_tick({})
        self.assertFalse(self.router.writes)
        self.assertIn('подтвердите',self.status()['error'])
        self.apply(auto=True,plan=plan)
        self.assertEqual(self.status()['synced']['ips'],1501)
        self.router.writes.clear()
        self.router.health['cpuload']=100
        C.ks_tick({})
        self.assertFalse(self.router.writes)
        self.assertNotIn('error',self.status())
        self.check_foreign()

    def test_meter_protocol_with_unprivileged_worker_channel(self):
        import os,subprocess,sys
        received=[]
        def run(inputs,fds):
            code="""import sys,json
sys.path.insert(0,sys.argv[1])
import ingress as I
job=json.loads(sys.stdin.read())
with I.ks_meter(job):
    for n in (1,2):
        assert job['notify'](dict(stage='link',done=n,total=2,cpu=5,free=30000,mem=64.5,ms=1))==(n==1)
"""
            subprocess.run([sys.executable,'-IB','-c',code,os.path.dirname(I.__file__)],input=json.dumps(inputs),
                text=True,check=True,pass_fds=fds,timeout=10)
        C.ks_launch(dict(notify=lambda row:received.append(row) or row['done']==1),run)
        self.assertEqual([r['done'] for r in received],[1,2])


class Dns(unittest.TestCase):
    setUp=Sync.setUp
    change=Sync.change
    sync=Sync.sync
    preview=Sync.preview
    apply=Sync.apply
    check_foreign=Sync.check_foreign
    save=Sync.save
    def tearDown(self):
        for lookup in (C._ks_results,C._ks_requests,C._ks_retry):lookup.pop(self.ref,None)
    def status(self):
        return lab.request('keenetic_progress',**self.first)['status']
    def step(self):
        C.ks_dns_step(N.settings(),self.ref)
    def fake(self,missing=(),poll=None):
        router=self.router
        started=[]
        def call(cmds,*,ping=False):
            if ping:
                if cmds is None:
                    if poll is not None:return poll()
                    return dict(message=['100% packet loss'],continued=False)
                self.assertEqual(cmds,dict(host=cmds['host'],count=1,packetsize=84))
                started.append(cmds['host'])
                return dict(message=['diagnostic started'],continued=True)
            if 'object-group' in cmds[0].get('show',{}):
                result=[]
                for cmd in cmds:
                    k=cmd['show']['object-group']['fqdn']['group']
                    entries=[{'fqdn':s.upper()+'.','ipv4':[] if s in missing else [{'address':'192.0.2.21'}]}
                             for s in router.managed()[k] if s in started]
                    data={'policy':[{'group':[{'group-name':k,'enabled':True,'entry':entries}]}]}
                    result.append({'show':{'object-group':{'fqdn':data}}})
                return result
            return router.call(cmds)
        def worker(job):
            if 'warm' in job:return I.ks_warm(call,job)
            return router.worker(job)
        stub=patch.object(C,'ks_worker',side_effect=worker)
        stub.start()
        self.addCleanup(stub.stop)
        return started
    def test_first_287_then_only_new_and_reintroduced(self):
        started=self.fake()
        d=N.settings()['domainRouting']
        names=[f'test{i}.example' for i in range(287)]
        d['rules']=d['rules'][:1]
        d['lists'][0]['domains']=names
        self.change(d)
        self.apply(auto=True)
        self.router.writes.clear()
        initial=N.CONF.read_bytes()
        self.assertEqual(self.status()['dns']['total'],287)
        self.assertEqual(len(self.router.managed()),1)
        self.assertFalse(started)
        self.step()
        self.assertEqual(self.status()['dns']['processed'],I.KS_DNS_BATCH)
        path=C.ks_dns_path(self.ref)
        self.assertEqual(path.stat().st_mode&0o777,0o600)
        self.assertNotIn(self.token,path.read_text())
        self.assertNotIn('.example',path.read_text())
        # A fresh controller reads the checkpoint from disk on the next slice.
        for _ in range(100):self.step()
        self.assertEqual(self.status()['dns']['confirmed'],287)
        self.assertCountEqual(started,names)
        self.assertEqual(N.CONF.read_bytes(),initial)
        self.assertFalse(self.router.writes)
        C.ks_tick({})
        self.step()
        self.assertEqual(len(started),287)
        self.change(dict(d,lists=[dict(d['lists'][0],domains=names[1:]+['later.example','8.8.8.8'])]))
        C.ks_tick({})
        self.assertEqual(self.status()['dns']['total'],1)
        self.assertEqual(self.status()['synced'],dict(domains=287,ips=1))
        self.step()
        self.assertEqual(started[287:],['later.example'])
        self.change(d)
        C.ks_tick({})
        self.step()
        self.assertEqual(started[288:],[names[0]])
        self.check_foreign()
    def test_queued_apply_does_not_wait_or_lock_routing(self):
        from concurrent.futures import ThreadPoolExecutor
        import threading
        plan=self.preview()
        args=dict(**self.first,auto=False,exclusive=True,ticket=plan['ticket'])
        q=lab.request('keenetic_start',**args)
        self.assertTrue(q['status']['applying'])
        self.assertFalse(self.router.writes)
        lab.rejected(lab.request,'keenetic_start',**args)
        lab.rejected(lab.request,'keenetic_start',**args,warm=['untrusted.example'])
        ok=threading.Event()
        entered=threading.Event()
        def slow(job):
            if 'warm' in job:
                entered.set()
                ok.wait(5)
                return dict(confirmed=[True]*len(job['warm']))
            return self.router.worker(job)
        running={}
        with ThreadPoolExecutor(max_workers=2) as pool,patch.object(C,'ks_worker',side_effect=slow):
            C.ks_tick({},pool,running,jobs=True)
            list(running.values())[0][2].result(timeout=5)
            self.assertFalse(self.status().get('applying'))
            self.assertEqual(self.status()['appliedRev'],N.settings()['rev'])
            C.ks_tick({},pool,running,jobs=True)
            try:
                self.assertTrue(entered.wait(3))
                self.assertFalse(C.busy.locked())
                with C.busy:self.assertEqual(self.status()['dns']['processed'],0)
                self.apply(clear=True)
            finally:ok.set()
        self.assertFalse(C.ks_dns_path(self.ref).exists())
        self.assertNotIn('dns',self.status())
        self.assertEqual(self.router.rc,self.router.original)
    def test_add_while_dns_in_flight_keeps_progress_and_prioritizes_change(self):
        self.apply(auto=True)
        started=[]
        def worker(job):
            if 'warm' not in job:return self.router.worker(job)
            if not started:
                d=N.settings()['domainRouting']
                d['lists'][0]['domains'].append('priority.example')
                self.change(d)
            started.extend(job['warm'])
            return dict(confirmed=[True]*len(job['warm']))
        with patch.object(C,'ks_worker',side_effect=worker):
            self.step()
            C.ks_tick({})
            status=self.status()['dns']
            self.assertEqual((status['processed'],status['total']),(I.KS_DNS_BATCH,7))
            for _ in range(4):self.step()
        self.assertEqual(started[I.KS_DNS_BATCH],'priority.example')
        self.assertEqual(len(started),len(set(started)))
        self.assertEqual(self.status()['dns']['confirmed'],7)
    def test_two_routers_independent_progress_and_retry_deadline(self):
        from concurrent.futures import ThreadPoolExecutor
        second=self.second
        addr=second['address']
        other=second['ref']
        router=Router(addr,N._named_peers()[addr][1],self.files[0][T.FILES[3]].strip())
        lab.request('keenetic_store',**second,url='https://second.example.org',credential=self.token)
        received=[]
        def worker(job):
            if 'warm' not in job:
                return (self.router if job['ref']==self.ref else router).worker(job)
            if job['ref']==self.ref:raise I.Stop('offline')
            received.extend(job['warm'])
            return dict(confirmed=[True]*len(job['warm']))
        schedule,running,deadlines={},{},[]
        with patch.object(C,'ks_worker',side_effect=worker),ThreadPoolExecutor(max_workers=2) as pool:
            self.apply()
            plan=lab.request('keenetic_preview',**second,clear=False)['plan']
            lab.request('keenetic_apply',**second,auto=False,exclusive=True,clear=False,ticket=plan['ticket'])
            with patch.object(C.time,'time',return_value=1000):
                for i in range(5):
                    C.ks_tick(schedule,pool,running,jobs=True,deadlines=deadlines)
                    if i==0:self.assertEqual({r for r,_,_ in running.values()},{self.ref,other})
                    else:self.assertNotIn(base.URL,running)
                    for _,_,f in running.values():f.result(timeout=5)
                self.assertEqual(set(deadlines),{1015})
                self.assertTrue(self.status()['dns']['waiting'])
                self.assertEqual(self.status()['dns']['processed'],0)
                status=lab.request('keenetic_progress',**second)['status']['dns']
                self.assertEqual(status['confirmed'],status['total'])
                self.assertIn('other.example',received)
                self.assertEqual(len(received),len(set(received)))
            with patch.object(C.time,'time',return_value=1015):
                C.ks_tick(schedule,pool,running,jobs=True)
                self.assertEqual(set(running),{base.URL})
    def test_cannot_run_arbitrary_diagnostics(self):
        self.apply()
        job=C.ks_job(N.settings(),self.ref,self.addr,False)
        def call(commands,*,ping=False):
            self.assertFalse(ping)
            return self.router.call(commands)
        for names in (['unmanaged.example'],['1.1.1.1'],['9.9.9.0/24'],['user.example']*2,
                      ['shared.example','manual.example','user.example','router.example.org']):
            with self.assertRaises(I.Stop):I.ks_warm(call,dict(job,warm=names))
    def test_large_fqdn_groups_are_checked_individually_without_writes(self):
        d=N.settings()['domainRouting']
        d['rules']=d['rules'][:1]
        d['lists'][0]['domains']=[f's{i:03}.example' for i in range(323)]
        self.change(d)
        self.apply(auto=True)
        self.router.writes.clear()
        groups=self.router.managed()
        first,second=sorted(groups)
        self.assertEqual([len(groups[k]) for k in (first,second)],[300,23])
        batch=[groups[second][0],groups[first][0],groups[second][1]]
        job=dict(C.ks_job(N.settings(),self.ref,self.addr,False),warm=batch)
        reads=[]
        def call(commands,*,ping=False):
            if ping:return dict(message=['done'])
            if 'object-group' not in commands[0]['show']:return self.router.call(commands)
            self.assertEqual(len(commands),1)
            k=commands[0]['show']['object-group']['fqdn']['group']
            reads.append(k)
            # Even a name returned by a different group does not confirm a hit.
            values=[batch[1],batch[2]] if k==first else [batch[0]]
            entries=[dict(fqdn=v,ipv4=[dict(address='192.0.2.7')]) for v in values]
            row={'group-name':k,'enabled':True,'entry':entries}
            return [{'show':{'object-group':{'fqdn':{'policy':[{'group':[row]}]}}}}]
        self.assertEqual(I.ks_warm(call,job),dict(confirmed=[True,True,False]))
        self.assertEqual(reads,[first,second])
        self.assertFalse(self.router.writes)
        self.check_foreign()
    def test_stale_confirmation_never_writes(self):
        plan=self.preview()
        lab.request('keenetic_start',**self.first,auto=True,exclusive=True,ticket=plan['ticket'])
        self.change(N.settings()['domainRouting'])
        C.ks_submit(self.ref)
        self.assertIn('applyError',self.status())
        self.assertFalse(self.router.writes)
        self.assertNotIn('dns',self.status())
    def test_dns_continued_without_messages_waits_for_final_response(self):
        # Real Keenetic polls can contain only continued=True between output lines.
        answers=iter([dict(continued=True),dict(message=['100% packet loss'])]*7)
        started=self.fake({'shared.example'},poll=lambda:next(answers))
        self.apply(auto=True)
        self.router.writes.clear()
        for _ in range(4):self.step()
        status=self.status()['dns']
        self.assertFalse(status['stopped'] or status['waiting'])
        self.assertEqual((status['processed'],status['confirmed'],status['missing']),(6,5,1))
        self.assertEqual(started.count('shared.example'),2)
        self.assertEqual(len(started),7)
        self.assertIsNone(next(answers,None))
        self.assertFalse(self.router.writes)
    def test_dns_incomplete_or_invalid_reply_cannot_confirm_an_address(self):
        poll=Mock()
        started=self.fake(poll=poll)
        self.apply(auto=True)
        self.router.writes.clear()
        for reply in (dict(continued=True),dict(continued=False),dict(continued=True,message=None),
                      dict(continued=True,error='failed')):
            poll.reset_mock()
            poll.return_value=reply
            self.step()
            self.assertEqual(poll.call_count,8 if reply==dict(continued=True) else 1)
            self.assertEqual(self.status()['dns']['processed'],0)
        self.assertTrue(self.status()['dns']['stopped'])
        self.assertEqual(len(started),4)
        self.assertFalse(self.router.writes)
    def test_resume_stopped_dns_keeps_previously_confirmed_names(self):
        # A stopped queue survives a panel update. Resume through the same
        # action the client card uses when its router configuration matches.
        answers=iter([dict(continued=True),dict(message=['100% packet loss'])]*6)
        started=self.fake(poll=lambda:next(answers))
        self.apply(auto=True)
        self.router.writes.clear()
        self.step()
        done=started[:]
        self.assertEqual(len(done),I.KS_DNS_BATCH)
        with patch.object(C,'ks_worker',side_effect=I.Stop('offline')):
            for _ in range(4):self.step()
        self.assertTrue(self.status()['dns']['stopped'])
        plan=self.preview()
        self.assertFalse(plan['changed'])
        lab.request('keenetic_start',**self.first,auto=True,exclusive=True,ticket=plan['ticket'])
        C.ks_submit(self.ref)
        status=self.status()['dns']
        self.assertFalse(status['stopped'] or status['waiting'])
        self.assertEqual(status['confirmed'],len(done))
        self.step()
        self.assertEqual(self.status()['dns']['confirmed'],6)
        self.assertEqual(len(started),len(set(started)))
        self.assertFalse(self.router.writes)
    def test_negative_answer_retries_once_and_preserves_routes(self):
        started=self.fake({'shared.example'})
        self.apply()
        self.router.writes.clear()
        for _ in range(5):self.step()
        status=self.status()['dns']
        self.assertEqual((status['total'],status['processed'],status['confirmed'],status['missing']),(6,6,5,1))
        self.assertEqual(started.count('shared.example'),2)
        self.assertEqual(len(started),7)
        self.assertFalse(self.router.writes)
        self.apply()
        self.step()
        self.assertEqual(len(started),7)
        self.assertNotIn('shared.example',json.dumps(self.status()))
    def test_network_retries_are_bounded_restart_and_pause(self):
        self.apply(auto=True)
        self.router.writes.clear()
        with patch.object(C,'ks_worker',side_effect=I.Stop(self.token)) as worker:
            for _ in range(6):self.step()
            self.assertEqual(worker.call_count,4)
            self.assertTrue(self.status()['dns']['stopped'])
            self.assertNotIn(self.token,json.dumps(self.status()))
        self.apply(auto=True)
        self.assertFalse(self.status()['dns']['stopped'])
        lab.request('keenetic_pause',**self.first)
        self.assertTrue(self.status()['dns']['stopped'])
        self.assertFalse(self.router.writes)
    def test_paused_routing_resumes_outstanding_manual_dns_only(self):
        from concurrent.futures import ThreadPoolExecutor
        started=self.fake()
        self.apply(auto=False)
        self.step()
        self.router.writes.clear()
        d=N.settings()['domainRouting']
        running={}
        with ThreadPoolExecutor(max_workers=1) as pool:
            for pause_client,pause_routes in [(True,False),(False,True),(False,False)]:
                st=N.settings()
                st['paused']=[self.ref] if pause_client else []
                st['domainRouting']=dict(d,enabled=not pause_routes)
                N.save(st)
                paused=pause_routes or pause_client
                self.assertEqual(self.status()['dns']['paused'],paused)
                C.ks_tick({},pool,running,jobs=True)
                self.assertEqual(bool(running),not paused)
                if paused:self.assertEqual(len(started),I.KS_DNS_BATCH)
        self.assertEqual(len(started),6)
        self.assertEqual(self.status()['dns']['confirmed'],6)
        self.assertFalse(self.router.writes)
    def test_restore_and_manual_drift_stop_diagnostics(self):
        started=self.fake()
        self.apply(auto=True)
        self.router.writes.clear()
        st=N.settings()
        st['keenetic'][self.ref]['sync']['hold']=True
        N.save(st)
        self.step()
        self.assertNotIn('dns',self.status())
        self.assertFalse(started)
        self.apply(auto=True)
        key=next(iter(self.router.managed()))
        self.router.rc[0][key]['description']='changed by owner'
        self.step()
        self.assertFalse(started)
        self.assertTrue(self.status()['dns']['waiting'])
        self.assertFalse(self.router.writes)
    def test_removed_pending_and_priority(self):
        started=self.fake()
        self.apply(auto=True)
        st=N.settings()
        d=st['domainRouting']
        d['lists'][0]['domains'].remove('user.example')
        d['lists'][0]['domains'].append('priority.example')
        self.change(d)
        C.ks_tick({})
        self.step()
        self.assertEqual(started[0],'priority.example')
        for _ in range(3):self.step()
        self.assertNotIn('user.example',started)
        self.assertFalse(any(I.ks_is_ip(x) for x in started))
        self.assertEqual(len(started),6)
        self.assertEqual(len(set(started)),6)
    def test_existing_install_and_missing_ip_only(self):
        started=self.fake()
        self.apply(auto=True)
        C.ks_dns_path(self.ref).unlink()
        self.router.writes.clear()
        C.ks_tick({})
        self.assertEqual(self.status()['dns']['total'],6)
        self.assertFalse(self.router.writes)
        d=N.settings()['domainRouting']
        self.change(dict(d,rules=d['rules'][:1],lists=[dict(d['lists'][0],domains=['8.8.8.8','9.9.9.0/24'])]))
        C.ks_tick({})
        self.step()
        self.assertFalse(started)
        self.assertNotIn('dns',self.status())
        self.assertFalse(self.status()['canRefreshDns'])
        lab.rejected(lab.request,'keenetic_dns',**self.first)
    def test_force_300_previously_synced_manual_domains_twice(self):
        started=self.fake()
        lab.rejected(lab.request,'keenetic_dns',**self.first)
        d=N.settings()['domainRouting']
        names=[f'old{n}.example' for n in range(300)]
        d['rules']=d['rules'][:1]
        d['lists'][0]['domains']=names[:]
        self.change(d)
        self.apply(auto=False)
        C.ks_dns_path(self.ref).unlink()  # No checkpoint on an older release.
        self.router.writes.clear()
        self.assertTrue(self.status()['canRefreshDns'])
        self.assertNotIn('dns',self.status())
        d['lists'][0]['domains'].append('not-synced.example')
        self.change(d)
        initial=N.CONF.read_bytes()
        for attempt in (1,2):
            lab.rejected(lab.request,'keenetic_dns',**self.first,warm=['arbitrary.example'])
            state=lab.request('keenetic_dns',**self.first)['status']
            self.assertFalse(state['auto'])
            self.assertEqual(state['dns']['processed'],0)
            self.assertEqual(state['dns']['checking'],attempt==1)
            lab.rejected(lab.request,'keenetic_dns',**self.first)
            self.step()
            self.assertEqual(self.status()['dns']['total'],300)
            self.assertFalse(self.status()['dns']['checking'])
            for _ in range(101):self.step()
            self.assertCountEqual(started,names*attempt)
            self.assertEqual(self.status()['dns']['confirmed'],300)
            self.assertEqual(N.CONF.read_bytes(),initial)
            self.assertFalse(self.router.writes)
            self.assertEqual(len(self.router.managed()),1)
        self.apply(auto=False)
        self.step()
        self.assertEqual(started[600:],['not-synced.example'])
        self.check_foreign()
    def test_force_rechecks_membership_after_failed_legacy_read(self):
        self.apply()
        C.ks_dns_path(self.ref).unlink()
        self.router.writes.clear()
        lab.request('keenetic_dns',**self.first)
        with patch.object(C,'ks_worker',side_effect=I.Stop('offline')):
            for _ in range(4):self.step()
        self.assertTrue(self.status()['dns']['stopped'])
        started=self.fake()
        lab.request('keenetic_dns',**self.first)
        self.step()
        self.assertFalse(started)
        self.assertFalse(self.status()['dns']['checking'])
        self.step()
        self.assertEqual(len(started),I.KS_DNS_BATCH)
        self.assertFalse(self.router.writes)
    def test_force_does_not_reactivate_pause_hold_or_pending_configuration(self):
        self.apply(auto=True)
        st=N.settings()
        record=st['keenetic'][self.ref]
        for field,value in [('hold',True),('pending','f'*64)]:
            old=record['sync'][field]
            record['sync'][field]=value
            N.save(st)
            self.assertFalse(self.status()['canRefreshDns'])
            lab.rejected(lab.request,'keenetic_dns',**self.first)
            record['sync'][field]=old
        st['paused']=[self.ref]
        N.save(st)
        self.assertFalse(self.status()['canRefreshDns'])
        lab.rejected(lab.request,'keenetic_dns',**self.first)
    def test_force_on_existing_auto_router_does_not_repeat_at_next_check(self):
        started=self.fake()
        self.apply(auto=True)
        C.ks_dns_path(self.ref).unlink()
        self.router.writes.clear()
        C.ks_tick({})
        for _ in range(4):self.step()
        initial=started[:]
        self.assertEqual(len(initial),6)
        self.assertTrue(lab.request('keenetic_dns',**self.first)['status']['auto'])
        for _ in range(4):self.step()
        C.ks_tick({})
        self.step()
        self.assertCountEqual(started,initial*2)
        self.assertFalse(self.router.writes)
        self.check_foreign()

if __name__=='__main__':unittest.main()
