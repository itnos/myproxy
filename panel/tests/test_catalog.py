"""Service catalog integration. Local files, isolated routes, no live services."""
import copy
import ipaddress
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import test_clients as lab
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))
from build_catalog import build
import build_catalog
import check_catalog

N, C, P, T, I = lab.N, lab.C, lab.P, lab.T, lab.I


class Catalog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.repo = root / 'public'
        (self.repo / 'lists').mkdir(parents=True)
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        self.replace(N, 'CATALOG_KEY', public)
        self.replace(C, 'CATALOG_LOCAL', self.repo)
        self.replace(C, '_catalog_expiry', 0)
        self.replace(C, '_catalog_status', {})
        self.replace(C.U, '_fetch', side_effect=AssertionError('No network'))
        self.fetch = self.replace(C, 'catalog_fetch', wraps=C.catalog_fetch)
        self.install = self.replace(C, 'apply_edit', return_value=None)
        self.replace(N, 'domain_binary', return_value=root / 'test-binary')
        self.replace(N, 'applied_dns', return_value=1)
        self.replace(N, 'status', return_value=None)
        self.replace(I, 'site_name', return_value='admin.panel.example')
        self.replace(N, 'guard_legacy', return_value=None)
        self.files,_,_=lab.load_lab(root)
        self.client = next(iter(N.read_peers().values()))[1]
        C._ks_changed.clear()
        self.labels = dict(video='Видео', audio='Музыка', chat='Чат')
        self.publish(1, video=['video.example','shared.example','11.2.3.0/24'],
                     audio=['audio.example','shared.example'], chat=['chat.example'])
        doc = self.index()
        self.assertEqual([call.args[1] for call in self.fetch.call_args_list], ['manifest.json'])
        self.read = lambda ids: C.run(dict(op='catalog_read', ids=ids, rev=7, version=doc['version']))['sources']
        rows = self.read(['video','audio','chat'])
        self.sources = [(s['meta'],s['values']) for s in rows]
        self.manual = ['private.example','shared.example','keep.example']
        group = N.catalog_group(dict(id='media',name='Своё имя',subdomains=True),
                                self.manual, self.sources[:2], True)
        chat = N.catalog_group(dict(id='chat',name='Чат',subdomains=True), [], self.sources[2:], False)
        block = dict(id='block',name='Блокировка',subdomains=True,domains=['stop.example','11.9.0.0/16'])
        rules = [dict(list='media',target='node:1',client=''),
                 dict(list='media',target='node:3',client=self.client),
                 dict(list='block',target='block',client=''),
                 dict(list='chat',target='node:4',client='')]
        self.d = N.domain_settings(dict(enabled=True,default='client',confirmed='client',
                                        unknown='block',lists=[group,chat,block],rules=rules))
        self.st = dict(N.settings(),domainRouting=self.d)
        N.save(self.st)
        self.fetch.reset_mock()

    def replace(self, obj, key, *args, **kwargs):
        ctx = patch.object(obj,key,*args,**kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def publish(self, revision, **rows):
        for key, values in rows.items():
            (self.repo / 'lists' / (key+'.txt')).write_bytes(N.catalog_text(values))
        return build(self.repo, self.private, revision, self.labels)

    def test_only_reviewed_individual_ips_may_be_shared_by_ai_services(self):
        from contextlib import redirect_stdout
        from io import StringIO
        base = self.root / 'test-pair'
        (base / 'lists').mkdir(parents=True)
        addr = '11.2.3.4'
        labels = dict(claude='Claude', chatgpt='ChatGPT', video='Видео')
        for key in labels:
            items = [key+'.example'] + ([addr] if key != 'video' else [])
            (base / 'lists' / (key+'.txt')).write_bytes(N.catalog_text(items))
        shared = base / 'shared-ipv4.txt'
        answers = base / 'answers.txt'
        answers.write_text('chatgpt.example '+addr+'\n')
        with patch.object(build_catalog, 'LABELS', labels), redirect_stdout(StringIO()):
            self.assertEqual(build_catalog.review(base), 1)
            shared.write_text(addr+'\n')
            self.assertEqual(build_catalog.review(base, answers=answers), 0)
            build(base, self.private, 1)
            lookup = check_catalog.routes(base)
            self.assertEqual(lookup(addr)[1], 'claude')
            self.assertEqual(lookup('chatgpt.example', addr)[1], 'chatgpt')
            answers.write_text('video.example '+addr+'\n')
            self.assertGreater(build_catalog.review(base, answers=answers), 0)
            video = base / 'lists/video.txt'
            for forbidden in (addr, '11.2.3.0/24'):
                video.write_bytes(N.catalog_text(['video.example', forbidden]))
                self.assertGreater(build_catalog.review(base), 0)
            video.write_bytes(N.catalog_text(['video.example']))
            (base / 'lists/chatgpt.txt').write_bytes(N.catalog_text(['chatgpt.example', '11.2.3.4/31']))
            self.assertGreater(build_catalog.review(base), 0)
            (base / 'lists/chatgpt.txt').write_bytes(N.catalog_text(['chatgpt.example']))
            self.assertGreater(build_catalog.review(base), 0)
            shared.write_text('11.2.3.0/24\n')
            with self.assertRaises(N.DomainError):
                build_catalog.review(base)

    def test_review_added_service_and_dns_control(self):
        from contextlib import redirect_stdout
        from io import StringIO
        old = self.root / 'first'
        (old / 'lists').mkdir(parents=True)
        (old / 'lists/video.txt').write_bytes(N.catalog_text(['video.example', '11.2.0.0/16']))
        build(old, self.private, 1, dict(video='Видео'))
        new = self.root / 'next'
        (new / 'lists').mkdir(parents=True)
        (new / 'lists/video.txt').write_bytes((old / 'lists/video.txt').read_bytes())
        (new / 'lists/chatgpt.txt').write_bytes(N.catalog_text(['chat.example', '11.3.0.1']))
        labels = dict(video='Видео', chatgpt='ChatGPT')
        build(new, self.private, 2, labels)
        with patch.object(build_catalog, 'LABELS', labels), patch.object(check_catalog, 'LABELS', labels), redirect_stdout(StringIO()):
            self.assertEqual(build_catalog.review(new, old), 0)
            lookup = check_catalog.routes(new)
            observations = [dict(service=service, host=host, ip=ips, time='UTC', via='local', status='OK')
                            for service,host,ips in [
                                ('chatgpt','auth.chat.example',['11.3.0.1']),
                                ('chatgpt','chat.example',['11.2.0.42']),
                                ('control','other.example',['11.2.0.42']),
                                ('video','video.example',['11.4.0.1']),
                                ('video','cdn.video.example',[])]]
            totals, conflicts = check_catalog.analyze(observations,lookup,self.root)
            self.assertEqual(conflicts, 2)
            self.assertEqual(totals['chatgpt']['Имя и IP'], 1)
            self.assertEqual(totals['video']['Только по имени'], 1)
            self.assertEqual(totals['video']['Нет ответа A'], 1)
            # An approved control IP must never hide another service's collision.
            control = dict(observations[2], expectedRoutes={'11.2.0.42': 'video'})
            self.assertEqual(check_catalog.control_routes([control]), {'other.example': {'11.2.0.42': 'video'}})
            tested = [control, dict(control, ip=['11.2.0.43']),
                      dict(control, service='chatgpt', host='chat.example'),
                      dict(control, expectedRoutes={'11.2.0.42': 'chatgpt'}), observations[2]]
            counts, unexpected = check_catalog.analyze(tested, lookup, self.root)
            self.assertEqual(unexpected, 4)
            self.assertEqual(counts['control']['Ожидаемый маршрут по общему IP'], 1)
            shared = [dict(row, ip=['11.4.0.1']) for row in observations]
            self.assertEqual(check_catalog.shared_ips(shared, lookup, self.root), 1)
            self.assertEqual(check_catalog.analyze(shared, lookup, self.root)[1], 0)
            (new / 'lists/chatgpt.txt').write_bytes(N.catalog_text(['cdn.video.example','11.2.0.42']))
            self.assertEqual(build_catalog.review(new, old), 2)
            with self.assertRaises(ValueError):
                check_catalog.routes(new)

    def index(self, refresh=False):
        return C.run(dict(op='catalog_index',rev=7,refresh=refresh))

    def test_index_cache_and_strict_requests(self):
        self.assertEqual(self.index()['version'],1)
        self.read(['video'])
        self.fetch.assert_not_called()
        for ids in [['missing'],['video','video'],[],['../../bad'],[{}]]:
            with self.assertRaises(C.Reject):self.read(ids)
        with self.assertRaises(C.Reject):
            C.run(dict(op='catalog_index',rev=7,refresh=True,url='http://localhost'))
        self.publish(2,video=['next.example'])
        self.assertEqual(self.index(True)['version'],2)
        with self.assertRaises(C.Reject):self.read(['video'])
        self.assertEqual(N.settings(),self.st)
        with patch.object(C,'catalog_fetch',side_effect=OSError()):
            C._catalog_expiry = 0
            self.assertTrue(self.index()['warning'])
            with self.assertRaises(C.Reject):self.index(True)
            with self.assertRaises(C.Reject):C.refresh_catalog()
        self.assertEqual(N.settings(),self.st)

    def test_binding_and_validation(self):
        media,chat,manual = self.d['lists']
        self.assertEqual(N.catalog_parts(media),(self.manual,self.sources[:2]))
        self.assertEqual(media['domains'].count('shared.example'),1)
        self.assertEqual(len(media['domains']),6)
        self.assertEqual(self.st['domainRouting'],N.domain_settings(self.d))
        other=N.catalog_group(dict(chat),[],self.sources[:1],True)
        with self.assertRaises(N.DomainError):
            N.domain_settings(dict(self.d,lists=[media,other,manual]))
        for operation in ('shift','forge','orphan','auto','sorted','pin'):
            bad=copy.deepcopy(self.d)
            g=bad['lists'][0]
            source=g['catalog']['sources'][0]
            if operation=='shift':source['rows'][0]=True
            if operation=='forge':source['meta']['name']='Другое'
            if operation=='orphan':g['domains'].append('hidden.example')
            if operation=='auto':g['catalog']['auto']=1
            if operation=='sorted':source['rows'].reverse()
            if operation=='pin':g['catalog']['manual'].append(-1)
            with self.assertRaises(N.DomainError):N.domain_settings(bad)
        for raw in (b'bad\n',b'',b'127.0.0.1\n',b'10.0.0.0/8\n',b'2001:db8::2\n',
                    b'g.example\ng.example\n',b'https://a.example\n',b'1.1.1.1/16\n',
                    b'1.1.1.1\nx.example\n',b'x.example\n1.1.1.1\n',b'*.example.org\n'):
            with self.assertRaises(N.DomainError):N.catalog_parse(raw)
        self.assertEqual(N.catalog_parse(b'x.example\n\n1.1.1.1\n'),['x.example','1.1.1.1'])
        self.assertEqual(len(N.catalog_parse(N.catalog_text(['x%d.example'%i for i in range(10001)]))),10001)
        with self.assertRaises(N.DomainError):
            N.catalog_parse(N.catalog_text(['x%d.example'%i for i in range(N.CATALOG_ENTRIES+1)]))

    def test_signed_update_transaction_and_priority(self):
        self.assertFalse(C.refresh_catalog())
        self.assertEqual([c.args[1] for c in self.fetch.call_args_list],['manifest.json'])
        self.fetch.reset_mock()
        self.publish(2,video=['new.example','shared.example','11.2.3.0/24','11.4.5.0/24'],
                     audio=['audio.example'],chat=['frozen.example'])
        self.assertTrue(C.refresh_catalog())
        self.assertEqual([c.args[:2] for c in self.fetch.call_args_list],
                         [('main','manifest.json'),('catalog-2','lists/video.txt'),('catalog-2','lists/audio.txt')])
        self.assertTrue(C._ks_changed.is_set())
        self.install.assert_called_once()
        st=N.settings()
        self.assertEqual(st['rev'],self.st['rev']+1)
        self.assertEqual(st['nodes'],self.st['nodes'])
        d=st['domainRouting']
        self.assertEqual(d['rules'],self.d['rules'])
        self.assertEqual(d['lists'][1:],self.d['lists'][1:])
        media=d['lists'][0]
        self.assertEqual(media['id'],'media')
        self.assertEqual(media['name'],'Своё имя')
        self.assertEqual(N.catalog_parts(media)[0],self.manual)
        self.assertEqual(media['domains'],['new.example','shared.example','11.2.3.0/24','11.4.5.0/24',
                                           'audio.example','private.example','keep.example'])
        self.assertEqual(N.domain_decision(d,'','stop.example','11.4.5.4')[0],'block')
        self.assertEqual(N.domain_decision(d,'','api.new.example','11.9.0.4')[0],'node:1')
        self.assertEqual(N.domain_decision(d,self.client,'new.example','11.9.0.4')[0],'node:3')
        self.assertEqual(N.domain_decision(d,self.client,'','11.4.5.4',skip_shared=True)[0],'node:3')
        self.assertEqual(N.domain_decision(d,'','new.example',skip_shared=True)[0],'client')
        self.assertEqual(N.domain_decision(d,'','video.example')[0],'client')
        self.assertNotIn('catalog',json.dumps(N.domain_config(st,N.read_peers())))
        sources=C.ks_sources(st,self.client)
        self.assertEqual(sources[0]['domains'],media['domains'])
        self.assertEqual(sum(s['name']==media['name'] for s in sources),1)
        self.assertTrue(all('catalog' not in s for s in sources))
        self.assertEqual(set(C.ks_dns_domains(sources).values())-set(C.ks_dns_domains(C.ks_sources(self.st,self.client)).values()),
                         {'new.example'})
        self.assertFalse(C.refresh_catalog())
        self.install.assert_called_once()
        self.publish(3,video=['new.example','11.4.5.0/24'])
        self.assertTrue(C.refresh_catalog())
        self.assertEqual(N.settings()['domainRouting']['lists'][0]['domains'],
                         ['new.example','11.4.5.0/24','audio.example',*self.manual])

    def test_disabled_and_metadata_only(self):
        self.publish(2,video=['video.example','shared.example','11.2.3.0/24','keep.example'])
        self.assertTrue(C.refresh_catalog())
        self.install.assert_not_called()
        self.assertFalse(C._ks_changed.is_set())
        st=N.settings()
        st['domainRouting']['enabled']=False
        N.save(st)
        self.publish(3,video=['new.example','shared.example','keep.example'])
        self.assertTrue(C.refresh_catalog())
        self.assertFalse(N.domain_enabled(N.settings()))
        self.install.assert_not_called()
        st=N.settings()
        st['domainRouting']['lists'][0]['catalog']['auto']=False
        N.save(st)
        self.fetch.reset_mock()
        self.assertFalse(C.refresh_catalog())
        N.save(dict(st,domainRouting=dict(self.d,lists=[],rules=[])))
        self.assertFalse(C.refresh_catalog())
        self.fetch.assert_not_called()

    def test_toggling_auto_does_not_restart_or_wake_routers(self):
        d=copy.deepcopy(self.d)
        d['lists'][0]['catalog']['auto']=False
        result=lab.request('domains',config=d)
        self.assertTrue(result['metadataOnly'])
        self.assertEqual(N.settings()['domainRouting'],d)
        self.install.assert_not_called()
        self.assertFalse(C._ks_changed.is_set())
        d['rules'][0]['target']='block'
        result=lab.request('domains',config=d)
        self.assertNotIn('metadataOnly',result)
        self.install.assert_called_once()
        self.assertTrue(C._ks_changed.is_set())

    def test_hours_busy_and_failure(self):
        sleeps=[]
        class Finished(BaseException):pass
        def wait(seconds):
            sleeps.append(seconds)
            if len(sleeps)>3:raise Finished
        with patch.object(C.time,'sleep',side_effect=wait), \
             patch.object(C,'refresh_catalog',side_effect=[False,BlockingIOError(),C.Reject('offline')]):
            with self.assertRaises(Finished):C.watch_catalog()
        self.assertEqual(sleeps,[3600,3600,60,3600])
        self.assertEqual(C.catalog_status(self.d)['warning'],'offline')
        self.assertEqual(N.settings(),self.st)

    def test_production_urls_and_failed_signature(self):
        def fetch(url,limit,timeout):
            self.assertIn(url,(C.CATALOG_URL+'main/manifest.json',C.CATALOG_URL+'catalog-1/lists/chat.txt'))
            return (self.repo/('manifest.json' if url.endswith('.json') else 'lists/chat.txt')).read_bytes()
        with patch.object(C,'CATALOG_LOCAL',None),patch.object(C.U,'_fetch',side_effect=fetch) as http:
            (self.root/'catalog-chat.txt').unlink()
            self.index(True)
            self.assertEqual(self.read(['chat'])[0]['values'],['chat.example'])
            self.assertEqual(http.call_count,2)
        doc=self.publish(2,video=['video.example','private.example','shared.example'])
        doc['services'][0]['signature']='f'*128
        (self.repo/'manifest.json').write_text(json.dumps(doc))
        with self.assertRaises(C.Reject):C.refresh_catalog()
        self.assertEqual(N.settings(),self.st)

    def test_previous_snapshot_and_manual_pins(self):
        self.publish(2,video=['fresh.example','shared.example','11.2.3.0/24'])
        C.refresh_catalog()
        st=N.settings()
        self.assertIn('media',C.catalog_status(st['domainRouting'])['previous'])
        self.assertNotIn('private.example',(self.root/'catalog-previous.json').read_text())
        self.fetch.reset_mock()
        data=lab.request('catalog_previous',id='media')
        sources=[(s['meta'],s['values']) for s in data['sources']]
        self.assertEqual(sources,self.sources[:2])
        self.assertEqual(N.settings(),st)
        d=st['domainRouting']
        d['lists'][0]=N.catalog_group(d['lists'][0],self.manual+['another.example'],sources,False)
        N.save(st)
        with self.assertRaises(C.Reject):lab.request('catalog_previous',id='media')
        self.assertFalse(C.refresh_catalog())
        self.assertIn('another.example',N.settings()['domainRouting']['lists'][0]['domains'])
        self.fetch.assert_not_called()

    def test_dns_overlaps_visible_vs_hidden(self):
        # One saved name uses a blocking rule but its DNS address is also
        # inside a different active list. Only the client's chosen DNS is used.
        for key,node in self.st['nodes'].items():N.health.record(int(key),node,True)
        def dns(ns,stage,host,binding):
            self.assertEqual((ns,stage,binding),([],'dns',N.xray_binding(1)))
            if host=='stop.example':return dict(addresses=['11.2.3.5'])
            if host=='audio.example':return dict(addresses=['11.9.0.1'])
            return {}
        with patch.object(N,'probe_run',side_effect=dns) as probe:
            with self.assertRaises(C.Reject):lab.request('catalog_dns',ref=self.client,offset=-1)
            with patch.object(N,'applied_dns',return_value=None):
                with self.assertRaises(C.Reject):lab.request('catalog_dns',ref=self.client,offset=0)
            probe.assert_not_called()
            report=lab.request('catalog_dns',ref=self.client,offset=0)
            # The personal IP rule takes priority over a shared name.
            self.assertEqual(len(report['matches']),1)
            item=report['matches'][0]
            self.assertTrue(item['risk'])
            self.assertEqual((item['host'],item['network']),('audio.example','11.9.0.0/16'))
            self.assertEqual(item['hidden']['target'],'block')
            self.assertEqual(item['visible']['target'],'node:3')
            self.assertTrue(report['missing'])
            self.assertEqual(report['done'],report['total'])
        self.assertEqual(N.settings(),self.st)
        self.fetch.assert_not_called()

    def test_two_routers_retry_and_ownership(self):
        import test_keenetic_sync as ks
        server=self.files[0][T.FILES[3]].strip()
        self.replace(C,'cmd',return_value=server)
        self.replace(I.time,'sleep',return_value=None)
        self.replace(C,'probe_keenetic',return_value=ks.base.COUNTS)
        owners=[ks.base.owner(row) for row in N.client_rows(self.st)[:2]]
        routers={}
        def run(job):return routers[job['ref']].worker(job)
        self.replace(C,'ks_worker',side_effect=run)
        for i,owner in enumerate(owners):
            addr=owner['address']
            routers[owner['ref']]=ks.Router(addr,N._named_peers()[addr][1],server)
            lab.request('keenetic_store',**owner,url='https://router%d.example.org:8443'%i,
                        credential=secrets.token_urlsafe(25))
            plan=lab.request('keenetic_preview',**owner,clear=False)['plan']
            lab.request('keenetic_apply',**owner,clear=False,auto=True,ticket=plan['ticket'],exclusive=True)
        first,second=routers
        before=copy.deepcopy(routers[first].rc)
        self.publish(2,video=['v%d.example'%i for i in range(303)]+['11.3.0.0/24'])
        # A large change requires explicit approval. Use the regular save
        # path, then a small signed revision to exercise the hourly job.
        with self.assertRaises(C.Reject):C.refresh_catalog()
        d=N.settings()['domainRouting']
        sources=C.catalog_read(C.catalog_index()[0],['video','audio'])
        d['lists'][0]=N.catalog_group(d['lists'][0],self.manual,list(sources.values()),True)
        lab.request('domains',config=d)
        C.ks_background(N.settings(),second)
        self.assertTrue(any(len(rows)==300 for rows in routers[second].managed().values()))
        self.publish(3,video=['v%d.example'%i for i in range(1,304)]+['11.3.0.0/24'])
        C.refresh_catalog()
        with patch.object(routers[first],'worker',side_effect=I.Stop('offline')):
            for ref in routers:C.ks_background(N.settings(),ref)
        self.assertEqual(before,routers[first].rc)
        self.assertIn('error',C._ks_status[first][1])
        C.ks_background(N.settings(),first)
        for ref,router in routers.items():
            expected={v for g in C.ks_sources(N.settings(),ref) for v in g['domains']}
            self.assertEqual({v for rows in router.managed().values() for v in rows},expected)
            self.assertTrue(all(len(rows)<=300 for rows in router.managed().values()))
            self.assertEqual(router.sc,router.rc)
            groups,routes,policies=router.original
            self.assertEqual({k:router.rc[0][k] for k in groups},groups)
            self.assertEqual(router.rc[1][:len(routes)],routes)
            self.assertEqual(router.rc[2],policies)

    def test_corrupt_downgrade_and_lost_file(self):
        old=(self.repo/'manifest.json').read_bytes()
        self.publish(2,video=['new.example'],audio=['other.example'])
        file=self.repo/'lists/audio.txt'
        file.write_bytes(b'forged.example\n')
        with self.assertRaises(C.Reject):C.refresh_catalog()
        file.unlink()
        with self.assertRaises(C.Reject):C.refresh_catalog()
        (self.repo/'manifest.json').write_bytes(old)
        with self.assertRaises(C.Reject):C.refresh_catalog()
        doc=json.loads(old)
        doc['version']=3
        (self.repo/'manifest.json').write_text(json.dumps(doc))
        with self.assertRaises(C.Reject):C.refresh_catalog()
        self.assertEqual(N.settings(),self.st)
        self.install.assert_not_called()

    def test_conflict_and_control_plane_guards(self):
        values=['video.example','shared.example','11.2.3.0/24']
        for version,entry in enumerate(['stop.example','www.stop.example','11.9.0.1','11.9.0.0/18',
                                        '11.8.0.0/15','panel.example','8.8.8.8','8.8.4.0/24','12.0.0.0/8'],2):
            self.publish(version, video=values+[entry])
            with self.assertRaises(C.Reject,msg=entry):C.refresh_catalog()
            self.assertEqual(N.settings(),self.st)
        self.publish(11,video=['s%d.example'%i for i in range(110)]+values)
        with self.assertRaises(C.Reject):C.refresh_catalog()
        self.publish(12,video=['replacement.example'])
        with self.assertRaises(C.Reject):C.refresh_catalog()
        self.install.assert_not_called()

    def test_race_and_rollback(self):
        self.publish(2,video=['new.example','shared.example','11.2.3.0/24'])
        with C.busy:
            with self.assertRaises(BlockingIOError):C.refresh_catalog()
        with C._domain_waiter:
            with self.assertRaises(BlockingIOError):C.refresh_catalog()
        original=C.catalog_read
        def concurrent(*args):
            data=original(*args)
            st=N.settings()
            st['domainRouting']['lists'][2]['domains'].append('mine.example')
            st['rev']+=1
            N.save(st)
            return data
        with patch.object(C,'catalog_read',side_effect=concurrent):
            with self.assertRaises(BlockingIOError):C.refresh_catalog()
        self.install.assert_not_called()
        old=N.settings()
        self.assertIn('mine.example',old['domainRouting']['lists'][2]['domains'])
        self.install.side_effect=OSError('simulated failure')
        with patch.object(N,'rollback') as undo:
            with self.assertRaises(C.Reject):C.refresh_catalog()
            undo.assert_called_once()
        self.assertEqual(N.settings(),old)
        self.assertFalse(C._ks_changed.is_set())

    def test_independent_limits_at_capacity_and_signed_pins(self):
        values=['11.%d.%d.%d'%(i>>16,(i>>8)&255,i&255) for i in range(100_000)]
        doc=self.publish(2,video=values)
        signed=C.catalog_read(doc,['video'])['video']
        self.assertEqual(signed[1],values)
        with self.assertRaisesRegex(C.Reject,'100 000'):C.catalog_read(doc,['video','audio'])
        base=dict(id='media',name='Видео',subdomains=True)
        manual=values[:1]+['manual%d.example'%n for n in range(9999)]
        group=N.catalog_group(base,manual,[signed],True)
        d=dict(self.d,lists=[group],rules=self.d['rules'][:2])
        self.assertEqual(N.domain_settings(d),d)
        self.assertEqual(len(group['domains']),109_999)
        self.assertEqual(N.catalog_parts(group)[0],manual)
        more=N.catalog_group(base,manual+[values[1]],[signed],True)
        with self.assertRaisesRegex(N.DomainError,'10 000'):N.domain_settings(dict(d,lists=[more]))
        with self.assertRaisesRegex(N.DomainError,'10 000'):
            N.domain_settings(dict(d,lists=[dict(base,domains=values)]))
        with self.assertRaisesRegex(N.DomainError,'100 000'):
            N.domain_settings(dict(d,lists=[N.catalog_group(base,[],[signed,self.sources[1]],True)]))
        forged=copy.deepcopy(group)
        forged['catalog']['manual'].pop()
        with self.assertRaises(N.DomainError):N.domain_settings(dict(d,lists=[forged]))
        # A real signature and a valid source in another list cannot
        # increase the number of unrelated manual entries.
        with self.assertRaisesRegex(N.DomainError,'10 000'):
            N.domain_settings(dict(d,lists=[group,self.d['lists'][-1]]))

    def test_catalog_router_confirmation_and_backup(self):
        import test_keenetic_sync as ks
        server=self.files[0][T.FILES[3]].strip()
        self.replace(C,'cmd',return_value=server)
        self.replace(I.time,'sleep',return_value=None)
        self.replace(C,'probe_keenetic',return_value=ks.base.COUNTS)
        owner=ks.base.owner(N.client_rows(self.st)[0])
        ref=owner['ref']
        router=ks.Router(owner['address'],N._named_peers()[owner['address']][1],server)
        router.version=dict(model='Viva',hw_id='KN-1910',title='5.2.2')
        router.ip_limit=300
        router.extra_groups={'ip':{'g%d'%i:{} for i in range(58)}}
        self.replace(C,'ks_worker',side_effect=router.worker)
        lab.request('keenetic_store',**owner,url='https://router.example.org:8443',credential=secrets.token_urlsafe(25))
        def preview():return lab.request('keenetic_preview',**owner,clear=False,ipLimit=300)['plan']
        def apply(plan,**kw):
            return lab.request('keenetic_apply',**owner,clear=False,auto=True,exclusive=True,ipLimit=300,ticket=plan['ticket'],**kw)
        apply(preview())
        prior=copy.deepcopy(router.rc)
        router.writes.clear()
        values=['video.example']+['11.22.%d.%d'%(i//128,(i%128)*2) for i in range(1200)]
        doc=self.publish(2,video=values)
        group=N.catalog_group(self.d['lists'][0],['11.23.0.1'],[C.catalog_read(doc,['video'])['video']],True)
        d=dict(self.d,lists=[group],rules=self.d['rules'][:2])
        before=N.CONF.read_bytes()
        def estimate():return lab.request('domain_keenetic',ref=ref,config=d)
        draft=estimate()
        self.assertNotIn('ticket',draft)
        self.assertLess(draft['rows'],1201)
        router.extra_groups['ip'].clear()
        self.assertEqual(estimate(),dict(source=1201,rows=1201))
        router.extra_groups={'ip':{'g%d'%i:{} for i in range(58)}}
        self.assertEqual(N.CONF.read_bytes(),before)
        self.assertFalse(router.writes)
        lab.request('domains',config=d)
        plan=preview()
        self.assertEqual(draft,dict(source=1201,rows=plan['ips']))
        self.assertEqual(lab.request('domain_keenetic',ref=ref,config=None),draft)
        pins=['11.23.0.1','11.23.0.2']
        small=dict(d,lists=[dict(reuse=group['id'],manual=pins)])
        full=dict(d,lists=[N.catalog_group(group,pins,N.catalog_parts(group)[1],True)])
        with patch.object(C,'catalog_fetch',side_effect=AssertionError('unexpected fetch')):
            edited=lab.request('domain_keenetic',ref=ref,config=small)
            self.assertEqual(edited['source'],1202)
            self.assertEqual(edited,lab.request('domain_keenetic',ref=ref,config=full))
        with self.assertRaises(C.Reject):
            lab.request('domain_keenetic',ref=ref,config=dict(d,lists=[dict(reuse='missing',manual=[])]))
        self.assertEqual(N.settings()['domainRouting'],d)
        self.assertFalse(router.writes)
        self.assertTrue(plan['confirmExpansion'])
        info=plan['coverage']
        self.assertEqual(info['source'],1201)
        self.assertEqual(info['limit'],300)
        self.assertTrue(all(p['count']<=300 for p in plan['parts']))
        self.assertGreater(info['extra'],0)
        C.ks_background(N.settings(),ref)
        self.assertIn('подтвердите',C._ks_status[ref][1]['error'])
        with self.assertRaises(C.Reject):apply(plan)
        self.assertEqual(router.rc,prior)
        self.assertFalse(router.writes)
        router.extra_groups['ip']['new']={}
        with self.assertRaises((C.Reject,I.Stop)):apply(plan,allowExpansion=True)
        self.assertFalse(router.writes)
        del router.extra_groups['ip']['new']
        result=apply(plan,allowExpansion=True)
        self.assertEqual(result['status']['coverage'],info)
        self.assertEqual(result['status']['synced'],dict(domains=1,ips=info['rows']))
        self.assertEqual(router.rc,router.sc)
        rows={v for terms in router.managed().values() for v in terms}
        self.assertIn('11.23.0.1',rows)
        self.assertIn('video.example',rows)
        self.assertTrue(set(values[1:])<={str(ip) for v in rows if I.ks_is_ip(v) for ip in ipaddress.IPv4Network(v)})
        self.assertEqual(N.settings()['domainRouting'],d)
        router.writes.clear()
        self.assertFalse(preview()['confirmExpansion'])
        C.ks_background(N.settings(),ref)
        self.assertFalse(router.writes)
        for opts in (dict(format='json'),dict(phrase=secrets.token_urlsafe(25))):
            copy_data=T.read_archive(dict(opts,archive=lab.request('export',**opts)['archive']))
            self.assertEqual(copy_data['routes']['domainRouting'],d)
            binding=copy_data['keenetic'][ref]
            self.assertEqual(I.ks_validate(binding['sync'])['coverage'],info)
            fresh={}
            T.restore_router(fresh,ref,binding,binding['sync'])
            self.assertTrue(fresh['keenetic'][ref]['sync']['hold'])
        self.assertFalse(router.writes)

    def test_offline_backup_and_selective_restore(self):
        for args in [dict(format='json'),dict(phrase=secrets.token_urlsafe(24))]:
            with self.subTest(plain='format' in args),patch.object(C,'catalog_fetch',side_effect=AssertionError):
                N.save(self.st)
                exported=lab.request('export',**args)
                args['archive']=exported['archive']
                if 'format' in args:
                    self.assertEqual(args['archive'].count('shared.example'),1)
                    self.assertEqual(len(json.loads(args['archive'])['overview']['Готовые списки']),2)
                data=T.read_archive(args)
                self.assertEqual(data['routes']['domainRouting'],self.d)
                with patch.object(P,'candidates',return_value=list(range(1,221))):
                    moved,_=T.route_plan(data,dict(nodes={},rev=1),C,local=False)
                    self.assertEqual(moved['domainRouting'],dict(self.d,enabled=False))
                    bad=copy.deepcopy(data)
                    bad['routes']['domainRouting']['lists'][0]['domains'][0]='forged.example'
                    with self.assertRaises(N.DomainError):T.route_plan(bad,dict(nodes={},rev=1),C,local=False)
                # Keep all server identities, change only the routing section.
                N.save(dict(self.st,domainRouting=dict(self.d,enabled=False,lists=[],rules=[])))
                sel=dict(lab.lab.choice(),domains=True,resumeRouting=True,allowDirect=False)
                token=lab.request('settings_plan',selection=sel,**args)['token']
                with patch.object(N,'apply'):
                    lab.request('settings_restore',selection=sel,confirm=True,token=token,**args)
                self.assertEqual(N.settings()['domainRouting'],self.d)


if __name__=='__main__':
    unittest.main(verbosity=2)
