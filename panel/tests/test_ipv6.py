"""Read-only IPv6 checks before installing on a new exit. All network output is synthetic."""
import hashlib,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess,TimeoutExpired
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import exit_install as E
import reverse as P

PEER='2606:4700:4700::1111'
SRC='2606:4700:4700::1001'
class IPv6Test(unittest.TestCase):
    def setUp(self):
        self.addr=dict(family='inet6',local=SRC)
        self.path=dict(dev='ens3',prefsrc=SRC)
        self.remaining=[]
        self.ping=0
        self.calls=[]

    def execute(self,args,**kw):
        self.calls.append(args)
        if args[0]=='ping':
            self.assertEqual(args[-1],PEER)
            if isinstance(self.ping,Exception):raise self.ping
            return CompletedProcess(args,self.ping)
        self.assertEqual(args[:3],('ip','-j','-6'))
        if args[3:]==('addr','show','scope','global'):
            data=[dict(ifname='ens3',addr_info=[self.addr,{}])]
        elif args[3:]==('route','get',PEER):
            if not self.path:return CompletedProcess(args,2,'','RTNETLINK answers: Network is unreachable')
            data=[self.path]
        elif args[3:]==('route','show','table','all','default'):data=self.remaining
        else:self.fail('Unexpected command '+str(args))
        return CompletedProcess(args,0,json.dumps(data),'')

    def status(self,ssh=''):
        with patch.object(E.subprocess,'run',side_effect=self.execute),patch.dict(os.environ,SSH_CONNECTION=ssh):
            return E.boot(dict(diagnose=True,peer6=PEER))['status']

    def test_no_address(self):
        self.addr={}
        self.assertEqual(self.status(),'no_address')
        self.assertEqual(len(self.calls),1)

    def test_address_not_ready(self):
        self.addr.update(tentative=True)
        self.assertEqual(self.status(),'tentative')
        self.addr.update(dadfailed=True)
        self.assertEqual(self.status(),'duplicate')

    def test_no_gateway(self):
        self.path={}
        self.assertEqual(self.status(),'missing_gateway')
        self.remaining=[dict(dst='default',table=100)]
        self.assertEqual(self.status(),'no_route')

    def test_invalid_source(self):
        self.path['prefsrc']='fe80::1'
        self.assertEqual(self.status(),'invalid_source')

    def test_no_ping(self):
        self.ping=FileNotFoundError()
        self.assertEqual(self.status(),'no_ping')
        self.ping=1
        self.assertEqual(self.status(),'no_reply')
        self.assertEqual(self.status(f'{PEER} 42321 {SRC} 22'),'ok')
        self.assertEqual(self.status(f'1.1.1.1 42321 8.8.8.8 22'),'no_reply')

    def test_unverified_failure(self):
        self.ping=TimeoutExpired('ping',6)
        self.assertEqual(self.status(),'check_failed')

    def test_route(self):
        self.assertEqual(self.status(),'ok')
        self.assertEqual(len(self.calls),3)

class PinnedCommands(unittest.TestCase):
    """Run clipboard commands against local fixtures, with no network or system changes."""
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        self.download=self.dir/'payload'
        self.utility=b'import sys\nprint("checked", *sys.argv[1:])\n'
        self.setup=b'read -r code; printf "%s %s" "$*" "$code"\n'
        self.meta=dict(repo='itnos/myproxy',ref='v1.7.15',sha256=hashlib.sha256(self.setup).hexdigest(),
                       ipv6Sha256=hashlib.sha256(self.utility).hexdigest())
        (self.dir/'repository.json').write_text(json.dumps(self.meta))
        (self.dir/'gateway').write_text('8.8.8.8')
        patcher=patch.multiple(P.N,BASE=self.dir,ROOT=self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.dir/'python3').symlink_to(sys.executable)
        fetch=self.dir/'wget'
        fetch.write_text('''#!/bin/bash
set -eu
while [[ "$1" != -O ]]; do shift; done
[[ "$3" == "https://github.com/itnos/myproxy/releases/download/v1.7.15/$EXPECTED" ]]
cat "$PAYLOAD" > "$2"
if (( RESULT > 0 && RESULT <= 127 )); then exit "$RESULT"; fi
if [[ "$RESULT" != 0 ]]; then echo "  HTTP/1.1 $RESULT Problem" >&2; exit 8; fi
''')
        fetch.chmod(0o700)

    def run_line(self,line,asset,result=0):
        self.assertIn(self.meta['ref'],line)
        self.assertNotIn('latest',line)
        scratch=self.dir/'tmp'
        scratch.mkdir(exist_ok=True)
        env=dict(os.environ,PATH=str(self.dir)+os.pathsep+os.environ['PATH'],TMPDIR=str(scratch),
                 EXPECTED=asset,RESULT=str(result),PAYLOAD=str(self.download))
        run=subprocess.run(['bash','-c',line],env=env,capture_output=True,input='example-code\n',text=True,timeout=10)
        self.assertEqual(list(scratch.iterdir()),[])
        return run

    def test_exit_commands_and_input(self):
        self.download.write_bytes(self.setup)
        for op in ('join','switch','leave','move','repair'):
            line=P.command(op,'9.9.9.9','id')
            result=self.run_line(line,'install-exit.sh')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stdout,'8.8.8.8 '+op+' 9.9.9.9 id example-code')
            self.assertIn(self.meta['sha256'],line)

    def test_no_partial_execution(self):
        for name,line,payload in [('install-exit.sh',P.command('join','9.9.9.9','id'),self.setup),
                                  ('check_ipv6.py',P.ipv6_command(PEER),self.utility)]:
            self.download.write_bytes(payload)
            for status in (404,410,429,503):
                failed=self.run_line(line,name,status)
                self.assertNotEqual(failed.returncode,0)
                self.assertEqual(failed.stdout,'')
                self.assertEqual('обновите панель' in failed.stderr,status in (404,410))
            self.download.write_bytes(payload+b'# changed')
            failed=self.run_line(line,name)
            self.assertNotEqual(failed.returncode,0)
            self.assertIn('Контрольная сумма',failed.stderr)
            self.assertEqual(failed.stdout,'')

    def test_wget_errors(self):
        self.download.write_bytes(self.setup)
        for code,msg in [(127,'Не найден wget'),(5,'TLS'),(3,'диске'),(4,'wget 4')]:
            job=self.run_line(P.command('join','9.9.9.9','id'),'install-exit.sh',code)
            self.assertNotEqual(job.returncode,0)
            self.assertEqual(job.stdout,'')
            self.assertIn(msg,job.stderr)

    def test_installer_status(self):
        for kind,payload,name in [('exit',self.setup,'install-exit.sh'),('ipv6',self.utility,'check_ipv6.py')]:
            for data,status in ((payload+b'200','ok'),(b'changed200','invalid'),(b'not found404','missing'),
                                (b'410','missing'),(b'403','unavailable'),(b'429','unavailable'),(b'500','unavailable')):
                with patch.object(P.sp,'run',return_value=CompletedProcess([],0,stdout=data)) as request:
                    self.assertEqual(P.installer_status(kind)['installer'],status)
                    self.assertEqual(request.call_args.args[0][-1],'https://github.com/itnos/myproxy/releases/download/v1.7.15/'+name)
            with patch.object(P.sp,'run',side_effect=TimeoutExpired('curl',7)):
                self.assertEqual(P.installer_status(kind)['installer'],'unavailable')
        for value in ('v1.7.15/../../latest','latest','v1.7.15;exit','v1.7.015'):
            (self.dir/'repository.json').write_text(json.dumps(dict(self.meta,ref=value)))
            with patch.object(P.sp,'run') as request:
                with self.assertRaises(P.PairError):P.installer_status()
                request.assert_not_called()

    def test_ipv6_integrity(self):
        self.download.write_bytes(self.utility)
        line=P.ipv6_command(PEER)
        result=self.run_line(line,'check_ipv6.py')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('checked '+PEER+' --interactive',result.stdout)
        self.download.write_bytes(self.utility+b'# changed')
        failed=self.run_line(line,'check_ipv6.py')
        self.assertNotEqual(failed.returncode,0)
        self.assertNotIn('checked '+PEER,failed.stdout)

    def test_unexpected_source_and_address(self):
        with self.assertRaises(P.PairError):P.ipv6_command('::1')
        (self.dir/'repository.json').write_text(json.dumps(dict(self.meta,repo='other/project')))
        with self.assertRaises(P.PairError):P.command('join','9.9.9.9','id')
        with self.assertRaises(P.PairError):P.ipv6_command(PEER)

if __name__=='__main__':unittest.main()
