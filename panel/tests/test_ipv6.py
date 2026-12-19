"""Read-only IPv6 checks before installing on a new exit. All network output is synthetic."""
import json,os,sys,unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess,TimeoutExpired
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import exit_install as E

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

if __name__=='__main__':unittest.main()
