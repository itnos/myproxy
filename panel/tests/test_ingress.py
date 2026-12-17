"""Offline checks for missing Amnezia, busy ports, service discovery and client routing."""
import contextlib,io,sys,tempfile,time,json,os
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ingress as I, network as N, transfer as T
def reject(error,f,*a):
    try:f(*a)
    except error as e:return str(e)
    raise AssertionError('Should stop before install')
addr='192.0.2.10'
with tempfile.TemporaryDirectory() as tmp:
    I.ROOT=Path(tmp)/'panel';I.NGINX=Path(tmp)/'nginx'
    with patch.object(I,'probe',return_value=None):
        assert 'AmneziaWG' in reject(I.Stop,I.report,addr)
    with patch.object(I,'probe',return_value=''):
        assert 'Не нашёл' in reject(I.Stop,I.report,addr)
    def stub(*args):
        if args[:2]==('docker','ps'):return 'ab1\tamnezia-awg3\tvendor/awg'
        if args[:2]==('docker','inspect'):return '900 '+json.dumps({'60000/udp':[{'HostIp':'0.0.0.0','HostPort':'55555'}],'20000/udp':[{'HostIp':'::','HostPort':'20000'}]})
        if args[0]=='docker':
            if args[-1]==I.SCAN:return 'awg3\t60000\t/opt/amnezia/awg3/awg3.conf'
            return str(int(time.time()))
        if args[0]=='ss':return ''
        if args[0]=='iptables':return '-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 443 -j DROP'
        return ''
    with patch.object(I,'probe',side_effect=stub),contextlib.redirect_stdout(io.StringIO()) as output:
        data=I.report(addr)
        assert '55555' in output.getvalue() and '443/TCP' in output.getvalue()
        assert 'https://' not in output.getvalue()  # No login instructions before installation.
        assert data['inside']==60000 and data['outside']==55555
        extras=[data,dict(data,name='another',outside=55556)]
        assert '55556' in reject(I.Select,I.choose,extras)
        assert I.choose(extras,55556)['name']=='another'
        assert I.choose(extras,0,data)==data
        reject(I.Stop,I.choose,extras,55556,data)
        reject(I.Stop,I.checked,dict(data,folder='/opt/amnezia/../private'))
        reject(I.Stop,I.checked,dict(data,interface='injected";'))
        N.use_ingress(data)
        assert N.CT=='amnezia-awg3' and N.AWGIF=='awg3'
        assert T.destination(T.FILES[0])=='/opt/amnezia/awg3/awg3.conf'
        assert 'awg3' in N.classifier({'10.8.1.3':2}) and 'awg0' not in N.classifier({})
        with patch.object(N,'cmd',side_effect=['[]','']) as calls:
            assert not N.read_peers()
            assert calls.call_args_list[0].args[-1]=='/opt/amnezia/awg3/clientsTable'
            assert calls.call_args_list[1].args[-2]=='awg3'
    for port in ('80','443','18787'):
        busy='LISTEN 0 128 *:'+port+' *:* users:(("apache2",pid=5,fd=6))'
        with patch.object(I,'probe',return_value=busy):
            reason=reject(I.Stop,I.check_listeners,addr)
            assert port in reason and 'apache2' in reason
    with patch.object(I,'probe',side_effect=['','0.0.0.0:443->8080/tcp']):
        assert '443' in reject(I.Stop,I.check_listeners,addr)
    assert not I.ROOT.exists()
print('PASS stop without VPN, automatic discovery with another name and different ports, firewall warnings, busy listeners, selection')

def check_client_stats():
    import subprocess
    state=dict(default=None,rules={'CZ':'CZ'})
    data=json.dumps([dict(clientId=k,userData=dict(clientName=n))
                     for k,n in [('pub_one','CZ-Mobile'),('pub_two','Tablet'),('pub_three','Offline')]])
    def read(*args,**kwargs):
        if args[3]=='sh':return data
        assert args[3:6]==('awg','show','awg3') and kwargs['masked']
        return {'allowed-ips':'pub_one 10.8.1.10/32\npub_two 10.8.1.2/32\npub_three 10.8.1.3/32',
                'transfer':'pub_two 0 0\nunknown 9 9\npub_three -10 2\npub_one 203 4700000000',
                'latest-handshakes':'pub_one 1700000000\npub_two 0\npub_three bad'}[args[-1]]
    with patch.object(N,'AWGIF','awg3'),patch.object(N,'cmd',side_effect=read) as calls:
        before=N.read_peers()
        assert calls.call_count==2
        clients=N.client_rows(state)
        assert 'pub_' not in json.dumps(clients)
        zero,missing,active=clients
        assert zero['address']=='10.8.1.2' and zero['downloadBytes']==zero['uploadBytes']==zero['lastHandshake']==0
        assert missing['downloadBytes'] is None and missing['lastHandshake'] is None
        assert active['address']=='10.8.1.10' and active['code']=='CZ' and active['lastHandshake']==1700000000
        assert active['uploadBytes']==203 and active['downloadBytes']==4700000000
        def partial(*args,**kwargs):
            if args[-1]=='transfer':raise subprocess.TimeoutExpired('docker',3)
            return read(*args,**kwargs)
        calls.side_effect=partial
        clients=N.client_rows(state)
        assert clients[-1]['downloadBytes'] is None and clients[-1]['lastHandshake']==1700000000
        assert N.read_peers()==before and N.assignments(dict(state,active={'CZ':2}),before)=={'10.8.1.10':2,'10.8.1.2':None,'10.8.1.3':None}
check_client_stats()
print('PASS client counters by peer, traffic direction, IP ordering, unavailable stats and unchanged routing')
