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
        with patch.object(N,'cmd',return_value='[]\0\0ok') as calls:
            assert not N.read_peers()
            assert calls.call_count==1
            assert calls.call_args.args[-2:]==('/opt/amnezia/awg3/clientsTable','awg3')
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
    state=dict(default=None,rules={'CZ':'2'},nodes={'2':{}})
    data=json.dumps([dict(clientId=k,userData=dict(clientName=n))
                     for k,n in [('pub_one','CZ-Mobile'),('pub_two','Tablet'),('pub_three','Offline')]])
    def read(*args,**kwargs):
        assert kwargs['masked'] and 'dump' not in args[5]
        if args[-1]=='latest-handshakes':return 'pub_one 1700000000\npub_two 0\npub_three bad'
        assert args[3:5]==('sh','-c') and args[-1]=='awg3'
        if args[5]==N._READ_PEERS:
            return data+'\0pub_one 10.8.1.10/32\npub_two 10.8.1.2/32\npub_three 10.8.1.3/32\0ok'
        assert args[5]==N._READ_STATS
        return '\0'.join(['pub_two 0 0\nunknown 9 9\npub_three -10 2\npub_one 203 4700000000',
                          '0','pub_one 1700000000\npub_two 0\npub_three bad','0'])
    with patch.object(N,'AWGIF','awg3'),patch.object(N,'cmd',side_effect=read) as calls:
        before=N.read_peers()
        assert calls.call_count==1
        clients=N.client_rows(state)
        assert calls.call_count==3
        assert 'pub_' not in json.dumps(clients)
        zero,missing,active=clients
        assert zero['address']=='10.8.1.2' and zero['downloadBytes']==zero['uploadBytes']==zero['lastHandshake']==0
        assert missing['downloadBytes'] is None and missing['lastHandshake'] is None
        assert active['address']=='10.8.1.10' and active['serverId']=='2' and active['lastHandshake']==1700000000
        assert active['uploadBytes']==203 and active['downloadBytes']==4700000000
        def partial(*args,**kwargs):
            if args[5]==N._READ_STATS:raise subprocess.TimeoutExpired('docker',3)
            return read(*args,**kwargs)
        calls.side_effect=partial
        clients=N.client_rows(state)
        assert clients[-1]['downloadBytes'] is None and clients[-1]['lastHandshake']==1700000000
        assert N.read_peers()==before and N.assignments(state,before)=={'10.8.1.10':2,'10.8.1.2':None,'10.8.1.3':None}
    # Reject truncated or failed reads. They must never become empty routes.
    for broken in (data,data+'\0\0',data+'\0pub_one 10.8.1.10/32','[\0pub_one 10.8.1.10/32\0ok'):
        with patch.object(N,'cmd',return_value=broken):
            reject((ValueError,RuntimeError),N.read_peers)
    allowed='\0pub_one 10.8.1.10/32\0ok'
    for second,expected in [(data,{'10.8.1.10':('CZ-Mobile',N._ref('pub_one'))}),('[]',{})]:
        with patch.object(N,'cmd',side_effect=['[]'+allowed,second+allowed]) as calls:
            assert N.read_peers()==expected and calls.call_count==2
    transfer='pub_one 220 4700000001'
    latest='pub_one 1700000009'
    up={'pub_one':(220,4700000001)}
    seen={'pub_one':(1700000009,)}
    for rc,tc in [('0','0'),('1','0'),('0','2'),('1','127')]:
        with patch.object(N,'cmd',return_value='\0'.join((transfer,rc,latest,tc))) as calls:
            assert N._peer_stats()==(up if rc=='0' else {},seen if tc=='0' else {})
            assert calls.call_count==1 and 'dump' not in calls.call_args.args[5]
    prefix='\0'.join((transfer,'0','pub_one 170'))
    for stdout,second,expected in [(None,latest,({},seen)),(transfer.encode(),latest,({},seen)),
                                  (prefix.encode(),latest,(up,seen)),(prefix,OSError(),(up,{})),
                                  (prefix.encode(),subprocess.TimeoutExpired('docker',3),(up,{}))]:
        with patch.object(N,'cmd',side_effect=[subprocess.TimeoutExpired('docker',3,output=stdout),second]) as calls:
            assert N._peer_stats()==expected
            assert calls.call_count==2 and calls.call_args.args[-1]=='latest-handshakes'
            assert all(c.kwargs['timeout']==3 and c.kwargs['masked'] for c in calls.call_args_list)
    # Missing counters do not reset totals or double-count a subsequent poll.
    usage=N.ClientUsage()
    with patch.object(N,'_peer_stats',side_effect=[(up,seen),({},seen),(up,{}),({'pub_one':(229,4700000004)},seen)]):
        for _ in range(4):usage.poll()
    assert usage.row(N._ref('pub_one'))['a']==[229,4700000004,1700000009]
check_client_stats()
print('PASS client counters by peer, traffic direction, IP ordering, unavailable stats and unchanged routing')
