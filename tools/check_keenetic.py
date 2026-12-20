"""Run on the MyProxy VPS over SSH. Read-only test, no token in arguments or output."""
import ipaddress
import json
import socket
import sys


def request(data):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(30)
        conn.connect('/run/myproxy-control/manage.sock')
        conn.sendall(json.dumps(data).encode() + b'\n')
        with conn.makefile('rb') as stream:
            reply = json.loads(stream.readline(2 * 1024 * 1024))
    if reply.get('error'):
        raise SystemExit(reply['error'])
    return reply


def check(address):
    address = str(ipaddress.IPv4Address(address))
    state = request({'op': 'state'})
    clients = [c for c in state['clients'] if c['address'] == address]
    if len(clients) != 1 or not clients[0].get('keenetic'):
        raise SystemExit('Нет клиента с сохранённым доступом Keenetic по этому IP в VPN.')
    client = clients[0]
    result = request(dict(op='keenetic_test', rev=state['rev'], ref=client['ref'],
                          previous=client['name'], address=address))
    if result.get('ok') is not True or result.get('url') != client['keenetic']:
        raise SystemExit('Проверка подключения не подтверждена.')
    print(json.dumps(dict(client=address, checkedAt=int(result['checkedAt']),
                          lists=int(result['lists']), routes=int(result['routes']), ok=True)))


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Укажите IP клиента в VPN, например 10.8.1.5.')
    try:
        check(sys.argv[1])
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit('Проверьте IP клиента, версию и доступность службы MyProxy.') from None
