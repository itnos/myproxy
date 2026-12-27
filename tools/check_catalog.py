"""Replay a public DNS sample against a signed catalog. No server or panel access."""
import argparse
import csv
import datetime
import ipaddress
import json
import re
import subprocess
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build_catalog import LABELS, N, SHARED_PAIR, build, review, shared_ipv4


def routes(root):
    """Give every list its own target so even normally identical routes are distinguishable."""
    doc = build(root)
    groups, rules, samples = [], [], {}
    for index, meta in enumerate(doc['services'], 1):
        key = meta['id']
        items = N.catalog_parse((root / 'lists' / (key + '.txt')).read_bytes())
        group = N.catalog_group(dict(id=key, name=key, subdomains=True), [], [(meta, items)], True)
        groups.append(group)
        target = 'block' if key == 'tiktok' else 'node:' + str(index)
        rules.append(dict(list=key, client='', target=target))
        hosts = [x for x in items if not N.is_ipv4_item(x)]
        nets = [ipaddress.IPv4Network(x) for x in items if N.is_ipv4_item(x)]
        samples[key] = (hosts, nets)
    config = N.domain_settings(dict(enabled=True, default='client', confirmed='client',
                                    unknown='client', lists=groups, rules=rules))
    lookup = N.domain_lookup(config, '')
    shared = shared_ipv4(root)
    first = next((k for k in samples if k in SHARED_PAIR), None)
    for key, (names, nets) in samples.items():
        for name in names:
            if lookup(name)[1] != key or lookup('test.' + name)[1] != key:
                raise ValueError('Домен выбрал другой список ' + name)
        for net in nets:
            expected = key
            if net.prefixlen == 32 and key in SHARED_PAIR and net.network_address in shared:
                expected = first
            for ip in {net.network_address, net.broadcast_address}:
                if lookup(str(ip))[1] != expected:
                    raise ValueError('Адрес выбрал другой список ' + str(ip))
        for other, (_, addresses) in samples.items():
            if key != other and addresses and names:
                if lookup(names[0], str(addresses[0].network_address))[1] != key:
                    raise ValueError('Нарушен приоритет имени ' + key + ' / ' + other)
    return lookup


def read_observations(path):
    # Input contains only public service names and control hosts. Never read panel settings.
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            host = N.domain_name(row['host'])
            if row['service'] not in (*LABELS, 'control') or not re.fullmatch('[a-z0-9.-]+', host):
                raise ValueError('Неизвестный сервис или некорректное имя')
            row['host'] = host
            row['ip'] = sorted({N.public_v4(ip) for ip in row['ip']})
            yield row


def query(pair):
    service, host = pair
    time.sleep(.3)
    row = dict(service=service, host=host, via='local', ip=[],
               time=datetime.datetime.now(datetime.timezone.utc).isoformat())
    try:
        answer = subprocess.run(['dig', '+time=3', '+tries=1', '+noall', '+answer',
                                 '+comments', host + '.', 'A'], capture_output=True,
                                text=True, timeout=6, check=True).stdout
        status = re.search(r'status: ([A-Z0-9]+)', answer)
        row['status'] = status[1] if status else 'UNKNOWN'
        row['ip'] = sorted({N.public_v4(ip) for ip in re.findall(r'\sA\s+([.0-9]+)', answer)
                            if ipaddress.IPv4Address(ip).is_global})
    except (subprocess.SubprocessError, ValueError, N.DomainError) as exc:
        row['status'] = type(exc).__name__
    return row


def shared_ips(rows, lookup, dest):
    """A shared CDN address may be intentionally absent from every service."""
    seen = defaultdict(lambda: defaultdict(set))
    for row in rows:
        host = row['host']
        name = lookup(host)[1]
        if name or row['service'] == 'control':
            for ip in row['ip']:
                seen[ip][name or 'control'].add(host)
    shared = 0
    with (dest / 'shared.csv').open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f, delimiter=';')
        writer.writerow(['IPv4', 'По одному IP', 'Сервис', 'Имена'])
        for ip in sorted(seen, key=ipaddress.IPv4Address):
            if len(seen[ip]) > 1:
                shared += 1
                for owner, names in sorted(seen[ip].items()):
                    writer.writerow([ip, lookup(ip)[1] or 'Вне списков', owner, ' '.join(sorted(names))])
    return shared


def control_routes(rows):
    """Only the exact host, IP and service in a reviewed control observation can match."""
    routes = {}
    for row in rows:
        if row['service'] != 'control' or not row.get('expectedRoutes'):
            continue
        mapping = routes.setdefault(row['host'], {})
        for ip, service in row['expectedRoutes'].items():
            ip = N.public_v4(ip)
            if service not in LABELS or (ip in mapping and mapping[ip] != service):
                raise ValueError('Проверьте ожидаемый маршрут контрольного адреса')
            mapping[ip] = service
    return routes


def analyze(rows, lookup, dest, shared=()):
    totals = defaultdict(Counter)
    conflict = 0
    with (dest / 'dns.csv').open('w', encoding='utf-8-sig', newline='') as f:
        report = csv.writer(f, delimiter=';')
        report.writerow(['Сервис', 'Имя', 'IPv4', 'По имени', 'Только IP', 'Имя и IP',
                         'Результат', 'Источник', 'Статус DNS', 'UTC'])
        for row in rows:
            service, host = row['service'], row['host']
            name = lookup(host)[1]
            for ip in row['ip'] or ['']:
                address = lookup(ip)[1] if ip else None
                combined = lookup(host, ip)[1]
                expected = row.get('expectedRoutes', {}).get(ip) if service == 'control' else None
                if expected and not name and address == combined == expected:
                    outcome = 'Ожидаемый маршрут по общему IP'
                elif (ip in shared and service in SHARED_PAIR and name == combined == service
                      and address in SHARED_PAIR):
                    outcome = 'Общий IP Claude и ChatGPT'
                elif expected or any(k and k != service for k in (name, address, combined)):
                    outcome = 'Конфликт'
                    conflict += 1
                elif not ip:
                    outcome = 'Нет ответа A'
                elif service == 'control':
                    outcome = 'Контроль'
                elif not name:
                    outcome = 'Имя вне списка'
                elif not address:
                    outcome = 'Только по имени'
                else:
                    outcome = 'Имя и IP'
                totals[service][outcome] += 1
                report.writerow([service, host, ip, name, address, combined, outcome,
                                 row['via'], row['status'], row['time']])
    return totals, conflict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('catalog', type=Path)
    parser.add_argument('--observations', type=Path, required=True, help='Публичная выборка DNS в JSONL')
    parser.add_argument('--out', type=Path, required=True, help='Новая папка для отчёта')
    parser.add_argument('--refresh', action='store_true', help='Повторить запросы A к локальному DNS')
    args = parser.parse_args()
    if review(args.catalog):
        return 1
    lookup = routes(args.catalog)
    previous = list(read_observations(args.observations))
    if not previous:
        raise ValueError('Нет наблюдений DNS')
    expected = control_routes(previous)
    args.out.mkdir(parents=True, exist_ok=False)
    rows = previous
    if args.refresh:
        previous_ips = defaultdict(set)
        for row in previous:
            previous_ips[row['service'], row['host']].update(row['ip'])
        with ThreadPoolExecutor(max_workers=3) as pool:
            rows = list(pool.map(query, sorted(previous_ips)))
        with (args.out / 'changes.csv').open('w', encoding='utf-8-sig', newline='') as f:
            writer = csv.writer(f, delimiter=';')
            writer.writerow(['Сервис', 'Имя', 'Появились', 'Не видны сейчас', 'Статус'])
            for row in rows:
                before = previous_ips[row['service'], row['host']]
                after = set(row['ip'])
                if after != before or not after:
                    writer.writerow([row['service'], row['host'], ' '.join(sorted(after - before)),
                                     ' '.join(sorted(before - after)) if after else '', row['status']])
    for row in rows:
        if row['service'] == 'control' and row['host'] in expected:
            row['expectedRoutes'] = expected[row['host']]
    with (args.out / 'observations.jsonl').open('w', encoding='utf-8') as f:
        for row in rows:
            print(json.dumps(row, ensure_ascii=False), file=f)
    totals, conflict = analyze(rows, lookup, args.out, {str(ip) for ip in shared_ipv4(args.catalog)})
    missing = set(LABELS) - {r['service'] for r in rows if r['ip']}
    summary = {'conflicts': conflict, 'shared_dns_ips': shared_ips(rows, lookup, args.out),
               'no_answers_for': sorted(missing), 'observations': totals}
    report = json.dumps(summary, ensure_ascii=False, indent=2)
    (args.out / 'summary.json').write_text(report + '\n', encoding='utf-8')
    print(report)
    return 1 if conflict else (2 if missing else 0)


if __name__ == '__main__':
    raise SystemExit(main())
