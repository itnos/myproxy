"""Build or verify a local service catalog. Never publishes files or creates tags."""
import argparse
import hashlib
import ipaddress
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'panel'))
import network as N

LABELS = dict(youtube='YouTube', claude='Claude', telegram='Telegram',
              whatsapp='WhatsApp', spotify='Spotify', tiktok='TikTok',
              chatgpt='ChatGPT')
SHARED_PAIR = frozenset(('chatgpt', 'claude'))


def shared_ipv4(root):
    """Explicit individual addresses for the two AI lists. Used only by offline checks."""
    path = root / 'shared-ipv4.txt'
    if path.is_symlink():
        raise ValueError('Ожидается обычный файл shared-ipv4.txt.')
    if not path.exists():
        return set()
    rows = path.read_text(encoding='utf-8').splitlines()
    if not rows or len(set(rows)) != len(rows):
        raise ValueError('Проверьте повторы и пустые строки в shared-ipv4.txt.')
    return {ipaddress.IPv4Address(N.public_v4(row)) for row in rows}


def approved_pair(net, other, first, second, shared):
    return (net.prefixlen == 32 and net == other and {first, second} == SHARED_PAIR
            and net.network_address in shared)


def signed(key, kind, data):
    return dict(data, signature=key.sign(N.catalog_bytes(kind, data)).hex())


def review(root, previous=None, answers=None):
    """Review a candidate without a signing key, network access or writes."""
    if {p.stem for p in (root / 'lists').glob('*.txt')} != set(LABELS):
        raise ValueError('Проверьте состав каталога и названия файлов.')
    if previous:
        prior = N.catalog_manifest((previous / 'manifest.json').read_bytes())
        old_labels = {m['id']: m['name'] for m in prior['services']}
        build(previous, labels=old_labels)
        if not old_labels.keys() <= LABELS.keys():
            raise ValueError('Из каталога исчез сервис.')
    current = {}
    networks = []
    for slug in LABELS:
        source = root / 'lists' / (slug + '.txt')
        if source.is_symlink() or source.stat().st_size > N.CATALOG_LIMIT:
            raise ValueError(slug)
        rows = set(N.catalog_parse(source.read_bytes()))
        if previous:
            old = (set(N.catalog_parse((previous / 'lists' / source.name).read_bytes()))
                   if slug in old_labels else set())
            for value in sorted(rows - old):
                print(slug, '+', value)
            for value in sorted(old - rows):
                print(slug, '-', value)
        for value in rows:
            if N.is_ipv4_item(value):
                networks.append((ipaddress.IPv4Network(value), slug))
            else:
                current.setdefault(value, set()).add(slug)
    count = 0
    for host, owners in sorted(current.items()):
        parent = host
        while '.' in parent:
            if parent in current and len(owners | current[parent]) > 1:
                print('Домены', host, parent, *sorted(owners | current[parent]))
                count += 1
            parent = parent.partition('.')[2]
    shared = shared_ipv4(root)
    confirmed = set()
    active = []
    for net, slug in sorted(networks):
        active = [(other, key) for other, key in active if other.overlaps(net)]
        for other, key in active:
            if approved_pair(net, other, slug, key, shared):
                confirmed.add(net.network_address)
                continue
            if key != slug:
                print('IPv4', slug, net, key, other)
                count += 1
        active.append((net, slug))
    for address in sorted(shared - confirmed):
        print('Нет отдельного IP в обоих списках Claude и ChatGPT', address)
        count += 1
    if confirmed:
        print('Общие IPv4 Claude и ChatGPT', len(confirmed))
    if answers:
        for line in answers.read_text(encoding='utf-8').splitlines():
            if not line.strip():
                continue
            host, address = line.split()
            ip = ipaddress.IPv4Address(N.public_v4(address))
            name = N.domain_name(host)
            owners = set()
            while '.' in name:
                owners.update(current.get(name, ()))
                name = name.partition('.')[2]
            for net, slug in networks:
                if ip in confirmed and slug in SHARED_PAIR and owners <= SHARED_PAIR and net.prefixlen == 32:
                    continue
                if owners - {slug} and ip in net:
                    print('DNS', host, ip, *sorted(owners), slug, net)
                    count += 1
    covered = sum(net.num_addresses for net in ipaddress.collapse_addresses(n for n, _ in networks))
    print('Различных доменов', len(current), 'Охват IPv4', covered, 'Пересечений', count)
    return count


def build(root, key=None, version=None, labels=None):
    labels = LABELS if labels is None else labels
    path = root / 'manifest.json'
    prior = N.catalog_manifest(path.read_bytes()) if path.exists() else None
    if key is not None:
        if not version or (prior and version <= prior['version']):
            raise ValueError('Номер публикации должен увеличиваться.')
    elif not prior:
        raise ValueError('Нет манифеста.')
    old = {m['id']: m for m in prior['services']} if prior else {}
    files = {p.stem for p in (root / 'lists').glob('*.txt')}
    if files != set(labels) or not set(old) <= files:
        raise ValueError('Проверьте состав каталога и названия файлов.')
    services = []
    changed = False
    for slug, name in labels.items():
        source = root / 'lists' / (slug + '.txt')
        if source.is_symlink() or source.stat().st_size > N.CATALOG_LIMIT:
            raise ValueError(slug)
        raw = source.read_bytes()
        items = N.catalog_parse(raw)
        ips = sum(map(N.is_ipv4_item, items))
        record = dict(id=slug, name=name, size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                      domains=len(items) - ips, ips=ips)
        meta = old.get(slug, {})
        if any(meta.get(k) != value for k, value in record.items()):
            if key is None:
                raise ValueError('Изменён файл ' + source.name)
            changed = True
            meta = signed(key, 'service', dict(record, revision=version, updated=int(time.time())))
        N.catalog_items(meta, items)
        services.append(meta)
    if key is None:
        if prior['services'] != services:
            raise ValueError('Проверьте список сервисов.')
        return prior
    if not changed:
        raise ValueError('Нет изменений.')
    doc = signed(key, 'index', dict(format=1, version=version, services=services))
    payload = (json.dumps(doc, ensure_ascii=False, indent=2) + '\n').encode()
    N.catalog_manifest(payload)
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as f:
        f.write(payload)
    os.replace(f.name, path)
    return doc


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--key', type=Path)
    parser.add_argument('--version', type=int)
    parser.add_argument('--review', action='store_true')
    parser.add_argument('--previous', type=Path)
    parser.add_argument('--answers', type=Path)
    args = parser.parse_args()
    if args.review:
        if args.key or args.version:
            parser.error('Проверку запускают отдельно от подписи.')
        sys.exit(int(bool(review(args.directory, args.previous, args.answers))))
    if args.previous or args.answers:
        parser.error('Укажите --review.')
    signer = None
    if args.key:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        if (args.key.stat().st_mode & 0o077 or args.directory.resolve() in args.key.resolve().parents
                or Path(__file__).resolve().parents[1] in args.key.resolve().parents):
            parser.error('Закрытый ключ должен храниться за пределами обоих репозиториев с правами 0600.')
        signer = load_pem_private_key(args.key.read_bytes(), None)
    result = build(args.directory, signer, args.version)
    print('Версия', result['version'])
    for m in result['services']:
        print(m['id'], m['domains'], m['ips'], 'revision', m['revision'])
