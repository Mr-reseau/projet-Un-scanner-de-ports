#!/usr/bin/env python3

import argparse
import datetime
import queue
import socket
import sys
import threading

SERVICE_NAMES = {
    20: 'ftp-data',
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'dns',
    80: 'http',
    110: 'pop3',
    111: 'rpcbind',
    119: 'nntp',
    123: 'ntp',
    135: 'msrpc',
    139: 'netbios-ssn',
    143: 'imap',
    161: 'snmp',
    443: 'https',
    445: 'microsoft-ds',
    465: 'smtps',
    587: 'smtp',
    993: 'imaps',
    995: 'pop3s',
    1433: 'ms-sql-s',
    3306: 'mysql',
    3389: 'ms-wbt-server',
    5900: 'vnc',
    8080: 'http-proxy',
}


def parse_args():
    parser = argparse.ArgumentParser(description='Scanner de ports avancé inspiré de nmap')
    parser.add_argument('--target', '-t', required=True, help='Target IP address or hostname')
    parser.add_argument('--start', '-s', type=int, default=1, help='Start port (default: 1)')
    parser.add_argument('--end', '-e', type=int, default=1024, help='End port (default: 1024)')
    parser.add_argument('--timeout', type=float, default=0.5, help='Connection timeout in seconds')
    parser.add_argument('--threads', type=int, default=100, help='Number of worker threads')
    parser.add_argument('--banner', action='store_true', help='Try to retrieve service banner from open ports')
    parser.add_argument('--report', '-r', help='Path to output a scan report file')
    return parser.parse_args()


def resolve_target(target):
    try:
        addresses = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except socket.gaierror:
        return None, None

    for family, socktype, proto, canonname, sockaddr in addresses:
        if family in (socket.AF_INET, socket.AF_INET6):
            return sockaddr[0], family

    return None, None


def make_sockaddr(target_ip, port, family):
    if family == socket.AF_INET:
        return (target_ip, port)
    return (target_ip, port, 0, 0)


def scan_port(target_ip, family, port, timeout, banner):
    sockaddr = make_sockaddr(target_ip, port, family)
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex(sockaddr)
            if result != 0:
                return False, ''

            service_banner = ''
            if banner:
                try:
                    sock.settimeout(1.0)
                    service_banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                except (socket.timeout, OSError):
                    service_banner = ''

            return True, service_banner
        except socket.error:
            return False, ''


def worker(target_ip, family, timeout, banner, port_queue, results):
    while True:
        try:
            port = port_queue.get_nowait()
        except queue.Empty:
            return

        open_port, service_banner = scan_port(target_ip, family, port, timeout, banner)
        if open_port:
            results.append({'port': port, 'service': SERVICE_NAMES.get(port, 'unknown'), 'banner': service_banner})
        port_queue.task_done()


def format_port_line(entry):
    line = f'{entry["port"]:5}  {entry["service"]}'
    if entry['banner']:
        banner = entry['banner'].splitlines()[0]
        line += f' | {banner}'
    return line


def save_report(report_path, target, target_ip, start, end, timeout, results):
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    lines = [
        f'Scan de ports pour {target}',
        f'Adresse IP résolue : {target_ip}',
        f'Date : {timestamp}',
        f'Plage : {start}-{end}',
        f'Timeout : {timeout}s',
        '',
    ]

    if results:
        lines.append('Ports ouverts:')
        lines.append('Port  Service       Bannière')
        lines.append('----- ------------ ----------------------------------------')
        for entry in sorted(results, key=lambda item: item['port']):
            banner = entry['banner'].splitlines()[0] if entry['banner'] else ''
            lines.append(f"{entry['port']:5}  {entry['service']:<12} {banner}")
    else:
        lines.append('Aucun port ouvert trouvé.')

    with open(report_path, 'w', encoding='utf-8') as report_file:
        report_file.write('\n'.join(lines))

    print(f'Rapport enregistré dans : {report_path}')


def main():
    args = parse_args()
    target_ip, family = resolve_target(args.target)
    if not target_ip:
        print(f'Erreur: impossible de résoudre la cible {args.target}')
        sys.exit(1)

    if args.start < 1 or args.end > 65535 or args.start > args.end:
        print('Erreur: plage de ports invalide (1-65535).')
        sys.exit(1)

    print(f'Scanning {args.target} ({target_ip}) ports {args.start}-{args.end}...')
    port_queue = queue.Queue()
    for port in range(args.start, args.end + 1):
        port_queue.put(port)

    results = []
    threads = []
    worker_count = min(args.threads, args.end - args.start + 1)
    for _ in range(worker_count):
        thread = threading.Thread(target=worker, args=(target_ip, family, args.timeout, args.banner, port_queue, results))
        thread.daemon = True
        thread.start()
        threads.append(thread)

    port_queue.join()

    if results:
        print('\nScan terminé. Ports ouverts:')
        print('Port   Service       Bannière')
        print('-----  ------------  ----------------------------------------')
        for entry in sorted(results, key=lambda item: item['port']):
            print(format_port_line(entry))
    else:
        print('\nScan terminé. Aucun port ouvert trouvé.')

    if args.report:
        save_report(args.report, args.target, target_ip, args.start, args.end, args.timeout, results)


if __name__ == '__main__':
    main()
