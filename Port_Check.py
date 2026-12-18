#!/usr/bin/env python3
"""
Port Check — Workora Cyber Security Task 2: Port Status Checker

Single-file edition. Uses only Python's standard library.

Scan only your own computer or a machine you have written permission to test.
Internet targets require the explicit --i-have-permission flag.

Examples:
  python Port_Check.py --practice-server
  python Port_Check.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt
  python Port_Check.py localhost
"""
"""scanner.py: finds which TCP ports on a computer answer, and what is listening on them.

Done for you: the usual service for well-known ports, reading a service's first words (grab_banner),
writing ports as short ranges, the totals line and the results table.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

Scan only your own computer, or a machine you have written permission to test.
"""

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

OPEN, CLOSED, FILTERED, ERROR = 'open', 'closed', 'filtered', 'error'

# Windows does not accept the first refusal: it keeps trying for about 2 seconds before it reports a closed
# port. A shorter timeout would call those closed ports filtered.
DEFAULT_TIMEOUT = 3.0
DEFAULT_WORKERS = 200          # ports checked at the same time
MAX_WORKERS = 500
BANNER_WAIT = 1.0              # seconds to wait for a service's first words

# The service usually found on a well-known port. It is only a guess: any program can listen on any port.
COMMON_SERVICES = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 110: 'pop3', 135: 'msrpc',
    139: 'netbios', 143: 'imap', 443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s', 1433: 'mssql',
    3306: 'mysql', 3389: 'rdp', 5432: 'postgresql', 5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
    8443: 'https-alt', 27017: 'mongodb',
}

# The address ranges of home, college and office networks, and of two computers joined by one cable.
# Python's is_private is wider than this: it also says True for documentation addresses such as 203.0.113.5.
LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
                                                    '169.254.0.0/16')]


@dataclass
class Result:
    """What one port did when Port Check tried to connect."""
    port: int
    state: str                 # open, closed, filtered or error
    seconds: float             # how long the answer took
    service: str = ''          # the usual service on this port, from COMMON_SERVICES
    banner: str = ''           # the first line the service sent, cleaned by clean_banner()
    detail: str = ''           # for an error: what went wrong


@dataclass
class Scan:
    """One whole scan, for the log."""
    host: str                  # what was typed, such as localhost
    ip: str                    # the IPv4 address that was scanned
    where: str                 # this computer, local network or internet
    ports: list[int]
    timeout: float
    workers: int
    banner: bool
    started: datetime          # with its time zone: datetime.now().astimezone()
    seconds: float
    results: list[Result] = field(default_factory=list)


# ------------------------------------------------------------------------------ TODO 1: which ports
def parse_ports(text: str) -> list[int]:
    """'22,80,8000-8010' -> [22, 80, 8000, 8001, ..., 8010]: sorted, each port once, spaces allowed.
    Anything else raises ValueError with a message that names the bad piece."""
    ports = set()
    for raw in text.split(','):
        piece = raw.strip()
        if not piece:
            raise ValueError(f"{piece!r}: empty port entry")
        try:
            if '-' in piece:
                left, sep, right = piece.partition('-')
                if not sep or not left or not right:
                    raise ValueError
                start, end = int(left), int(right)
                if start > end:
                    raise ValueError(f"{piece!r}: ports run from 1 to 65535, with the lower number first")
                values = range(start, end + 1)
            else:
                values = [int(piece)]
        except ValueError:
            raise ValueError(f"{piece!r} is not a port or a range such as 8000-8010") from None
        for port in values:
            if not 1 <= port <= 65535:
                raise ValueError(f"{piece!r}: ports run from 1 to 65535")
            ports.add(port)
    return sorted(ports)


# ------------------------------------------------------------------------------ TODO 2: where the target is
def resolve(host: str) -> tuple[str, str]:
    """The IPv4 address of host (a name or an address) and where it is: 'this computer' (127.x.x.x),
    'local network' (inside LOCAL_NETWORKS) or 'internet'. A name that cannot be found raises ValueError."""
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f"cannot find {host!r}; check the host name") from None
    address = ipaddress.ip_address(ip)
    if address.is_loopback:
        where = 'this computer'
    elif any(address in network for network in LOCAL_NETWORKS):
        where = 'local network'
    else:
        where = 'internet'
    return ip, where


# ------------------------------------------------------------------------------ TODO 3: try one port
def probe(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT, banner: bool = False,
          connect=socket.create_connection) -> Result:
    """Try a full TCP connection to ip:port with connect((ip, port), timeout) and name what happened:
    it connects: open (close the socket; with banner=True, first read grab_banner(sock));
    ConnectionRefusedError: closed; TimeoutError: filtered; any other OSError: error, its reason in detail.
    connect is socket.create_connection; check.py passes stand-ins that act like each kind of port."""
    started = time.perf_counter()
    service = COMMON_SERVICES.get(port, '')
    try:
        sock = connect((ip, port), timeout)
    except ConnectionRefusedError:
        state, banner_text, detail = CLOSED, '', ''
    except TimeoutError:
        state, banner_text, detail = FILTERED, '', ''
    except OSError as err:
        state, banner_text = ERROR, ''
        detail = err.strerror or str(err)
    else:
        state, detail, banner_text = OPEN, '', ''
        try:
            with sock:
                if banner:
                    banner_text = grab_banner(sock)
        except OSError as err:
            detail = err.strerror or str(err)
    return Result(port, state, time.perf_counter() - started, service, banner_text, detail)


# ------------------------------------------------------------------------------ TODO 4: many ports at once
def scan(ip: str, ports: list[int], timeout: float = DEFAULT_TIMEOUT, workers: int = DEFAULT_WORKERS,
         banner: bool = False, connect=socket.create_connection, progress=None) -> list[Result]:
    """probe() every port, with `workers` of them running at the same time (1 to MAX_WORKERS), and return
    the results sorted by port. progress(done, total), when given, is called after each port."""
    if not ports:
        return []
    workers = max(1, min(int(workers), MAX_WORKERS))
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(probe, ip, port, timeout, banner, connect) for port in ports]
        for done, job in enumerate(as_completed(jobs), 1):
            results.append(job.result())
            if progress is not None:
                progress(done, len(jobs))
    return sorted(results, key=lambda result: result.port)


# ------------------------------------------------------------------------------ the service's first words (done)
def grab_banner(sock, wait: float = BANNER_WAIT) -> str:
    """Many services speak first: ssh, ftp and mail servers greet whoever connects. If this one stays quiet
    for `wait` seconds, ask the way a web browser would (HEAD /): a web server answers, most others stay
    quiet. Returns the first line, cleaned by clean_banner(), or '' when the service says nothing."""
    sock.settimeout(wait)
    try:
        data = sock.recv(1024)
    except TimeoutError:                       # quiet, so ask; TimeoutError is an OSError, so it comes first
        try:
            sock.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
            data = sock.recv(1024)
        except OSError:
            return ''
    except OSError:
        return ''
    return clean_banner(data)


# ------------------------------------------------------------------------------ TODO 5: make a banner safe to show
def clean_banner(data: bytes, size: int = 60) -> str:
    """The first line with text in it, safe to print: every character outside printable ASCII (space to ~)
    becomes '.', and a line longer than size is cut to size characters ending in '...'. For a web server's
    answer (it starts with HTTP/), add its Server header in brackets: 'HTTP/1.1 200 OK (nginx/1.24.0)'."""
    text = data.decode('latin-1')
    lines = text.splitlines()
    first_index = next((i for i, line in enumerate(lines) if line.strip()), None)
    if first_index is None:
        return ''
    line = lines[first_index].strip()
    if line.startswith('HTTP/'):
        server = next((item.split(':', 1)[1].strip() for item in lines[first_index + 1:]
                       if item.lower().startswith('server:')), '')
        if server:
            line += f' ({server})'
    line = ''.join(ch if 32 <= ord(ch) <= 126 else '.' for ch in line)
    return line if len(line) <= size else line[:max(0, size - 3)] + '...'



# ------------------------------------------------------------------------------ the layout (done)
def port_ranges(ports: list[int]) -> str:
    """[6100, 6106, 6107, 6108] -> '6100, 6106-6108'; an empty list -> 'none'."""
    parts, ports = [], sorted(ports)
    i = 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        parts.append(str(ports[i]) if i == j else f'{ports[i]}-{ports[j]}')
        i = j + 1
    return ', '.join(parts) or 'none'


def summary(results: list[Result]) -> str:
    """'5 open, 6 closed, 0 filtered, 0 errors'."""
    count = {state: sum(r.state == state for r in results) for state in (OPEN, CLOSED, FILTERED, ERROR)}
    errors = 'error' if count[ERROR] == 1 else 'errors'
    return f'{count[OPEN]} open, {count[CLOSED]} closed, {count[FILTERED]} filtered, {count[ERROR]} {errors}'


def target_text(host: str, ip: str, where: str) -> str:
    """'localhost (127.0.0.1, this computer)', or '127.0.0.1 (this computer)' when host is the address."""
    return f'{ip} ({where})' if host == ip else f'{host} ({ip}, {where})'


def table(results: list[Result]) -> list[str]:
    """The results as lines of a table: a header, then one line per port."""
    lines = [f'{"PORT":<7}{"STATE":<10}{"SERVICE":<11}{"TIME":>6}  BANNER']
    for r in results:
        lines.append(f'{r.port:<7}{r.state:<10}{r.service or "-":<11}{r.seconds:>5.2f}s  {r.banner or r.detail}'
                     .rstrip())
    return lines


# ------------------------------------------------------------------------------ TODO 6: the log
def write_log(path: Path, scan: Scan):
    """Save the scan as a text file a reviewer can read later (UTF-8):
        Port Check log
        Started:  the start time with its time zone, scan.started.isoformat(timespec='seconds')
        Target:   target_text(...)
        Ports:    port_ranges(scan.ports) and how many, such as 6100-6110 (11 ports)
        Settings: timeout 3 s, 200 at a time, banners on (or off)
        Result:   summary(scan.results) and the time, such as 5 open, 6 closed, 0 filtered, 0 errors in 2.1 s
    then a blank line, table() of every port that is not closed, and a last line
        Closed:   port_ranges() of the closed ports"""
    closed = [r.port for r in scan.results if r.state == CLOSED]
    other = [r for r in scan.results if r.state != CLOSED]
    lines = [
        'Port Check log',
        f"Started:  {scan.started.isoformat(timespec='seconds')}",
        f"Target:   {target_text(scan.host, scan.ip, scan.where)}",
        f"Ports:    {port_ranges(scan.ports)} ({len(scan.ports)} ports)",
        f"Settings: timeout {scan.timeout:g} s, {scan.workers} at a time, banners {'on' if scan.banner else 'off'}",
        f"Result:   {summary(scan.results)} in {scan.seconds:.1f} s",
        '',
        *table(other),
        f"Closed:   {port_ranges(closed)}",
    ]
    Path(path).write_text('\n'.join(lines) + '\n', encoding='utf-8')


# ---------------------------- Practice services (127.0.0.1 only) ----------------------------
"""practice_server.py: five made-up services on your own computer, for Port Check to find.

    python practice_server.py      starts them. Leave this terminal open and scan from a second one:
                                   python portcheck.py 127.0.0.1 --ports 6100-6110 --banner
    Ctrl + C                       stops them

They listen on 127.0.0.1 only, so nothing outside this computer can reach them. They are not real servers:
three greet whoever connects, one answers a web request, and one says nothing at all.
This file is done.
"""

import socketserver
import sys
import threading
import time

HOST = '127.0.0.1'
HOLD = 5.0                     # seconds a service keeps a quiet connection open

# port, name, greeting (sent as soon as someone connects), answer (sent after a web request)
SERVICES = [
    (6101, 'ssh', b'SSH-2.0-PracticeSSH_1.0\r\n', None),
    (6102, 'ftp', b'220 Practice FTP service ready\r\n', None),
    (6103, 'mail', b'220 mail.practice.test ESMTP Practice ready\r\n', None),
    (6104, 'web', None, b'HTTP/1.0 200 OK\r\nServer: PracticeWeb/1.0\r\nContent-Type: text/plain\r\n'
                        b'Content-Length: 18\r\n\r\nA practice page.\r\n'),
    (6105, 'silent', None, None),
]


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        greeting, answer = self.server.greeting, self.server.answer
        self.request.settimeout(HOLD)
        try:
            if greeting:
                self.request.sendall(greeting)
            if answer:
                asked = b''
                while b'\r\n\r\n' not in asked and b'\n\n' not in asked and len(asked) < 4096:
                    chunk = self.request.recv(1024)
                    if not chunk:
                        return
                    asked += chunk
                self.request.sendall(answer)
                return
            while self.request.recv(1024):     # wait until the other side hangs up, or HOLD runs out
                pass
        except OSError:
            pass


class _Service(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, port: int, name: str, greeting: bytes | None, answer: bytes | None):
        self.name, self.greeting, self.answer = name, greeting, answer
        super().__init__((HOST, port), _Handler)


def start(services=SERVICES, ports: list[int] | None = None):
    """Start the services in the background. ports, one per service, replaces their port numbers (0 means
    any free port). Returns (running, skipped): skipped lists (port, name) for ports already in use."""
    running, skipped = [], []
    for i, (port, name, greeting, answer) in enumerate(services):
        port = port if ports is None else ports[i]
        try:
            service = _Service(port, name, greeting, answer)
        except OSError:
            skipped.append((port, name))
            continue
        threading.Thread(target=service.serve_forever, kwargs={'poll_interval': 0.2}, daemon=True).start()
        running.append(service)
    return running, skipped


def stop(running):
    for service in running:
        service.shutdown()
        service.server_close()


def practice_server_main() -> int:
    running, skipped = start()
    for port, name in skipped:
        print(f'Port {port} is already in use on this computer, so the {name} practice service is skipped.')
    if not running:
        print('No practice service could start.')
        return 1
    listed = ', '.join(f'{service.server_address[1]} ({service.name})' for service in running)
    print(f'Practice services on {HOST}: {listed}')
    print('Scan them from a second terminal: python portcheck.py 127.0.0.1 --ports 6100-6110 --banner')
    print('Press Ctrl + C here to stop them.', flush=True)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print('Stopped.')
    finally:
        stop(running)
    return 0


# -------------------------------- Command-line scanner --------------------------------
"""portcheck.py: Port Check on the command line.

    python portcheck.py 127.0.0.1 --ports 6100-6110 --banner     the practice services (start them first)
    python portcheck.py localhost                                 ports 1 to 1024 on this computer
    python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt
                                                                  the same, and saves a log

Scan only your own computer, or a machine you have written permission to test.
This file is done: your work is in scanner.py.
"""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

SHOW_ALL_UP_TO = 50            # a scan of more ports than this hides its closed ports, unless --all


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Check which TCP ports on a computer answer. Scan only your own computer, or one you '
                    'have written permission to test.')
    parser.add_argument('host', help='a name or an address, such as localhost or 127.0.0.1')
    parser.add_argument('--ports', default='1-1024', help='ports and ranges, such as 22,80,8000-8010 '
                                                          '(default 1-1024)')
    parser.add_argument('--timeout', type=float, default=DEFAULT_TIMEOUT,
                        help=f'seconds to wait for each port (default {DEFAULT_TIMEOUT:g})')
    parser.add_argument('--workers', type=int, default=DEFAULT_WORKERS,
                        help=f'ports checked at the same time (default {DEFAULT_WORKERS}, at most {MAX_WORKERS})')
    parser.add_argument('--banner', action='store_true', help='read what each open port says first')
    parser.add_argument('--log', type=Path, help='save the results to this text file')
    parser.add_argument('--all', action='store_true', help='list closed ports too, even in a big scan')
    parser.add_argument('--i-have-permission', action='store_true',
                        help='needed to scan an address on the internet')
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        ip, where = resolve(args.host)
    except ValueError as err:
        print(f'Cannot scan: {err}')
        return 2
    if where == 'internet' and not args.i_have_permission:
        print(f'{target_text(args.host, ip, where)} is on the internet. Scan it only if you own it or have '
              'written permission, then add --i-have-permission.')
        return 2
    if where == 'local network':
        print('This address is on your local network: scan only devices you own or have permission to test.')
    workers = max(1, min(args.workers, MAX_WORKERS))
    print(f'Port Check: {target_text(args.host, ip, where)}, {len(ports)} ports, timeout {args.timeout:g} s, '
          f'{workers} at a time\n')

    live = sys.stdout.isatty()

    def progress(done: int, total: int):
        print(f'\r  {done} of {total} ports checked', end='', flush=True)

    started, clock = datetime.now().astimezone(), time.perf_counter()
    try:
        results = scan(ip, ports, args.timeout, workers, args.banner, progress=progress if live else None)
    except KeyboardInterrupt:
        print('\nStopped.')
        return 130
    seconds = time.perf_counter() - clock
    if live:
        print('\r' + ' ' * 40 + '\r', end='')

    shown = results if args.all or len(results) <= SHOW_ALL_UP_TO else [r for r in results if r.state != CLOSED]
    if shown:
        print('\n'.join(table(shown)))
    if len(shown) < len(results):
        print(f'Not shown: {len(results) - len(shown)} closed ports (add --all to list them)')
    print(f'\n{len(results)} ports in {seconds:.1f} seconds: {summary(results)}')
    if args.log:
        write_log(args.log, Scan(args.host, ip, where, ports, args.timeout, workers, args.banner, started, seconds,
                                 results))
        print(f'Log saved to {args.log}')
    return 0


# In this single-file edition, start the safe local practice services with:
#     python Port_Check.py --practice-server
if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--practice-server':
        sys.exit(main.__globals__['practice_server_main']())
    sys.exit(main())
