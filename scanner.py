"""scanner.py: finds which TCP ports on a computer answer, and what is listening on them.

Done for you: the usual service for well-known ports, reading a service's first words (grab_banner),
writing ports as short ranges, the totals line and the results table.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

Scan only your own computer, or a machine you have written permission to test.
"""
from __future__ import annotations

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
    """Convert port text into a sorted list of unique ports."""

    ports = set()

    for piece in text.split(','):
        piece = piece.strip()

        try:
            if not piece:
                raise ValueError()

            if '-' in piece:
                parts = piece.split('-')

                if len(parts) != 2:
                    raise ValueError()

                start, end = parts

                if not start.isdigit() or not end.isdigit():
                    raise ValueError()

                start, end = int(start), int(end)

                if start < 1 or end > 65535 or start > end:
                    raise ValueError()

                ports.update(range(start, end + 1))

            else:
                if not piece.isdigit():
                    raise ValueError()

                port = int(piece)

                if port < 1 or port > 65535:
                    raise ValueError()

                ports.add(port)

        except ValueError:
            raise ValueError(f"Invalid port: {piece!r}")

    return sorted(ports)


# ------------------------------------------------------------------------------ TODO 2: where the target is

def resolve(host: str) -> tuple[str, str]:
    try:
        ip = socket.gethostbyname(host)
        address = ipaddress.ip_address(ip)

    except (socket.gaierror, ValueError):
        raise ValueError(f"Cannot resolve host: {host}")

    if address.is_loopback:
        where = 'this computer'

    elif any(address in network for network in LOCAL_NETWORKS):
        where = 'local network'

    else:
        where = 'internet'

    return str(address), where


# ------------------------------------------------------------------------------ TODO 3: try one port

def probe(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT, banner: bool = False,
          connect=socket.create_connection) -> Result:

    start_time = time.perf_counter()
    service = COMMON_SERVICES.get(port, '')
    banner_text = ''
    detail = ''

    try:
        sock = connect((ip, port), timeout)

        try:
            if banner:
                banner_text = grab_banner(sock)
        finally:
            sock.close()

        state = OPEN

    except ConnectionRefusedError:
        state = CLOSED

    except TimeoutError:
        state = FILTERED

    except OSError as error:
        state = ERROR
        detail = str(error)

    seconds = time.perf_counter() - start_time

    return Result(
        port=port,
        state=state,
        seconds=seconds,
        service=service,
        banner=banner_text,
        detail=detail
    )


# ------------------------------------------------------------------------------ TODO 4: many ports at once

def scan(ip: str, ports: list[int], timeout: float = DEFAULT_TIMEOUT, workers: int = DEFAULT_WORKERS,
         banner: bool = False, connect=socket.create_connection, progress=None) -> list[Result]:

    if not ports:
        return []

    workers = max(1, min(workers, MAX_WORKERS))
    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:

        futures = {
            executor.submit(probe, ip, port, timeout, banner, connect): port
            for port in ports
        }

        done = 0
        total = len(ports)

        for future in as_completed(futures):
            result = future.result()
            results.append(result)

            done += 1

            if progress is not None:
                progress(done, total)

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
    if not data:
        return ''

    text = data.decode('latin-1')

    lines = text.splitlines()

    first_line = ''

    for line in lines:
        cleaned = ''.join(
            char if 32 <= ord(char) <= 126 else '.'
            for char in line
        ).strip()

        if cleaned:
            first_line = cleaned
            break

    if not first_line:
        return ''

    if first_line.startswith('HTTP/'):
        for line in lines:
            if line.lower().startswith('server:'):
                server = line.split(':', 1)[1].strip()

                server = ''.join(
                    char if 32 <= ord(char) <= 126 else '.'
                    for char in server
                ).strip()

                if server:
                    first_line += f' ({server})'
                break

    if len(first_line) > size:
        if size <= 3:
            first_line = '.' * size
        else:
            first_line = first_line[:size - 3] + '...'

    return first_line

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
    lines = [
        'Port Check log',
        f'Started:  {scan.started.isoformat(timespec="seconds")}',
        f'Target:   {target_text(scan.host, scan.ip, scan.where)}',
        f'Ports:    {port_ranges(scan.ports)} ({len(scan.ports)} ports)',
        f'Settings: timeout {scan.timeout:g} s, {scan.workers} at a time, '
        f'banners {"on" if scan.banner else "off"}',
        f'Result:   {summary(scan.results)} in {scan.seconds:.1f} s',
        '',
    ]

    visible_results = [
        result for result in scan.results
        if result.state != CLOSED
    ]

    lines.extend(table(visible_results))

    closed_ports = [
        result.port for result in scan.results
        if result.state == CLOSED
    ]

    lines.append('')
    lines.append(f'Closed:   {port_ranges(closed_ports)}')

    path = Path(path)
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
