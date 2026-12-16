#!/usr/bin/env python3
"""
NetRecon engine — target reconnaissance toolkit (Python stdlib only).

Tools: TCP port scan, IP sweep, subdomain finder, service fingerprint.
Every scan performed here is recorded by the PDS dashboard as attacker
activity, so the deception console can replay the attacker's full track.

Safety: active TCP scans are restricted to loopback / private / link-local
addresses by default. Set PDS_ALLOW_PUBLIC=1 in the server environment to
lift that restriction (only recommended on networks you own).
"""

import concurrent.futures
import ipaddress
import socket
import time

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8545, 8888,
    9000, 9090, 27017,
]

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8545: "json-rpc", 8888: "http-alt", 9000: "php-fpm",
    9090: "prometheus", 27017: "mongodb",
}

SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "ns1", "ns2", "mx", "dns",
    "vpn", "remote", "portal", "webmail", "admin", "api", "dev", "staging",
    "test", "beta", "demo", "internal", "intranet", "docs", "blog", "shop",
    "support", "help", "status", "git", "jenkins", "grafana", "kibana",
    "monitor", "metrics", "database", "db", "mysql", "postgres", "redis",
    "cache", "cdn", "static", "assets", "images", "app", "dashboard",
    "panel", "login", "auth", "sso", "gateway", "proxy", "backup", "old",
]

# Domains that are always safe to resolve (documentation ranges).
ALLOWED_PUBLIC_DOMAINS = {"example.com", "example.org", "example.net"}

HTTP_PORTS = {80, 443, 8000, 8080, 8443, 8888}


class ReconError(Exception):
    """Raised for invalid targets, disabled target classes, scan failures."""


def _public(ip_str):
    try:
        return bool(ipaddress.ip_address(ip_str).is_global)
    except ValueError:
        return False


def resolve_ips(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        return sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return []


def ensure_target_allowed(target, kind="tcp"):
    """Refuse to point active scans at public infrastructure.

    kind="dns" (passive lookups) additionally allows the documentation
    domains above; kind="tcp" (any connect attempt) only allows
    loopback/private/link-local targets unless PDS_ALLOW_PUBLIC=1.
    """
    import os

    if os.environ.get("PDS_ALLOW_PUBLIC") == "1":
        return

    host = target.lower().strip().rstrip(".")
    if kind == "dns":
        if host in ALLOWED_PUBLIC_DOMAINS or host in ("localhost", "127.0.0.1"):
            return
        ips = resolve_ips(host)
        if not ips:
            raise ReconError(f"unresolvable target: {target}")
        if all(_public(i) for i in ips):
            raise ReconError(
                "public targets are disabled in this deployment "
                "(set PDS_ALLOW_PUBLIC=1 to enable)"
            )
        return

    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ips = resolve_ips(target)
        if not ips:
            raise ReconError(f"unresolvable target: {target}")
        ip = ipaddress.ip_address(ips[0])

    if not (ip.is_private or ip.is_loopback or ip.is_link_local):
        raise ReconError(
            "public targets are disabled in this deployment "
            "(set PDS_ALLOW_PUBLIC=1 to enable)"
        )


def _connect(host, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except socket.error:
        return False
    finally:
        s.close()


def port_scan(target, ports=None, timeout=0.4, max_ports=120):
    """TCP connect scan. Returns [{port, service}, ...] sorted by port."""
    ensure_target_allowed(target, "tcp")
    ports = [p for p in (ports or COMMON_PORTS) if 1 <= p <= 65535][:max_ports]
    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = [ex.submit(_connect, target, p, timeout) for p in ports]
        for f in concurrent.futures.as_completed(futs):
            if f.result():
                open_ports.append(ports[futs.index(f)])

    open_ports.sort()
    return [{"port": p, "service": SERVICE_HINTS.get(p, "unknown")} for p in open_ports]


def ip_sweep(prefix, ports=None, timeout=0.25):
    """Alive-host sweep of a /24 (or smaller) range via TCP probes."""
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError as e:
        raise ReconError(f"invalid network prefix: {prefix}") from e
    if net.prefixlen < 24:
        raise ReconError("sweep is limited to /24 or smaller")
    hosts = list(net.hosts())[:254]
    for h in hosts:
        if not (h.is_private or h.is_loopback or h.is_link_local):
            raise ReconError("sweep target must be a private or loopback range")

    probe_ports = ports or [22, 80, 443, 8080, 8545]

    def probe(ip):
        found = []
        for p in probe_ports:
            if _connect(str(ip), p, timeout):
                found.append(p)
        return (str(ip), found) if found else None

    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futs = [ex.submit(probe, h) for h in hosts]
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r:
                alive.append(r)

    alive.sort(key=lambda x: ipaddress.ip_address(x[0]))
    return [{"ip": ip, "ports": ps} for ip, ps in alive]


def subdomain_finder(domain, limit=80):
    """Brute-force common subdomains with DNS A lookups."""
    domain = domain.lower().strip().rstrip(".")
    if not domain:
        raise ReconError("empty domain")
    ensure_target_allowed(domain, "dns")

    names = [domain] + [f"{s}.{domain}" for s in SUBDOMAIN_WORDLIST[:limit]]

    def lookup(name):
        ips = resolve_ips(name)
        return (name, ips) if ips else None

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
        futs = [ex.submit(lookup, n) for n in names]
        done, _ = concurrent.futures.wait(futs, timeout=8)
        for f in done:
            r = f.result()
            if r:
                results.append({"name": r[0], "ips": r[1]})

    results.sort(key=lambda r: (r["name"] != domain, r["name"]))
    return results


def fingerprint(target, port, timeout=0.8):
    """Banner grab / HTTP header sniff on a single port."""
    ensure_target_allowed(target, "tcp")
    if not (1 <= int(port) <= 65535):
        raise ReconError(f"invalid port: {port}")
    info = {
        "port": int(port),
        "service": SERVICE_HINTS.get(int(port), "unknown"),
        "banner": None,
    }
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((target, int(port)))
        if int(port) in HTTP_PORTS:
            try:
                s.sendall(f"GET / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode())
            except socket.error:
                pass
        try:
            data = s.recv(2048)
            if data:
                text = data[:256].decode(errors="replace")
                info["banner"] = (
                    text.replace("\r", " ").replace("\n", " ").strip()
                )
        except socket.timeout:
            pass
    except socket.error as e:
        raise ReconError(f"connection failed on port {port}: {e}") from e
    finally:
        s.close()
    return info


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None

