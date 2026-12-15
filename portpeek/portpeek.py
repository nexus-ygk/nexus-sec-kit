#!/usr/bin/env python3
"""portpeek - threaded TCP port scanner with banner grabbing.

Authorized use only: scan hosts you own or are permitted to test.

Examples:
  python3 portpeek.py scanme.nmap.org -p 1-1024
  python3 portpeek.py 192.168.1.10 -p 22,80,443,8080 --banner -t 400
"""
import argparse, socket, concurrent.futures as cf, sys, time, json

__version__ = "1.1.0"

COMMON = {20:"ftp-data",21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",
110:"pop3",111:"rpcbind",135:"msrpc",139:"netbios",143:"imap",443:"https",445:"smb",
3306:"mysql",3389:"rdp",5432:"postgres",5900:"vnc",6379:"redis",8080:"http-alt",8443:"https-alt",27017:"mongodb"}

def parse_ports(spec):
    """Parse '22,80,1000-2000' into a sorted list of ports.

    Raises ValueError with a readable message on bad input. Reversed ranges
    like '100-1' are accepted and normalised to 1-100.
    """
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                lo, hi = int(a), int(b)
                if lo > hi:
                    lo, hi = hi, lo
                for p in (lo, hi):
                    if not 0 < p < 65536:
                        raise ValueError
                out.update(range(lo, hi + 1))
            else:
                p = int(part)
                if not 0 < p < 65536:
                    raise ValueError
                out.add(p)
        except ValueError:
            raise ValueError(f"invalid port spec '{part}' (use 1-65535, e.g. 22,80,1000-2000)") from None
    if not out:
        raise ValueError("no ports given")
    return sorted(out)

def grab_banner(sock):
    try:
        sock.settimeout(1.2)
        data = sock.recv(128)
        return data.decode("latin-1", "replace").strip().replace("\r", " ").replace("\n", " ")
    except Exception:
        return ""

def scan(host, port, timeout, banner):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return None
            b = grab_banner(s) if banner else ""
            return (port, b)
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser(description="Threaded TCP port scanner with banner grabbing (authorized use only).")
    ap.add_argument("host")
    ap.add_argument("-p", "--ports", default="1-1024", help="e.g. 1-1024 or 22,80,443")
    ap.add_argument("-t", "--timeout-ms", type=int, default=600, help="per-port connect timeout (ms)")
    ap.add_argument("-w", "--workers", type=int, default=200)
    ap.add_argument("--banner", action="store_true", help="grab service banners")
    ap.add_argument("--json", action="store_true", help="print results as JSON")
    ap.add_argument("--version", action="version", version=f"portpeek {__version__}")
    a = ap.parse_args()
    if a.timeout_ms <= 0:
        ap.error("--timeout-ms must be > 0")
    if a.workers <= 0:
        ap.error("--workers must be > 0")
    try:
        ports = parse_ports(a.ports)
    except ValueError as e:
        ap.error(str(e))
    try:
        ip = socket.gethostbyname(a.host)
    except (socket.gaierror, UnicodeError):
        sys.exit(f"Cannot resolve {a.host}")
    log = sys.stderr if a.json else sys.stdout
    print(f"portpeek -> {a.host} ({ip})  {len(ports)} ports  timeout {a.timeout_ms}ms", file=log)
    t0 = time.time(); found = []; results = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(scan, ip, p, a.timeout_ms / 1000, a.banner): p for p in ports}
        for f in cf.as_completed(futs):
            r = f.result()
            if r:
                port, ban = r; name = COMMON.get(port, "")
                found.append(port)
                results.append({"port": port, "proto": "tcp", "state": "open",
                                "service": name or None, "banner": ban or None})
                if not a.json:
                    line = f"  {port:>5}/tcp  open   {name:<12}"
                    if ban: line += f" {ban[:70]}"
                    print(line)
    elapsed = time.time() - t0
    if a.json:
        print(json.dumps({"host": a.host, "ip": ip, "ports_scanned": len(ports),
                          "open": sorted(results, key=lambda r: r["port"]),
                          "elapsed_s": round(elapsed, 2)}, indent=2))
    print(f"Done: {len(found)} open of {len(ports)} in {elapsed:.1f}s", file=log)

if __name__ == "__main__":
    main()
