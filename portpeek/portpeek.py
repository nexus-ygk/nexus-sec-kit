#!/usr/bin/env python3
"""portpeek - threaded TCP port scanner with banner grabbing.

Authorized use only: scan hosts you own or are permitted to test.

Examples:
  python3 portpeek.py scanme.nmap.org -p 1-1024
  python3 portpeek.py 192.168.1.10 -p 22,80,443,8080 --banner -t 400
"""
import argparse, socket, concurrent.futures as cf, sys, time

COMMON = {20:"ftp-data",21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"dns",80:"http",
110:"pop3",111:"rpcbind",135:"msrpc",139:"netbios",143:"imap",443:"https",445:"smb",
3306:"mysql",3389:"rdp",5432:"postgres",5900:"vnc",6379:"redis",8080:"http-alt",8443:"https-alt",27017:"mongodb"}

def parse_ports(spec):
    out = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1); out.update(range(int(a), int(b) + 1))
        elif part:
            out.add(int(part))
    return sorted(p for p in out if 0 < p < 65536)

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
    a = ap.parse_args()
    try:
        ip = socket.gethostbyname(a.host)
    except socket.gaierror:
        sys.exit(f"Cannot resolve {a.host}")
    ports = parse_ports(a.ports)
    print(f"portpeek -> {a.host} ({ip})  {len(ports)} ports  timeout {a.timeout_ms}ms")
    t0 = time.time(); found = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(scan, ip, p, a.timeout_ms / 1000, a.banner): p for p in ports}
        for f in cf.as_completed(futs):
            r = f.result()
            if r:
                port, ban = r; name = COMMON.get(port, "")
                found.append(port)
                line = f"  {port:>5}/tcp  open   {name:<12}"
                if ban: line += f" {ban[:70]}"
                print(line)
    print(f"Done: {len(found)} open of {len(ports)} in {time.time()-t0:.1f}s")

if __name__ == "__main__":
    main()
