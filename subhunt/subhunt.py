#!/usr/bin/env python3
"""subhunt - subdomain discovery via certificate transparency + DNS brute force.

Authorized use only: enumerate domains you own or are permitted to assess.

Examples:
  python3 subhunt.py example.com
  python3 subhunt.py example.com --wordlist words.txt --no-crt
"""
import argparse, socket, json, sys, urllib.request, concurrent.futures as cf

DEFAULT_WORDS = """www mail ftp webmail smtp pop imap ns1 ns2 dns vpn remote portal api
dev staging test stage beta app apps admin dashboard cpanel blog shop store cdn
static assets img images media m mobile git gitlab jenkins ci docs support help
status monitor grafana kibana db sql mysql mx autodiscover owa exchange secure
login auth sso account accounts internal intranet proxy gateway edge node1 node2""".split()

def from_crt(domain, timeout=15):
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "subhunt/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        print(f"  crt.sh lookup failed: {e}", file=sys.stderr); return set()
    names = set()
    for row in data:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lstrip("*.").lower()
            if n.endswith(domain):
                names.add(n)
    return names

def resolve(name):
    try:
        return name, socket.gethostbyname(name)
    except Exception:
        return name, None

def main():
    ap = argparse.ArgumentParser(description="Subdomain discovery via cert transparency + DNS brute force (authorized use only).")
    ap.add_argument("domain")
    ap.add_argument("--wordlist", help="file of names to brute force (one per line)")
    ap.add_argument("--no-crt", action="store_true", help="skip crt.sh")
    ap.add_argument("--no-brute", action="store_true", help="skip DNS brute force")
    ap.add_argument("-w", "--workers", type=int, default=100)
    a = ap.parse_args()

    candidates = set()
    if not a.no_crt:
        c = from_crt(a.domain); print(f"crt.sh: {len(c)} names"); candidates |= c
    if not a.no_brute:
        words = DEFAULT_WORDS
        if a.wordlist:
            try: words = [w.strip() for w in open(a.wordlist) if w.strip()]
            except OSError as e: sys.exit(e)
        candidates |= {f"{w}.{a.domain}" for w in words}

    print(f"Resolving {len(candidates)} candidates...")
    live = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for name, ip in ex.map(resolve, sorted(candidates)):
            if ip:
                live.append((name, ip)); print(f"  {name:<40} {ip}")
    print(f"Live: {len(live)}")

if __name__ == "__main__":
    main()
