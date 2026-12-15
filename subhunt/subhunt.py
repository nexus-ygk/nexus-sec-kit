#!/usr/bin/env python3
"""subhunt - subdomain discovery via certificate transparency + DNS brute force.

Authorized use only: enumerate domains you own or are permitted to assess.

Examples:
  python3 subhunt.py example.com
  python3 subhunt.py example.com --wordlist words.txt --no-crt
"""
import argparse, socket, json, sys, re, urllib.request, urllib.parse, concurrent.futures as cf

__version__ = "1.1.0"
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")


def in_scope(name, domain):
    """True only for the domain itself or a real subdomain of it.

    'evilexample.com'.endswith('example.com') is True, so a plain endswith
    check pulls in unrelated look-alike domains. crt.sh also returns e-mail
    addresses from certificate subjects; those are dropped too.
    """
    name = name.strip().lower().rstrip(".")
    if not name or "@" in name or not HOSTNAME_RE.match(name):
        return False
    return name == domain or name.endswith("." + domain)


def normalize_domain(d):
    d = d.strip().lower().rstrip(".")
    if "://" in d:
        d = urllib.parse.urlsplit(d).hostname or ""
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return d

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
            n = n.strip().lower()
            while n.startswith("*."):
                n = n[2:]
            if in_scope(n, domain):
                names.add(n.rstrip("."))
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
    ap.add_argument("--json", action="store_true", help="print live results as JSON")
    ap.add_argument("--version", action="version", version=f"subhunt {__version__}")
    a = ap.parse_args()
    a.domain = normalize_domain(a.domain)
    if not HOSTNAME_RE.match(a.domain):
        ap.error(f"'{a.domain}' doesn't look like a domain name")
    if a.workers <= 0:
        ap.error("--workers must be > 0")
    log = sys.stderr if a.json else sys.stdout

    candidates = set()
    if not a.no_crt:
        c = from_crt(a.domain); print(f"crt.sh: {len(c)} names", file=log); candidates |= c
    if not a.no_brute:
        words = DEFAULT_WORDS
        if a.wordlist:
            try:
                with open(a.wordlist, encoding="utf-8", errors="replace") as fh:
                    words = [w.strip() for w in fh if w.strip() and not w.startswith("#")]
            except OSError as e: sys.exit(str(e))
        candidates |= {n for n in (f"{w.lower()}.{a.domain}" for w in words) if in_scope(n, a.domain)}

    print(f"Resolving {len(candidates)} candidates...", file=log)
    live = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        for name, ip in ex.map(resolve, sorted(candidates)):
            if ip:
                live.append((name, ip))
                if not a.json: print(f"  {name:<40} {ip}")
    if a.json:
        print(json.dumps({"domain": a.domain, "live": [{"name": n, "ip": i} for n, i in live]}, indent=2))
    print(f"Live: {len(live)}", file=log)

if __name__ == "__main__":
    main()
