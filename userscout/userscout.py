#!/usr/bin/env python3
"""userscout - check whether a username is taken on public sites.

Handy for checking if your own handle is free before you register it, or for
auditing your own online footprint. It only reads public profile pages and
does not collect any personal data from them.
Lawful use only. Respect people's privacy and each site's terms.

Examples:
  userscout w8eyzzz
  userscout w8eyzzz --json --timeout 8
"""
import argparse, concurrent.futures as cf, json, re, secrets, sys, urllib.parse, urllib.request, urllib.error

__version__ = "1.1.0"
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,40}$")

# site -> (url template, "exists if" rule). Rule: ("status", code) or ("absent", text)
SITES = {
    "GitHub":        ("https://github.com/{u}", ("absent", "Not Found")),
    "GitLab":        ("https://gitlab.com/{u}", ("status", 200)),
    "Reddit":        ("https://www.reddit.com/user/{u}/about.json", ("status", 200)),
    "Instagram":     ("https://www.instagram.com/{u}/", ("status", 200)),
    "X/Twitter":     ("https://twitter.com/{u}", ("status", 200)),
    "TikTok":        ("https://www.tiktok.com/@{u}", ("absent", "couldn't find this account")),
    "Steam":         ("https://steamcommunity.com/id/{u}", ("absent", "The specified profile could not be found")),
    "Twitch":        ("https://m.twitch.tv/{u}", ("status", 200)),
    "YouTube":       ("https://www.youtube.com/@{u}", ("absent", "This page isn't available")),
    "Pinterest":     ("https://www.pinterest.com/{u}/", ("status", 200)),
    "Medium":        ("https://medium.com/@{u}", ("status", 200)),
    "DevTo":         ("https://dev.to/{u}", ("status", 200)),
    "Keybase":       ("https://keybase.io/{u}", ("status", 200)),
    "HackerNews":    ("https://news.ycombinator.com/user?id={u}", ("absent", "No such user.")),
    "Replit":        ("https://replit.com/@{u}", ("status", 200)),
    "Telegram":      ("https://t.me/{u}", ("absent", "tgme_page_additional")),
    "Pastebin":      ("https://pastebin.com/u/{u}", ("status", 200)),
    "SoundCloud":    ("https://soundcloud.com/{u}", ("status", 200)),
}

def probe(tmpl_rule, user, timeout):
    """Return True (profile exists), False (doesn't) or None (couldn't tell)."""
    tmpl, (kind, val) = tmpl_rule
    url = tmpl.format(u=urllib.parse.quote(user, safe=""))
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 userscout/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status
            final = r.geturl()
            body = r.read(20000).decode("utf-8", "replace") if kind == "absent" else ""
    except urllib.error.HTTPError as e:
        if e.code in (404, 410):
            return False
        return None          # 403/429/5xx: blocked or rate-limited, can't tell
    except Exception:
        return None
    # A redirect to a different path (login wall, home page, search) means the
    # profile page itself wasn't served, so a 200 there proves nothing.
    if urllib.parse.urlsplit(final).path.rstrip("/").lower() != urllib.parse.urlsplit(url).path.rstrip("/").lower():
        return None
    if kind == "status":
        return status == val
    return status == 200 and val.lower() not in body.lower()


def check(name, tmpl_rule, user, timeout, control=True):
    """Check one site. With control=True a random, almost-certainly-unused
    username is checked too: if that also looks 'found', the site answers 200
    for everything (soft 404 / login wall) and the result is 'unverifiable'
    instead of a false positive."""
    url = tmpl_rule[0].format(u=urllib.parse.quote(user, safe=""))
    res = probe(tmpl_rule, user, timeout)
    if res is None:
        return name, url, "error"
    if res and control:
        fake = "zq" + secrets.token_hex(8)
        ctrl = probe(tmpl_rule, fake, timeout)
        if ctrl is not False:
            return name, url, "unverifiable"
    return name, url, ("found" if res else "none")

def main():
    ap = argparse.ArgumentParser(description="Check whether a username is taken on public sites (lawful use only).")
    ap.add_argument("username")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-control", action="store_true",
                    help="skip the random-username false-positive check (faster, less accurate)")
    ap.add_argument("--version", action="version", version=f"userscout {__version__}")
    a = ap.parse_args()
    if not USERNAME_RE.match(a.username):
        ap.error("username may only contain letters, digits, '.', '_' or '-' (max 40 chars)")
    if a.timeout <= 0 or a.workers <= 0:
        ap.error("--timeout and --workers must be > 0")
    print(f"userscout -> '{a.username}' across {len(SITES)} sites\n", file=sys.stderr)
    results = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = [ex.submit(check, n, tr, a.username, a.timeout, not a.no_control) for n, tr in SITES.items()]
        for f in cf.as_completed(futs):
            name, url, st = f.result(); results.append({"site": name, "url": url, "status": st})
            if not a.json:
                mark = {"found": "[+]", "none": "[ ]", "error": "[?]", "unverifiable": "[~]"}[st]
                if st != "none": print(f"  {mark} {name:<12} {url}")
    if a.json: print(json.dumps(sorted(results, key=lambda x: x["site"]), indent=2))
    else:
        hits = sum(1 for r in results if r["status"] == "found")
        print(f"\n{hits} taken. [?] = blocked/timeout, [~] = site answers the same for any name, "
              "so it can't be checked automatically. Verify by hand before relying on it.", file=sys.stderr)

if __name__ == "__main__":
    main()
