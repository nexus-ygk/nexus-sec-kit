#!/usr/bin/env python3
"""userscout - check a username's presence across public sites (OSINT).

Authorized use only: research accounts with a legitimate, lawful purpose.
Respect people's privacy and each site's terms.

Examples:
  userscout w8eyzzz
  userscout w8eyzzz --json --timeout 8
"""
import argparse, concurrent.futures as cf, json, sys, urllib.request, urllib.error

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

def check(name, tmpl_rule, user, timeout):
    tmpl, (kind, val) = tmpl_rule
    url = tmpl.format(u=user)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 userscout/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status; body = r.read(20000).decode("utf-8", "replace") if kind == "absent" else ""
    except urllib.error.HTTPError as e:
        status = e.code; body = ""
    except Exception:
        return name, url, "error"
    if kind == "status":
        found = status == val
    else:
        found = status == 200 and val.lower() not in body.lower()
    return name, url, ("found" if found else "none")

def main():
    ap = argparse.ArgumentParser(description="Username presence across public sites (authorized/lawful use only).")
    ap.add_argument("username")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    print(f"userscout -> '{a.username}' across {len(SITES)} sites\n", file=sys.stderr)
    results = []
    with cf.ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = [ex.submit(check, n, tr, a.username, a.timeout) for n, tr in SITES.items()]
        for f in cf.as_completed(futs):
            name, url, st = f.result(); results.append({"site": name, "url": url, "status": st})
            if not a.json:
                mark = {"found": "[+]", "none": "[ ]", "error": "[?]"}[st]
                if st != "none": print(f"  {mark} {name:<12} {url}")
    if a.json: print(json.dumps(sorted(results, key=lambda x: x["site"]), indent=2))
    else:
        hits = sum(1 for r in results if r["status"] == "found")
        print(f"\n{hits} likely hits. [?] = couldn't verify (block/timeout). Verify by hand before relying on it.", file=sys.stderr)

if __name__ == "__main__":
    main()
