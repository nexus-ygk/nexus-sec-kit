# NEXUS Sec Kit v1.1.0

Six small command-line tools for cybersecurity, OSINT, and red-team learning, by w8eyzzz.
Pure Python 3 standard library — **no pip installs**. macOS ships Python 3, so they run in Terminal out of the box.

> **Authorized use only.** Run these against systems and accounts you own or have
> written permission to test. Unauthorized scanning, access, or data gathering may
> be illegal. You are responsible for how you use them.

## The tools
| Tool | What it does |
|------|--------------|
| `portpeek`   | Threaded TCP port scanner with banner grabbing |
| `subhunt`    | Subdomain discovery via crt.sh + DNS brute force |
| `hashforge`  | Hash identifier, hasher, and wordlist checker (md5/sha/ntlm) |
| `certsentry` | TLS/SSL certificate inspector (expiry, chain, weak ciphers) |
| `exifscrape` | EXIF/metadata extractor incl. JPEG GPS (OSINT) |
| `userscout`  | Checks whether a username is taken on ~18 public sites (with false-positive guard) |

## Download
Grab the latest **Source code (zip)** from the [Releases page](https://github.com/nexus-ygk/nexus-sec-kit/releases/latest), or clone:
```bash
git clone https://github.com/nexus-ygk/nexus-sec-kit.git
```

## Install (macOS / Linux)
```bash
unzip nexus-sec-kit-*.zip && cd nexus-sec-kit-*
./install.sh            # symlinks the 6 commands into ~/.local/bin
# if it says so, add ~/.local/bin to PATH, then restart Terminal
portpeek --help
```
Or run any one directly without installing:
```bash
python3 portpeek/portpeek.py scanme.nmap.org -p 1-1024 --banner
```

## Examples
```bash
portpeek 192.168.1.10 -p 22,80,443,8080 --banner
subhunt example.com
hashforge crack 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt
certsentry example.com
exifscrape photo.jpg --gps-only
userscout w8eyzzz
```
Every tool supports `--help` and `--version`, and all of them support `--json` for piping into other tools:
```bash
portpeek 127.0.0.1 -p 1-1024 --json | jq '.open[].port'
subhunt example.com --json
```

## What's new in 1.1.0
- **hashforge**: NTLM/MD4 now works on modern Python/OpenSSL 3 (built-in pure-Python MD4); Windows (CRLF) wordlists now match.
- **portpeek**: clear errors for bad port specs, reversed ranges like `100-1` accepted, new `--json`.
- **certsentry**: shows the certificate details even when the chain is invalid (self-signed/expired), `host:port` and `[IPv6]:port` validated, CBC no longer flagged as "weak" (shown as a note), new `--timeout` and `--warn-days`.
- **exifscrape**: no more crashes on truncated/corrupt JPEG or PNG; PNG `iTXt`/`zTXt` text decoded properly (UTF-8, compressed).
- **subhunt**: no more look-alike domains (`evilexample.com`) or e-mail addresses in results; new `--json`.
- **userscout**: checks a random control username per site so sites that answer "200 OK" for everything are marked `[~]` instead of reported as false hits; redirects to login pages no longer count.
- Every tool: `--version`. New offline test suite.

## Tests
```bash
python3 -m unittest discover -s tests -v
```
See [CHANGELOG.md](CHANGELOG.md) for full details.
