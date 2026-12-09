# NEXUS Sec Kit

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
| `userscout`  | Checks a username across ~18 public sites (OSINT) |

## Install (macOS / Linux)
```bash
unzip nexus-sec-kit.zip && cd nexus-sec-kit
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
Every tool supports `--help`, and most support `--json` for piping into other tools.
