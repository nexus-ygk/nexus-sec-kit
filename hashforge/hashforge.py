#!/usr/bin/env python3
"""hashforge - hash identifier, hasher, and dictionary checker.

Authorized use only: recover or audit hashes you own or are permitted to test.

Examples:
  python3 hashforge.py id 5f4dcc3b5aa765d61d8327deb882cf99
  python3 hashforge.py hash -a sha256 "password"
  python3 hashforge.py crack 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt
"""
import argparse, hashlib, sys

LENMAP = {32: ["md5", "ntlm"], 40: ["sha1"], 56: ["sha224"], 64: ["sha256"],
          96: ["sha384"], 128: ["sha512"]}

def identify(h):
    h = h.strip()
    if not all(c in "0123456789abcdefABCDEF" for c in h):
        return []
    return LENMAP.get(len(h), [])

def digest(algo, text):
    data = text.encode() if isinstance(text, str) else text
    if algo == "ntlm":
        return hashlib.new("md4", text.encode("utf-16-le")).hexdigest()
    return hashlib.new(algo, data).hexdigest()

def cmd_id(a):
    cand = identify(a.hash)
    print(f"length {len(a.hash.strip())} -> " + (", ".join(cand) if cand else "unknown"))

def cmd_hash(a):
    print(digest(a.algo, a.text))

def cmd_crack(a):
    target = a.hash.strip().lower()
    algos = [a.algo] if a.algo else (identify(target) or ["md5", "sha1", "sha256"])
    print(f"Trying algorithms: {', '.join(algos)}")
    try:
        f = open(a.wordlist, encoding="latin-1")
    except OSError as e:
        sys.exit(e)
    n = 0
    for line in f:
        word = line.rstrip("\n")
        n += 1
        for algo in algos:
            try:
                if digest(algo, word).lower() == target:
                    print(f"FOUND ({algo}) after {n} words: {word}")
                    return
            except Exception:
                pass
    print(f"Not found in {n} words.")

def main():
    ap = argparse.ArgumentParser(description="Hash identifier, hasher, and dictionary checker (authorized use only).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("id"); p.add_argument("hash"); p.set_defaults(fn=cmd_id)
    p = sub.add_parser("hash"); p.add_argument("-a", "--algo", default="sha256"); p.add_argument("text"); p.set_defaults(fn=cmd_hash)
    p = sub.add_parser("crack"); p.add_argument("hash"); p.add_argument("-w", "--wordlist", required=True)
    p.add_argument("-a", "--algo", help="force algorithm; else guess by length"); p.set_defaults(fn=cmd_crack)
    a = ap.parse_args(); a.fn(a)

if __name__ == "__main__":
    main()
