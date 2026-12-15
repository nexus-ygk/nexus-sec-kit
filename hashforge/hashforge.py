#!/usr/bin/env python3
"""hashforge - hash identifier, hasher, and dictionary checker.

Authorized use only: recover or audit hashes you own or are permitted to test.

Examples:
  python3 hashforge.py id 5f4dcc3b5aa765d61d8327deb882cf99
  python3 hashforge.py hash -a sha256 "password"
  python3 hashforge.py hash -a ntlm "password"
  python3 hashforge.py crack 5f4dcc3b5aa765d61d8327deb882cf99 -w rockyou.txt
"""
import argparse, hashlib, sys, struct

__version__ = "1.1.0"

LENMAP = {32: ["md5", "ntlm"], 40: ["sha1"], 56: ["sha224"], 64: ["sha256"],
          96: ["sha384"], 128: ["sha512"]}


def _md4(data: bytes) -> bytes:
    """Pure-Python MD4 (RFC 1320). Needed because OpenSSL 3 drops md4,
    which NTLM depends on."""
    def lrot(x, n):
        x &= 0xFFFFFFFF
        return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF

    msg = bytearray(data)
    orig_len_bits = (8 * len(data)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", orig_len_bits)

    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476

    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", msg[off:off + 64]))
        aa, bb, cc, dd = a, b, c, d

        def f(x, y, z): return (x & y) | (~x & z)
        def g(x, y, z): return (x & y) | (x & z) | (y & z)
        def h(x, y, z): return x ^ y ^ z

        # Round 1
        for i in range(0, 16, 4):
            a = lrot(a + f(b, c, d) + x[i], 3)
            d = lrot(d + f(a, b, c) + x[i + 1], 7)
            c = lrot(c + f(d, a, b) + x[i + 2], 11)
            b = lrot(b + f(c, d, a) + x[i + 3], 19)
        # Round 2
        for i in range(4):
            a = lrot(a + g(b, c, d) + x[i] + 0x5A827999, 3)
            d = lrot(d + g(a, b, c) + x[i + 4] + 0x5A827999, 5)
            c = lrot(c + g(d, a, b) + x[i + 8] + 0x5A827999, 9)
            b = lrot(b + g(c, d, a) + x[i + 12] + 0x5A827999, 13)
        # Round 3
        for i in (0, 2, 1, 3):
            a = lrot(a + h(b, c, d) + x[i] + 0x6ED9EBA1, 3)
            d = lrot(d + h(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
            c = lrot(c + h(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
            b = lrot(b + h(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)

        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF

    return struct.pack("<4I", a, b, c, d)


def identify(h):
    h = h.strip()
    if not h or not all(c in "0123456789abcdefABCDEF" for c in h):
        return []
    return LENMAP.get(len(h), [])


def digest(algo, text):
    if algo == "ntlm":
        return _md4(text.encode("utf-16-le")).hex()
    if algo == "md4":
        data = text.encode() if isinstance(text, str) else text
        return _md4(data).hex()
    data = text.encode() if isinstance(text, str) else text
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
        sys.exit(str(e))
    n = 0
    try:
        for line in f:
            word = line.rstrip("\r\n")
            n += 1
            for algo in algos:
                try:
                    if digest(algo, word).lower() == target:
                        print(f"FOUND ({algo}) after {n} words: {word}")
                        return
                except Exception:
                    pass
        print(f"Not found in {n} words.")
    finally:
        f.close()


def main():
    ap = argparse.ArgumentParser(description="Hash identifier, hasher, and dictionary checker (authorized use only).")
    ap.add_argument("--version", action="version", version=f"hashforge {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("id"); p.add_argument("hash"); p.set_defaults(fn=cmd_id)
    p = sub.add_parser("hash"); p.add_argument("-a", "--algo", default="sha256"); p.add_argument("text"); p.set_defaults(fn=cmd_hash)
    p = sub.add_parser("crack"); p.add_argument("hash"); p.add_argument("-w", "--wordlist", required=True)
    p.add_argument("-a", "--algo", help="force algorithm; else guess by length"); p.set_defaults(fn=cmd_crack)
    a = ap.parse_args(); a.fn(a)


if __name__ == "__main__":
    main()
