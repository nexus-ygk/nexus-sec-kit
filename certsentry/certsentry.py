#!/usr/bin/env python3
"""certsentry - TLS/SSL certificate inspector.

Authorized use only: inspect hosts you own or are permitted to test.

Examples:
  certsentry example.com
  certsentry example.com:8443 --json
"""
import argparse, socket, ssl, json, sys, os, tempfile, datetime as dt

__version__ = "1.1.0"

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "EXP-", "MD5", "anon")


def decode_der(der):
    """Turn a DER certificate into the same dict getpeercert() gives.

    getpeercert() returns {} when verification is disabled, so for hosts with
    a broken chain we decode the raw certificate ourselves. Uses CPython's
    built-in decoder; returns {} if that is unavailable.
    """
    if not der:
        return {}
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(ssl.DER_cert_to_PEM_cert(der))
        return decoder(path) or {}
    except Exception:
        return {}
    finally:
        try: os.unlink(path)
        except OSError: pass


def cipher_assessment(version, cipher_name):
    """Return (weak: bool, notes: list[str]).

    Only genuinely broken things count as weak (old protocols, RC4/3DES/NULL/
    EXPORT ciphers). CBC suites under TLS 1.2 are legacy, not broken, so they
    are reported as a note instead of a weak flag.
    """
    notes = []
    weak = False
    if version in WEAK_PROTOCOLS:
        weak = True; notes.append(f"{version} is deprecated")
    if cipher_name:
        up = cipher_name.upper()
        for m in WEAK_CIPHER_MARKERS:
            if m.upper() in up:
                weak = True; notes.append(f"weak cipher component: {m}"); break
        if not weak and "CBC" in up:
            notes.append("CBC-mode cipher (legacy; prefer AEAD like GCM/ChaCha20)")
    return weak, notes


def parse_target(target):
    """'host', 'host:port' or '[v6]:port' -> (host, port). Raises ValueError."""
    target = target.strip()
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        p = rest[1:] if rest.startswith(":") else ""
    elif target.count(":") > 1:   # bare IPv6 without port
        host, p = target, ""
    else:
        host, _, p = target.partition(":")
    if not host:
        raise ValueError("missing host")
    if p:
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise ValueError(f"invalid port '{p}' (must be 1-65535)")
        return host, int(p)
    return host, 443

def inspect(host, port, timeout=10):
    # First try a verifying handshake so we get the parsed cert dict (needs a valid chain).
    cert = {}; der = b""; cipher = None; version = None
    valid = True; valerr = ""
    vctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s2:
            with vctx.wrap_socket(s2, server_hostname=host) as vs:
                cert = vs.getpeercert(binary_form=False) or {}
                der = vs.getpeercert(binary_form=True) or b""
                cipher = vs.cipher(); version = vs.version()
    except ssl.SSLCertVerificationError as e:
        valid = False; valerr = str(e)
    except Exception as e:
        valid = False; valerr = str(e)
    # If the chain was invalid (or we got nothing), reconnect without verification
    # so we can still read the certificate and negotiated parameters.
    if not der:
        nctx = ssl.create_default_context()
        nctx.check_hostname = False
        nctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with nctx.wrap_socket(sock, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True) or b""
                cipher = ss.cipher(); version = ss.version()
        cert = decode_der(der)
    return cert, der, cipher, version, valid, valerr

def parse_time(s):
    return dt.datetime.strptime(s, "%b %d %H:%M:%S %Y %Z")

def main():
    ap = argparse.ArgumentParser(description="TLS/SSL certificate inspector (authorized use only).")
    ap.add_argument("target", help="host or host:port (default 443)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("-t", "--timeout", type=float, default=10, help="connect timeout in seconds")
    ap.add_argument("--warn-days", type=int, default=21, help="flag certs expiring within N days")
    ap.add_argument("--version", action="version", version=f"certsentry {__version__}")
    a = ap.parse_args()
    if a.timeout <= 0:
        ap.error("--timeout must be > 0")
    try:
        host, port = parse_target(a.target)
    except ValueError as e:
        ap.error(str(e))
    try:
        cert, der, cipher, version, valid, valerr = inspect(host, port, a.timeout)
    except Exception as e:
        sys.exit(f"Connection/TLS failed: {e}")
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
    not_after = cert.get("notAfter"); days_left = None
    if not_after:
        try: days_left = (parse_time(not_after) - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
        except Exception: pass
    weak, notes = cipher_assessment(version, cipher[0] if cipher else None)
    if der and not cert:
        notes.append("certificate fields could not be decoded on this Python build")
    out = {"host": host, "port": port, "tls_version": version,
           "cipher": cipher[0] if cipher else None,
           "subject_cn": subject.get("commonName"), "issuer": issuer.get("commonName") or issuer.get("organizationName"),
           "san": sans, "not_before": cert.get("notBefore"), "not_after": not_after,
           "days_left": days_left, "chain_valid": valid, "validation_error": valerr,
           "weak_protocol_or_cipher": bool(weak), "notes": notes, "cert_size_bytes": len(der) if der else 0}
    if a.json:
        print(json.dumps(out, indent=2)); return
    print(f"certsentry -> {host}:{port}")
    print(f"  TLS: {version}   cipher: {out['cipher']}")
    print(f"  Subject CN: {out['subject_cn']}")
    print(f"  Issuer:     {out['issuer']}")
    print(f"  Valid:      {not_before if (not_before:=cert.get('notBefore')) else '?'}  ->  {not_after}")
    if days_left is not None:
        tag = "EXPIRED" if days_left < 0 else ("EXPIRES SOON" if days_left < a.warn_days else "ok")
        print(f"  Days left:  {days_left}  [{tag}]")
    print(f"  Chain valid (system store): {'yes' if valid else 'NO -> ' + valerr}")
    if weak: print("  ! Weak protocol or cipher in use")
    for n in notes: print(f"  - {n}")
    if sans: print(f"  SAN ({len(sans)}): " + ", ".join(sans[:12]) + (" ..." if len(sans) > 12 else ""))

if __name__ == "__main__":
    main()
