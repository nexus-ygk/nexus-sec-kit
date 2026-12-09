#!/usr/bin/env python3
"""certsentry - TLS/SSL certificate inspector.

Authorized use only: inspect hosts you own or are permitted to test.

Examples:
  certsentry example.com
  certsentry example.com:8443 --json
"""
import argparse, socket, ssl, json, sys, datetime as dt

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
                cert = ss.getpeercert(binary_form=False) or {}
                der = ss.getpeercert(binary_form=True) or b""
                cipher = ss.cipher(); version = ss.version()
    return cert, der, cipher, version, valid, valerr

def parse_time(s):
    return dt.datetime.strptime(s, "%b %d %H:%M:%S %Y %Z")

def main():
    ap = argparse.ArgumentParser(description="TLS/SSL certificate inspector (authorized use only).")
    ap.add_argument("target", help="host or host:port (default 443)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    host, _, p = a.target.partition(":")
    port = int(p) if p else 443
    try:
        cert, der, cipher, version, valid, valerr = inspect(host, port)
    except Exception as e:
        sys.exit(f"Connection/TLS failed: {e}")
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
    not_after = cert.get("notAfter"); days_left = None
    if not_after:
        try: days_left = (parse_time(not_after) - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
        except Exception: pass
    weak = (version in ("TLSv1", "TLSv1.1", "SSLv3")) or (cipher and ("RC4" in cipher[0] or "3DES" in cipher[0] or "CBC" in cipher[0]))
    out = {"host": host, "port": port, "tls_version": version,
           "cipher": cipher[0] if cipher else None,
           "subject_cn": subject.get("commonName"), "issuer": issuer.get("commonName") or issuer.get("organizationName"),
           "san": sans, "not_before": cert.get("notBefore"), "not_after": not_after,
           "days_left": days_left, "chain_valid": valid, "validation_error": valerr,
           "weak_protocol_or_cipher": bool(weak), "cert_size_bytes": len(der) if der else 0}
    if a.json:
        print(json.dumps(out, indent=2)); return
    print(f"certsentry -> {host}:{port}")
    print(f"  TLS: {version}   cipher: {out['cipher']}")
    print(f"  Subject CN: {out['subject_cn']}")
    print(f"  Issuer:     {out['issuer']}")
    print(f"  Valid:      {not_before if (not_before:=cert.get('notBefore')) else '?'}  ->  {not_after}")
    if days_left is not None:
        tag = "EXPIRED" if days_left < 0 else ("EXPIRES SOON" if days_left < 21 else "ok")
        print(f"  Days left:  {days_left}  [{tag}]")
    print(f"  Chain valid (system store): {'yes' if valid else 'NO -> ' + valerr}")
    if weak: print("  ! Weak protocol or cipher in use")
    if sans: print(f"  SAN ({len(sans)}): " + ", ".join(sans[:12]) + (" ..." if len(sans) > 12 else ""))

if __name__ == "__main__":
    main()
