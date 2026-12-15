# Changelog

## v1.1.0 (2026-12-15)

### Fixed
- **hashforge**: `ntlm` crashed with `unsupported hash type md4` on Python builds using OpenSSL 3. Added a pure-Python MD4 (RFC 1320), verified against the RFC test vectors.
- **hashforge crack**: wordlists with Windows line endings (CRLF) never matched because `\r` stayed on each word; the wordlist file is now closed properly.
- **portpeek**: bad port specs (`-p abc`, `-p 70000`, `-p 10-x`) produced Python tracebacks; now a clear error. Reversed ranges (`100-1`) used to scan nothing; now normalised. `--timeout-ms`/`--workers` must be > 0.
- **certsentry**: with an invalid chain (self-signed, expired) the subject, issuer, dates and SANs were blank, because `getpeercert()` returns `{}` without verification. The raw certificate is now decoded instead.
- **certsentry**: `host:abc` crashed with a traceback; ports are validated and `[IPv6]:port` is supported.
- **certsentry**: every CBC cipher was flagged as "weak"; CBC under TLS 1.2 is now a note, and the weak flag is kept for old protocols and RC4/3DES/NULL/EXPORT ciphers.
- **exifscrape**: truncated or corrupt JPEG/PNG files crashed the tool (`struct.error`, infinite-loop risk on zero-length segments); now reported cleanly. PNG `iTXt` text was mis-decoded (took the wrong field, latin-1 instead of UTF-8, ignored compression); `zTXt` is now supported too.
- **subhunt**: `endswith(domain)` matched look-alike domains (e.g. `evilexample.com` for `example.com`) and let e-mail addresses from crt.sh leak into results.
- **userscout**: sites that answer 200 for any username (login walls, soft 404s) were reported as hits. Each positive is now checked against a random control username, and redirects to other pages don't count.

### Added
- `--version` on every tool.
- `--json` on portpeek and subhunt (all six tools now support it).
- certsentry `--timeout` and `--warn-days`; userscout `--no-control`.
- Offline unit tests: `python3 -m unittest discover -s tests -v`.

## v1.0.0
- Initial release: portpeek, subhunt, hashforge, certsentry, exifscrape, userscout.
