"""Offline unit tests for NEXUS Sec Kit (stdlib unittest, no network).

Run from the repo root:
    python3 -m unittest discover -s tests -v
"""
import importlib.util, os, struct, sys, tempfile, unittest, zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(tool):
    path = os.path.join(ROOT, tool, f"{tool}.py")
    spec = importlib.util.spec_from_file_location(tool, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hashforge = load("hashforge")
portpeek = load("portpeek")
certsentry = load("certsentry")
exifscrape = load("exifscrape")
subhunt = load("subhunt")
userscout = load("userscout")


class HashforgeTests(unittest.TestCase):
    def test_md4_rfc1320_vectors(self):
        vectors = {
            b"": "31d6cfe0d16ae931b73c59d7e0c089c0",
            b"a": "bde52cb31de33e46245e05fbdbd6fb24",
            b"abc": "a448017aaf21d8525fc10ae87aa6729d",
            b"message digest": "d9130a8164549fe818874806e1c7014b",
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890":
                "e33b4ddc9c38f2199c3e7b164fcc0536",
        }
        for data, want in vectors.items():
            self.assertEqual(hashforge._md4(data).hex(), want, data)

    def test_ntlm(self):
        self.assertEqual(hashforge.digest("ntlm", "password"), "8846f7eaee8fb117ad06bdd830b7586c")

    def test_identify(self):
        self.assertEqual(hashforge.identify("5f4dcc3b5aa765d61d8327deb882cf99"), ["md5", "ntlm"])
        self.assertEqual(hashforge.identify("xyz"), [])
        self.assertEqual(hashforge.identify(""), [])

    def test_crack_handles_crlf_wordlist(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as fh:
            fh.write(b"letmein\r\npassword\r\n")
            path = fh.name
        try:
            import argparse, io, contextlib
            ns = argparse.Namespace(hash="5f4dcc3b5aa765d61d8327deb882cf99", wordlist=path, algo="md5")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                hashforge.cmd_crack(ns)
            self.assertIn("FOUND (md5) after 2 words: password", buf.getvalue())
        finally:
            os.unlink(path)


class PortpeekTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(portpeek.parse_ports("22,80, 443"), [22, 80, 443])
        self.assertEqual(portpeek.parse_ports("5-1"), [1, 2, 3, 4, 5])

    def test_bad_specs_raise_valueerror(self):
        for bad in ("abc", "0", "70000", "1-99999", "", ",", "10-x"):
            with self.assertRaises(ValueError, msg=bad):
                portpeek.parse_ports(bad)


class CertsentryTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(certsentry.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(certsentry.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(certsentry.parse_target("[::1]:8443"), ("::1", 8443))
        for bad in ("host:abc", "host:0", "host:70000", ":443"):
            with self.assertRaises(ValueError, msg=bad):
                certsentry.parse_target(bad)

    def test_cbc_is_note_not_weak(self):
        weak, notes = certsentry.cipher_assessment("TLSv1.2", "ECDHE-RSA-AES128-CBC-SHA")
        self.assertFalse(weak)
        self.assertTrue(any("CBC" in n for n in notes))

    def test_really_weak(self):
        self.assertTrue(certsentry.cipher_assessment("TLSv1", "AES128-SHA")[0])
        self.assertTrue(certsentry.cipher_assessment("TLSv1.2", "RC4-SHA")[0])
        self.assertTrue(certsentry.cipher_assessment("TLSv1.2", "DES-CBC3-SHA")[0])
        self.assertFalse(certsentry.cipher_assessment("TLSv1.3", "TLS_AES_256_GCM_SHA384")[0])

    def test_decode_empty(self):
        self.assertEqual(certsentry.decode_der(b""), {})


def _png_chunk(t, b):
    return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))


class ExifscrapeTests(unittest.TestCase):
    def test_itxt_utf8_and_compressed(self):
        png = (b"\x89PNG\r\n\x1a\n"
               + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 3, 8, 2, 0, 0, 0))
               + _png_chunk(b"iTXt", b"Comment\x00\x00\x00en\x00\x00h\xc3\xa9llo")
               + _png_chunk(b"iTXt", b"Z\x00\x01\x00\x00\x00" + zlib.compress("\u00fcn\u00ef".encode()))
               + _png_chunk(b"IEND", b""))
        meta = exifscrape.png_meta(png)
        self.assertEqual(meta["Comment"], "h\u00e9llo")
        self.assertEqual(meta["Z"], "\u00fcn\u00ef")
        self.assertEqual(meta["dimensions"], "4x3")

    def test_truncated_files_do_not_crash(self):
        png = (b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 3, 8, 2, 0, 0, 0)))
        for n in range(len(png)):
            exifscrape.png_meta(png[:n])
        jpg = b"\xff\xd8\xff\xe1\x00\x20Exif\x00\x00II*\x00\x08\x00\x00\x00\x01\x00"
        for n in range(len(jpg)):
            exifscrape.jpeg_exif(jpg[:n])

    def test_scan_unreadable(self):
        r = exifscrape.scan("/nonexistent/file.jpg", False)
        self.assertIn("error", r)


class SubhuntTests(unittest.TestCase):
    def test_scope(self):
        self.assertTrue(subhunt.in_scope("a.example.com", "example.com"))
        self.assertTrue(subhunt.in_scope("example.com", "example.com"))
        self.assertFalse(subhunt.in_scope("evilexample.com", "example.com"))
        self.assertFalse(subhunt.in_scope("admin@example.com", "example.com"))
        self.assertFalse(subhunt.in_scope("a.example.com.evil.net", "example.com"))

    def test_normalize(self):
        self.assertEqual(subhunt.normalize_domain("https://Example.COM/path"), "example.com")


class UserscoutTests(unittest.TestCase):
    def test_username_validation(self):
        self.assertTrue(userscout.USERNAME_RE.match("w8eyzzz"))
        self.assertFalse(userscout.USERNAME_RE.match("a b"))
        self.assertFalse(userscout.USERNAME_RE.match("../etc"))  # '/' not allowed

    def test_version_strings_match(self):
        versions = {m.__version__ for m in (hashforge, portpeek, certsentry, exifscrape, subhunt, userscout)}
        self.assertEqual(len(versions), 1)


if __name__ == "__main__":
    unittest.main()
