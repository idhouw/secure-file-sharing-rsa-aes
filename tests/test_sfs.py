"""Functional and security tests. Run: python tests/test_sfs.py (writes results/test_results.md)."""
import base64
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from common import ROOT, environment

from cryptography.hazmat.primitives import hashes

import envelope
import keystore
from envelope import SFSError, open_package, receive, seal

PASSPHRASE = "test-only-passphrase"  # throwaway keys in a temporary directory
DATA = os.urandom(1024 * 1024)


class SFSTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.home = Path(cls.tmp.name)
        cls.who = {}
        for name in ("alice", "bob", "carol", "eve"):
            keystore.create(cls.home, name, PASSPHRASE)
            cls.who[name] = keystore.load_private(cls.home, name, PASSPHRASE)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.home))
        self.actual = ""

    def package(self, to=("bob",), data=DATA, name="report.bin"):
        return seal(data, name, self.who["alice"], [self.who[n].public for n in to])

    def open(self, blob, me="bob", sender="alice"):
        return open_package(blob, self.who[me], self.who[sender].public)[1]

    def receive(self, blob):
        return receive(blob, self.who["bob"], self.who["alice"].public, self.work / "out", self.work / "seen")

    def rejected(self, action):
        with self.assertRaises(SFSError) as caught:
            action()
        self.actual = f"Rejected: {caught.exception}".replace(str(self.work), "<tmp>")

    @staticmethod
    def flip(blob, index):
        changed = bytearray(blob)
        changed[index] ^= 1
        return bytes(changed)

    @staticmethod
    def split(blob):
        length = struct.unpack(">I", blob[4:8])[0]
        return json.loads(blob[8:8 + length]), blob[8 + length:-384]

    def resign(self, body, signer):
        return body + self.who[signer].sig.sign(body, envelope.PSS, hashes.SHA256())

    def test_t01_single_recipient(self):
        """Normal | Recipient recovers the exact file"""
        self.assertEqual(self.receive(self.package()).read_bytes(), DATA)
        self.actual = "1 MiB file recovered byte for byte"

    def test_t02_multiple_recipients(self):
        """Normal | Every listed recipient can decrypt"""
        blob = self.package(to=("bob", "carol"))
        self.assertEqual(self.open(blob), DATA)
        self.assertEqual(self.open(blob, me="carol"), DATA)
        self.actual = "Bob and Carol both recovered the file"

    def test_t03_empty_file(self):
        """Edge case | Empty file is shared correctly"""
        self.assertEqual(self.open(self.package(data=b"")), b"")
        self.actual = "0-byte file recovered"

    def test_t04_unauthorized_recipient(self):
        """Unauthorized access | Non-recipient is rejected"""
        self.rejected(lambda: self.open(self.package(), me="eve"))

    def test_t05_wrong_private_key(self):
        """Wrong key | RSA-OAEP unwrap fails with another private key"""
        header, _ = self.split(self.package())
        wrapped = base64.b64decode(next(iter(header["recipients"].values())))
        with self.assertRaises(ValueError):
            self.who["eve"].enc.decrypt(wrapped, envelope.OAEP)
        self.actual = "Rejected: OAEP decryption raised ValueError"

    def test_t06_wrong_passphrase(self):
        """Wrong credentials | Private key stays locked"""
        self.rejected(lambda: keystore.load_private(self.home, "bob", "wrong-passphrase!"))

    def test_t07_wrong_sender(self):
        """Impersonation | Package does not verify under another sender key"""
        self.rejected(lambda: self.open(self.package(), sender="eve"))

    def test_t08_tampered_ciphertext(self):
        """Tampering | Flipped ciphertext bit is detected"""
        self.rejected(lambda: self.open(self.flip(self.package(), -500)))

    def test_t09_tampered_header(self):
        """Tampering | Changed file name is detected"""
        blob = self.package().replace(b"report.bin", b"payroll.sh")
        self.rejected(lambda: self.open(blob))

    def test_t10_tampered_signature(self):
        """Tampering | Flipped signature bit is detected"""
        self.rejected(lambda: self.open(self.flip(self.package(), -1)))

    def test_t11_malformed_input(self):
        """Malformed input | Truncated and random data are rejected cleanly"""
        for blob in (b"", b"SFS1", os.urandom(2000), self.package()[:-10], b"SFS1" + os.urandom(2000)):
            self.rejected(lambda: self.open(blob))
        self.actual = "All 5 malformed inputs rejected"

    def test_t12_resigned_by_outsider(self):
        """Signature stripping | Outsider cannot claim another user's ciphertext"""
        body = self.package()[:-384]
        alice, eve = (self.who[n].public.fingerprint.encode() for n in ("alice", "eve"))
        forged = self.resign(body.replace(alice, eve), "eve")
        self.rejected(lambda: self.open(forged, sender="eve"))
        self.assertIn("tag check failed", self.actual)

    def test_t13_tag_without_signature_layer(self):
        """Tampering | GCM tag alone detects altered ciphertext (re-signed by sender)"""
        forged = self.resign(self.flip(self.package()[:-384], -20), "alice")
        self.rejected(lambda: self.open(forged))
        self.assertIn("tag check failed", self.actual)

    def test_t14_replay(self):
        """Replay | Second delivery of the same package is rejected"""
        blob = self.package()
        self.receive(blob).unlink()
        self.rejected(lambda: self.receive(blob))
        self.assertIn("replay", self.actual)

    def test_t15_path_traversal(self):
        """Path traversal | Malicious sender cannot write outside the output folder"""
        for name in ("../evil.txt", "..\\evil.txt", "/tmp/evil.txt", ".."):
            self.rejected(lambda: self.receive(self.package(name=name)))
        self.assertFalse((self.work / "evil.txt").exists())
        self.actual = "4 unsafe names rejected, nothing written outside"

    def test_t16_no_overwrite(self):
        """Data safety | Existing file is not overwritten"""
        (self.work / "out").mkdir()
        (self.work / "out" / "report.bin").write_bytes(b"mine")
        self.rejected(lambda: self.receive(self.package()))
        self.assertEqual((self.work / "out" / "report.bin").read_bytes(), b"mine")

    def test_t17_fresh_randomness(self):
        """Key/nonce reuse | Same file gives new nonce, ID and ciphertext"""
        (h1, c1), (h2, c2) = self.split(self.package()), self.split(self.package())
        self.assertNotEqual(h1["nonce"], h2["nonce"])
        self.assertNotEqual(h1["package_id"], h2["package_id"])
        self.assertNotEqual(c1, c2)
        self.actual = "Nonce, package ID and ciphertext all differ"

    def test_t18_key_management(self):
        """Key management | Weak passphrase, overwrite and unsafe name are refused"""
        for name, phrase in (("dave", "short"), ("alice", PASSPHRASE), ("../x", PASSPHRASE)):
            self.rejected(lambda: keystore.create(self.home, name, phrase))
        self.actual = "All 3 requests rejected"

    def test_t19_command_line(self):
        """End to end | CLI shares a file; a repeated receive exits with code 1"""
        env = dict(os.environ, SFS_HOME=str(self.work / "home"), SFS_PASSPHRASE=PASSPHRASE)

        def cli(*args):
            command = [sys.executable, str(ROOT / "src" / "cli.py"), *args]
            return subprocess.run(command, cwd=self.work, env=env, capture_output=True, text=True).returncode

        (self.work / "note.txt").write_text("hello")
        self.assertEqual(cli("keygen", "a"), 0)
        self.assertEqual(cli("keygen", "b"), 0)
        self.assertEqual(cli("share", "note.txt", "--from", "a", "--to", "b", "-o", "note.sfs"), 0)
        self.assertEqual(cli("receive", "note.sfs", "--as", "b", "--from", "a"), 0)
        self.assertEqual((self.work / "downloads" / "note.txt").read_text(), "hello")
        self.assertEqual(cli("receive", "note.sfs", "--as", "b", "--from", "a"), 1)
        self.actual = "Exit codes 0,0,0,0 then 1; content identical"


ROWS = []


class Recorder(unittest.TextTestResult):
    def _row(self, test, status):
        number = test.id().split("test_")[1][:3].upper()
        scenario, expected = (part.strip() for part in test.shortDescription().split("|"))
        ROWS.append((number, scenario, expected, getattr(test, "actual", ""), status))

    def addSuccess(self, test):
        super().addSuccess(test)
        self._row(test, "PASS")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._row(test, "FAIL")

    def addError(self, test, err):
        super().addError(test, err)
        self._row(test, "FAIL")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SFSTest)
    result = unittest.TextTestRunner(resultclass=Recorder, verbosity=2).run(suite)
    passed = sum(row[4] == "PASS" for row in ROWS)
    lines = ["# Test results", "", f"Run: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", ""]
    lines += [f"- {item}" for item in environment()]
    lines += ["", f"**{passed}/{len(ROWS)} passed**", "", "| ID | Scenario | Expected | Actual | Status |", "|---|---|---|---|---|"]
    lines += ["| " + " | ".join(row) + " |" for row in ROWS]
    (ROOT / "results" / "test_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    sys.exit(0 if result.wasSuccessful() else 1)
