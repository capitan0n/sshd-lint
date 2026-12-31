import tempfile
import unittest
from pathlib import Path

from sshd_lint import RuleEngine, Severity, SshdConfigParser


def lint(config):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sshd_config"
        path.write_text(config + "\n")
        parser = SshdConfigParser(path, path.parent)
        parser.parse()
        return [f for f in RuleEngine(parser).run()
                if f.directive.lower().endswith(("algorithms", "keytypes"))
                and f.severity in (Severity.MEDIUM, Severity.HIGH)]


class CryptoTests(unittest.TestCase):
    def test_classical(self):
        for value in ("curve25519-sha256,ecdh-sha2-nistp384", "-mlkem*,sntrup*"):
            self.assertEqual([f.severity for f in lint("KexAlgorithms " + value)],
                             [Severity.MEDIUM])

    def test_preserve_weak_kex(self):
        self.assertIn(Severity.HIGH, [f.severity for f in lint(
            "KexAlgorithms diffie-hellman-group1-sha1")])

    def test_hybrid_or_unknown(self):
        for value in ("mlkem768x25519-sha256", "mlkem768nistp256-sha256",
                      "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                      "future@vendor"):
            self.assertFalse(lint("KexAlgorithms curve25519-sha256," + value))

    def test_defaults(self):
        self.assertFalse(lint(""))
        for value in ("+curve25519-sha256", "^curve25519-sha256", "-sntrup*"):
            self.assertFalse(lint("KexAlgorithms " + value))

    def test_sha1(self):
        for key in ("HostKeyAlgorithms", "PubkeyAcceptedKeyTypes",
                    "HostbasedAcceptedKeyTypes", "CASignatureAlgorithms"):
            with self.subTest(key=key):
                self.assertEqual([f.severity for f in lint(key + " +ssh-rsa")],
                                 [Severity.HIGH])

    def test_cert(self):
        self.assertEqual(lint("HostKeyAlgorithms ^ssh-rsa-cert-v01@openssh.com")[0].severity,
                         Severity.HIGH)

    def test_rsa_sha2_and_removals(self):
        self.assertFalse(lint("HostKey /etc/ssh/ssh_host_rsa_key\n"
                              "HostKeyAlgorithms rsa-sha2-256,rsa-sha2-512\n"
                              "PubkeyAcceptedAlgorithms -ssh-rsa*\n"
                              "CASignatureAlgorithms rsa-sha2-512"))

    def test_match(self):
        findings = lint("Match User legacy\n PubkeyAcceptedAlgorithms +ssh-rsa")
        self.assertEqual([(f.line, f.match_scope) for f in findings], [(2, "User legacy")])

    def test_first_wins(self):
        findings = lint("PubkeyAcceptedKeyTypes rsa-sha2-256\n"
                        "PubkeyAcceptedAlgorithms +ssh-rsa")
        self.assertEqual([f.severity for f in findings], [Severity.MEDIUM])
        self.assertIn("Duplicate", findings[0].message)
