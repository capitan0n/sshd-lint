import tempfile
import unittest
from pathlib import Path

from sshd_lint import RuleEngine, Severity, SshdConfigParser


def lint(config, version=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sshd_config"
        path.write_text(config + "\n")
        parser = SshdConfigParser(path, path.parent)
        parser.parse()
        return [f for f in RuleEngine(parser, version).run()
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

    def test_removal_uses_target_defaults(self):
        removal = "KexAlgorithms -sntrup761x25519-sha512@openssh.com"
        for version in ("8.9", "9.6p1", "9.8"):
            with self.subTest(version=version):
                self.assertEqual([f.severity for f in lint(removal, version)],
                                 [Severity.MEDIUM])
        for version in ("9.9", "10.7p2", None):
            with self.subTest(version=version):
                self.assertFalse(lint("KexAlgorithms -sntrup*", version))
                self.assertTrue(lint("KexAlgorithms -sntrup*,mlkem*", version))
        self.assertFalse(lint("KexAlgorithms -sntrup*,mlkem*", "8.8"))

    def test_removal_preserves_hybrid(self):
        for patterns in ("SNTRUP*,MLKEM*", "sntrup*,mlkem*,!mlkem*",
                         "sntrup*,mlkem*,!sntrup761x25519-sha512"):
            with self.subTest(patterns=patterns):
                self.assertFalse(lint("KexAlgorithms -" + patterns, "10.0"))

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

    def test_match_first_wins_across_aliases(self):
        findings = lint("Match User alice\n"
                        " PubkeyAcceptedKeyTypes rsa-sha2-256\n"
                        " PubkeyAcceptedAlgorithms +ssh-rsa\n"
                        "Match User bob\n"
                        " PubkeyAcceptedAlgorithms +ssh-rsa")
        self.assertEqual([(f.line, f.match_scope) for f in findings], [(5, "User bob")])

    def test_match_all_wins_only_over_later_matches(self):
        findings = lint("Match User alice\n CASignatureAlgorithms +ssh-rsa\n"
                        "Match all\n CASignatureAlgorithms rsa-sha2-256\n"
                        "Match User bob\n CASignatureAlgorithms +ssh-rsa")
        self.assertEqual([(f.line, f.match_scope) for f in findings], [(2, "User alice")])

    def test_first_wins(self):
        findings = lint("PubkeyAcceptedKeyTypes rsa-sha2-256\n"
                        "PubkeyAcceptedAlgorithms +ssh-rsa")
        self.assertEqual([f.severity for f in findings], [Severity.MEDIUM])
        self.assertIn("Duplicate", findings[0].message)
