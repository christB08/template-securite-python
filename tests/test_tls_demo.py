"""Tests for the independent, local-only TLS illustration."""

import unittest

from admin_lab.tls_demo import ACK, run_demo


class TlsDemoTests(unittest.TestCase):
    def test_encrypted_exchange(self):
        protocol, reply = run_demo()
        self.assertIn(protocol, {"TLSv1.2", "TLSv1.3"})
        self.assertEqual(reply, ACK)

    def test_arbitrary_input_rejected(self):
        with self.assertRaises(ValueError):
            run_demo(b"not-a-lab-message")


if __name__ == "__main__":
    unittest.main()
