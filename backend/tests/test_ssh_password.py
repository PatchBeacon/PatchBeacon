"""Verify encrypted secret scope and password-before-trust prevention."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch, MagicMock
from cryptography.fernet import Fernet
import paramiko
from patchbeacon import ssh_password as ssh

class PasswordSSHTests(unittest.TestCase):
    def test_ciphertext_and_binding(self):
        with TemporaryDirectory() as temp:
            path=Path(temp)/"key"
            path.write_bytes(Fernet.generate_key())
            path.chmod(0o600)
            scope=ssh.context("host","host.example","monitor",22,"SHA256:"+"A"*43)
            with patch.object(ssh,"KEY_PATH",path):
                secret="my-ssh-test-password"
                sealed=ssh.seal(secret,scope)
                self.assertNotIn(secret,sealed)
                self.assertEqual(ssh.unseal(sealed,scope),secret)
                with self.assertRaises(ValueError):
                    ssh.unseal(sealed,scope[:-1]+["SHA256:"+"B"*43])
                with self.assertRaises(ValueError):
                    ssh.unseal(sealed[:-5]+"abcde",scope)
                path.chmod(0o644)
                with self.assertRaises(ValueError):
                    ssh.seal(secret,scope)

    def test_mismatch_before_authentication(self):
        target=SimpleNamespace(hostname="127.0.0.1",port=22,username="monitor",
            password="test-secret",host_fingerprint="SHA256:"+"A"*43)
        transport=MagicMock()
        transport.get_remote_server_key.return_value=paramiko.RSAKey.generate(2048)
        with patch.object(ssh,"connection") as conn:
            conn.return_value.__enter__.return_value=transport
            with self.assertRaises(ssh.SSHHostKeyMismatch):
                ssh.run_password(target,("id","-u"))
        transport.auth_password.assert_not_called()
        transport.open_session.assert_not_called()
