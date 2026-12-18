import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall import credentials
from intelwall.credentials import CredentialStoreUnavailable, set_api_key


class FakeKeyringErrors:
    class KeyringError(Exception):
        pass

    class PasswordDeleteError(KeyringError):
        pass


class FakeKeyring:
    errors = FakeKeyringErrors

    def __init__(self, backend):
        self.backend = backend

    def get_keyring(self):
        return self.backend


class CredentialStoreTests(unittest.TestCase):
    def test_api_key_is_not_saved_when_no_secure_backend_exists(self):
        with (
            patch.object(
                credentials,
                "keyring",
                FakeKeyring(SimpleNamespace(priority=0)),
            ),
        ):
            with self.assertRaises(CredentialStoreUnavailable):
                set_api_key("admin", "private-api-key")

    def test_missing_keyring_package_does_not_prevent_local_use(self):
        with patch.object(credentials, "keyring", None):
            with self.assertRaisesRegex(CredentialStoreUnavailable, "not installed"):
                set_api_key("admin", "private-api-key")

    def test_api_key_uses_a_supported_os_backend(self):
        class SecureBackend:
            __module__ = "keyring.backends.SecretService"
            priority = 5

            def __init__(self):
                self.saved = None

            def set_password(self, service, username, api_key):
                self.saved = (service, username, api_key)

        backend = SecureBackend()
        with patch.object(credentials, "keyring", FakeKeyring(backend)):
            set_api_key("admin", "private-api-key")

        self.assertEqual(
            backend.saved,
            ("IntelWall AI provider", "admin", "private-api-key"),
        )


if __name__ == "__main__":
    unittest.main()
