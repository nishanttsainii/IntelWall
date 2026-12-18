import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall.auth import UserStore, default_database_path


class UserStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.database_path = Path(self.temp_dir.name) / "intelwall.sqlite3"
        self.store = UserStore(self.database_path)

    def test_database_path_uses_xdg_data_home(self):
        with patch.dict("os.environ", {"XDG_DATA_HOME": self.temp_dir.name}):
            self.assertEqual(
                default_database_path(),
                Path(self.temp_dir.name) / "intelwall" / "intelwall.sqlite3",
            )

    def test_relative_xdg_data_home_is_rejected(self):
        with patch.dict("os.environ", {"XDG_DATA_HOME": "relative-data"}):
            with self.assertRaisesRegex(ValueError, "absolute path"):
                default_database_path()

    def test_first_account_is_admin_only_after_password_setup(self):
        account = self.store.bootstrap_admin("root", "Strong-password-123!")

        self.assertEqual((account.username, account.role), ("root", "admin"))
        self.assertEqual(self.store.authenticate("ROOT", "Strong-password-123!"), account)
        self.assertIsNone(self.store.authenticate("root", "wrong-password"))
        self.assertNotIn(
            b"Strong-password-123!",
            self.database_path.read_bytes(),
        )
        with self.assertRaisesRegex(ValueError, "only before any account exists"):
            self.store.bootstrap_admin("another", "Another-strong-pass-1!")

    def test_role_is_stored_not_inferred_from_username(self):
        self.store.bootstrap_admin("owner", "Strong-password-123!")
        account = self.store.create_user("root", "Normal-user-pass-123!", role="user")

        self.assertEqual(account.role, "user")
        self.assertEqual(
            self.store.authenticate("root", "Normal-user-pass-123!").role,
            "user",
        )

    def test_passwords_must_be_long_and_duplicate_usernames_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "at least 12 characters"):
            self.store.bootstrap_admin("root", "short")

        self.store.bootstrap_admin("root", "Strong-password-123!")
        with self.assertRaisesRegex(ValueError, "already registered"):
            self.store.create_user("ROOT", "Another-strong-pass-1!")

    def test_policy_profile_is_saved_and_loaded_from_database(self):
        self.store.bootstrap_admin("root", "Strong-password-123!")
        profile = {"chains": {"input": {"rules": []}}}

        self.store.save_profile("root", profile)

        self.assertEqual(
            self.store.load_profile("root"),
            {"username": "root", **profile},
        )

    def test_group_membership_does_not_change_account_role(self):
        self.store.bootstrap_admin("root", "Strong-password-123!")
        self.store.create_user("analyst", "Analyst-password-123!", role="user")
        self.store.create_group("operations")

        self.store.add_user_to_group("analyst", "operations")

        self.assertEqual(self.store.list_groups()[0]["members"], ["analyst"])
        self.assertEqual(self.store.authenticate("analyst", "Analyst-password-123!").role, "user")
        with self.assertRaisesRegex(ValueError, "already in that group"):
            self.store.add_user_to_group("analyst", "operations")
        self.store.remove_user_from_group("analyst", "operations")
        self.assertEqual(self.store.list_groups()[0]["members"], [])

    def test_ai_settings_are_persisted_without_credentials(self):
        self.store.bootstrap_admin("root", "Strong-password-123!")
        settings = {
            "provider": "openai-compatible",
            "base_url": "https://api.example.test/v1",
            "model": "chosen-model",
            "remote_data_consent": True,
        }

        self.store.save_ai_settings("root", settings)

        self.assertTrue(self.store.has_ai_settings("root"))
        self.assertEqual(self.store.get_ai_settings("root"), settings)
        self.assertNotIn(b"secret-api-key", self.database_path.read_bytes())

    def test_database_file_permissions_are_private(self):
        self.assertEqual(self.database_path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
