import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall import app
from intelwall.auth import UserStore


class ApplicationCommandTests(unittest.TestCase):
    def test_welcome_status_shows_active_rule_and_alert_counts(self):
        with (
            patch(
                "intelwall.app.load_applied_rules",
                return_value=[{"handle": "1"}, {"handle": "2"}, {"handle": "3"}],
            ),
            patch(
                "intelwall.app.load_recent_alerts",
                return_value=(
                    [
                        {"occurrences": 2},
                        {"occurrences": 5},
                    ],
                    None,
                ),
            ),
            patch("intelwall.app.display_panel") as display_panel,
        ):
            app.display_welcome_status()

        content = display_panel.call_args.args[1]
        self.assertIn("Active nftables rules", content)
        self.assertIn("]3[/bold", content)
        self.assertIn("Recent Suricata alerts", content)
        self.assertIn("]7[/bold", content)

    def test_first_launch_creates_password_protected_admin(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            store = UserStore(Path(temp_dir) / "intelwall.sqlite3")
            with (
                patch("intelwall.app.UserStore", return_value=store),
                patch("intelwall.app.display_welcome_status"),
                patch("intelwall.app.select_option", return_value="admin"),
                patch("intelwall.app.get_text", return_value="root"),
                patch("intelwall.app._confirmed_password", return_value="Strong-password-123!"),
                patch(
                    "intelwall.app.configure_ai",
                    return_value=(
                        {
                            "provider": "ollama",
                            "base_url": "http://127.0.0.1:11434",
                            "model": "llama3.2",
                            "remote_data_consent": False,
                        },
                        None,
                    ),
                ),
                patch("intelwall.app.display_panel") as display_panel,
            ):
                user = app.authenticate_user()

        self.assertEqual((user.username, user.role), ("root", "admin"))
        self.assertNotIn("Welcome", str(display_panel.call_args_list))

    def test_login_role_is_loaded_from_database_not_username(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            store = UserStore(Path(temp_dir) / "intelwall.sqlite3")
            store.bootstrap_admin("owner", "Owner-password-123!")
            store.create_user("root", "Normal-user-pass-123!", role="user")
            with (
                patch("intelwall.app.UserStore", return_value=store),
                patch("intelwall.app.display_welcome_status"),
                patch("intelwall.app.select_option", return_value="user"),
                patch("intelwall.app.get_text", return_value="root"),
                patch("intelwall.app.get_password", return_value="Normal-user-pass-123!"),
                patch(
                    "intelwall.app.configure_ai",
                    return_value=(
                        {
                            "provider": "ollama",
                            "base_url": "http://127.0.0.1:11434",
                            "model": "llama3.2",
                            "remote_data_consent": False,
                        },
                        None,
                    ),
                ),
                patch("intelwall.app.display_panel"),
            ):
                user = app.authenticate_user()

        self.assertEqual((user.username, user.role), ("root", "user"))

    def test_use_command_opens_workspace_and_exit_quits(self):
        with (
            patch("intelwall.app.display_panel"),
            patch("intelwall.app.authenticate_user", return_value=object()),
            patch("builtins.input", side_effect=["use intelboard", "exit"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.intelboard.run_dashboard") as run_dashboard,
        ):
            app.main()

        run_dashboard.assert_called_once_with()

    def test_standard_user_cannot_create_accounts(self):
        user = SimpleNamespace(role="user")
        with (
            patch("intelwall.app.display_panel") as display_panel,
            patch("intelwall.app.authenticate_user", return_value=user),
            patch("builtins.input", side_effect=["user add", "exit"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.app.add_user") as add_user,
        ):
            app.main()

        add_user.assert_not_called()
        self.assertTrue(
            any(call.args[0] == "Permission Denied" for call in display_panel.call_args_list)
        )

    def test_standard_user_wallmin_is_read_only(self):
        user = SimpleNamespace(
            role="user",
            data={"chains": {}},
            save_user_data=unittest.mock.Mock(),
        )
        with patch("intelwall.app.select_option", return_value="back") as select_option:
            app.manage_table(user, "filter")

        options = select_option.call_args.args[2]
        self.assertEqual([value for value, _ in options], ["review", "back"])
        user.save_user_data.assert_not_called()

    def test_standard_user_cannot_start_suricata_capture(self):
        with (
            patch("intelwall.intelguard.display_commands"),
            patch("intelwall.intelguard.read_command", side_effect=["capture", "back"]),
            patch("intelwall.intelguard.get_text") as get_text,
            patch("intelwall.intelguard.Console.print"),
        ):
            from intelwall.intelguard import run_network_analysis

            run_network_analysis(is_admin=False)

        get_text.assert_not_called()

    def test_admin_role_is_passed_to_intelguard(self):
        user = SimpleNamespace(
            role="admin",
            username="operator",
            ai_settings={"provider": "ollama"},
            api_key=None,
        )
        with (
            patch("intelwall.app.display_panel"),
            patch("intelwall.app.authenticate_user", return_value=user),
            patch("builtins.input", side_effect=["use intelguard", "exit"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.intelguard.run_network_analysis") as run_analysis,
        ):
            app.main()

        run_analysis.assert_called_once_with(
            is_admin=True,
            ai_settings=user.ai_settings,
            api_key=None,
            api_username="operator",
        )

    def test_standard_role_is_passed_to_intelguard(self):
        user = SimpleNamespace(
            role="user",
            username="analyst",
            ai_settings={"provider": "ollama"},
            api_key=None,
        )
        with (
            patch("intelwall.app.display_panel"),
            patch("intelwall.app.authenticate_user", return_value=user),
            patch("builtins.input", side_effect=["use intelguard", "exit"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.intelguard.run_network_analysis") as run_analysis,
        ):
            app.main()

        run_analysis.assert_called_once_with(
            is_admin=False,
            ai_settings=user.ai_settings,
            api_key=None,
            api_username="analyst",
        )

    def test_ai_provider_configuration_is_available_to_logged_in_users(self):
        user = SimpleNamespace(
            role="user",
            username="analyst",
            store=object(),
            ai_settings={"provider": "ollama"},
            api_key=None,
        )
        configured = {
            "provider": "openai-compatible",
            "base_url": "https://api.example.test/v1",
            "model": "chosen-model",
            "remote_data_consent": True,
        }
        with (
            patch("intelwall.app.display_panel"),
            patch("intelwall.app.authenticate_user", return_value=user),
            patch("builtins.input", side_effect=["ai configure", "exit"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.app.configure_ai", return_value=(configured, "api-key")) as configure,
        ):
            app.main()

        configure.assert_called_once_with(user.store, user.username)
        self.assertEqual(user.ai_settings, configured)
        self.assertEqual(user.api_key, "api-key")

    def test_api_provider_setup_discloses_data_and_keeps_secret_out_of_sqlite(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            store = UserStore(Path(temp_dir) / "intelwall.sqlite3")
            store.bootstrap_admin("admin", "Strong-password-123!")
            with (
                patch("intelwall.app.select_option", return_value="openai-compatible"),
                patch(
                    "intelwall.app.get_text",
                    side_effect=["https://api.example.test/v1", "chosen-model"],
                ),
                patch("intelwall.app.confirm_action", return_value=True) as confirm,
                patch("intelwall.app.get_password", return_value="private-api-key"),
                patch("intelwall.app.set_api_key") as set_key,
                patch("intelwall.app.display_panel"),
            ):
                settings, api_key = app.configure_ai(store, "admin")

            database_bytes = store.database_path.read_bytes()

        self.assertEqual(settings["provider"], "openai-compatible")
        self.assertEqual(settings["model"], "chosen-model")
        self.assertEqual(api_key, "private-api-key")
        self.assertNotIn(b"private-api-key", database_bytes)
        set_key.assert_called_once_with("admin", "private-api-key")
        self.assertIn("source/destination IP addresses", confirm.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
