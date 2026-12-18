import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall.menu import confirm_action, get_password, get_text, read_command, select_option


class CommandPromptTests(unittest.TestCase):
    def test_read_command_uses_the_shared_intelwall_prompt(self):
        with (
            patch("builtins.input", return_value="help"),
            patch("intelwall.menu.console.print") as print_prompt,
        ):
            result = read_command()

        self.assertEqual(result, "help")
        print_prompt.assert_called_once_with(
            "[bold bright_cyan]intelwall[/bold bright_cyan] [bold bright_green]>[/bold bright_green] ",
            end="",
        )

    def test_get_text_shows_input_guidance(self):
        with (
            patch("builtins.input", return_value="eth0"),
            patch("intelwall.menu.console.print") as print_text,
        ):
            result = get_text("Capture interface", hint="For example, eth0.")

        self.assertEqual(result, "eth0")
        self.assertTrue(
            any("For example, eth0." in call.args[0] for call in print_text.call_args_list)
        )

    def test_help_in_text_prompt_shows_current_field_guidance(self):
        with (
            patch("builtins.input", side_effect=["help", "eth0"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.menu.display_panel") as show_help,
        ):
            result = get_text("Capture interface", hint="For example, eth0.")

        self.assertEqual(result, "eth0")
        show_help.assert_called_once_with(
            "Capture interface Help",
            "For example, eth0.",
            "bright_blue",
        )

    def test_password_prompt_uses_hidden_input(self):
        with (
            patch("intelwall.menu.getpass.getpass", return_value="private-password") as getpass_input,
            patch("intelwall.menu.console.print"),
        ):
            result = get_password("Password")

        self.assertEqual(result, "private-password")
        getpass_input.assert_called_once_with("")

    def test_help_in_password_prompt_does_not_expose_password(self):
        with (
            patch("intelwall.menu.getpass.getpass", side_effect=["help", "private-password"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.menu.display_panel") as show_help,
        ):
            result = get_password("Password", hint="At least 12 characters.")

        self.assertEqual(result, "private-password")
        show_help.assert_called_once_with(
            "Password Help",
            "At least 12 characters.",
            "bright_blue",
        )

    def test_select_option_accepts_a_typed_command(self):
        with (
            patch("builtins.input", return_value="intelguard"),
            patch("intelwall.menu.console.print"),
        ):
            result = select_option(
                "Workspace",
                "Choose a workspace.",
                [("wallmin", "WallMin"), ("intelguard", "IntelGuard")],
            )

        self.assertEqual(result, "intelguard")

    def test_select_option_accepts_back_command(self):
        with (
            patch("builtins.input", return_value="back"),
            patch("intelwall.menu.console.print"),
        ):
            result = select_option("Workspace", "Choose a workspace.", [("wallmin", "WallMin")])

        self.assertIsNone(result)

    def test_help_in_option_prompt_shows_context_and_choices(self):
        with (
            patch("builtins.input", side_effect=["help", "intelguard"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.menu.display_panel") as show_help,
        ):
            result = select_option(
                "Workspace",
                "Choose a workspace.",
                [("wallmin", "Manage saved policies"), ("intelguard", "Analyze traffic")],
            )

        self.assertEqual(result, "intelguard")
        self.assertEqual(show_help.call_args.args[0], "Workspace Help")
        self.assertIn("Choose a workspace.", show_help.call_args.args[1])

    def test_confirm_action_requires_typed_yes(self):
        with (
            patch("builtins.input", side_effect=["maybe", "yes"]),
            patch("intelwall.menu.console.print"),
        ):
            self.assertTrue(confirm_action("Approve", "Apply the proposed rules?", "Apply"))

    def test_confirm_action_accepts_typed_no(self):
        with (
            patch("builtins.input", return_value="no"),
            patch("intelwall.menu.console.print"),
        ):
            self.assertFalse(confirm_action("Approve", "Apply the proposed rules?", "Apply"))

    def test_help_in_confirmation_prompt_explains_the_current_action(self):
        with (
            patch("builtins.input", side_effect=["help", "no"]),
            patch("intelwall.menu.console.print"),
            patch("intelwall.menu.display_panel") as show_help,
        ):
            self.assertFalse(confirm_action("Approve", "Apply the reviewed rule batch?", "Apply"))

        self.assertEqual(show_help.call_args.args[0], "Approve Help")
        self.assertIn("Apply the reviewed rule batch?", show_help.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
