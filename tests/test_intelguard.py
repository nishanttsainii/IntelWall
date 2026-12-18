import contextlib
import io
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall import intelguard as cli


class HumanApprovalWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.summary = {
            "event_counts": {"flow": 2},
            "flow_tuples": 1,
            "flows": [
                {
                    "protocol": "tcp",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "198.51.100.20",
                    "destination_port": 443,
                    "observations": 2,
                }
            ],
            "alerts": [],
            "parse_errors": [],
            "minimum_observations": 2,
            "direction": "output",
        }
        self.analysis = {
            "model": "llama3.2",
            "analysis": "Repeated flow.",
            "recommendations": [
                {
                    "action": "accept",
                    "protocol": "tcp",
                    "source_ip": "192.0.2.10",
                    "destination_ip": "198.51.100.20",
                    "destination_port": 443,
                    "confidence": 0.8,
                    "observations": 2,
                    "rationale": "Repeated observed flow.",
                }
            ],
        }

    def test_module_prompt_accepts_help_and_back_commands(self):
        with (
            patch("intelwall.intelguard.read_command", side_effect=["help", "back"]),
            patch("intelwall.intelguard.display_commands"),
        ):
            cli.run_network_analysis()

    def test_exact_apply_confirmation_runs_approved_batch(self):
        with ExitStack() as stack:
            stack.enter_context(patch("intelwall.intelguard.get_text", side_effect=["events.json", "output"]))
            stack.enter_context(patch("intelwall.intelguard.analyze_eve_file", return_value=self.summary))
            stack.enter_context(patch("intelwall.intelguard.analyze_with_ollama", return_value=self.analysis))
            stack.enter_context(patch("intelwall.intelguard.render_nft_batch", return_value="add rule ...\n"))
            stack.enter_context(patch("intelwall.intelguard.confirm_action", return_value=True))
            apply = stack.enter_context(
                patch("intelwall.intelguard.apply_approved_batch", return_value="applied")
            )
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            cli._analyze_and_review(is_admin=True)

        apply.assert_called_once_with("add rule ...\n", "output", human_approved=True)

    def test_cancel_confirmation_does_not_apply(self):
        with ExitStack() as stack:
            stack.enter_context(patch("intelwall.intelguard.get_text", side_effect=["events.json", "output"]))
            stack.enter_context(patch("intelwall.intelguard.analyze_eve_file", return_value=self.summary))
            stack.enter_context(patch("intelwall.intelguard.analyze_with_ollama", return_value=self.analysis))
            stack.enter_context(patch("intelwall.intelguard.render_nft_batch", return_value="add rule ...\n"))
            stack.enter_context(patch("intelwall.intelguard.confirm_action", return_value=False))
            apply = stack.enter_context(patch("intelwall.intelguard.apply_approved_batch"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            cli._analyze_and_review(is_admin=True)

        apply.assert_not_called()

    def test_normal_user_cannot_approve_or_apply_rules(self):
        with ExitStack() as stack:
            stack.enter_context(patch("intelwall.intelguard.get_text", side_effect=["events.json", "output"]))
            stack.enter_context(patch("intelwall.intelguard.analyze_eve_file", return_value=self.summary))
            stack.enter_context(patch("intelwall.intelguard.analyze_with_ollama", return_value=self.analysis))
            stack.enter_context(patch("intelwall.intelguard.render_nft_batch", return_value="add rule ...\n"))
            confirm = stack.enter_context(patch("intelwall.intelguard.confirm_action"))
            apply = stack.enter_context(patch("intelwall.intelguard.apply_approved_batch"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            cli._analyze_and_review(is_admin=False)

        confirm.assert_not_called()
        apply.assert_not_called()

    def test_remote_analysis_requires_per_request_data_sharing_confirmation(self):
        settings = {
            "provider": "openai-compatible",
            "base_url": "https://api.example.test/v1",
            "model": "chosen-model",
            "remote_data_consent": True,
        }
        with ExitStack() as stack:
            stack.enter_context(patch("intelwall.intelguard.get_text", side_effect=["events.json", "output"]))
            stack.enter_context(patch("intelwall.intelguard.analyze_eve_file", return_value=self.summary))
            analyze = stack.enter_context(patch("intelwall.intelguard.analyze_with_model"))
            confirm = stack.enter_context(patch("intelwall.intelguard.confirm_action", return_value=False))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            cli._analyze_and_review(
                is_admin=False,
                ai_settings=settings,
                api_key="private-api-key",
                api_username="analyst",
            )

        confirm.assert_called_once()
        self.assertIn("source/destination IP addresses", confirm.call_args.args[1])
        analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
