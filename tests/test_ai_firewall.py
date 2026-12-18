import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall import ai
from intelwall.ai import (
    _ollama_url,
    _validate_recommendations,
    analyze_with_openai_compatible,
    validate_model_settings,
)
from intelwall.firewall import apply_approved_batch, render_nft_batch


class AIRecommendationTests(unittest.TestCase):
    def setUp(self):
        self.flows = [
            {
                "protocol": "tcp",
                "source_ip": "192.0.2.10",
                "destination_ip": "198.51.100.20",
                "destination_port": 443,
                "observations": 3,
            }
        ]
        self.recommendation = {
            "source_ip": "192.0.2.10",
            "destination_ip": "198.51.100.20",
            "protocol": "tcp",
            "destination_port": 443,
            "action": "accept",
            "rationale": "Repeated observed service traffic.",
            "confidence": 0.9,
        }

    def test_only_repeated_observed_tuples_are_accepted(self):
        analysis, recommendations = _validate_recommendations(
            {"analysis": "Repeated traffic.", "recommendations": [self.recommendation]},
            self.flows,
            minimum_observations=2,
            direction="output",
        )

        self.assertEqual(analysis, "Repeated traffic.")
        self.assertEqual(recommendations[0]["direction"], "output")
        self.assertEqual(recommendations[0]["observations"], 3)

    def test_hallucinated_tuple_is_rejected(self):
        recommendation = dict(self.recommendation, source_ip="203.0.113.99")

        with self.assertRaisesRegex(ValueError, "not repeatedly observed"):
            _validate_recommendations(
                {"analysis": "Review.", "recommendations": [recommendation]},
                self.flows,
                minimum_observations=2,
                direction="input",
            )

    def test_remote_ollama_endpoint_is_rejected(self):
        with patch.dict(os.environ, {"INTELGUARD_OLLAMA_URL": "http://example.com:11434"}):
            with self.assertRaisesRegex(ValueError, "loopback-IP"):
                _ollama_url()

    def test_analysis_sends_only_summarized_events_to_local_ollama(self):
        response_json = json.dumps(
            {
                "message": {
                    "content": json.dumps(
                        {
                            "analysis": "Repeated outbound service flow.",
                            "recommendations": [self.recommendation],
                        }
                    )
                }
            }
        ).encode()
        summary = {
            "event_counts": {"flow": 3, "alert": 1},
            "direction": "output",
            "minimum_observations": 2,
            "flows": self.flows,
            "alerts": [{"signature": "test alert", "occurrences": 1}],
        }

        with patch.object(ai.urllib.request, "urlopen", return_value=io.BytesIO(response_json)) as urlopen:
            result = ai.analyze_with_ollama(summary, model="llama3.2")

        request = urlopen.call_args.args[0]
        request_body = json.loads(request.data)
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/chat")
        model_input = json.loads(request_body["messages"][1]["content"])
        self.assertEqual(model_input["repeated_flows"], self.flows)
        self.assertEqual(model_input["alerts"], summary["alerts"])
        self.assertEqual(result["model"], "llama3.2")
        self.assertEqual(result["recommendations"][0]["action"], "accept")

    def test_openai_compatible_api_uses_configured_model_and_bearer_key(self):
        response_json = json.dumps(
            {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "analysis": "Repeated outbound service flow.",
                                    "recommendations": [self.recommendation],
                                }
                            )
                        }
                    }
                ]
            }
        ).encode()
        summary = {
            "event_counts": {"flow": 3},
            "direction": "output",
            "minimum_observations": 2,
            "flows": self.flows,
            "alerts": [],
        }
        settings = {
            "provider": "openai-compatible",
            "base_url": "https://api.example.test/v1",
            "model": "chosen-model",
            "remote_data_consent": True,
        }
        with patch.object(ai, "_open_without_redirects", return_value=io.BytesIO(response_json)) as urlopen:
            result = analyze_with_openai_compatible(summary, settings, "private-api-key")

        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.example.test/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer private-api-key")
        self.assertEqual(json.loads(request.data)["model"], "chosen-model")
        self.assertEqual(result["recommendations"][0]["action"], "accept")

    def test_remote_api_requires_https_and_explicit_consent(self):
        settings = {
            "provider": "openai-compatible",
            "base_url": "http://example.test/v1",
            "model": "chosen-model",
            "remote_data_consent": True,
        }
        with self.assertRaisesRegex(ValueError, "must use HTTPS"):
            validate_model_settings(settings)

        settings["base_url"] = "https://api.example.test/v1"
        settings["remote_data_consent"] = False
        with self.assertRaisesRegex(ValueError, "explicit data-sharing consent"):
            validate_model_settings(settings)

    def test_remote_api_redirects_are_rejected(self):
        redirect_handler = ai._RejectRedirects()

        self.assertIsNone(
            redirect_handler.redirect_request(
                None,
                None,
                302,
                "Found",
                {},
                "https://other.example.test/collect",
            )
        )


class FirewallApprovalTests(unittest.TestCase):
    def setUp(self):
        self.recommendation = {
            "source_ip": "2001:db8::1",
            "destination_ip": "2001:db8::2",
            "protocol": "udp",
            "destination_port": 53,
            "action": "drop",
        }

    def test_rule_batch_uses_validated_ip6_expressions(self):
        batch = render_nft_batch([self.recommendation], "input")

        self.assertIn("add rule inet filter input ip6 saddr 2001:db8::1", batch)
        self.assertIn("udp dport 53 drop comment \"intelguard-ai\"", batch)

    def test_application_requires_human_approval(self):
        with patch("intelwall.firewall.subprocess.run") as run:
            with self.assertRaises(PermissionError):
                apply_approved_batch("some batch", "input")

        run.assert_not_called()

    def test_dry_run_precedes_application(self):
        from subprocess import CompletedProcess

        batch = render_nft_batch([self.recommendation], "input")
        ruleset = CompletedProcess(
            [],
            0,
            stdout=(
                '{"nftables":[{"chain":{"family":"inet","table":"filter",'
                '"name":"input","type":"filter","hook":"input"}}]}'
            ),
            stderr="",
        )
        success = CompletedProcess([], 0, stdout="", stderr="")
        with patch("intelwall.firewall.subprocess.run", side_effect=[ruleset, success, success]) as run:
            result = apply_approved_batch(batch, "input", human_approved=True)

        self.assertEqual(result, "Approved nftables batch applied.")
        self.assertEqual(run.call_args_list[0].args[0], ["nft", "-j", "list", "ruleset"])
        self.assertEqual(run.call_args_list[1].args[0], ["nft", "-c", "-f", "-"])
        self.assertEqual(run.call_args_list[2].args[0], ["nft", "-f", "-"])

    def test_failed_dry_run_does_not_apply_batch(self):
        from subprocess import CompletedProcess

        ruleset = CompletedProcess(
            [],
            0,
            stdout=(
                '{"nftables":[{"chain":{"family":"inet","table":"filter",'
                '"name":"input","type":"filter","hook":"input"}}]}'
            ),
            stderr="",
        )
        failure = CompletedProcess([], 1, stdout="", stderr="dry-run failed")
        with patch("intelwall.firewall.subprocess.run", side_effect=[ruleset, failure]) as run:
            with self.assertRaisesRegex(RuntimeError, "no rules were applied"):
                apply_approved_batch("batch", "input", human_approved=True)

        self.assertEqual(run.call_count, 2)

    def test_application_refuses_missing_base_chain(self):
        from subprocess import CompletedProcess

        missing_chain = CompletedProcess([], 0, stdout='{"nftables":[]}', stderr="")
        with patch("intelwall.firewall.subprocess.run", return_value=missing_chain) as run:
            with self.assertRaisesRegex(RuntimeError, "base chain was not found"):
                apply_approved_batch("batch", "input", human_approved=True)

        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
