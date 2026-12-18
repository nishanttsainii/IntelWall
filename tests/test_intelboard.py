import json
import sys
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall.intelboard import display_dashboard, load_applied_rules, load_recent_alerts


class DashboardTests(unittest.TestCase):
    def test_reads_all_rules_from_nft_json(self):
        nft_json = json.dumps(
            {
                "nftables": [
                    {"metainfo": {"json_schema_version": 1}},
                    {
                        "rule": {
                            "family": "inet",
                            "table": "filter",
                            "chain": "input",
                            "handle": 7,
                            "comment": "intelguard-ai",
                            "expr": [{"accept": None}],
                        }
                    },
                ]
            }
        )
        result = CompletedProcess([], 0, stdout=nft_json, stderr="")

        with patch("intelwall.intelboard.subprocess.run", return_value=result) as run:
            rules = load_applied_rules()

        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["handle"], "7")
        self.assertEqual(rules[0]["comment"], "intelguard-ai")
        run.assert_called_once_with(
            ["nft", "-j", "list", "ruleset"],
            text=True,
            capture_output=True,
            check=False,
        )

    def test_reads_summarized_alerts_from_the_configured_eve_log(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            eve_path = Path(temp_dir) / "eve.json"
            eve_path.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "event_type": "alert",
                                "alert": {
                                    "signature": "Suspicious activity",
                                    "category": "Attempted Information Leak",
                                    "severity": 2,
                                },
                            }
                        ),
                        json.dumps({"event_type": "flow"}),
                    ]
                ),
                encoding="utf-8",
            )

            alerts, warning = load_recent_alerts(eve_path)

        self.assertIsNone(warning)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["signature"], "Suspicious activity")
        self.assertEqual(alerts[0]["occurrences"], 1)

    def test_missing_alert_log_is_reported_without_hiding_dashboard(self):
        alerts, warning = load_recent_alerts("/path/that/does/not/exist")

        self.assertEqual(alerts, [])
        self.assertIn("not found", warning)

    def test_alerts_are_still_shown_if_nftables_cannot_be_read(self):
        console = Mock()
        with (
            patch("intelwall.intelboard.load_applied_rules", side_effect=RuntimeError("nft unavailable")),
            patch(
                "intelwall.intelboard.load_recent_alerts",
                return_value=([{"severity": 1, "occurrences": 2, "category": "scan", "signature": "Probe"}], None),
            ) as load_alerts,
        ):
            rules = display_dashboard(console)

        self.assertEqual(rules, [])
        load_alerts.assert_called_once_with()
        self.assertGreaterEqual(console.print.call_count, 3)


if __name__ == "__main__":
    unittest.main()
