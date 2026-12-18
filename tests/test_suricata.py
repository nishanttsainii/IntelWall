import json
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from intelwall import suricata as traffic_analysis
from intelwall.suricata import analyze_eve_file


class AnalyzeEveFileTests(unittest.TestCase):
    def write_events(self, events):
        temporary_file = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False)
        self.addCleanup(Path(temporary_file.name).unlink, missing_ok=True)
        with temporary_file:
            for event in events:
                temporary_file.write(json.dumps(event) + "\n")
        return temporary_file.name

    @staticmethod
    def flow(**overrides):
        event = {
            "event_type": "flow",
            "proto": "TCP",
            "src_ip": "192.0.2.10",
            "src_port": 51000,
            "dest_ip": "198.51.100.20",
            "dest_port": 443,
        }
        event.update(overrides)
        return event

    def test_repeated_flow_is_summarized_for_selected_direction(self):
        path = self.write_events([self.flow(), self.flow(), {"event_type": "alert"}])

        result = analyze_eve_file(path, direction="output")

        self.assertEqual(result["event_counts"], {"flow": 2, "alert": 1})
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["direction"], "output")
        self.assertEqual(result["flows"][0]["source_ip"], "192.0.2.10")
        self.assertEqual(result["flows"][0]["destination_port"], 443)

    def test_single_flow_is_below_baseline_threshold(self):
        result = analyze_eve_file(self.write_events([self.flow()]), direction="input")

        self.assertEqual(result["flows"][0]["observations"], 1)
        self.assertEqual(result["minimum_observations"], 2)

    def test_malformed_record_is_reported_without_hiding_valid_flows(self):
        path = self.write_events([self.flow(), self.flow()])
        with open(path, "a", encoding="utf-8") as eve_file:
            eve_file.write("{invalid json\n")

        result = analyze_eve_file(path, direction="input")

        self.assertEqual(len(result["flows"]), 1)
        self.assertTrue(result["parse_errors"][0].startswith("line 3:"))

    def test_ipv6_flow_is_normalized_in_summary(self):
        event = self.flow(src_ip="2001:db8::1", dest_ip="2001:db8::2")

        result = analyze_eve_file(
            self.write_events([event, event]),
            direction="input",
        )

        self.assertEqual(result["flows"][0]["source_ip"], "2001:db8::1")

    def test_invalid_direction_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze_eve_file(self.write_events([]), direction="forward")

    def test_capture_launch_uses_argument_list_and_unique_output_directory(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            data_dir = Path(temporary_directory) / "suricata"
            state_path = data_dir / "capture.json"
            config_path = Path(temporary_directory) / "suricata.yaml"
            config_path.write_text("test config", encoding="utf-8")
            process = Mock(pid=321, returncode=None)
            process.poll.return_value = None

            with ExitStack() as stack:
                stack.enter_context(patch.object(traffic_analysis, "DEFAULT_DATA_DIR", data_dir))
                stack.enter_context(patch.object(traffic_analysis, "CAPTURE_STATE", state_path))
                stack.enter_context(
                    patch.object(traffic_analysis.shutil, "which", return_value="/usr/bin/suricata")
                )
                popen = stack.enter_context(
                    patch.object(traffic_analysis.subprocess, "Popen", return_value=process)
                )
                stack.enter_context(patch.object(traffic_analysis.time, "sleep"))
                eve_path = traffic_analysis.start_capture("eth0", config_path)

            self.assertTrue(eve_path.is_relative_to(data_dir))
            self.assertIn("capture-", eve_path.parent.name)
            self.assertEqual(json.loads(state_path.read_text())["pid"], 321)
            command = popen.call_args.args[0]
            self.assertEqual(command[:6], [
                "/usr/bin/suricata",
                "-c",
                str(config_path),
                "-i",
                "eth0",
                "-l",
            ])
            self.assertEqual(popen.call_args.kwargs["start_new_session"], True)

    def test_stop_capture_only_signals_recorded_suricata(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            state_path = Path(temporary_directory) / "capture.json"
            state_path.write_text(json.dumps({"pid": 321}), encoding="utf-8")

            with ExitStack() as stack:
                stack.enter_context(patch.object(traffic_analysis, "CAPTURE_STATE", state_path))
                stack.enter_context(patch.object(
                    traffic_analysis,
                    "_suricata_pid_is_running",
                    side_effect=[True, False, False],
                ))
                kill = stack.enter_context(patch.object(traffic_analysis.os, "kill"))
                stack.enter_context(patch.object(traffic_analysis.time, "sleep"))
                result = traffic_analysis.stop_capture()

            kill.assert_called_once_with(321, traffic_analysis.signal.SIGTERM)
            self.assertFalse(state_path.exists())
            self.assertEqual(result, "Suricata capture stopped.")


if __name__ == "__main__":
    unittest.main()
