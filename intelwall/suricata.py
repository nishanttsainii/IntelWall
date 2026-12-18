"""Suricata capture lifecycle and local EVE JSON summaries."""

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import time
from collections import Counter
from pathlib import Path


DEFAULT_CONFIG = Path("/etc/suricata/suricata.yaml")
DEFAULT_DATA_DIR = Path.home() / ".local" / "share" / "intelwall" / "suricata"
CAPTURE_STATE = DEFAULT_DATA_DIR / "capture.json"


def _suricata_pid_is_running(state):
    """Return whether the recorded PID still runs the exact Suricata command."""
    try:
        pid = int(state["pid"])
        expected = [
            state["binary"],
            "-c",
            state["config"],
            "-i",
            state["interface"],
            "-l",
            state["capture_dir"],
        ]
        command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        if command and not command[-1]:
            command.pop()
        executable = Path(f"/proc/{pid}/exe").resolve(strict=True)
    except (FileNotFoundError, ProcessLookupError, PermissionError, KeyError, TypeError, ValueError):
        return False
    return (
        [os.fsdecode(argument) for argument in command] == expected
        and executable == Path(state["binary"]).resolve()
    )


def start_capture(interface, config_path=DEFAULT_CONFIG):
    """Start a passive Suricata capture and return its EVE log path."""
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", interface):
        raise ValueError("Enter a valid Linux network interface name.")

    binary = shutil.which("suricata")
    if binary is None:
        raise RuntimeError("Suricata is not installed or is not available on PATH.")

    config = Path(config_path).expanduser()
    if not config.is_file():
        raise FileNotFoundError(f"Suricata configuration not found: {config}")

    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CAPTURE_STATE.exists():
        try:
            previous = json.loads(CAPTURE_STATE.read_text(encoding="utf-8"))
            previous_pid = int(previous["pid"])
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Cannot read capture state at {CAPTURE_STATE}: {error}") from error
        if _suricata_pid_is_running(previous):
            raise RuntimeError(f"Suricata capture is already running (PID {previous_pid}).")
        CAPTURE_STATE.unlink()

    capture_dir = DEFAULT_DATA_DIR / f"capture-{time.time_ns()}"
    capture_dir.mkdir()
    eve_path = capture_dir / "eve.json"
    log_path = capture_dir / "suricata.log"
    with log_path.open("ab") as log_file:
        process = subprocess.Popen(
            [binary, "-c", str(config), "-i", interface, "-l", str(capture_dir)],
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )

    time.sleep(0.2)
    if process.poll() is not None:
        details = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
        raise RuntimeError(
            f"Suricata exited with status {process.returncode}. Check {log_path}.\n{details}"
        )

    state = {
        "pid": process.pid,
        "binary": binary,
        "config": str(config),
        "interface": interface,
        "eve_path": str(eve_path),
        "capture_dir": str(capture_dir),
    }
    try:
        CAPTURE_STATE.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    except OSError as error:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        raise RuntimeError(f"Could not record Suricata capture state; capture was stopped: {error}") from error
    return eve_path


def stop_capture():
    """Stop only a Suricata process recorded by start_capture."""
    if not CAPTURE_STATE.is_file():
        return "No IntelWall-managed Suricata capture was found."

    try:
        state = json.loads(CAPTURE_STATE.read_text(encoding="utf-8"))
        pid = int(state["pid"])
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"Cannot read capture state at {CAPTURE_STATE}: {error}") from error

    if not _suricata_pid_is_running(state):
        CAPTURE_STATE.unlink()
        return "The recorded Suricata capture is no longer running."

    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and _suricata_pid_is_running(state):
        time.sleep(0.1)
    if _suricata_pid_is_running(state):
        raise RuntimeError(f"Suricata (PID {pid}) did not stop; capture state was preserved.")

    CAPTURE_STATE.unlink()
    return "Suricata capture stopped."


def analyze_eve_file(path, min_observations=2, direction="both"):
    """Summarize Suricata flow records for constrained local-model analysis."""
    if min_observations < 1:
        raise ValueError("Minimum observations must be at least 1.")
    if direction not in {"input", "output", "both"}:
        raise ValueError("Direction must be 'input', 'output', or 'both'.")

    flow_counts = Counter()
    event_counts = Counter()
    alert_counts = Counter()
    parse_errors = []

    with Path(path).expanduser().open(encoding="utf-8") as eve_file:
        for line_number, line in enumerate(eve_file, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                parse_errors.append(f"line {line_number}: {error.msg}")
                continue
            if not isinstance(event, dict):
                parse_errors.append(f"line {line_number}: expected a JSON object")
                continue

            event_type = event.get("event_type")
            if not isinstance(event_type, str):
                continue
            event_counts[event_type] += 1
            if event_type == "alert":
                alert = event.get("alert")
                if isinstance(alert, dict):
                    signature = alert.get("signature")
                    category = alert.get("category")
                    severity = alert.get("severity")
                    if isinstance(signature, str):
                        signature = "".join(char for char in signature if char.isprintable())[:200]
                        category = category if isinstance(category, str) else ""
                        category = "".join(char for char in category if char.isprintable())[:100]
                        if isinstance(severity, bool) or not isinstance(severity, int):
                            severity = None
                        alert_counts[(signature, category, severity)] += 1
            if event_type != "flow":
                continue

            protocol = event.get("proto")
            source = event.get("src_ip")
            destination = event.get("dest_ip")
            source_port = event.get("src_port")
            destination_port = event.get("dest_port")
            if not isinstance(protocol, str) or protocol.lower() not in {"tcp", "udp"}:
                continue
            try:
                source_ip = ipaddress.ip_address(source)
                destination_ip = ipaddress.ip_address(destination)
                port = int(destination_port)
            except (ValueError, TypeError):
                continue
            if (
                source_ip.version != destination_ip.version
                or getattr(source_ip, "scope_id", None)
                or getattr(destination_ip, "scope_id", None)
                or not 1 <= port <= 65535
            ):
                continue
            if source_port is not None:
                try:
                    if not 0 <= int(source_port) <= 65535:
                        continue
                except (ValueError, TypeError):
                    continue
            flow_counts[(protocol.lower(), str(source_ip), str(destination_ip), port)] += 1

    flows = []
    for (protocol, source, destination, port), observations in sorted(
        flow_counts.items(), key=lambda item: (-item[1], item[0])
    ):
        flows.append(
            {
                "protocol": protocol,
                "source_ip": source,
                "destination_ip": destination,
                "destination_port": port,
                "observations": observations,
            }
        )

    return {
        "event_counts": dict(event_counts),
        "flow_tuples": len(flow_counts),
        "flows": flows,
        "alerts": [
            {
                "signature": signature,
                "category": category,
                "severity": severity,
                "occurrences": occurrences,
            }
            for (signature, category, severity), occurrences in alert_counts.most_common(200)
        ],
        "parse_errors": parse_errors,
        "minimum_observations": min_observations,
        "direction": direction,
    }
