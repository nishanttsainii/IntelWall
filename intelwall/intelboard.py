"""Read-only CLI dashboard for the active nftables ruleset."""

import json
import os
import subprocess
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .menu import display_commands, read_command

DEFAULT_EVE_PATH = Path("/var/log/suricata/eve.json")
MAX_ALERT_LOG_BYTES = 1_000_000


def load_applied_rules():
    """Return rules from the currently loaded kernel nftables ruleset."""
    result = subprocess.run(
        ["nft", "-j", "list", "ruleset"],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Could not read the active nftables ruleset: {detail}")
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"nft returned invalid JSON: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise RuntimeError("nft returned an unexpected ruleset structure.")

    rules = []
    for item in data["nftables"]:
        if not isinstance(item, dict) or not isinstance(item.get("rule"), dict):
            continue
        rule = item["rule"]
        rules.append(
            {
                "family": str(rule.get("family", "")),
                "table": str(rule.get("table", "")),
                "chain": str(rule.get("chain", "")),
                "handle": str(rule.get("handle", "")),
                "comment": str(rule.get("comment", "")),
                "expression": json.dumps(rule.get("expr", []), separators=(",", ":")),
            }
        )
    return rules


def load_recent_alerts(path=None):
    """Read alert summaries from the tail of the local Suricata EVE log."""
    eve_path = Path(path or os.environ.get("INTELWALL_EVE_PATH", DEFAULT_EVE_PATH)).expanduser()
    try:
        with eve_path.open("rb") as eve_file:
            eve_file.seek(0, os.SEEK_END)
            size = eve_file.tell()
            eve_file.seek(max(0, size - MAX_ALERT_LOG_BYTES))
            content = eve_file.read().decode("utf-8", errors="replace")
    except FileNotFoundError:
        return [], f"Suricata alert log not found: {eve_path}"
    except OSError as error:
        return [], f"Could not read Suricata alert log {eve_path}: {error}"

    if size > MAX_ALERT_LOG_BYTES:
        content = content.partition("\n")[2]
    alerts = Counter()
    malformed = 0
    for line in content.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(event, dict) or event.get("event_type") != "alert":
            continue
        alert = event.get("alert")
        if not isinstance(alert, dict):
            continue
        signature = alert.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            signature = "Unlabeled alert"
        category = alert.get("category")
        if not isinstance(category, str):
            category = ""
        severity = alert.get("severity")
        if isinstance(severity, bool) or not isinstance(severity, int):
            severity = None
        alerts[(signature[:200], category[:100], severity)] += 1

    results = [
        {
            "signature": signature,
            "category": category,
            "severity": severity,
            "occurrences": occurrences,
        }
        for (signature, category, severity), occurrences in alerts.most_common(100)
    ]
    warning = f"Skipped {malformed} malformed EVE record(s)." if malformed else None
    return results, warning


def display_dashboard(console=None):
    """Render a dashboard of all rules currently loaded in nftables."""
    console = console or Console()
    rule_warning = None
    try:
        rules = load_applied_rules()
    except (OSError, RuntimeError) as error:
        rules = []
        rule_warning = f"Could not read the active nftables ruleset: {error}"
    table = Table(title=f"IntelBoard — Active nftables rules ({len(rules)})")
    table.add_column("Family", no_wrap=True)
    table.add_column("Table", no_wrap=True)
    table.add_column("Chain", no_wrap=True)
    table.add_column("Handle", no_wrap=True)
    table.add_column("Comment")
    table.add_column("Expression", overflow="fold")
    if rules:
        for rule in rules:
            table.add_row(
                *(Text(rule[key]) for key in ("family", "table", "chain", "handle", "comment", "expression"))
            )
    elif rule_warning:
        table.add_row("—", "—", "—", "—", "Unavailable", "The active ruleset could not be read.")
    else:
        table.add_row("—", "—", "—", "—", "No rules loaded", "The active ruleset is empty.")
    console.print(table)
    if rule_warning:
        console.print(Text(rule_warning, style="red"))
    alerts, alert_warning = load_recent_alerts()
    alert_table = Table(title=f"IntelBoard — Recent Suricata alerts ({len(alerts)})")
    alert_table.add_column("Severity", no_wrap=True)
    alert_table.add_column("Occurrences", justify="right")
    alert_table.add_column("Category")
    alert_table.add_column("Signature", overflow="fold")
    for alert in alerts:
        severity = "—" if alert["severity"] is None else str(alert["severity"])
        alert_table.add_row(
            Text(severity),
            Text(str(alert["occurrences"])),
            Text(alert["category"] or "—"),
            Text(alert["signature"]),
        )
    if not alerts:
        alert_table.add_row("—", "0", "—", "No alerts in the configured EVE log.")
    console.print(alert_table)
    if alert_warning:
        console.print(Text(alert_warning, style="yellow"))
    console.print(
        "Read-only view. Rules come from the active kernel ruleset; alerts come from "
        f"{os.environ.get('INTELWALL_EVE_PATH', DEFAULT_EVE_PATH)}."
    )
    return rules


def run_dashboard():
    """Run the read-only dashboard command prompt."""
    console = Console()
    commands = [
        ("refresh", "Reload active nftables rules"),
        ("help", "Show available commands"),
        ("back", "Return to IntelWall"),
    ]
    display_commands("IntelBoard Commands", commands)
    try:
        display_dashboard(console)
    except (OSError, RuntimeError) as error:
        console.print(Text(f"IntelBoard error: {error}", style="red"))
    while True:
        try:
            command = read_command().casefold()
        except EOFError:
            return
        if command in {"back", "exit", "quit"}:
            return
        if command in {"help", "?"}:
            display_commands("IntelBoard Commands", commands)
        elif command == "refresh":
            try:
                display_dashboard(console)
            except (OSError, RuntimeError) as error:
                console.print(Text(f"IntelBoard error: {error}", style="red"))
        elif command:
            console.print(Text(f"Unknown command: {command}. Type 'help' to see available commands.", style="red"))


def main():
    run_dashboard()


if __name__ == "__main__":
    main()
