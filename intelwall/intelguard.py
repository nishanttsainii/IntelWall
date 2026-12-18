"""Interactive IntelGuard capture, AI analysis, and approval workflow."""

import os

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .menu import confirm_action, display_commands, get_text, read_command

from .ai import (
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_URL,
    analyze_with_model,
    analyze_with_ollama,
)
from .credentials import CredentialStoreUnavailable, set_api_key
from .firewall import apply_approved_batch, render_nft_batch
from .suricata import DEFAULT_CONFIG, analyze_eve_file, start_capture, stop_capture


def _analyze_and_review(is_admin=False, ai_settings=None, api_key=None, api_username=None):
    console = Console()
    eve_path = get_text(
        "Suricata EVE file",
        hint="Enter the full path to eve.json, for example /var/log/suricata/eve.json.",
    )
    while True:
        direction = get_text(
            "Traffic direction",
            hint="Type input for inbound traffic, output for outbound traffic, or back to cancel.",
        ).casefold()
        if direction in {"back", "cancel"}:
            return
        if direction in {"input", "output"}:
            break
        print("Enter 'input', 'output', or 'back'.")
    summary = analyze_eve_file(eve_path, direction=direction)
    summary_table = Table(title="Traffic Summary", border_style="bright_blue")
    summary_table.add_column("Metric", style="bold bright_cyan")
    summary_table.add_column("Result", style="white")
    summary_table.add_row("Suricata events", str(summary["event_counts"]))
    summary_table.add_row("Distinct TCP/UDP flows", str(summary["flow_tuples"]))
    console.print(summary_table)
    if summary["parse_errors"]:
        console.print("[bold yellow]Malformed EVE records:[/bold yellow]")
        for error in summary["parse_errors"]:
            console.print(f"  - {error}", style="yellow")

    if not any(flow["observations"] >= summary["minimum_observations"] for flow in summary["flows"]):
        console.print("[yellow]No repeated TCP/UDP flows met the baseline threshold; AI analysis was not requested.[/yellow]")
        return

    settings = ai_settings or {
        "provider": "ollama",
        "base_url": os.environ.get("INTELGUARD_OLLAMA_URL", DEFAULT_OLLAMA_URL),
        "model": os.environ.get("INTELGUARD_OLLAMA_MODEL", DEFAULT_MODEL),
        "remote_data_consent": False,
    }
    model = settings["model"]
    if settings["provider"] == "openai-compatible":
        if settings.get("remote_data_consent") is not True:
            console.print("[bold red]Remote analysis is disabled until data-sharing consent is configured.[/bold red]")
            return
        if not confirm_action(
            "External AI Data Disclosure",
            f"Endpoint: {settings['base_url']}\nModel: {model}\n\n"
            "This request sends summarized source/destination IP addresses, ports, protocols, "
            "event counts, and alert signatures/categories to the configured provider. Review "
            "the provider's privacy and retention terms before continuing.",
            confirm_label="Send summarized data",
        ):
            console.print("[yellow]Remote analysis cancelled; no data was sent.[/yellow]")
            return
        if not api_key:
            api_key = get_password(
                "AI provider API key",
                hint="Input is hidden. IntelWall does not write API keys to its SQLite database.",
            )
        if not api_key.strip():
            console.print("[bold red]Remote analysis cancelled: an API key is required.[/bold red]")
            return
        if api_username:
            try:
                set_api_key(api_username, api_key)
            except CredentialStoreUnavailable:
                console.print(
                    "[yellow]The OS credential store is unavailable; this key will not be saved.[/yellow]"
                )
    console.print(
        f"\n[bold cyan]Analyzing summarized flows with "
        f"{'local Ollama' if settings['provider'] == 'ollama' else 'the configured API'} "
        f"({model})...[/bold cyan]"
    )
    if ai_settings is None:
        result = analyze_with_ollama(summary, model=model)
    else:
        result = analyze_with_model(summary, settings, api_key=api_key)
    console.print(
        Panel(
            result["analysis"],
            title=f"[bold bright_cyan]Analysis · {result['model']}[/bold bright_cyan]",
            border_style="bright_blue",
        )
    )
    recommendations = result["recommendations"]
    if not recommendations:
        console.print("[yellow]The model produced no firewall recommendations.[/yellow]")
        return

    batch = render_nft_batch(recommendations, direction)
    rules_table = Table(
        title=f"Proposed Rules ({len(recommendations)})",
        border_style="bright_blue",
    )
    for column in ("Action", "Protocol", "Source", "Destination", "Port", "Confidence", "Observed"):
        rules_table.add_column(column, style="white")
    for recommendation in recommendations:
        action_style = "red" if recommendation["action"] == "drop" else "green"
        rules_table.add_row(
            f"[{action_style}]{recommendation['action'].upper()}[/{action_style}]",
            recommendation["protocol"],
            recommendation["source_ip"],
            recommendation["destination_ip"],
            str(recommendation["destination_port"]),
            f"{recommendation['confidence']:.0%}",
            str(recommendation["observations"]),
        )
    console.print(rules_table)
    for recommendation in recommendations:
        console.print(f"[dim]Rationale:[/dim] {recommendation['rationale']}")
    console.print(Panel(batch, title="Rules to Apply", border_style="yellow"))
    if not is_admin:
        console.print(
            "[bold yellow]An administrator must sign in to approve and apply firewall rules.[/bold yellow]"
        )
        return
    if not confirm_action(
        "Approve Firewall Changes",
        f"Dry-run and apply all {len(recommendations)} rules to the inet filter {direction} chain?\n"
        "Review each rule above. Applying a drop rule may interrupt connectivity.",
        confirm_label="Apply Batch",
    ):
        console.print("[yellow]No rules were applied.[/yellow]")
        return
    console.print(f"[bold green]{apply_approved_batch(batch, direction, human_approved=True)}[/bold green]")


def run_network_analysis(is_admin=False, ai_settings=None, api_key=None, api_username=None):
    """Run IntelGuard's command prompt for capture and analysis."""
    console = Console()
    commands = [("analyze", "Analyze a Suricata EVE JSON file")]
    if is_admin:
        commands.extend(
            [
                ("capture", "Start a background Suricata capture"),
                ("stop", "Stop the managed capture"),
            ]
        )
    commands.extend(
        [
            ("help", "Show available commands"),
            ("back", "Return to IntelWall"),
        ]
    )
    display_commands("IntelGuard Commands", commands)
    while True:
        try:
            command = read_command().casefold()
        except EOFError:
            return
        if command in {"back", "exit", "quit"}:
            return
        if command in {"help", "?"}:
            display_commands("IntelGuard Commands", commands)
            continue
        try:
            if command == "analyze":
                _analyze_and_review(
                    is_admin=is_admin,
                    ai_settings=ai_settings,
                    api_key=api_key,
                    api_username=api_username,
                )
            elif command == "capture":
                if not is_admin:
                    console.print("[bold red]Permission denied:[/bold red] administrators only.")
                    continue
                interface = get_text(
                    "Capture interface",
                    hint="Enter a network interface such as eth0. Use a trusted interface on this host.",
                )
                config = get_text(
                    "Suricata configuration",
                    default=str(DEFAULT_CONFIG),
                    hint="Enter a config path or press Enter to use the default.",
                )
                console.print(f"[bold green]Capture started.[/bold green] EVE JSON: {start_capture(interface, config)}")
            elif command == "stop":
                if not is_admin:
                    console.print("[bold red]Permission denied:[/bold red] administrators only.")
                    continue
                console.print(f"[bold green]{stop_capture()}[/bold green]")
            elif command:
                console.print(f"[bold red]Unknown command: {command}.[/bold red] Type 'help' to see available commands.")
        except (OSError, ValueError, RuntimeError) as error:
            console.print(f"[bold red]IntelGuard error:[/bold red] {error}")


def main():
    run_network_analysis()


if __name__ == "__main__":
    main()
