"""Validated, explicitly approved nftables rule application."""

import ipaddress
import json
import subprocess


def render_nft_batch(recommendations, direction):
    """Render recommendation data as a narrow nftables batch without a shell."""
    if direction not in {"input", "output"}:
        raise ValueError("Firewall direction must be input or output.")
    if not recommendations:
        raise ValueError("There are no recommendations to apply.")

    commands = []
    for recommendation in recommendations:
        source = ipaddress.ip_address(recommendation["source_ip"])
        destination = ipaddress.ip_address(recommendation["destination_ip"])
        protocol = recommendation["protocol"]
        port = recommendation["destination_port"]
        action = recommendation["action"]
        if source.version != destination.version:
            raise ValueError("A firewall rule cannot mix IPv4 and IPv6 addresses.")
        if getattr(source, "scope_id", None) or getattr(destination, "scope_id", None):
            raise ValueError("Scoped IPv6 addresses cannot be used in nftables rules.")
        if protocol not in {"tcp", "udp"} or action not in {"accept", "drop"}:
            raise ValueError("Rule protocol or action is not supported.")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Rule destination port must be between 1 and 65535.")

        family = "ip" if source.version == 4 else "ip6"
        commands.append(
            f"add rule inet filter {direction} {family} saddr {source} "
            f"{family} daddr {destination} {protocol} dport {port} "
            f"{action} comment \"intelguard-ai\""
        )
    return "\n".join(commands) + "\n"


def _require_base_chain(direction):
    result = subprocess.run(
        ["nft", "-j", "list", "ruleset"],
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"Could not inspect nftables before applying rules: {detail}")
    try:
        ruleset = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError("nft returned invalid JSON while checking the target chain.") from error
    if not isinstance(ruleset, dict) or not isinstance(ruleset.get("nftables"), list):
        raise RuntimeError("nft returned an unexpected ruleset while checking the target chain.")

    for item in ruleset.get("nftables", []):
        chain = item.get("chain") if isinstance(item, dict) else None
        if (
            isinstance(chain, dict)
            and chain.get("family") == "inet"
            and chain.get("table") == "filter"
            and chain.get("name") == direction
            and chain.get("type") == "filter"
            and chain.get("hook") == direction
        ):
            return
    raise RuntimeError(
        f"The inet filter {direction} base chain was not found; no rules were applied."
    )


def apply_approved_batch(batch, direction, *, human_approved=False):
    """Check a batch with nft first, then apply it as one reviewed transaction."""
    if not human_approved:
        raise PermissionError("A human must approve the complete batch before application.")
    if direction not in {"input", "output"}:
        raise ValueError("Firewall direction must be input or output.")
    if not isinstance(batch, str) or not batch.strip():
        raise ValueError("The nftables batch must not be empty.")
    _require_base_chain(direction)
    checked = subprocess.run(
        ["nft", "-c", "-f", "-"],
        input=batch,
        text=True,
        capture_output=True,
        check=False,
    )
    if checked.returncode:
        detail = checked.stderr.strip() or checked.stdout.strip()
        raise RuntimeError(f"nftables dry-run failed; no rules were applied: {detail}")

    applied = subprocess.run(
        ["nft", "-f", "-"],
        input=batch,
        text=True,
        capture_output=True,
        check=False,
    )
    if applied.returncode:
        detail = applied.stderr.strip() or applied.stdout.strip()
        raise RuntimeError(f"nftables application failed: {detail}")
    return applied.stdout.strip() or "Approved nftables batch applied."
