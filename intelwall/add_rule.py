from .menu import display_panel, get_text, select_option

class Add:
    def __init__(self, chains):
        """
        Initialize the Add class with the user's chains.
        :param chains: Dictionary to store chains and their rules.
        """
        self.chains = chains

    def add_chain(self, table_name=None):
        """Add a new chain."""
        display_panel("Add Chain", "[cyan]Please provide the details for the new chain.[/cyan]", "cyan")
        chain_name = get_text("Chain name", hint="Use a short name without spaces, such as input_custom.")
        hook = get_text("Chain hook", hint="Choose input, output, or forward.")
        priority = get_text("Chain priority", hint="Enter an integer, such as 0 or -1.")
        policy = get_text("Default policy", hint="Choose accept or drop for traffic not matched by a rule.")

        if chain_name in self.chains:
            return f"[red]Chain '{chain_name}' already exists.[/red]"
        else:
            self.chains[chain_name] = {
                "table": table_name,
                "hook": hook,
                "priority": priority,
                "policy": policy,
                "rules": []
            }
            return f"[green]Chain '{chain_name}' added successfully.[/green]"

    def add_rule(self):
        """Add a new rule."""
        display_panel("Add Rule", "[cyan]Please provide the details for the new rule.[/cyan]", "cyan")
        if not self.chains:
            return "[red]No chains exist. Add a chain before creating a rule.[/red]"
        chain_name = select_option(
            "Select Chain",
            "Choose where this rule will be stored.",
            [(name, name) for name in self.chains],
        )
        if chain_name is None:
            return "[yellow]Rule creation cancelled.[/yellow]"

        rule_type = select_option(
            "Rule Type",
            "Choose the kind of rule to create.",
            [
                ("basic", "Basic rule"),
                ("ip", "IP-based rule"),
                ("port", "Port-based rule"),
                ("logging", "Logging and monitoring rule"),
                ("stateful", "Stateful rule"),
                ("rate_limit", "Rate-limiting rule"),
                ("advanced", "Advanced rule"),
            ],
        )
        creators = {
            "basic": self.add_basic_rule,
            "ip": self.add_ip_based_rule,
            "port": self.add_port_based_rule,
            "logging": self.add_logging_rule,
            "stateful": self.add_stateful_rule,
            "rate_limit": self.add_rate_limiting_rule,
            "advanced": self.add_advanced_rule,
        }
        creator = creators.get(rule_type)
        if creator is None:
            return "[yellow]Rule creation cancelled.[/yellow]"
        return creator(chain_name)

    def add_basic_rule(self, chain_name):
        """Add a basic rule."""
        action = get_text("Rule action", hint="Choose accept, drop, or reject.")
        rule = {"type": "basic", "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Basic rule added to chain '{chain_name}'.[/green]"

    def add_ip_based_rule(self, chain_name):
        """Add an IP-based rule."""
        source = get_text("Source address", hint="Enter an IPv4/IPv6 address or CIDR, e.g. 192.0.2.0/24; use any for all.")
        destination = get_text("Destination address", hint="Enter an IPv4/IPv6 address or CIDR, e.g. 198.51.100.10; use any for all.")
        action = get_text("Rule action", hint="Choose accept, drop, or reject.")
        rule = {"type": "ip", "source": source, "destination": destination, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]IP-based rule added to chain '{chain_name}'.[/green]"

    def add_port_based_rule(self, chain_name):
        """Add a port-based rule."""
        protocol = get_text("Protocol", hint="Choose tcp, udp, or a supported protocol name.")
        sport = get_text("Source port", hint="Enter a port number from 1 to 65535, or any.")
        dport = get_text("Destination port", hint="Enter a port number from 1 to 65535, or any.")
        action = get_text("Rule action", hint="Choose accept, drop, or reject.")
        rule = {"type": "port", "protocol": protocol, "sport": sport, "dport": dport, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Port-based rule added to chain '{chain_name}'.[/green]"

    def add_logging_rule(self, chain_name):
        """Add a logging and monitoring rule."""
        log_prefix = get_text("Log prefix", hint="Short label added to matching log entries, e.g. firewall: ")
        log_level = get_text("Log level", hint="Choose a level such as info, warning, or error.")
        rule = {"type": "logging", "log_prefix": log_prefix, "log_level": log_level}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Logging rule added to chain '{chain_name}'.[/green]"

    def add_stateful_rule(self, chain_name):
        """Add a stateful rule."""
        state = get_text("Connection state", hint="Common values include new, established, related, and invalid.")
        action = get_text("Rule action", hint="Choose accept, drop, or reject.")
        rule = {"type": "stateful", "state": state, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Stateful rule added to chain '{chain_name}'.[/green]"

    def add_rate_limiting_rule(self, chain_name):
        """Add a rate-limiting rule."""
        limit = get_text("Rate limit", hint="Use a rate such as 10/second or 5/minute.")
        burst = get_text("Burst limit", hint="Enter the maximum short burst, e.g. 20.")
        action = get_text("Rule action", hint="Choose accept, drop, or reject.")
        rule = {"type": "rate_limit", "limit": limit, "burst": burst, "action": action}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Rate-limiting rule added to chain '{chain_name}'.[/green]"

    def add_advanced_rule(self, chain_name):
        """Add an advanced rule."""
        raw_rule = get_text(
            "Advanced rule expression",
            hint="Enter an nftables expression, e.g. meta l4proto tcp accept.",
        )
        rule = {"type": "advanced", "raw_rule": raw_rule}
        self.chains[chain_name]["rules"].append(rule)
        return f"[green]Advanced rule added to chain '{chain_name}'.[/green]"

    def display_chains_and_rules(self):
        """Display all chains and their rules."""
        if not self.chains:
            return "[red]No chains or rules found.[/red]"

        output = []
        for chain_name, chain_data in self.chains.items():
            output.append(f"\n[cyan]Chain: {chain_name}[/cyan]")
            output.append(f"  Table: {chain_data['table']}")
            output.append(f"  Hook: {chain_data['hook']}")
            output.append(f"  Priority: {chain_data['priority']}")
            output.append(f"  Policy: {chain_data['policy']}")
            output.append("  Rules:")
            for rule in chain_data["rules"]:
                output.append(f"    - {rule}")
        return "\n".join(output)


