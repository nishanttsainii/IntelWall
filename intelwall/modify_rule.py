from .menu import get_text, select_option

class Modify:
    def __init__(self, chains):
        """
        Initialize the Modify class with existing chains.
        :param chains: Dictionary containing chains and their rules.
        """
        self.chains = chains

    def modify_chain(self):
        """Modify an existing chain."""
        if not self.chains:
            return "[bold red]No chains found to modify.[/bold red]"
        chain_name = select_option(
            "Select Chain",
            "Choose a chain to modify.",
            [(name, name) for name in self.chains],
        )
        if chain_name is None:
            return "[yellow]Chain modification cancelled.[/yellow]"

        attribute = select_option(
            "Modify Chain Options",
            f"Choose an attribute to change in {chain_name}.",
            [
                ("table", "Table"),
                ("hook", "Hook"),
                ("priority", "Priority"),
                ("policy", "Policy"),
            ],
        )
        if attribute is None:
            return "[yellow]Chain modification cancelled.[/yellow]"
        if attribute == "table":
            new_table = get_text("New table name", hint="Common nftables tables include filter, nat, and mangle.")
            self.chains[chain_name]["table"] = new_table
            return f"[bold green]Table for chain '{chain_name}' updated to '{new_table}'.[/bold green]"
        elif attribute == "hook":
            new_hook = get_text("New chain hook", hint="Choose input, output, or forward.")
            self.chains[chain_name]["hook"] = new_hook
            return f"[bold green]Hook for chain '{chain_name}' updated to '{new_hook}'.[/bold green]"
        elif attribute == "priority":
            new_priority = get_text("New chain priority", hint="Enter an integer, such as 0 or -1.")
            self.chains[chain_name]["priority"] = new_priority
            return f"[bold green]Priority for chain '{chain_name}' updated to '{new_priority}'.[/bold green]"
        elif attribute == "policy":
            new_policy = get_text("New default policy", hint="Choose accept or drop.")
            self.chains[chain_name]["policy"] = new_policy
            return f"[bold green]Policy for chain '{chain_name}' updated to '{new_policy}'.[/bold green]"

    def modify_rule(self):
        """Modify a rule in an existing chain."""
        if not self.chains:
            return "[bold red]No chains found to modify.[/bold red]"
        chain_name = select_option(
            "Select Chain",
            "Choose the chain containing the rule.",
            [(name, name) for name in self.chains],
        )
        if chain_name is None:
            return "[yellow]Rule modification cancelled.[/yellow]"
        rules = self.chains[chain_name]["rules"]
        if not rules:
            return f"[bold red]No rules found in chain '{chain_name}'.[/bold red]"

        rule_index = select_option(
            "Rules in Chain",
            f"Choose a rule to modify in {chain_name}.",
            [(index, str(rule)) for index, rule in enumerate(rules)],
        )
        if rule_index is None:
            return "[yellow]Rule modification cancelled.[/yellow]"
        rule = rules[rule_index]
        attribute = select_option(
            "Modify Rule",
            "Choose the rule field to change.",
            [
                ("source", "Source"),
                ("destination", "Destination"),
                ("protocol", "Protocol"),
                ("ports", "Ports"),
                ("action", "Action"),
            ],
        )
        if attribute is None:
            return "[yellow]Rule modification cancelled.[/yellow]"
        if attribute == "source":
            new_source = get_text(
                "New source address",
                hint="Enter an IPv4/IPv6 address or CIDR, e.g. 192.0.2.0/24; use any for all.",
            )
            rule["source"] = new_source
            return f"[bold green]Source for rule updated to '{new_source}'.[/bold green]"
        elif attribute == "destination":
            new_destination = get_text(
                "New destination address",
                hint="Enter an IPv4/IPv6 address or CIDR, e.g. 198.51.100.10; use any for all.",
            )
            rule["destination"] = new_destination
            return f"[bold green]Destination for rule updated to '{new_destination}'.[/bold green]"
        elif attribute == "protocol":
            new_protocol = get_text("New protocol", hint="Choose tcp, udp, or a supported protocol name.")
            rule["protocol"] = new_protocol
            return f"[bold green]Protocol for rule updated to '{new_protocol}'.[/bold green]"
        elif attribute == "ports":
            new_ports = get_text("New port", hint="Enter a port number from 1 to 65535.")
            rule["ports"] = new_ports
            return f"[bold green]Ports for rule updated to '{new_ports}'.[/bold green]"
        elif attribute == "action":
            new_action = get_text("New rule action", hint="Choose accept, drop, or reject.")
            rule["action"] = new_action
            return f"[bold green]Action for rule updated to '{new_action}'.[/bold green]"

    def display_chains_and_rules(self):
        """Display all chains and their rules."""
        if not self.chains:
            return "No chains or rules found."

        output = []
        for chain_name, chain_data in self.chains.items():
            output.append(f"\nChain: {chain_name}")
            output.append(f"  Table: {chain_data['table']}")
            output.append(f"  Hook: {chain_data['hook']}")
            output.append(f"  Priority: {chain_data['priority']}")
            output.append(f"  Policy: {chain_data['policy']}")
            output.append("  Rules:")
            for rule in chain_data["rules"]:
                output.append(f"    - {rule}")
        return "\n".join(output)
