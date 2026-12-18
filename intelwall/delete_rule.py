from .menu import confirm_action, select_option

class Delete:
    def __init__(self, chains):
        """
        Initialize the Delete class with existing chains.
        :param chains: Dictionary containing chains and their rules.
        """
        self.chains = chains

    def delete_chain(self):
        """Delete an existing chain."""
        if not self.chains:
            return "[bold red]No chains found to delete.[/bold red]"
        chain_name = select_option(
            "Delete Chain",
            "Choose a chain to remove.",
            [(name, name) for name in self.chains],
        )
        if chain_name is None:
            return "[yellow]Chain deletion cancelled.[/yellow]"
        if not confirm_action(
            "Confirm Chain Deletion",
            f"Delete chain '{chain_name}' and all rules stored in it?",
            confirm_label="Delete",
        ):
            return "[yellow]Chain deletion cancelled.[/yellow]"
        del self.chains[chain_name]
        return f"[bold green]Chain '{chain_name}' deleted successfully.[/bold green]"

    def delete_rule(self):
        """Delete a rule from an existing chain."""
        if not self.chains:
            return "[bold red]No chains found to delete from.[/bold red]"
        chain_name = select_option(
            "Select Chain",
            "Choose the chain containing the rule.",
            [(name, name) for name in self.chains],
        )
        if chain_name is None:
            return "[yellow]Rule deletion cancelled.[/yellow]"
        rules = self.chains[chain_name]["rules"]
        if not rules:
            return f"[bold red]No rules found in chain '{chain_name}'.[/bold red]"

        rule_index = select_option(
            "Rules in Chain",
            f"Choose a rule to remove from {chain_name}.",
            [(index, str(rule)) for index, rule in enumerate(rules)],
        )
        if rule_index is None:
            return "[yellow]Rule deletion cancelled.[/yellow]"
        rule = rules[rule_index]
        if not confirm_action(
            "Confirm Rule Deletion",
            f"Delete this rule from {chain_name}?\n\n{rule}",
            confirm_label="Delete",
        ):
            return "[yellow]Rule deletion cancelled.[/yellow]"
        rules.pop(rule_index)
        return f"[bold green]Rule '{rule}' deleted successfully from chain '{chain_name}'.[/bold green]"

    def display_chains_and_rules(self):
        """Display all chains and their rules."""
        if not self.chains:
            return "[bold red]No chains or rules found.[/bold red]"

        output = []
        for chain_name, chain_data in self.chains.items():
            output.append(f"\n[bold cyan]Chain: {chain_name}[/bold cyan]")
            output.append(f"  Table: {chain_data['table']}")
            output.append(f"  Hook: {chain_data['hook']}")
            output.append(f"  Priority: {chain_data['priority']}")
            output.append(f"  Policy: {chain_data['policy']}")
            output.append("  Rules:")
            for rule in chain_data["rules"]:
                output.append(f"    - {rule}")
        return "\n".join(output)
