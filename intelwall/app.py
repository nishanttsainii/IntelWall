"""IntelWall command-line application."""

import hmac
import sqlite3

from rich.console import Console
from rich.table import Table

from .ai import (
    DEFAULT_COMPATIBLE_BASE_URL,
    DEFAULT_MODEL,
    DEFAULT_OLLAMA_URL,
    validate_model_settings,
)
from .auth import Account, PASSWORD_MIN_LENGTH, UserStore
from .credentials import CredentialStoreUnavailable, delete_api_key, get_api_key, set_api_key
from .menu import (
    confirm_action,
    display_commands,
    display_panel,
    get_password,
    get_text,
    read_command,
    select_option,
)
from .add_rule import Add
from .modify_rule import Modify
from .delete_rule import Delete
from .review_rules import ReviewAndAnalyse
from .intelboard import load_applied_rules, load_recent_alerts

NFTABLES_TABLES = ["filter", "nat", "mangle", "raw", "security"]


class User:
    def __init__(self, account: Account, store: UserStore, ai_settings=None, api_key=None):
        self.username = account.username
        self.role = account.role
        self.store = store
        self.data = store.load_profile(self.username)
        self.ai_settings = ai_settings or store.get_ai_settings(self.username)
        self.api_key = api_key

    def save_user_data(self):
        """Save this account's firewall policies in SQLite."""
        self.store.save_profile(self.username, self.data)


def configure_ai(store: UserStore, username: str):
    """Configure a local model or an explicitly consented compatible API."""
    current = store.get_ai_settings(username)
    has_current_settings = store.has_ai_settings(username)

    def keep_current():
        if not has_current_settings:
            store.save_ai_settings(username, validate_model_settings(current))
        return current, None

    while True:
        provider = select_option(
            "AI Provider",
            "Choose where IntelGuard sends its summarized traffic analysis.",
            [
                ("ollama", "Local Ollama — traffic summaries remain on this host"),
                ("openai-compatible", "OpenAI-compatible API — requires an API key"),
                ("back", "Keep the current configuration"),
            ],
            default=current["provider"],
        )
        if provider in {None, "back"}:
            return keep_current()

        if provider == "ollama":
            ollama_defaults = current if current["provider"] == "ollama" else {
                "base_url": DEFAULT_OLLAMA_URL,
                "model": DEFAULT_MODEL,
            }
            base_url = get_text(
                "Ollama URL",
                default=ollama_defaults["base_url"],
                hint="Use a local Ollama URL, such as http://127.0.0.1:11434.",
            )
            model = get_text(
                "Ollama model",
                default=ollama_defaults["model"],
                hint="Enter a model installed in your local Ollama instance.",
            )
            try:
                settings = validate_model_settings(
                    {
                        "provider": provider,
                        "base_url": base_url,
                        "model": model,
                        "remote_data_consent": False,
                    }
                )
            except ValueError as error:
                display_panel("Invalid AI Configuration", str(error), "red")
                continue
            store.save_ai_settings(username, settings)
            key_status = ""
            if current["provider"] == "openai-compatible":
                try:
                    delete_api_key(username)
                except CredentialStoreUnavailable:
                    key_status = "\nThe previous API key could not be removed from the OS credential store."
            display_panel(
                "AI Configuration Saved",
                f"Provider: local Ollama\nModel: {settings['model']}{key_status}",
                "green",
            )
            return settings, None

        base_url = get_text(
            "API base URL",
            default=(
                current["base_url"]
                if current["provider"] == "openai-compatible"
                else DEFAULT_COMPATIBLE_BASE_URL
            ),
            hint="Use an HTTPS OpenAI-compatible API URL. HTTP is allowed only for loopback hosts.",
        )
        model = get_text(
            "Model identifier",
            default=(
                current["model"]
                if current["provider"] == "openai-compatible"
                else ""
            ),
            hint="Enter the model ID supported by your selected API provider.",
        )
        try:
            settings = validate_model_settings(
                {
                    "provider": provider,
                    "base_url": base_url,
                    "model": model,
                    "remote_data_consent": True,
                }
            )
        except ValueError as error:
            display_panel("Invalid AI Configuration", str(error), "red")
            continue

        if not confirm_action(
            "External AI Data Disclosure",
            f"Endpoint: {settings['base_url']}\nModel: {settings['model']}\n\n"
            "IntelWall will send summarized source/destination IP addresses, ports, protocols, "
            "event counts, and alert signatures/categories to the configured provider. The "
            "provider's own retention and privacy terms apply. No raw EVE records or API key "
            "are included in the analysis prompt.",
            confirm_label="Continue to API key setup",
        ):
            return keep_current()

        api_key = get_password(
            "AI provider API key",
            hint="Input is hidden and the key is not stored in SQLite.",
        )
        if not api_key.strip():
            display_panel("AI Configuration Cancelled", "An API key is required for this provider.", "yellow")
            continue

        store.save_ai_settings(username, settings)
        try:
            set_api_key(username, api_key)
            key_status = "API key saved in the operating-system credential store."
        except CredentialStoreUnavailable:
            key_status = "Secure credential storage is unavailable; the API key will need to be entered again."
        display_panel(
            "AI Configuration Saved",
            f"Provider: OpenAI-compatible API\nEndpoint: {settings['base_url']}\n"
            f"Model: {settings['model']}\n{key_status}",
            "green",
        )
        return settings, api_key


def _load_user_ai(account: Account, store: UserStore):
    settings = store.get_ai_settings(account.username)
    api_key = None
    if settings["provider"] == "openai-compatible":
        try:
            api_key = get_api_key(account.username)
        except CredentialStoreUnavailable:
            display_panel(
                "API Key Required",
                "The operating-system credential store is unavailable. IntelGuard will request "
                "the API key when remote analysis is selected.",
                "yellow",
            )
    return User(account, store, settings, api_key)


def display_welcome_status():
    """Show a concise live overview before requesting account credentials."""
    try:
        rules = load_applied_rules()
        rule_count = str(len(rules))
        rule_status = "green"
    except (OSError, RuntimeError) as error:
        rule_count = "Unavailable"
        rule_status = "yellow"

    try:
        alerts, alert_warning = load_recent_alerts()
        alert_count = str(sum(alert["occurrences"] for alert in alerts))
        alert_status = "yellow" if alert_count != "0" else "green"
    except (OSError, RuntimeError) as error:
        alert_count = "Unavailable"
        alert_status = "yellow"

    display_panel(
        "WELCOME TO INTELWALL",
        "[bold bright_cyan]Active nftables rules:[/bold bright_cyan] "
        f"[bold {rule_status}]{rule_count}[/bold {rule_status}]\n"
        "[bold bright_cyan]Recent Suricata alerts:[/bold bright_cyan] "
        f"[bold {alert_status}]{alert_count}[/bold {alert_status}]",
        "bright_blue",
    )


def _confirmed_password():
    while True:
        password = get_password("Password", hint="Use at least 12 characters.")
        confirmation = get_password("Confirm password", hint="Enter the same password again.")
        if hmac.compare_digest(password, confirmation):
            if len(password) >= PASSWORD_MIN_LENGTH:
                return password
            display_panel(
                "Password Too Short",
                f"Choose a password with at least {PASSWORD_MIN_LENGTH} characters.",
                "red",
            )
            continue
        display_panel("Password Mismatch", "The passwords did not match. Try again.", "red")


def authenticate_user() -> User | None:
    """Set up the first administrator or authenticate a stored account."""
    store = UserStore()
    display_welcome_status()
    if not store.has_users():
        access = select_option(
            "Choose Access",
            "Welcome! Select the access type you need.",
            [
                ("admin", "Administrator — create accounts and approve firewall rules"),
                ("back", "Exit IntelWall"),
            ],
        )
        if access in {None, "back"}:
            return None
        display_panel(
            "Initialize IntelWall",
            "Create the initial administrator credentials. This account can manage users, "
            "policies, and firewall approvals.",
            "bright_blue",
        )
        while True:
            username = get_text(
                "Administrator username",
                default="admin",
                hint="Use letters, numbers, dots, underscores, or hyphens.",
            )
            if username.casefold() in {"exit", "quit"}:
                return None
            password = _confirmed_password()
            try:
                account = store.bootstrap_admin(username, password)
            except ValueError as error:
                display_panel("Setup Error", str(error), "red")
                continue
            settings, api_key = configure_ai(store, account.username)
            display_panel(
                "Administrator Account Created",
                f"Account: [bold]{account.username}[/bold]\nRole: Administrator\n"
                f"AI provider: {settings['provider']}",
                "green",
            )
            return User(account, store, settings, api_key)

    while True:
        access = select_option(
            "Choose Access",
            "Welcome back. Select the access type for this session.",
            [
                ("user", "Standard user — analyze and review saved policies"),
                ("admin", "Administrator — manage accounts and approve firewall rules"),
                ("back", "Exit IntelWall"),
            ],
        )
        if access in {None, "back"}:
            return None
        display_panel(
            "Authentication Required",
            f"Sign in with an IntelWall {'administrator' if access == 'admin' else 'standard user'} account.",
            "bright_blue",
        )
        username = get_text(
            "Account",
            hint="Enter your IntelWall account name, or type exit to close the console.",
        )
        if username.casefold() in {"exit", "quit"}:
            return None
        password = get_password("Password")
        account = store.authenticate(username, password)
        if account is None:
            display_panel("Authentication Failed", "The supplied credentials were not accepted.", "red")
            continue
        if account.role != access:
            display_panel(
                "Access Type Mismatch",
                f"The account '{account.username}' is registered as "
                f"{'an administrator' if account.role == 'admin' else 'a standard user'}, "
                "not as the selected access type. Choose the matching access type.",
                "yellow",
            )
            continue
        role_name = "Administrator" if account.role == "admin" else "Standard user"
        if not store.has_ai_settings(account.username):
            settings, api_key = configure_ai(store, account.username)
            authenticated_user = User(account, store, settings, api_key)
        else:
            authenticated_user = _load_user_ai(account, store)
        display_panel(
            "Authentication Successful",
            f"Account: [bold]{account.username}[/bold]\nRole: {role_name}",
            "green",
        )
        return authenticated_user


def add_user(store: UserStore) -> None:
    """Create an account from the administrator command prompt."""
    while True:
        username = get_text(
            "New username",
            hint="Use 1–32 letters, numbers, dots, underscores, or hyphens.",
        )
        if username.casefold() in {"back", "cancel"}:
            return
        role = select_option(
            "Account Role",
            "Choose the access level for this account.",
            [
                ("user", "Standard user — analyze and manage saved policies"),
                ("admin", "Administrator — may approve firewall rule batches"),
                ("back", "Cancel account creation"),
            ],
        )
        if role is None:
            return
        password = _confirmed_password()
        try:
            account = store.create_user(username, password, role)
        except ValueError as error:
            display_panel("Account Not Created", str(error), "red")
            continue
        role_name = "Administrator" if role == "admin" else "Standard user"
        display_panel(
            "Account Created",
            f"[bold]{account.username}[/bold] was created as a {role_name.lower()}.",
            "green",
        )
        return


def display_users(store: UserStore) -> None:
    """Show account names and roles without exposing authentication data."""
    table = Table(title="IntelWall Accounts", border_style="bright_blue")
    table.add_column("Username", style="bold bright_cyan")
    table.add_column("Role", style="white")
    table.add_column("Created", style="dim")
    for account in store.list_users():
        role_style = "bright_magenta" if account["role"] == "admin" else "green"
        table.add_row(
            account["username"],
            f"[{role_style}]{account['role']}[/{role_style}]",
            account["created_at"],
        )
    Console().print(table)


def manage_groups(store: UserStore) -> None:
    """Provide administrator-only group and membership management."""
    while True:
        action = select_option(
            "Group Management",
            "Groups organize accounts but do not grant administrator privileges.",
            [
                ("add", "Create a group"),
                ("list", "List groups and members"),
                ("member-add", "Add a user to a group"),
                ("member-remove", "Remove a user from a group"),
                ("back", "Return to the IntelWall console"),
            ],
        )
        if action in {None, "back"}:
            return
        if action == "add":
            name = get_text("Group name", hint="Use 1–32 letters, numbers, dots, underscores, or hyphens.")
            if name.casefold() in {"back", "cancel"}:
                continue
            try:
                store.create_group(name)
            except ValueError as error:
                display_panel("Group Not Created", str(error), "red")
            else:
                display_panel("Group Created", f"Created group [bold]{name}[/bold].", "green")
        elif action == "list":
            groups = store.list_groups()
            table = Table(title="IntelWall Groups", border_style="bright_blue")
            table.add_column("Group", style="bold bright_cyan")
            table.add_column("Members")
            table.add_column("Created", style="dim")
            for group in groups:
                table.add_row(group["name"], ", ".join(group["members"]) or "—", group["created_at"])
            Console().print(table)
        else:
            username = get_text("Username", hint="Enter an existing IntelWall account.")
            group_name = get_text("Group name", hint="Enter an existing group.")
            try:
                if action == "member-add":
                    store.add_user_to_group(username, group_name)
                    display_panel("Membership Added", f"Added [bold]{username}[/bold] to [bold]{group_name}[/bold].", "green")
                else:
                    store.remove_user_from_group(username, group_name)
                    display_panel("Membership Removed", f"Removed [bold]{username}[/bold] from [bold]{group_name}[/bold].", "green")
            except ValueError as error:
                display_panel("Membership Unchanged", str(error), "red")


def choose_table():
    """Choose a firewall table by typing its name."""
    return select_option(
        "Firewall Tables",
        "Choose the nftables table to manage.",
        [(table, table) for table in NFTABLES_TABLES],
    )

def manage_table(user, table_name):
    """Manage the selected table for the user."""
    add = Add(user.data["chains"])
    modify = Modify(user.data["chains"])
    delete = Delete(user.data["chains"])
    review_and_analyse = ReviewAndAnalyse(user.data["chains"])

    while True:
        choice = select_option(
            f"Manage {table_name}",
            "Choose a firewall policy action.",
            [
                ("add", "Add chains and rules"),
                ("delete", "Delete chains and rules"),
                ("modify", "Modify chains and rules"),
                ("review", "Review and analyze policies"),
                ("back", "Back to tables"),
            ] if user.role == "admin" else [
                ("review", "Review or analyze saved policies"),
                ("back", "Back to tables"),
            ],
        )
        if choice == "add":
            manage_add(add, table_name)
        elif choice == "delete":
            manage_delete(delete, table_name)
        elif choice == "modify":
            manage_modify(modify, table_name)
        elif choice == "review":
            manage_review_and_analyse(review_and_analyse, table_name)
        elif choice in {None, "back"}:
            if user.role == "admin":
                user.save_user_data()
            return

def manage_add(add, table_name):
    """Manage adding chains and rules."""
    while True:
        choice = select_option(
            "Add Policies and Rules",
            f"Choose what to add to the {table_name} table.",
            [
                ("chain", "Add chain"),
                ("rule", "Add rule"),
                ("back", "Back"),
            ],
        )
        if choice == "chain":
            display_panel("Add Chain", f"Adding a new chain to the '{table_name}' table.", "cyan")
            output = add.add_chain(table_name)
            display_panel("Add Chain Output", output, "green")
        elif choice == "rule":
            display_panel("Add Rule", f"Adding a new rule to the '{table_name}' table.", "cyan")
            output = add.add_rule()
            display_panel("Add Rule Output", output, "green")
        elif choice in {None, "back"}:
            return

def manage_delete(delete, table_name):
    """Manage deleting chains and rules."""
    while True:
        choice = select_option(
            "Delete Policies and Rules",
            f"Choose what to delete from the {table_name} table.",
            [
                ("chain", "Delete chain"),
                ("rule", "Delete rule"),
                ("back", "Back"),
            ],
        )
        if choice == "chain":
            display_panel("Delete Chain", f"Deleting a chain from the '{table_name}' table.", "cyan")
            output = delete.delete_chain()
            display_panel("Delete Chain Output", output, "green")
        elif choice == "rule":
            display_panel("Delete Rule", f"Deleting a rule from the '{table_name}' table.", "cyan")
            output = delete.delete_rule()
            display_panel("Delete Rule Output", output, "green")
        elif choice in {None, "back"}:
            return

def manage_modify(modify, table_name):
    """Manage modifying chains and rules."""
    while True:
        choice = select_option(
            "Modify Policies and Rules",
            f"Choose what to modify in the {table_name} table.",
            [
                ("chain", "Modify chain"),
                ("rule", "Modify rule"),
                ("back", "Back"),
            ],
        )
        if choice == "chain":
            display_panel("Modify Chain", f"Modifying a chain in the table '{table_name}'.", "cyan")
            output = modify.modify_chain()
            display_panel("Modify Chain Output", output, "green")
        elif choice == "rule":
            display_panel("Modify Rule", f"Modifying a rule in the table '{table_name}'.", "cyan")
            output = modify.modify_rule()
            display_panel("Modify Rule Output", output, "green")
        elif choice in {None, "back"}:
            return

def manage_review_and_analyse(review_and_analyse, table_name):
    """Manage reviewing and analyzing chains and rules."""
    while True:
        choice = select_option(
            "Review and Analyse Policies and Rules",
            f"Review saved policies in the {table_name} table.",
            [
                ("review", "Review chains and rules"),
                ("analyze", "Analyze chains and rules"),
                ("back", "Back"),
            ],
        )
        if choice == "review":
            display_panel("Review Chains and Rules", f"Reviewing chains and rules in the table '{table_name}'.", "cyan")
            output = review_and_analyse.review_chains_and_rules()
            display_panel("Review Chains and Rules Output", output, "cyan")
        elif choice == "analyze":
            display_panel("Analyze Chains and Rules", f"Analyzing chains and rules in the table '{table_name}'.", "cyan")
            output = review_and_analyse.analyse_chains_and_rules()
            display_panel("Analyze Chains and Rules Output", output, "cyan")
        elif choice in {None, "back"}:
            return

def main():
    """Run IntelWall's command prompt."""
    display_panel(
        "INTELWALL | FIREWALL OPERATIONS CONSOLE",
        "[bold bright_cyan]Manage firewall policies, analyze network behavior, and inspect active rules.[/bold bright_cyan]\n\n"
        "[dim]Type 'help' to see commands. Open a workspace with 'use <workspace>'.[/dim]",
        "bright_blue",
    )
    try:
        user = authenticate_user()
    except EOFError:
        print()
        return
    except (OSError, sqlite3.Error, ValueError) as error:
        display_panel("Account Database Error", str(error), "red")
        return
    if user is None:
        return

    while True:
        try:
            command = read_command().casefold()
            if command in {"help", "?"}:
                wallmin_description = (
                    "Manage saved firewall policies"
                    if user.role == "admin"
                    else "Review saved firewall policies"
                )
                commands = [
                    ("use wallmin", wallmin_description),
                    ("use intelguard", "Analyze network behavior"),
                    ("use intelboard", "View active firewall rules and alerts"),
                    ("ai configure", "Select an AI provider and model"),
                    ("help", "Show this command reference"),
                    ("exit", "Exit IntelWall"),
                ]
                if user.role == "admin":
                    commands.extend(
                        [
                            ("user add", "Create a user or administrator account"),
                            ("user list", "List registered accounts"),
                            ("group", "Manage groups and memberships"),
                        ]
                    )
                display_commands("IntelWall Commands", commands)
            elif command in {"exit", "quit"}:
                return
            elif command == "ai configure":
                previous_provider = user.ai_settings["provider"]
                settings, api_key = configure_ai(user.store, user.username)
                user.ai_settings = settings
                if api_key is not None or settings["provider"] != previous_provider:
                    user.api_key = api_key
            elif command in {"user add", "user list", "group"}:
                if user.role != "admin":
                    display_panel(
                        "Permission Denied",
                        "Only an IntelWall administrator can manage accounts and groups.",
                        "red",
                    )
                elif command == "user add":
                    add_user(user.store)
                elif command == "group":
                    manage_groups(user.store)
                else:
                    if command == "user list":
                        display_users(user.store)
            else:
                parts = command.split(maxsplit=1)
                workspace = parts[1] if len(parts) == 2 and parts[0] == "use" else command
                if workspace == "wallmin":
                    table_name = choose_table()
                    if table_name is not None:
                        manage_table(user, table_name)
                elif workspace == "intelguard":
                    from .intelguard import run_network_analysis
                    run_network_analysis(
                        is_admin=user.role == "admin",
                        ai_settings=user.ai_settings,
                        api_key=user.api_key,
                        api_username=user.username,
                    )
                elif workspace == "intelboard":
                    from .intelboard import run_dashboard
                    run_dashboard()
                elif command:
                    display_panel(
                        "Unknown Command",
                        f"[bold]{command}[/bold] is not recognized. Type [bold]help[/bold] to see available commands.",
                        "red",
                    )
        except EOFError:
            print()
            return
        except sqlite3.Error as error:
            display_panel("Account Database Error", str(error), "red")

if __name__ == "__main__":
    main()

