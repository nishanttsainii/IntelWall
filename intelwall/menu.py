"""Command-line prompts shared by IntelWall features."""

import getpass

from rich.align import Align
from rich.box import SIMPLE_HEAVY
from rich.console import Console
from rich.panel import Panel
from rich.table import Table


console = Console()


def display_panel(title, content, color):
    """Display a framed message in the terminal."""
    console.print(
        Panel(
            Align.left(content),
            title=f"[bold {color}]{title}[/bold {color}]",
            border_style=color,
        )
    )


def display_commands(title, commands):
    """Render a colored command reference table."""
    table = Table(title=title, box=SIMPLE_HEAVY, border_style="bright_blue")
    table.add_column("Command", style="bold bright_cyan")
    table.add_column("Description", style="white")
    for command, description in commands:
        table.add_row(command, description)
    console.print(table)


def read_command(help_callback=None):
    """Read a command, showing context help when a callback is provided."""
    while True:
        console.print(
            "[bold bright_cyan]intelwall[/bold bright_cyan] "
            "[bold bright_green]>[/bold bright_green] ",
            end="",
        )
        command = input().strip()
        if command.casefold() in {"help", "?"} and help_callback is not None:
            help_callback()
            continue
        return command


def get_password(prompt_text, hint=""):
    """Read a password without echoing it to the terminal."""
    while True:
        console.print(f"\n[bold bright_cyan]{prompt_text}[/bold bright_cyan]")
        if hint:
            console.print(f"[dim]{hint}[/dim]")
        console.print("[dim]Password input is hidden. Type 'help' for this prompt's guidance.[/dim]")
        console.print(
            "[bold bright_cyan]intelwall[/bold bright_cyan] "
            "[bold bright_green]>[/bold bright_green] ",
            end="",
        )
        password = getpass.getpass("")
        if password.casefold() not in {"help", "?"}:
            return password
        display_panel(
            f"{prompt_text} Help",
            hint or "Enter the password for this account. The value is not displayed while typing.",
            "bright_blue",
        )


def get_text(prompt_text, default="", hint=""):
    """Show an input label and guidance, then read a value."""
    console.print(f"\n[bold bright_cyan]{prompt_text}[/bold bright_cyan]")
    if hint:
        console.print(f"[dim]{hint}[/dim]")
    if default:
        console.print(f"[dim]Default: {default} (press Enter to keep it).[/dim]")
    console.print("[dim]Type 'help' for guidance on this input.[/dim]")

    def show_help():
        help_text = hint or f"Enter a value for {prompt_text.lower()}."
        if default:
            help_text += f"\nPress Enter to use the default: {default}."
        display_panel(f"{prompt_text} Help", help_text, "bright_blue")

    answer = read_command(show_help)
    return answer.strip() or default


def select_option(title, message, options, default=None):
    """Prompt for an option by its command or label; return None for back/cancel."""
    if not options:
        raise ValueError("A command prompt requires at least one option.")

    console.print(
        Panel(
            f"{message}\n[dim]Type a command below. Enter 'back' to return.[/dim]",
            title=f"[bold bright_cyan]{title}[/bold bright_cyan]",
            border_style="bright_blue",
        )
    )
    table = Table(box=SIMPLE_HEAVY, border_style="bright_blue", show_header=False)
    table.add_column("Command", style="bold bright_cyan")
    table.add_column("Description", style="white")
    for value, label in options:
        table.add_row(str(value), label)
    console.print(table)

    def show_help():
        display_panel(
            f"{title} Help",
            f"{message}\nType one of the commands in the table. Enter 'back' to return.",
            "bright_blue",
        )
        console.print(table)

    valid_values = {value for value, _ in options}
    selected_default = default if default in valid_values else None
    while True:
        answer = read_command(show_help)
        command = answer.casefold()
        if command in {"back", "cancel"}:
            return None
        if not answer and selected_default is not None:
            return selected_default
        for value, label in options:
            if command in {str(value).casefold(), label.casefold()}:
                return value
        console.print("[bold red]Unknown command.[/bold red] Type 'help' for guidance or 'back' to return.")


def confirm_action(title, message, confirm_label="Confirm"):
    """Require an explicit yes before continuing with a consequential action."""
    confirmation_help = f"{message}\n\nType 'yes' to {confirm_label.lower()} or 'no' to cancel."
    display_panel(
        title,
        f"{message}\n\n[bold yellow]Type 'yes' to {confirm_label.lower()} or 'no' to cancel.[/bold yellow]",
        "yellow",
    )

    def show_help():
        display_panel(f"{title} Help", confirmation_help, "yellow")

    while True:
        answer = read_command(show_help).casefold()
        if answer in {"yes", "no"}:
            return answer == "yes"
        console.print("[bold red]Please type 'yes' or 'no'.[/bold red]")
