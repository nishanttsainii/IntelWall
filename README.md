# IntelWall

IntelWall is a Linux-first firewall operations framework with an interactive CLI, local account database, network-analysis workflow, explicit human approval, and a read-only terminal dashboard. Its console is organized around workspaces so operators can discover and use features from one prompt.

> **Platform status:** Linux with nftables is the only supported enforcement platform today. Windows and macOS support are future work, not implemented features.

## Install and start

Requires Python 3.10 or newer. On Linux distributions that mark system Python as externally managed, install into a virtual environment:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m intelwall
```

If `python3 -m venv` reports that `ensurepip` is unavailable on Debian/Kali, install the matching venv package (for Python 3.14, `sudo apt install python3.14-venv`; on some releases, `python3-venv`) and retry. IntelWall can still start with local Ollama if `keyring` is unavailable, but API keys will only be held for the current session and must be re-entered for later sessions.

On first launch, create the initial administrator account and select an AI provider/model. On later launches, authenticate with that account or one created by an administrator. The main prompt accepts `help`, `use <workspace>`, and `exit`:

At startup, IntelWall first shows a welcome status with the number of active nftables rules and recent Suricata alerts, then asks you to choose administrator or standard-user access. The selected access type must match the role stored for the authenticated account.

```text
intelwall > help
intelwall > use wallmin
intelwall > use intelguard
intelwall > use intelboard
```

Each workspace has its own command list. Enter `back` to return to the main console. `help` or `?` also works at input, selection, password, and confirmation prompts.

## Workspaces

| Workspace | Purpose |
| --- | --- |
| `wallmin` | Create and manage saved firewall policy drafts, or review and analyze policies. Drafts are stored per user in SQLite; this workspace does not apply them to the kernel. |
| `intelguard` | Summarize Suricata EVE events, request constrained analysis from your configured model, inspect proposed rules, and—with administrator permission plus explicit approval—apply the reviewed batch. Administrators can also start/stop IntelWall-managed Suricata capture. |
| `intelboard` | Read-only terminal dashboard of the active nftables ruleset and recent Suricata alerts. Use `refresh` to reload both views. |

### IntelGuard workflow

1. Provide a Suricata `eve.json` path and select inbound (`input`) or outbound (`output`) traffic.
2. IntelWall counts observed TCP/UDP flows and alerts, and does not request model analysis unless flows meet its repeated-observation threshold.
3. IntelWall supports local Ollama by default and user-configured OpenAI-compatible APIs. Before each remote request, the CLI discloses the data that will be sent and requires confirmation.
4. IntelWall validates recommendations against observed tuples and supported addresses, ports, protocols, and actions.
5. Review the rationale and rendered nftables batch. An administrator must type `yes`; IntelWall checks that the target base chain exists, performs an nftables dry run, and applies the batch only if the check succeeds.

The target is an existing `inet filter input` or `inet filter output` base chain. Application still requires the operating system to grant the IntelWall process sufficient nftables permissions. IntelWall never invokes `sudo`. Changes affect the active ruleset and are **not persisted across reboot**.

Use `ai configure` from the main console to change providers or models. For OpenAI-compatible APIs, enter the provider's HTTPS base URL, model ID, and API key. The endpoint must support `/chat/completions` and JSON-object responses. HTTP is accepted only for loopback endpoints. IntelWall stores provider preferences in SQLite but stores API keys only in the operating-system credential store; if that store is unavailable, the key is requested when analysis runs and is not saved.

Remote requests include summarized source/destination IP addresses, ports, protocols, event counts, and alert signatures/categories. They do not include raw EVE records or the API key in the prompt. The selected provider's privacy, logging, and retention terms apply. Keep Ollama as the provider if telemetry must remain on the host. For an unconfigured account, set `INTELGUARD_OLLAMA_MODEL` (default: `llama3.2`) or `INTELGUARD_OLLAMA_URL` (default: `http://127.0.0.1:11434`) to change the initial local defaults. IntelBoard reads recent alerts from `/var/log/suricata/eve.json` by default; set `INTELWALL_EVE_PATH` to use another local EVE log. The dashboard reads at most the last 1 MB of that log.

## Accounts, RBAC, and groups

IntelWall stores accounts and saved policies in a local SQLite database:

- `$XDG_DATA_HOME/intelwall/intelwall.sqlite3`, or
- `~/.local/share/intelwall/intelwall.sqlite3` when `XDG_DATA_HOME` is unset.

The application creates a private database directory and restricts database file permissions. Passwords must be at least 12 characters and are stored as salted PBKDF2-HMAC-SHA256 hashes. The initial administrator is created only while the account database is empty. The account name `root` has no special privilege; the stored role is authoritative.

| Capability | Standard user | Administrator |
| --- | :---: | :---: |
| View active rules and recent alerts | Yes | Yes |
| Analyze Suricata data and review saved policies | Yes | Yes |
| Edit saved WallMin policy drafts | No | Yes |
| Start/stop managed Suricata capture | No | Yes |
| Approve and apply generated firewall rules | No | Yes |
| Create accounts and manage groups | No | Yes |

Administrators can use `user add` and `user list`. The `group` command opens group management for creating groups and adding/removing members. Groups organize accounts; membership **does not grant or change roles**. Only the stored administrator role grants write/approval capabilities.

IntelWall roles control access through the application; they do not grant Linux privileges or protect against an operating-system administrator who can modify the local database or run firewall tools directly. Use normal host account protections and backups for the database.

## Development

Run the test suite with:

```sh
python3 -m unittest discover -s tests -v
```

Key modules: `intelwall/app.py` (console and role-specific commands), `intelwall/auth.py` (SQLite accounts, roles, and groups), `intelwall/intelguard.py` (analysis and approval flow), `intelwall/firewall.py` (validated nftables operations), and `intelwall/intelboard.py` (read-only dashboard).

See [FUTURE_WORK.md](./FUTURE_WORK.md) for planned capabilities. Central management, durable firewall changes, Windows/macOS support, and a web dashboard are not part of the current implementation.
