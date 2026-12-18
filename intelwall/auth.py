"""Local SQLite accounts and policy profiles for IntelWall."""

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


PASSWORD_ITERATIONS = 310_000
PASSWORD_MIN_LENGTH = 12
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,32}$")


@dataclass(frozen=True)
class Account:
    username: str
    role: str


def default_database_path():
    """Return the per-user data path for IntelWall's SQLite database."""
    configured_data_home = os.environ.get("XDG_DATA_HOME")
    data_home = (
        Path(configured_data_home).expanduser()
        if configured_data_home
        else Path.home() / ".local" / "share"
    )
    if not data_home.is_absolute():
        raise ValueError("XDG_DATA_HOME must be an absolute path.")
    return data_home / "intelwall" / "intelwall.sqlite3"


def _normalize_username(username):
    normalized = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(normalized):
        raise ValueError("Use 1–32 letters, numbers, dots, underscores, or hyphens for a username.")
    return normalized


def _validate_password(password):
    if len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must contain at least {PASSWORD_MIN_LENGTH} characters.")


def _password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_ITERATIONS,
    )


class UserStore:
    """Persist users, password hashes, roles, and each user's saved policies."""

    def __init__(self, database_path=None):
        self.database_path = Path(database_path or default_database_path()).expanduser()
        self.database_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.database_path.parent, 0o700)
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY COLLATE NOCASE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS profiles (
                    username TEXT PRIMARY KEY COLLATE NOCASE
                        REFERENCES users(username) ON DELETE CASCADE,
                    chains_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS user_groups (
                    name TEXT PRIMARY KEY COLLATE NOCASE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE IF NOT EXISTS group_memberships (
                    username TEXT NOT NULL COLLATE NOCASE
                        REFERENCES users(username) ON DELETE CASCADE,
                    group_name TEXT NOT NULL COLLATE NOCASE
                        REFERENCES user_groups(name) ON DELETE CASCADE,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (username, group_name)
                );
                CREATE TABLE IF NOT EXISTS ai_settings (
                    username TEXT PRIMARY KEY COLLATE NOCASE
                        REFERENCES users(username) ON DELETE CASCADE,
                    provider TEXT NOT NULL CHECK (provider IN ('ollama', 'openai-compatible')),
                    base_url TEXT NOT NULL,
                    model TEXT NOT NULL,
                    remote_data_consent INTEGER NOT NULL DEFAULT 0
                        CHECK (remote_data_consent IN (0, 1)),
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
        os.chmod(self.database_path, 0o600)

    @contextmanager
    def _connection(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def has_users(self):
        with self._connection() as connection:
            return connection.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    def bootstrap_admin(self, username, password):
        """Create the first and only bootstrap admin while the user table is empty."""
        username = _normalize_username(username)
        _validate_password(password)
        salt = secrets.token_bytes(16)
        password_hash = _password_hash(password, salt)
        with self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None:
                raise ValueError("Initial administrator setup is available only before any account exists.")
            connection.execute(
                "INSERT INTO users (username, password_salt, password_hash, role) VALUES (?, ?, ?, 'admin')",
                (username, salt, password_hash),
            )
        return Account(username, "admin")

    def create_user(self, username, password, role="user"):
        """Create a user account; callers must enforce administrator authorization."""
        username = _normalize_username(username)
        if role not in {"admin", "user"}:
            raise ValueError("Role must be 'admin' or 'user'.")
        _validate_password(password)
        salt = secrets.token_bytes(16)
        password_hash = _password_hash(password, salt)
        try:
            with self._connection() as connection:
                connection.execute(
                    "INSERT INTO users (username, password_salt, password_hash, role) VALUES (?, ?, ?, ?)",
                    (username, salt, password_hash, role),
                )
        except sqlite3.IntegrityError as error:
            raise ValueError(f"Username '{username}' is already registered.") from error
        return Account(username, role)

    def authenticate(self, username, password):
        """Return the stored account only when the password matches."""
        try:
            username = _normalize_username(username)
        except ValueError:
            return None
        with self._connection() as connection:
            row = connection.execute(
                "SELECT username, password_salt, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            return None
        submitted_hash = _password_hash(password, row["password_salt"])
        if not hmac.compare_digest(submitted_hash, row["password_hash"]):
            return None
        return Account(row["username"], row["role"])

    def list_users(self):
        """Return account names and roles without password credentials."""
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT username, role, created_at FROM users ORDER BY username"
            ).fetchall()
        return [dict(row) for row in rows]

    def create_group(self, name):
        """Create a named user group; group membership does not grant privileges."""
        name = _normalize_username(name)
        try:
            with self._connection() as connection:
                connection.execute("INSERT INTO user_groups (name) VALUES (?)", (name,))
        except sqlite3.IntegrityError as error:
            raise ValueError(f"Group '{name}' already exists.") from error
        return name

    def list_groups(self):
        """Return groups and their member names without exposing credentials."""
        with self._connection() as connection:
            groups = connection.execute(
                "SELECT name, created_at FROM user_groups ORDER BY name"
            ).fetchall()
            members = connection.execute(
                "SELECT group_name, username FROM group_memberships ORDER BY username"
            ).fetchall()
        members_by_group = {}
        for member in members:
            members_by_group.setdefault(member["group_name"], []).append(member["username"])
        return [
            {
                "name": group["name"],
                "created_at": group["created_at"],
                "members": members_by_group.get(group["name"], []),
            }
            for group in groups
        ]

    def add_user_to_group(self, username, group_name):
        """Add an existing user to an existing group."""
        username = _normalize_username(username)
        group_name = _normalize_username(group_name)
        try:
            with self._connection() as connection:
                connection.execute(
                    "INSERT INTO group_memberships (username, group_name) VALUES (?, ?)",
                    (username, group_name),
                )
        except sqlite3.IntegrityError as error:
            raise ValueError(
                "The user or group does not exist, or the user is already in that group."
            ) from error

    def remove_user_from_group(self, username, group_name):
        """Remove an existing membership without deleting either account or group."""
        username = _normalize_username(username)
        group_name = _normalize_username(group_name)
        with self._connection() as connection:
            result = connection.execute(
                "DELETE FROM group_memberships WHERE username = ? AND group_name = ?",
                (username, group_name),
            )
        if result.rowcount == 0:
            raise ValueError("That user is not a member of the specified group.")

    def has_ai_settings(self, username):
        """Return whether the user has completed model configuration."""
        with self._connection() as connection:
            return connection.execute(
                "SELECT 1 FROM ai_settings WHERE username = ?",
                (username,),
            ).fetchone() is not None

    def get_ai_settings(self, username):
        """Load non-secret model settings, defaulting to local Ollama."""
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT provider, base_url, model, remote_data_consent
                FROM ai_settings WHERE username = ?
                """,
                (username,),
            ).fetchone()
        if row is None:
            from .ai import DEFAULT_MODEL, DEFAULT_OLLAMA_URL

            return {
                "provider": "ollama",
                "base_url": os.environ.get("INTELGUARD_OLLAMA_URL", DEFAULT_OLLAMA_URL),
                "model": os.environ.get("INTELGUARD_OLLAMA_MODEL", DEFAULT_MODEL),
                "remote_data_consent": False,
            }
        return {
            "provider": row["provider"],
            "base_url": row["base_url"],
            "model": row["model"],
            "remote_data_consent": bool(row["remote_data_consent"]),
        }

    def save_ai_settings(self, username, settings):
        """Persist provider preferences and consent, but never API credentials."""
        provider = settings.get("provider")
        base_url = settings.get("base_url")
        model = settings.get("model")
        remote_data_consent = settings.get("remote_data_consent")
        if provider not in {"ollama", "openai-compatible"}:
            raise ValueError("Choose Ollama or an OpenAI-compatible API provider.")
        if not isinstance(base_url, str) or not isinstance(model, str):
            raise ValueError("AI provider URL and model identifier must be text.")
        if provider == "openai-compatible" and remote_data_consent is not True:
            raise ValueError("Remote AI analysis requires explicit data-sharing consent.")
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO ai_settings (
                    username, provider, base_url, model, remote_data_consent, updated_at
                ) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(username) DO UPDATE SET
                    provider = excluded.provider,
                    base_url = excluded.base_url,
                    model = excluded.model,
                    remote_data_consent = excluded.remote_data_consent,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (
                    username,
                    provider,
                    base_url,
                    model,
                    int(provider == "openai-compatible" and remote_data_consent is True),
                ),
            )

    def load_profile(self, username):
        """Load a user's saved firewall policies from the database."""
        with self._connection() as connection:
            row = connection.execute(
                "SELECT chains_json FROM profiles WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None:
            return {"username": username, "chains": {}}
        try:
            chains = json.loads(row["chains_json"])
        except json.JSONDecodeError as error:
            raise RuntimeError(f"Saved policy data for '{username}' is invalid.") from error
        if not isinstance(chains, dict):
            raise RuntimeError(f"Saved policy data for '{username}' has an invalid structure.")
        return {"username": username, "chains": chains}

    def save_profile(self, username, profile):
        """Save a user's firewall policies in SQLite."""
        chains = profile.get("chains")
        if not isinstance(chains, dict):
            raise ValueError("A policy profile must contain a chains object.")
        with self._connection() as connection:
            connection.execute(
                """
                INSERT INTO profiles (username, chains_json, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(username) DO UPDATE SET
                    chains_json = excluded.chains_json,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (username, json.dumps(chains)),
            )
