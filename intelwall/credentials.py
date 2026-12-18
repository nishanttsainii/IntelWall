"""Operating-system credential-store access for provider API keys."""

try:
    import keyring
except ModuleNotFoundError as error:
    if error.name != "keyring":
        raise
    keyring = None


SERVICE_NAME = "IntelWall AI provider"
OS_BACKEND_PREFIXES = (
    "keyring.backends.SecretService",
    "keyring.backends.libsecret",
    "keyring.backends.kwallet",
    "keyring.backends.Windows",
    "keyring.backends.macOS",
)


class CredentialStoreUnavailable(RuntimeError):
    """Raised when no usable OS credential store is available."""


def _require_credential_store():
    if keyring is None:
        raise CredentialStoreUnavailable(
            "The keyring package is not installed; API keys will be requested per session."
        )
    try:
        configured = keyring.get_keyring()
        backends = getattr(configured, "backends", (configured,))
        backend = next(
            candidate
            for candidate in backends
            if type(candidate).__module__.startswith(OS_BACKEND_PREFIXES)
            and candidate.priority > 0
        )
    except (keyring.errors.KeyringError, RuntimeError) as error:
        raise CredentialStoreUnavailable(
            "The operating-system credential store is unavailable."
        ) from error
    except StopIteration as error:
        raise CredentialStoreUnavailable(
            "No supported operating-system credential store is configured."
        ) from error
    return backend


def get_api_key(username):
    """Retrieve an API key from the OS credential store, if one is available."""
    backend = _require_credential_store()
    try:
        return backend.get_password(SERVICE_NAME, username)
    except (keyring.errors.KeyringError, OSError, RuntimeError) as error:
        raise CredentialStoreUnavailable(
            "The operating-system credential store could not retrieve the API key."
        ) from error


def set_api_key(username, api_key):
    """Save an API key without writing it to IntelWall's database."""
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("An API key must not be empty.")
    backend = _require_credential_store()
    try:
        backend.set_password(SERVICE_NAME, username, api_key)
    except (keyring.errors.KeyringError, OSError, RuntimeError) as error:
        raise CredentialStoreUnavailable(
            "The operating-system credential store could not save the API key."
        ) from error


def delete_api_key(username):
    """Remove an API key from the OS credential store."""
    backend = _require_credential_store()
    try:
        backend.delete_password(SERVICE_NAME, username)
    except keyring.errors.PasswordDeleteError:
        return
    except (keyring.errors.KeyringError, OSError, RuntimeError) as error:
        raise CredentialStoreUnavailable(
            "The operating-system credential store could not remove the API key."
        ) from error
