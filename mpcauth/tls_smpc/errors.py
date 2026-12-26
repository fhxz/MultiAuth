"""Stable exceptions for the shared TLS-in-SMPC interface."""


class ConfigurationError(ValueError):
    """Invalid or incompatible public/local configuration."""


class ContractError(ValueError):
    """An input or output violates the versioned interface contract."""


class BackendUnavailableError(RuntimeError):
    """No real TLS-in-SMPC implementation is installed."""


class SessionAbortedError(RuntimeError):
    """The collective protocol aborted; no successful result is available."""
