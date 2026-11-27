"""Exception types shared by the vwt package."""


class VwtError(Exception):
    """Base class for expected, user-facing errors."""


class VaultFormatError(VwtError):
    """The input is not a usable Bitwarden/Vaultwarden export."""


class DecryptError(VwtError):
    """An encrypted export could not be decrypted."""


class PasswordRequired(DecryptError):
    """The export is password protected but no password was supplied."""


class UnsupportedEncryption(DecryptError):
    """The export uses an encryption mode this tool cannot handle."""


class MissingDependency(VwtError):
    """An optional dependency is required for the requested operation."""


class LossyCsvError(VwtError):
    """Refusing to write a CSV that would silently drop vault data."""
