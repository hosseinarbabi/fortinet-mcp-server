"""Remove credential values from API responses before the model sees them."""

from typing import Any

MASK = "[REDACTED]"
_FRAGMENTS = ("passw", "passphrase", "secret", "token", "pwd", "psk", "privatekey")
_SAFE = {"mkey"}


def _is_secret(name: str) -> bool:
    flat = name.lower().replace("-", "").replace("_", "")
    if flat in _SAFE:
        return False
    return flat.endswith("key") or any(fragment in flat for fragment in _FRAGMENTS)


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: MASK if _is_secret(k) and v else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value
