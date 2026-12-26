"""Settings read from environment variables."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Config:
    url: str
    token: str = field(repr=False)
    vdom: str = "root"
    ca_bundle: str | None = None
    timeout: float = 30.0

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Config":
        url = env.get("FORTIGATE_URL", "").strip().rstrip("/")
        token = env.get("FORTIGATE_TOKEN", "").strip()
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError("FORTIGATE_URL must be an https:// URL")
        if parts.username or parts.path or parts.query or parts.fragment:
            raise ValueError("FORTIGATE_URL must contain only the host and optional port")
        if not token:
            raise ValueError("FORTIGATE_TOKEN is not set")
        return cls(
            url=url,
            token=token,
            vdom=env.get("FORTIGATE_VDOM", "").strip() or "root",
            ca_bundle=env.get("FORTIGATE_CA_BUNDLE", "").strip() or None,
            timeout=float(env.get("FORTIGATE_TIMEOUT", "").strip() or 30),
        )
