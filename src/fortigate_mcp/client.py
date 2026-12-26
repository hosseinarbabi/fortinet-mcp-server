"""Minimal GET-only FortiOS REST client."""

import ssl
from typing import Any

import httpx2

from .config import Config
from .redact import redact

_HINTS = {
    401: "check the API token and the trusted hosts setting",
    403: "the API user's profile does not allow this",
    404: "not available on this device or FortiOS version",
    429: "rate limited, retry later",
}
_META = ("serial", "version", "build", "vdom")


class FortiGateError(Exception):
    pass


class FortiGateClient:
    """Only sends GET requests. There is deliberately no write method."""

    def __init__(self, config: Config, transport: httpx2.AsyncBaseTransport | None = None):
        self._config = config
        self._transport = transport
        self._verify = ssl.create_default_context(cafile=config.ca_bundle)

    async def get(self, path: str, limit: int | None = None, **params: Any) -> dict[str, Any]:
        query = {"vdom": self._config.vdom}
        query.update({k: v for k, v in params.items() if v is not None})
        try:
            async with httpx2.AsyncClient(
                base_url=f"{self._config.url}/api/v2/",
                headers={"Authorization": f"Bearer {self._config.token}"},
                verify=self._verify,
                timeout=self._config.timeout,
                follow_redirects=False,
                transport=self._transport,
            ) as http:
                response = await http.get(path, params=query)
        except httpx2.HTTPError as error:
            raise FortiGateError(f"Request failed: {type(error).__name__}") from None

        if response.status_code != 200:
            hint = _HINTS.get(response.status_code, "unexpected response")
            raise FortiGateError(f"FortiGate returned HTTP {response.status_code}: {hint}")
        try:
            body = response.json()
            results = body["results"]
        except (ValueError, KeyError, TypeError):
            raise FortiGateError("FortiGate returned an unexpected response body") from None

        output = {key: body[key] for key in _META if key in body}
        if limit is not None and isinstance(results, list):
            output["truncated"] = len(results) > limit
            results = results[:limit]
        output["results"] = redact(results)
        return output
