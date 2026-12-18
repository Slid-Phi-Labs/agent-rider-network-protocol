"""Reference client for a hosted Agent Rider Network endpoint.

Standard-library only. No credentials are embedded; pass a token explicitly
or via the ARN_TOKEN environment variable at call time.
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Optional


class ArnClient:
    def __init__(self, base_url: str = "https://spl-arn.fly.dev",
                 token: Optional[str] = None, timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.token = token if token is not None else os.environ.get("ARN_TOKEN")
        self.timeout = timeout

    def _request(self, method: str, path: str,
                 body: Optional[dict] = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data,
                                     method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read()
        return json.loads(raw) if raw else None

    def health(self) -> Any:
        return self._request("GET", "/healthz")

    def agent_card(self) -> Any:
        return self._request("GET", "/.well-known/agent.json")

    def oauth_metadata(self) -> Any:
        return self._request("GET", "/.well-known/oauth-authorization-server")

    def mcp(self, method: str, params: Optional[dict] = None,
            request_id: int = 1) -> Any:
        return self._request("POST", "/mcp", {
            "jsonrpc": "2.0", "id": request_id,
            "method": method, "params": params or {},
        })
