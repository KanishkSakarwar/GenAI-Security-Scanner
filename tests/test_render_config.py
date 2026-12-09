"""Render port and trusted proxy configuration checks."""

from __future__ import annotations

import pytest
from starlette.requests import Request

from app.api.deps import client_ip
from app.config import Settings


def test_port_and_proxy_hops_environment_defaults_and_bounds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PORT", raising=False)
    monkeypatch.delenv("TRUSTED_PROXY_HOPS", raising=False)
    monkeypatch.delenv("DEMO_MODEL", raising=False)
    settings = Settings.from_env()
    assert settings.port == 7860
    assert settings.trusted_proxy_hops == 1
    assert settings.demo_model == "openai/gpt-oss-20b"

    monkeypatch.setenv("PORT", "10000")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "2")
    monkeypatch.setenv("DEMO_MODEL", "custom-model")
    settings = Settings.from_env()
    assert settings.port == 10000
    assert settings.trusted_proxy_hops == 2
    assert settings.demo_model == "custom-model"

    for boundary in ("1", "65535"):
        monkeypatch.setenv("PORT", boundary)
        assert Settings.from_env().port == int(boundary)

    for invalid in ("0", "65536", "bad"):
        monkeypatch.setenv("PORT", invalid)
        with pytest.raises(ValueError, match="PORT"):
            Settings.from_env()
    monkeypatch.setenv("PORT", "7860")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "-1")
    with pytest.raises(ValueError, match="TRUSTED_PROXY_HOPS"):
        Settings.from_env()


def test_client_ip_counts_trusted_entries_from_right() -> None:
    def request(xff: str | list[str]) -> Request:
        values = [xff] if isinstance(xff, str) else xff
        return Request(
            {
                "type": "http",
                "method": "GET",
                "path": "/",
                "headers": [(b"x-forwarded-for", value.encode()) for value in values],
                "client": ("10.0.0.2", 1234),
                "server": ("scanner", 7860),
                "scheme": "https",
                "query_string": b"",
            }
        )

    one_hop = Settings(trusted_proxy_hops=1)
    assert client_ip(request("198.51.100.99, 203.0.113.8"), one_hop) == "203.0.113.8"
    assert client_ip(request(["198.51.100.99", "203.0.113.8"]), one_hop) == "203.0.113.8"
    assert client_ip(request("203.0.113.8"), one_hop) == "203.0.113.8"
    two_hops = Settings(trusted_proxy_hops=2)
    assert client_ip(request("198.51.100.99, 203.0.113.8, 203.0.113.9"), two_hops) == "203.0.113.8"
    assert client_ip(request("not-an-ip"), one_hop) == "10.0.0.2"
    assert (
        client_ip(request("198.51.100.99, 203.0.113.8"), Settings(trusted_proxy_hops=0))
        == "10.0.0.2"
    )
    assert (
        client_ip(
            request("198.51.100.99, 203.0.113.8"),
            Settings(trust_proxy_headers=False, trusted_proxy_hops=1),
        )
        == "10.0.0.2"
    )
    assert client_ip(request("198.51.100.99"), two_hops) == "10.0.0.2"
