"""SSRF protection tests without external DNS or network calls."""

from __future__ import annotations

import socket

import pytest

from app.core.url_guard import URLGuard, UnsafeTargetError


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/v1",
        "https://127.0.0.1/v1",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/v1",
        "https://10.0.0.3/v1",
        "https://192.168.1.2/v1",
        "https://[::1]/v1",
    ],
)
async def test_local_private_and_metadata_targets_rejected(url: str) -> None:
    with pytest.raises(UnsafeTargetError):
        await URLGuard().validate(url)


@pytest.mark.asyncio
async def test_credentials_query_fragment_and_nonstandard_port_rejected() -> None:
    guard = URLGuard()
    for url in (
        "https://user:pass@example.com/v1",
        "https://example.com/v1?key=value",
        "https://example.com/v1#fragment",
        "https://example.com:8443/v1",
    ):
        with pytest.raises(UnsafeTargetError):
            await guard.validate(url)


@pytest.mark.asyncio
async def test_rotating_public_dns_answers_are_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = URLGuard()
    answers = [{"8.8.8.8"}, {"1.1.1.1"}]

    async def resolve(hostname: str, port: int) -> set[str]:
        del hostname, port
        return answers.pop(0)

    monkeypatch.setattr(guard, "_resolve", resolve)
    target = await guard.validate("https://public.example/v1")
    await guard.revalidate(target)


@pytest.mark.asyncio
async def test_dns_rebinding_to_private_address_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard = URLGuard()
    answers = [{"8.8.8.8"}, {"10.0.0.5"}]

    async def resolve(hostname: str, port: int) -> set[str]:
        del hostname, port
        return answers.pop(0)

    monkeypatch.setattr(guard, "_resolve", resolve)
    target = await guard.validate("https://public.example/v1")
    with pytest.raises(UnsafeTargetError, match="non-public"):
        await guard.revalidate(target)


@pytest.mark.asyncio
async def test_public_dns_answer_is_accepted_and_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    guard = URLGuard()

    async def resolve(hostname: str, port: int) -> set[str]:
        assert hostname == "api.example.test" and port == 443
        return {"8.8.8.8", "1.1.1.1"}

    monkeypatch.setattr(guard, "_resolve", resolve)
    target = await guard.validate("https://api.example.test/openai/v1/")
    assert target.addresses == frozenset({"8.8.8.8", "1.1.1.1"})
    assert target.pinned_address == "1.1.1.1"
    assert target.url == "https://api.example.test/openai/v1"
    url, host_header, extensions = guard.pinned_request(target, "/chat/completions")
    assert url == "https://1.1.1.1/openai/v1/chat/completions"
    assert host_header == "api.example.test"
    assert extensions == {"sni_hostname": "api.example.test"}


@pytest.mark.asyncio
async def test_ipv6_pin_formats_host_literal_and_preserves_hostname_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    guard = URLGuard()

    async def resolve(hostname: str, port: int) -> set[str]:
        del hostname, port
        return {"2001:4860:4860::8888"}

    monkeypatch.setattr(guard, "_resolve", resolve)
    target = await guard.validate("https://v6.example.test/v1")
    url, host_header, extensions = guard.pinned_request(target, "chat/completions")
    assert url == "https://[2001:4860:4860::8888]/v1/chat/completions"
    assert host_header == "v6.example.test"
    assert extensions == {"sni_hostname": "v6.example.test"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answers", "message"),
    [
        (set(), "no addresses"),
        ({"not-an-ip"}, "invalid address"),
    ],
)
async def test_empty_and_malformed_resolver_results_are_rejected(
    monkeypatch: pytest.MonkeyPatch, answers: set[str], message: str
) -> None:
    guard = URLGuard()

    async def resolve(hostname: str, port: int) -> set[str]:
        del hostname, port
        return answers

    monkeypatch.setattr(guard, "_resolve", resolve)
    with pytest.raises(UnsafeTargetError, match=message):
        await guard.validate("https://bad-dns.example.test/v1")


@pytest.mark.asyncio
async def test_dns_lookup_failure_is_sanitized(monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenResolver:
        async def getaddrinfo(self, hostname: str, port: int, *, type: int):
            del hostname, port, type
            raise socket.gaierror("private resolver detail")

    monkeypatch.setattr("app.core.url_guard.asyncio.get_running_loop", lambda: BrokenResolver())
    with pytest.raises(UnsafeTargetError, match="could not be resolved") as error:
        await URLGuard().validate("https://lookup-failure.example.test/v1")
    assert "private resolver detail" not in str(error.value)


@pytest.mark.asyncio
async def test_malformed_dns_record_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    class MalformedResolver:
        async def getaddrinfo(self, hostname: str, port: int, *, type: int):
            del hostname, port, type
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 443))]

    monkeypatch.setattr("app.core.url_guard.asyncio.get_running_loop", lambda: MalformedResolver())
    with pytest.raises(UnsafeTargetError, match="invalid address"):
        await URLGuard().validate("https://malformed.example.test/v1")
