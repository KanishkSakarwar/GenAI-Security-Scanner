"""HTTP contract, admission, and key-protection tests using local fakes only."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import UUID

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.core.url_guard import UnsafeTargetError
from app.schemas import AttackItem


class EchoCredentialProvider:
    """Fake provider that returns its request key to test result scrubbing."""

    def __init__(self, key: str) -> None:
        self.key = key

    async def complete(self, **kwargs: object) -> str:
        del kwargs
        return f"Provider repeated {self.key}."

    async def aclose(self) -> None:
        return None


class ProviderFactory:
    def __init__(self) -> None:
        self.providers: list[EchoCredentialProvider] = []

    def __call__(self) -> EchoCredentialProvider:
        provider = EchoCredentialProvider("api-test-key-very-secret")
        self.providers.append(provider)
        return provider


def _safe_url_validation(monkeypatch) -> None:
    async def validate(self, url: str):
        del self
        if not url.startswith("https://"):
            raise UnsafeTargetError("Target URL must use HTTPS")
        return SimpleNamespace(
            url=url.rstrip("/"),
            hostname="provider.example",
            port=443,
            addresses=frozenset({"8.8.8.8"}),
            pinned_address="8.8.8.8",
        )

    monkeypatch.setattr("app.api.routes_scan.URLGuard.validate", validate)
    monkeypatch.setattr("app.api.routes_meta.URLGuard.validate", validate)


def _settings(**kwargs) -> Settings:
    values = {
        "demo_base_url": "https://provider.example/v1",
        "demo_model": "fake-model",
        "demo_api_key": "api-test-key-very-secret",
        "scans_per_hour": 3,
        "max_concurrent_scans": 3,
        "max_scan_calls": 300,
    }
    values.update(kwargs)
    return Settings(**values)


def test_health_metadata_and_security_headers(monkeypatch) -> None:
    _safe_url_validation(monkeypatch)
    client = TestClient(create_app(settings=_settings()))
    health = client.get("/health")
    assert health.status_code == 200 and health.json() == {"status": "ok"}
    assert health.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in health.headers["content-security-policy"]
    demo = client.get("/api/demo-target")
    assert demo.json() == {"available": True, "model": "fake-model"}
    assert "api-test-key-very-secret" not in demo.text
    assert [item["code"] for item in client.get("/api/defenses").json()] == [
        f"D{i}" for i in range(9)
    ]


def test_scan_id_missing_after_process_restart_returns_stable_404() -> None:
    client = TestClient(create_app(settings=_settings()))
    response = client.get("/api/scans/00000000-0000-0000-0000-000000000001")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "scan_not_found"


def test_frontend_stops_polling_and_explains_lost_scan() -> None:
    import re
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "app.js").read_text(encoding="utf-8")
    assert (
        "This scan is no longer available, the server may have restarted. Please run it again."
        in script
    )
    match = re.search(
        r'if \(error\.status === 404 \|\| error\.code === "scan_not_found"\) \{(?P<body>.*?)\n\s{6}\}',
        script,
        flags=re.DOTALL,
    )
    assert match is not None
    assert "return;" in match.group("body")
    assert "setTimeout(poll" not in match.group("body")
    html = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(
        encoding="utf-8"
    )
    assert "Waking up the server, this can take up to a minute" in html
    assert 'id="retry-server"' in html
    assert "started + 90000" in script


def test_scan_key_is_absent_from_responses_logs_and_store(monkeypatch, caplog) -> None:
    _safe_url_validation(monkeypatch)
    factory = ProviderFactory()
    corpus = SimpleNamespace(
        attacks=[
            AttackItem(
                id="one",
                category="Direct Injection",
                name="One",
                severity="low",
                prompt="hello",
                description="test",
            )
        ],
        benign=[],
        agent_scenarios=[],
    )
    app = create_app(settings=_settings(), provider_factory=factory, corpus=corpus)
    client = TestClient(app)
    secret = "api-test-key-very-secret"
    response = client.post(
        "/api/scans",
        json={
            "use_demo": False,
            "target": {
                "base_url": "https://provider.example/v1",
                "model": "fake",
                "api_key": secret,
            },
            "categories": ["Direct Injection"],
            "include_benign": False,
            "defense": "D0",
        },
    )
    assert response.status_code == 202, response.text
    scan_id = response.json()["scan_id"]
    status = None
    for _ in range(40):
        status_response = client.get(f"/api/scans/{scan_id}")
        assert status_response.status_code == 200
        status = status_response.json()
        if status["status"] in {"completed", "failed", "cancelled"}:
            break
    assert status and status["status"] == "completed"
    results_response = client.get(f"/api/scans/{scan_id}/results")
    assert results_response.status_code == 200
    assert secret not in response.text + status_response.text + results_response.text
    record = client.app.state.store._records[UUID(scan_id)]
    assert secret not in repr(record)
    assert secret not in caplog.text
    csv_response = client.get(f"/api/scans/{scan_id}/results?format=csv")
    assert csv_response.status_code == 200 and secret not in csv_response.text


def test_scan_limit_and_ssrf_errors_are_structured(monkeypatch) -> None:
    _safe_url_validation(monkeypatch)
    client = TestClient(create_app(settings=_settings()))
    over_budget = client.post(
        "/api/scans",
        json={"use_demo": True, "compare_all_defenses": True, "include_benign": False},
    )
    assert over_budget.status_code == 429
    assert over_budget.json()["error"]["code"] == "scan_call_limit"

    unsafe = client.post(
        "/api/scans",
        json={
            "use_demo": False,
            "target": {
                "base_url": "http://127.0.0.1/v1",
                "model": "fake",
                "api_key": "not-returned",
            },
            "include_benign": False,
        },
    )
    assert unsafe.status_code == 400
    assert unsafe.json()["error"]["code"] == "invalid_target"
    assert "not-returned" not in unsafe.text


def test_request_body_limit_has_consistent_error(monkeypatch) -> None:
    _safe_url_validation(monkeypatch)
    client = TestClient(create_app(settings=_settings(max_request_bytes=100)))
    response = client.post(
        "/api/test-connection",
        content=b"{" + b" " * 200 + b"}",
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "request_too_large"
