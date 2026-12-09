# Independent Code Review Recheck

Role: Code Reviewer. Scope: recheck of the prior blocker/major fixes requested by the orchestrator.

## Rechecked fixes

1. **Static asset paths — fixed.** `app.main` mounts `static/` at `/`; `static/index.html` now requests `/style.css` and `/app.js`. An in-process FastAPI `TestClient` check returned HTTP 200 for `/`, `/style.css`, and `/app.js`.

2. **Configured call cap — fixed for environment-driven settings.** `Settings.from_env()` bounds `MAX_SCAN_CALLS` to at most 300, and `create_app()` passes the same `config.max_scan_calls` to `Scanner`; the API admission check and runner now use the same limit. A direct `Settings(...)` instance can still be constructed programmatically with a value above 300, so the app factory's config validation remains an edge to consider if this API is used outside the environment-backed deployment path.

3. **DNS pinning — implementation fixed.** `URLGuard.validate()` selects a checked public address. `OpenAICompatibleClient` sends to a URL whose origin is that literal IP, while setting the original IDNA hostname as `Host` and `extensions['sni_hostname']`; it re-resolves and checks DNS before each attempt. This removes the HTTP client's second hostname lookup from the connect destination. A local request-construction check confirmed the IP origin, hostname `Host`, and SNI extension. The implementation report records additional `httpx.MockTransport` checks. No live target was called.

4. **API-key scrubbing — implementation and focused regression fixed.** The scanner scrubs provider response text before JSON parsing/history and again at result construction; the agent path scrubs raw actions, arguments, tool output, final answer, transcript, and violation labels. `tests/test_secret_redaction.py` uses a fake echo provider and passed both LLM and agent tests (2 passed). The broader API response/log/store scan-key check is still pending the Test Engineer's full API suite.

5. **Limiter cardinality — fixed.** `ScanLimiter` caps IP histories at 4,096 by default, prunes expired entries, and rejects new identities while full instead of evicting live quota histories.

6. **5xx retries — fixed.** The provider retries status 429 and all HTTP statuses ≥500, with at most two retries and async backoff.

## Remaining findings

1. **[major] Ruff formatting still fails.** `ruff check .` passes, but `ruff format --check .` still reports 17 Python files would be reformatted. Run `ruff format .`, then rerun both Ruff checks. This prevents declaring the code review clean under the requested formatting gate.

2. **[minor] Call-cap rejection message can be inaccurate under a lower override.** The API rejects against `settings.max_scan_calls` but the message still says “300-call limit” even when `MAX_SCAN_CALLS` is set lower. Interpolate the configured value.

## Current recheck evidence

- Static route smoke check: `/`, `/style.css`, `/app.js` all returned 200.
- Request construction: pinned IP origin, original host header, and SNI hostname were present.
- API-key transcript regression: 2 passed; the full API/log/store test is pending.
- `ruff check .`: passed.
- `ruff format --check .`: failed for 17 files.

**Review status:** the previous blocker and security/configuration majors are fixed by inspection and focused checks. One major finding remains: Ruff formatting. Do not mark the code review clean until formatting passes and the outstanding API-level key-exposure test passes.
