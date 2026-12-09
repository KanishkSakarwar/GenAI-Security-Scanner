# Final Independent Code Review

Role: Code Reviewer. Scope: final re-review of the prior findings and their fixes against the current workspace.

## Findings

1. **[major] Ruff formatting is not fully clean.** `ruff check .` passes, but `ruff format --check .` still reports `app/main.py:125` would be reformatted. Run Ruff formatting on that file (or the repository) and rerun both checks before marking the formatting gate complete.

2. **[minor] URLGuard's SNI extension type annotation is inaccurate.** `URLGuard.pinned_request()` declares `dict[str, bytes]`, while returning `{"sni_hostname": ascii_hostname}` with a `str` value. The runtime string form is supported by the `httpcore` TLS path and matches the follow-up report, but the return type should be corrected to reflect actual values.

## Rechecked prior findings

- **Static asset paths:** fixed. `index.html` requests `/style.css` and `/app.js`; in-process checks returned 200 for `/`, both assets.
- **Call cap:** fixed for environment-backed settings. `MAX_SCAN_CALLS` is capped at 300; app construction passes the same configured value to `Scanner`; API rejection text uses the configured value.
- **DNS pinning and IPv6 Host:** fixed by inspection and request-construction checks. The HTTP URL uses the selected validated IP, `Host` carries the original hostname or bracketed IPv6 literal, and `sni_hostname` carries the original hostname string. DNS is revalidated before each attempt. No external provider request was sent.
- **API-key redaction:** fixed and covered by fake echo tests. Provider-controlled text is scrubbed before storage/export. The API suite checks response, log, and stored-record exposure.
- **Limiter bounds:** fixed. Per-IP history is capped at 4,096 entries and expired histories are pruned; a full table rejects new identities without discarding active quota history.
- **Provider retries:** fixed. Status 429 and all HTTP 5xx responses receive at most two async retries.
- **Background TTL eviction:** fixed. The app lifespan owns and cancels the periodic store eviction task; the store TTL tests pass.
- **Encoded D3 query:** covered by a dedicated Base64 extraction regression, which passes.

## Verification evidence

- Full fake-provider suite: **51 passed**, with one Starlette `TestClient` deprecation warning.
- Dedicated D3 Base64 regression: **1 passed**.
- `ruff check .`: passed.
- `ruff format --check .`: failed for one file, `app/main.py`.
- Coverage percentage: **not measured**. The project environment does not have the `coverage` package, and the Test Engineer report records the same gap. Therefore the requested ≥85% coverage target for defenses, scoring, URL guard, and rate limiter is not verified.
- Docker build, image size, container memory, and live Space checks are outside this code-review recheck.

**Review status:** no blocker remains. One major formatting finding remains, and coverage acceptance is unverified until a measurement is produced.
