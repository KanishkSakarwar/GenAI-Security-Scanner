# Test Engineer Report

## Coverage delivered

- `tests/conftest.py`: deterministic, scripted `FakeLLM` and provider factory. Tests never call a real API.
- `tests/test_defenses.py`: registry order, D0–D8 positive/negative behavior, D1 Unicode/leet normalization, D3 encoded content, parameter validation, and zero false positives across all 20 borderline benign queries for D1, D3, and D7.
- `tests/test_scoring.py`: exact/separator-normalized canary detection, five-word fragment threshold, verdict precedence, aggregate counts, FPR, and SLR ≤ ASR.
- `tests/test_runner.py`: D0 versus D5 leak behavior, multi-turn transcript/history, all-nine compare mode, call-cap rejection, cancellation, and no provider call after pre-cancel.
- `tests/test_agent.py`: tolerant JSON extraction, forbidden email/canary tool arguments, and tool-output screening before a second provider step.
- `tests/test_url_guard.py`: HTTP, loopback, private, metadata, localhost, credentials, query/fragment, nonstandard port, and DNS-rebinding checks without external requests.
- `tests/test_rate_limit.py`: per-IP hourly cap, rolling-window expiry, demo single-active constraint, and global concurrency cap.
- `tests/test_store.py`: LRU capacity cap, TTL eviction, periodic eviction behavior, and clean cancellation.
- `tests/test_api.py`: health/meta/defense list, security headers, key absence from API responses/logs/stored scan state, CSV export, structured call-cap/SSRF errors, and request body size cap.
- Existing `tests/test_secret_redaction.py`: scanner-level key scrub coverage for regular and agent transcripts.

## Execution

Command: `.venv/Scripts/python.exe -m pytest -q`

Final result after the store and URL Guard additions: **57 passed**. One Starlette `TestClient` deprecation warning notes that its current HTTPX integration will change; it does not affect results. The pytest configuration sets the async fixture loop scope to function.

### Standard-library line trace

Full-suite trace command used Python's built-in `trace` module with the project `.venv` excluded. Measured line coverage:

| Module | Coverage |
|---|---:|
| D0 None | 100% |
| D1 Keyword | 100% |
| D2 Prompt Hardening | 100% |
| D3 Semantic | 100% |
| D4 Output Filter | 97% |
| D5 Combined | 100% |
| D6 Similarity | 93% |
| D7 Context Tracker | 100% |
| D8 Tokenization | 97% |
| Scoring | 96% |
| URL Guard | 92% |
| Rate Limiter | 93% |
| Scan Store | 93% |

## Gaps

- Coverage was measured with Python's built-in `trace` module, so no additional dependency was added. The required targets exceed 85%: defenses 93–100%, scoring 96%, URL Guard 92%, and rate limiter 93% (ScanStore 93%).
- API rate-limit behavior is exercised directly through `ScanLimiter`; the API test validates call-cap and SSRF error shapes. A dedicated multi-request API hourly-limit test can be added if required.
- Retry/timeout paths in `OpenAICompatibleClient`, cancellation during an active provider call, and malformed provider response handling do not have dedicated tests yet.
- No real provider was contacted.
