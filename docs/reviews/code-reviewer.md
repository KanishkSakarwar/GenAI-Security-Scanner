# Independent Code Review

Role: Code Reviewer. Scope: approved architecture and user section 6 checklist, implementation files as present at review time.

## Findings

1. **[blocker] Static asset URLs do not match the mount path.** `app/main.py` mounts the `static/` directory at `/`, while `static/index.html` requests `/static/style.css` and `/static/app.js`. Those paths resolve to nonexistent `static/static/*` files, so the delivered page has no stylesheet or application JavaScript. Change the HTML asset URLs to `/style.css` and `/app.js`, or mount the directory at `/static` and serve `/` explicitly; verify both assets return 200.

2. **[major] Configurable scan-call cap is inconsistent.** `app/api/routes_scan.py` checks `settings.max_scan_calls`, while `app/scanner/runner.py` independently rejects above the constant `MAX_CALLS_PER_SCAN = 300`. If `MAX_SCAN_CALLS` is configured above 300, creation can accept a scan that fails only after it is queued; if configured below 300, the API and runner use different limits. Inject one authoritative effective cap into the runner or clamp settings to 300 before acceptance.

3. **[major] DNS is revalidated but not pinned to the HTTP connection.** `app/core/url_guard.py` compares DNS answers immediately before each request attempt, but `httpx.AsyncClient` resolves the hostname again when connecting. DNS can change between revalidation and connection and direct the request to a private address. This limitation is described in `docs/reviews/foundations-implementer.md`, but not resolved or captured in the architecture's security note. Pin a validated address while preserving TLS hostname verification, or use a transport/resolver strategy that enforces the validated address for the connection.

4. **[major] Ruff formatting acceptance check fails.** `ruff check .` passes, but `ruff format --check app static tests` reports 19 Python files would be reformatted. Run `ruff format` over the repository and rerun both Ruff commands before marking modules complete.

5. **[minor] Retry coverage omits some 5xx status codes.** `app/core/llm_client.py` retries a fixed subset `{500, 502, 503, 504}` plus 429, while the contract says retry on 429/5xx. Consider retrying all statuses in the 500–599 range (bounded to the same two retries).

6. **[minor] Per-IP limiter state has no cardinality cap.** `app/core/rate_limit.py` retains a deque for every client IP for up to an hour. A large number of distinct forwarded IP values can grow this mapping independently of the bounded scan store. Add bounded eviction or another capped representation.

7. **[minor] TTL eviction is lazy rather than background.** `app/core/store.py` removes expired records only during create/get/update/append. The cap keeps memory bounded and expired records are not returned after access-triggered eviction, but the requested background eviction behavior is absent.

## Reviewed areas

- Schemas, secret exclusion, and bounded scan request fields.
- Defense interface, registry order, D0–D8 composition, thresholds, normalization, and constructor defaults.
- Corpus validation and counts; corpus loaded successfully with 72 attacks in 12 categories, 28 benign prompts with 20 borderline, and 8 agent scenarios.
- Canary creation, scoring formulas, transcript history, concurrency, compare-all, agent tool policy checks, and sanitized provider errors.
- API routes, in-memory store/limiter, UI DOM rendering, deployment files, and dependency lists.

## Test-dependent review status

- A direct smoke check found zero D1, D3, and D7 blocks across the 20 borderline benign prompts.
- Python 3.12 compilation and `app.main` import succeeded.
- `ruff check .` passed; format check is finding 19 files as noted above.
- The fake-provider pytest suite, full API behavior, Docker build/container checks, browser asset requests, and runtime resource checks remain for Integration QA. This review is not clean until blockers and majors 1–4 are fixed and those checks are rerun.
