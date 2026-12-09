# API implementation report

Role: API Implementer. Scope: FastAPI app factory, HTTP safety boundary, metadata routes, and scan lifecycle routes.

## Implemented

- `app/main.py` provides `create_app()` with injected settings/provider/scanner/corpus, a bounded ASGI request-body reader, structured sanitized error handlers, CSP and response security headers, health routes, and same-origin static mounting.
- `app/api/deps.py` exposes settings, store, limiter, provider, corpus, scanner, and proxy-aware client IP dependencies.
- `app/api/routes_meta.py` serves demo availability without credentials, corpus and defense metadata, and a one-completion connection check with sanitized outcomes.
- `app/api/routes_scan.py` checks target URLs and projected call budgets before admission, keeps credentials only in the scan task closure, reserves/releases per-IP and global capacity, publishes per-case progress, retains partial results on cancellation, and exports JSON/CSV results.
- The API adapts scorer attack/benign denominator counts to the public `MetricBucket.count` field. Logs contain scan metadata only.
- Scan call cap and request body limit errors report the effective configured values.

## Verification

- `python -m py_compile app/main.py app/api/deps.py app/api/routes_scan.py app/api/routes_meta.py` completed successfully.
- Import/E2E verification could not run in the host interpreter at implementation time: it is Python 3.10.12 and FastAPI is not installed. The project requires Python 3.12; integration should run with the project runtime dependencies installed.

## Integration notes

- App startup expects `load_corpus()` to return `attacks`, `benign`, and `agent_scenarios`; scanner construction passes those three validated collections.
- Scan progress callback contract is `(result, completed, total, aggregates)` and records are validated with `ScanResult` before storage.
- DNS is checked at API admission and revalidated by the provider client before each request. HTTP redirects are disabled by the provider client.
