# Final Security Review

Scope: final static re-review of URL pinning and TLS SNI, API-key redaction, scan storage/exports/logging, request and rate limits, CSP/XSS handling, and Docker configuration. No real provider call was made.

## Prior findings rechecked

1. **SSRF/DNS rebinding — resolved by inspection.** `URLGuard.validate()` checks every DNS answer and records a deterministic `pinned_address`. `pinned_request()` uses the literal checked address in the HTTPS URL, sets the HTTP `Host` header to the original hostname (including correct brackets for IPv6 literals), and supplies `sni_hostname` as an IDNA ASCII `str`. I verified the installed HTTPcore connection code passes this extension value to `start_tls(server_hostname=...)`, so certificate verification/SNI use the original name while TCP connects to the pin. Each attempt also revalidates the complete DNS answer set. Non-global addresses are rejected through `not address.is_global`, with metadata addresses explicitly listed. No new SSRF blocker/major found.

2. **API-key echo — resolved by inspection.** The scanner redacts the exact request key from ordinary provider output, delivered output, transcript turns, block/error fields, and violation labels before constructing the outward record. Agent mode additionally redacts model text before parsing, and scrubs tool names, tool results, final text, and serialized arguments. The API stores validated `ScanResult` values; JSON and CSV export only those stored values. Test-connection replies and logged scan events use fixed/sanitized messages and metadata. Credentials are excluded from the stored `ScanRecord` fields and request options. No new key-disclosure blocker/major found.

3. **Rate limiter state — bounded.** Expired IP entries are evicted on admission, and the map is capped at 4,096 entries. At capacity, new IPs receive a sanitized rate-limit response rather than growing memory or discarding another address's unexpired history.

4. **Request body size — configured.** The middleware counts streamed bytes in addition to checking `Content-Length`, and its 413 response reports the configured byte cap. The rejection response includes security headers.

5. **CSP/XSS — no issue found.** App responses use a same-origin-only CSP (no third-party CDN is used), `nosniff`, `no-referrer`, and frame denial. The browser code contains no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or `document.write`; untrusted model, attack, and result strings go through `textContent`/text nodes.

6. **Container — compliant.** Docker uses `python:3.12-slim`, copies only the application and static assets after installing the exact runtime requirements, runs as UID 1000, exposes 7860, and contains no baked secrets.

## Result and practical residual risks

No remaining **blocker** or **major** security finding was identified in this pass. The limiter's fixed 4,096-IP capacity is intentionally conservative: a high-cardinality burst can temporarily reject new client addresses until rolling entries expire (up to one hour). The deployment relies on Hugging Face's proxy to provide a trustworthy first `X-Forwarded-For` hop when `TRUST_PROXY_HEADERS=true`; confirm the proxy overwrites or safely constructs that header for the deployed Space. This review confirmed the HTTPcore SNI extension type by local source inspection, but did not perform an external TLS handshake or a live Space test.
