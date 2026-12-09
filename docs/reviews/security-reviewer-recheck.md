# Security Review Recheck

Scope: verify the prior findings after the reported fixes. This was a static code review of the changed URL guard/client, scanner and agent secret paths, API exports/logging, limiter, request middleware, CSP, and browser rendering. No real provider was called.

## Prior findings

1. **DNS rebinding and address pinning — resolved by inspection.** `URLGuard.validate()` now stores a checked `pinned_address`; `pinned_request()` builds the provider request URL using that literal address and supplies the original IDNA hostname in both the `Host` header and HTTPX `sni_hostname` request extension. The LLM client sends through this pinned request and still revalidates the DNS answer set before each attempt. `_forbidden()` now rejects every address for which Python reports `is_global == False`, covering shared-address and other non-global ranges. This closes the previously observed second-DNS-lookup path at the application transport layer. Runtime TLS behavior was not independently exercised in this review.

2. **Provider-echoed API key reaching results — resolved by inspection.** Exact request-secret redaction is applied to ordinary provider output before defense processing and again to the delivered response/transcript, block reasons, errors, and result metadata. Agent mode redacts provider responses before parsing actions and redacts tool values, arguments, tool output, and final text. `ScanResult` is constructed only after this scrub; API JSON/CSV export serializes stored `ScanResult` objects, and logs remain metadata-only. Test-connection responses return generic messages. The request key remains outside the scan record and API responses.

3. **Unbounded per-IP limiter state — resolved by inspection, with a conservative-cap tradeoff.** The limiter now evicts expired rolling-window entries on admission and caps the map at 4,096 IPs. A full map rejects a new address with `limiter_capacity`, so memory is bounded and existing rolling limits are not discarded. A burst of unique client addresses can temporarily deny new addresses until entries expire; this is a bounded availability tradeoff, not an unbounded-memory issue.

4. **Non-global address acceptance — resolved.** `_forbidden()` now rejects `not address.is_global` in addition to explicit metadata addresses.

5. **Hard-coded 64 KB error message — resolved.** The 413 response interpolates the configured `max_bytes` value.

## Additional controls rechecked

- CSP permits only same-origin scripts/styles/connections; the UI uses no third-party CDN. `nosniff`, `no-referrer`, and frame-denial headers are set on app responses and oversize responses.
- Static JS contains no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or `document.write`; dynamic model, corpus, transcript, and result strings are assigned through `textContent` or text nodes.
- URL credentials, non-HTTPS schemes, query/fragment components, and non-443 ports are rejected; redirects are disabled.
- Scan logs do not include exception strings, prompts, provider output, target URLs, or authorization data. Secret-safe schema representation/serialization and credential-free store records remain in place.
- Docker still runs as UID 1000 and does not copy environment files or bake secrets into the image.

## Result

No remaining **blocker** or **major** finding was identified in this recheck. The 4,096-entry limiter cap has a conservative temporary-denial behavior for new IPs under a high-cardinality burst; consider operational monitoring, while preserving the rolling per-IP guarantee. TLS/SNI pinning should still be exercised by the integration tests using a controlled transport before deployment.
