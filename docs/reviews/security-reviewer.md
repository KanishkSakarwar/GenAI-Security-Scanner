# Security Review

Scope: API routes and middleware, outbound URL validation, credential handling, rate limits, scan storage, browser rendering, and container configuration. Review performed against the implementation files and the security requirements in the mission. No real provider was called.

## Findings

1. **Major — DNS rebinding remains possible between validation and connection.** `URLGuard.validate()` and `revalidate()` resolve and check a hostname, but `OpenAICompatibleClient.complete()` then passes the original hostname URL to HTTPX, whose transport performs its own DNS lookup. A controlled DNS name can return a public address for both checks and a private/link-local address for the transport lookup. The HTTP request includes the bearer key. Pin the validated IP at connection time while retaining the original TLS hostname/SNI, or use an outbound transport that enforces the resolved address set. The current architecture report documents the race, but documentation alone does not satisfy SSRF prevention for a public service.

2. **Major — Provider responses are stored and returned without API-key scrubbing.** `OpenAICompatibleClient` sends the key in `Authorization`, and `Scanner` places provider text into transcripts which `routes_scan` persists in `ScanStore` and returns from the results endpoint. A provider endpoint that echoes its Authorization value can therefore cause the key to appear in a stored record and API response, contrary to acceptance criterion 8. Redact the request-local key from every provider-controlled string before it enters transcripts/results (and before any result is stored or exported); keep scoring on the delivered response, then scrub only the outward record if needed.

3. **Major — The per-IP rate-limit map is unbounded.** `ScanLimiter._starts` only removes expired entries for the IP address making the current request. An attacker who sends requests under many distinct forwarded addresses leaves one deque per address indefinitely, so memory grows with unique clients despite the bounded scan store. Periodically prune all expired entries or impose a safe cap/eviction policy on the per-IP map. The `_active_demo` set is bounded by global concurrency and is not the issue.

4. **Minor — The URL guard accepts some non-global address ranges.** `_forbidden()` checks `is_private`, `is_reserved`, loopback, link-local, multicast, and unspecified, but it does not reject every address for which `is_global` is false (for example IPv4 shared-address space `100.64.0.0/10`). Reject non-global destinations, with any narrowly documented public exceptions, to make the stated public-address policy complete.

5. **Minor — Oversize-body error text is hard-coded to 64 KB.** `RequestSizeMiddleware` is configured by `MAX_REQUEST_BYTES`, but its 413 response always says “64 KB”. If an operator changes the configured limit, the response no longer reports the actual limit. Build the message from `max_bytes` while retaining the same structured error.

## Controls verified

- `TargetConfig.api_key` is a `SecretStr` excluded from representations and serialization; scan records contain no target credentials, and the request options persisted by the API omit them.
- Provider errors and API error responses use generic sanitized messages; logs emit scan metadata and do not log prompts, model responses, URLs, or authorization headers.
- Redirects are disabled; custom target URLs require HTTPS, reject URL credentials/query/fragment, and reject the common loopback/private/link-local/reserved/metadata IP classes.
- Request bodies are bounded; no CORS middleware is present; CSP, `nosniff`, and referrer-policy headers are set.
- Frontend scan/model/corpus text is built with DOM nodes and `textContent`; static JS contains no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or `document.write` usage.
- Docker uses `python:3.12-slim`, UID 1000, no baked secrets, and exposes port 7860.

## Result

The security review has **3 major** and **2 minor** findings. The major findings require fixes before deployment; re-review the affected URL guard/client, key scrubbing path, and limiter after changes. Rate-limit behavior and secret non-disclosure still need the independent API tests to verify empirically.
