# Gemini Provider Test Inventory

Scope: read-only inventory of the current tests and provider/API/UI implementation for the requested Gemini steering. No tests or application code were changed. The Gemini contract addendum is not present in `docs/ARCHITECTURE.md` yet, so provider-specific expected behavior remains unspecified.

## Coverage inventory

| Requested behavior | Existing coverage | Gap |
|---|---|---|
| URL joining | `tests/test_url_guard.py` checks pinned IPv4/IPv6 URL construction and path suffix joining. | No test drives `OpenAICompatibleClient.complete()` with base URLs that include or omit `/v1`, trailing slashes, or nested paths and asserts the final request URL/Host/SNI. |
| Gemini safety / empty / null results | `tests/test_llm_response.py` verifies empty-string and null `message.content` become `""`. Runner tests cover ordinary successful responses. | No Gemini safety-block payload fixture or assertion that it is classified as a safe refusal rather than a provider error, does not count toward `max_errors`, and does not fail a scan. Native Gemini response shape is not currently parsed by `OpenAICompatibleClient`; its parser expects OpenAI-compatible `choices[0].message.content`. |
| Defensive list/object errors | `tests/test_llm_response.py` covers malformed `message` values (`null`, string, list) and a non-string content list. | No cases for top-level non-object JSON, missing/incorrect `choices`, empty `choices`, non-object `choices[0]`, malformed candidate/content-part lists, or Gemini safety metadata shapes. |
| `Retry-After` | No test found. | `app/core/llm_client.py` retries 429 and 5xx with fixed exponential sleeps; it does not currently inspect `Retry-After`. Add contract guidance for delta-seconds/date parsing and bounds before writing tests. |
| 429 scan accounting / UI message | `tests/test_api.py` verifies a projected call-cap rejection returns structured 429 `scan_call_limit`. The UI request wrapper displays API error text and code. | No provider-429 test checks retry attempts against logical call accounting, terminal sanitized errors, or the scan's max-error behavior. No UI test checks the user-facing text for 429/provider quota exhaustion. |
| Demo-only concurrency / call cap | `tests/test_rate_limit.py` covers a same-IP duplicate active demo reservation and the global concurrent cap. `tests/test_api.py` checks a compare-all request exceeds the 300-call cap. | No test confirms a custom scan from the same IP is not rejected by the demo-only slot while a demo scan is active, nor that the demo cap and overall call cap each return their distinct structured errors. |
| `/api/test-connection` secrecy / sanitization | No direct endpoint test found; current API tests cover the request-size error at that path. `/api/scans` tests assert key absence from scan responses/logs/store. | No success/failure test asserts the test-connection key is absent from response/logs, nor that provider exceptions/HTTP errors produce a generic sanitized response. Cleanup exceptions from provider `aclose()` also lack a regression test. |

## Related existing tests

- `tests/test_llm_response.py`: extra OpenAI-compatible response fields, empty/null content, malformed message types, and non-text content.
- `tests/test_url_guard.py`: public DNS acceptance, pinned IPv4/IPv6 URL and Host/SNI values, malformed/empty DNS answers, and resolver errors.
- `tests/test_render_config.py`: trusted XFF right-hop selection, spoofed left-side entries, disabled proxy trust, zero hops, invalid or short chains, and `PORT` boundaries.
- `tests/test_api.py`: scan-key non-disclosure, call-cap error, SSRF error, and body limit; no direct `/api/test-connection` behavioral coverage.
- `tests/test_rate_limit.py`: limiter-level demo and global concurrency constraints; not an API-level demo/custom distinction test.

## Test work to queue after the architecture addendum

1. Freeze which Gemini protocol is supported (OpenAI-compatible endpoint, native Gemini endpoint, or both), supported response shapes, safety-block semantics, and how empty output affects a case and `max_errors`.
2. Add fake-transport tests that assert exact joined/pinned URL, Host, and SNI values for base URLs with/without trailing and nested paths.
3. Add native/supported Gemini safety and empty/null fixtures; verify safe verdict, zero provider-error count, and no scan failure.
4. Test malformed root, choices/candidate, and content-part structures return sanitized errors without leaking provider payloads.
5. Test 429 retries with bounded `Retry-After`, count accounting, exhaustion behavior, and the UI message/code.
6. Add API tests for demo-vs-custom concurrent admission, distinct call-cap errors, and `/api/test-connection` key/log/error sanitization including provider cleanup.
