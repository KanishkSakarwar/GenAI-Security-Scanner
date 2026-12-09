# Foundations implementation report

Role: Implementer. Scope: Phase 1 settings, schemas, and core primitives.

## Delivered

- Added immutable environment-backed `Settings` with secret-safe representation.
- Added strict Pydantic domain/API models in `app/schemas.py`, including validated target choices, scan bounds, defense enum, result/aggregate, and error contracts.
- Added pure text helpers: `normalize_text(text, unmap_leetspeak=False)`, `decode_candidates(text)`, `tokenize(text)`, `cosine_similarity(a_tokens, b_tokens)`, and `entropy(text)`.
- Added async URL validation with HTTPS-only rules, public-address/DNS checks, metadata IP rejection, and DNS-answer revalidation immediately before provider requests.
- Added an async OpenAI-compatible client with request-local key use, redirects disabled, sanitized provider errors, timeouts, and two bounded retries for 429/5xx.
- Added process-local rolling per-IP scan limits, global/demo concurrency reservations, and a bounded in-memory TTL scan store.

## Integration interface

- `Settings.from_env()`; `settings.demo_available`.
- `ScanStore.create(record)`, `get(scan_id)`, `update(scan_id, **fields)`, `append_result(scan_id, result)`, `delete(scan_id)`; `ScanRecord` has no credential fields.
- `ScanLimiter.reserve_scan(client_ip, is_demo)` and `release_scan(client_ip, is_demo)` (also `reserve`/`release`).
- `OpenAICompatibleClient.complete(*, base_url, model, api_key, messages, temperature=0.4, max_tokens=512)` accepts either role/content mappings or `Message` dataclasses.
- `URLGuard.validate(url)` returns `ValidatedURL`; `revalidate(target)` is called before each HTTP attempt.

## Security follow-up

After review, provider requests now use the chosen validated IP in the HTTPS URL while sending the original IDNA host in `Host` and HTTPX's `sni_hostname` request extension. The DNS answer set is revalidated before every attempt and must remain unchanged. The installed httpcore async transport was inspected to confirm it connects to the URL origin and passes `sni_hostname` to TLS. Non-global IPs are rejected. The IP history map is capped at 4,096 entries; expired entries are removed before admission, and new IPs are refused while a full table still contains unexpired history, preserving rolling quotas.

Focused local checks with `httpx.MockTransport` confirmed the request URL targets the pinned IP, preserves `/v1/chat/completions`, sends the original Host and SNI values, retries HTTP 501 twice before succeeding, rejects a non-global documentation address, enforces limiter capacity and expired-entry recovery, and rejects `MAX_SCAN_CALLS=301`. These checks used the existing `.venv`; no provider API was called.

Tests and independent review are pending the Test Engineer and Reviewer passes.
