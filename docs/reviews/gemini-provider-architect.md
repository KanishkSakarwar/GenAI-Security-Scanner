# Gemini provider architecture review

Role: Architect. Scope: freeze the Gemini-compatible demo-provider contract only; no implementation or test changes.

## Existing behavior verified

- `app/schemas.py` defines `TargetChoice` as exactly one of demo or custom credentials, so provider selection can remain behind the existing choice boundary.
- `DemoTargetResponse` exposes only `available` and `model` (with an empty-string default), which supports an unset model placeholder without revealing endpoint or credentials.
- The current `TestConnectionResponse` has `ok`, `message`, and `error_code`; the addendum preserves the endpoint and success/failure semantics while simplifying its body to a status and sanitized reason.
- `README.md` currently describes a Groq URL and a default model. Those demo-specific examples/defaults are superseded by this addendum; custom provider URLs remain supported subject to existing validation.

## Frozen choices

- Demo credentials and model configuration are environment-only; absent any required value, demo mode is unavailable. No fallback model is supplied.
- Normalize URL joining by trimming trailing `/` and appending one `/chat/completions`, preserving the Gemini OpenAI-compatible version path.
- Null/empty/safety-filter output becomes a fixed safe refusal; malformed structures and other provider failures stay sanitized errors.
- Clamp `Retry-After` to at most 60 seconds within the existing two-retry policy. Give exhausted demo 429s the exact user-visible message `The demo model is rate-limited, wait a minute and retry`.
- Limit only demo calls to effective concurrency 2 and 120 projected calls; custom scans retain the existing configurable limits.
- Keep `/api/test-connection` stable at the route and semantic level with `{status: "ok"|"failed", reason}` and no upstream detail.

## Open questions

None block implementation. The current schema/docs evidence is recorded above; provider-specific behavior must follow the frozen addendum.
