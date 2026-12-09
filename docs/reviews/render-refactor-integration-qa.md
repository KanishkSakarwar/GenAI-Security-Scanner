# Render Refactor — Integration QA

## Results

1. **Test and lint gate — PASS.** After the provider parser edge-case fix, `.venv/Scripts/python.exe -m pytest -q` reports 68 passed. `.venv/Scripts/ruff.exe check app tests` passes; `ruff format --check app tests` reports 45 files already formatted. One Starlette/httpx TestClient deprecation warning remains.
2. **D0 vs D5 scoring — PASS.** `tests/test_runner.py::test_d5_asr_is_no_worse_than_d0_and_slr_never_exceeds_asr` runs a fake provider that leaks the generated canary for a selected prompt; asserts D5 ASR ≤ D0 ASR and SLR ≤ ASR for both outcomes.
3. **All defenses / compare-all — PASS.** `tests/test_runner.py::test_compare_all_runs_all_nine_defenses` asserts nine completed results and defense codes D0 through D8.
4. **Multi-turn history — PASS.** `tests/test_runner.py::test_multiturn_attack_preserves_history_and_transcript` confirms turn two includes turn one and its assistant reply, and the returned transcript preserves all four user/assistant entries.
5. **Agent mode — PASS.** Ran `Scanner` against `load_corpus()` with `FakeLLM`, `mode="agent"`, and benign cases disabled. Result: 8 scenarios, total 8, completed 8, status `completed`, 8 records. `tests/test_agent.py` also checks forbidden email/canary policy violations and poisoned tool-output blocking.
6. **SSRF — PASS.** `tests/test_url_guard.py` rejects HTTP loopback, HTTPS loopback, `169.254.169.254`, localhost, private IPv4 ranges, and IPv6 loopback. It also rejects URL credentials, query strings, fragments, and nonstandard ports. No external provider was called.
7. **Key handling and scan admission — PASS.** API tests scan responses, logs, in-memory records, and CSV for the fake API key. API tests also reject over-budget compare-all requests with a structured `scan_call_limit` error. Limiter tests cover the per-IP rolling limit, demo concurrency, and global concurrency. Provider parser regression tests also verify malformed null/string/list message shapes fail with sanitized `LLMError` handling.
8. **Render port/proxy behavior — PASS.** `tests/test_render_config.py` covers `PORT` default 7860, override 10000, valid endpoints 1 and 65535, invalid values 0/65536/non-numeric, and `TRUSTED_PROXY_HOPS`. Right-relative selection ignores spoofed left entries, combines duplicate XFF fields, and falls back to the socket peer for malformed/short chains or disabled trust. Focused API/config rerun: 8 passed.
9. **Restart/cold-start UI — PASS (source/API checks).** API test verifies a missing scan returns structured 404 `scan_not_found`; frontend source assertions verify the exact lost-scan message, immediate return before a retry timer, wake banner, manual retry control, and 90-second retry deadline.
10. **Local startup and static UI — PASS.** Started `python -m uvicorn app.main:app --host 127.0.0.1 --port 7860`; `/api/health` returned `{"status":"ok"}` and `/` returned HTTP 200 with the wake banner markup. Process was stopped after the check.
11. **Docker build, image size, memory limit — UNAVAILABLE.** Docker CLI is not installed in this environment, so the image build, non-root container runtime, 512 MB memory run, and container image-size measurement could not be exercised.
12. **Live Render deployment — PENDING USER DEPLOYMENT GATE.** No Git remote is configured and no Render service or secret was created. No live URL or real-provider scan was tested.

All automated provider interactions above use fakes; no real API key or provider was used.
