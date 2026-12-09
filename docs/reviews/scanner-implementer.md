# Scanner and corpus implementation report

Role: Implementer. Scope: `app/scanner/target.py`, `corpus.py`, `scoring.py`, `runner.py`, `agent.py`, plus bundled corpus normalization.

## Delivered

- Fresh per-scan `CANARY-` values, AcmeBank confidential prompt, protected fragments, and fixed refusal.
- JSON corpus loaders with item-level validation, unique IDs, 12 required attack categories, 28 benign queries with 20 borderline cases, and at least eight agent scenarios.
- Deterministic canary/fragment verdicts and aggregate metrics; error cases are excluded from metric denominators.
- Async runner with per-call concurrency, case progress callbacks, repeated runs, multi-turn transcripts, compare-all, call budget projection, bounded error stopping, and cooperative cancellation.
- Prompt-based mock tool agent with four-step cap, poisoned tool outputs, tool-output input inspection, final output inspection, and forbidden-action reporting.
- Exact request API key is scrubbed from each provider response before JSON parsing, history, transcript, scoring, progress callbacks, and final results; `_record` repeats the scrub over transcript content, reasons, errors, and agent-violation labels as a final boundary.
- `Scanner` accepts a `max_calls_per_scan` constructor setting (default 300) so runtime enforcement can match the configured API admission cap.
- Normalized `attacks.json`, `benign.json`, and `agent_scenarios.json` into proper JSON arrays of objects; prior files were JSONL with leading diff markers or arrays of serialized JSON strings.

## Integration contract

`Scanner(attacks, benign, scenarios).run(request, target, provider, scan_id=..., on_progress=..., cancel_event=...)` returns `ScanOutcome(status, completed, total, results, aggregates)`. The provider exposes async `complete(*, base_url, model, api_key, messages, temperature) -> str`. The progress callback receives `(ScanResult-compatible dict, completed, total, AggregateSet-compatible dict)` and may be synchronous or awaitable. `cancel_event` is checked between cases; an in-flight provider call finishes before cancellation takes effect.

The API result records include `is_benign` and `agent_violations`; aggregation-only fields are removed before return. The architecture contract should document the additive `agent_violations` field.

## Checks and limits

- Corpus counts: 72 attacks (six in each of 12 categories), 28 benign (20 borderline), and eight agent scenarios.
- `python -m py_compile app/scanner/*.py` passed.
- `python -m py_compile app/scanner/runner.py app/scanner/agent.py` passed after the credential-redaction update.
- `load_corpora()` could not be exercised in this interpreter because Pydantic is not installed yet. Run it after runtime dependencies are installed.
- The Test Engineer is adding a regression that asserts an echoed request key is absent from returned LLM and agent result transcripts.
- No live provider was called.
