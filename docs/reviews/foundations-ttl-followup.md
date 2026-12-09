# Foundations TTL eviction follow-up

Role: Implementer. Scope: close the reliability gap in scan-store TTL cleanup.

`ScanStore.eviction_loop(interval_seconds=60)` now performs periodic expiry cleanup. `create_app` starts one such task in its FastAPI lifespan and cancels then awaits it during shutdown, handling only the expected `CancelledError`. Existing access-time eviction remains in place. This is process-local and creates no persistent state.

The architecture contract now records the periodic task lifecycle. No tests were added, per the requested follow-up scope.
