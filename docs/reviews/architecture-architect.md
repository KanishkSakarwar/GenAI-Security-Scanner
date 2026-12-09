# Architecture contract review

Role: Architect. Scope: freeze design before implementation.

## Contract checklist

- [x] Defines the module dependency direction and required repository layout.
- [x] Freezes request, response, domain, scan lifecycle, and error shapes.
- [x] Defines defense interface, D0–D8 order/behavior, and D5 composition.
- [x] Defines scan call budgeting, progress units, cancellation, retries, and agent cap assumptions.
- [x] Defines deterministic scoring formulas and verdict precedence.
- [x] Defines API endpoints, status behavior, and CSV shape boundary.
- [x] Defines env settings, runtime/dev dependency budgets, and deployment constraints.
- [x] Captures SSRF, key handling, logging, rate, body, browser rendering, and container boundaries.
- [x] Records reasonable interpretations for D6/D7/D8 and compare-all.

## Open questions

None block implementation. The contract chooses conservative accounting and conventional API semantics where the mission leaves details open. The required architecture gate remains: user should skim and approve this contract before implementers begin.
