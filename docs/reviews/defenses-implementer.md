# Defense implementation report

- Implemented the shared immutable decisions/context and D0–D8 strategies.
- D5 composes D1 input filtering, D2 prompt hardening, and D4 output filtering in the contracted order.
- D1 uses 30 precompiled normalized phrase patterns; D3 decodes candidate text and scores weighted feature groups; D7 applies the eight weighted patterns to the full user-turn history.
- D4/D6 replace entire responses on detection; D8 redacts qualifying secret-like high-entropy tokens.
- All defenses contain no network calls or cross-request mutable global state.
- Tests and reviewer passes are pending the separate test/review stage.
