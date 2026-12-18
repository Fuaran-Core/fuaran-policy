# Fuaran.Policy

Effect policy as data, with a canonical content-addressed wire format (`fuaran-policy-sha256-v1`), a pure total three-way evaluator (`Allow`, `NeedsApproval`, `Deny`), and a cross-host verdict conformance corpus.

## Layout

- [`spec/POLICY_SPEC.md`](spec/POLICY_SPEC.md) — Normative policy document, request, three-way verdict, fail-closed argument parsing, fixed-window limit, and content-address specification.
- [`spec/policy-document.schema.json`](spec/policy-document.schema.json) and [`spec/verdict-corpus.schema.json`](spec/verdict-corpus.schema.json) — Draft 2020-12 JSON Schemas for canonical policy documents and conformance vector suites.
- [`corpus/`](corpus/) — Machine-checkable conformance vectors covering canonical SHA-256 content hashes, stateless argument clauses, egress destinations, fail-closed type and parse refusals, windowed count/quantity/dwell limits, and three-way digest-bound approval grants.
- [`src/Fuaran.Policy/`](src/Fuaran.Policy/) — F# / Fable-clean types, strict wire codec, `fuaran-policy-sha256-v1` content addressing, pure three-way evaluator, and `Fuaran.Core` `PolicyGate` adapter.
- [`tests/Fuaran.Policy.Tests/`](tests/Fuaran.Policy.Tests/) — Expecto (.NET 10) and Fable (Node 22) test suites certifying the codec, schema invariants, package dependency boundary, and conformance corpus.

## Verification

```powershell
pwsh ./run.ps1
```

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
