# Fuaran.Policy

Effect policy as data, with a canonical content-addressed wire format (`fuaran-policy-sha256-v1`), a pure total three-way evaluator (`Allow`, `NeedsApproval`, `Deny`), and a cross-host verdict conformance corpus.

## Layout

- [`spec/POLICY_SPEC.md`](spec/POLICY_SPEC.md) and [`spec/CAPABILITY_ENVELOPES.md`](spec/CAPABILITY_ENVELOPES.md) — Normative policy document, three-way verdict, content-address (`fuaran-policy-sha256-v1`), and offline `kid`-pinned capability-envelope (`ApprovalGrant` under `fuaran-grant-v1` and `SignedEntitlement` under `fuaran-entitlement-v1` with `EntitlementFloor`) specifications.
- [`spec/policy-document.schema.json`](spec/policy-document.schema.json) and [`spec/verdict-corpus.schema.json`](spec/verdict-corpus.schema.json) — Draft 2020-12 JSON Schemas for canonical policy documents and conformance vector suites.
- [`corpus/`](corpus/) — Machine-checkable conformance vectors covering canonical SHA-256 content hashes, stateless argument clauses, egress destinations, fail-closed type and parse refusals, windowed count/quantity/dwell limits, three-way digest-bound approval grants, golden Cedar/Dogwood exports (`corpus/cedar/`), and detached capability envelopes (`corpus/grants/`, `corpus/entitlements/`).
- [`src/Fuaran.Policy/`](src/Fuaran.Policy/), [`rust/`](rust/), and [`ts/`](ts/) — F# / Fable-clean, `#![no_std]` zero-allocator Rust, and zero-dependency TypeScript evaluators and capability-envelope verifiers.
- [`proofs/`](proofs/) — Mechanised F\* proofs (`PolicyGate.fst` and `EntitlementFloor.fst`) verified under the pinned F\* prover (`proofs/check.ps1`).
- [`tests/Fuaran.Policy.Tests/`](tests/Fuaran.Policy.Tests/) — Expecto (.NET 10) and Fable (Node 22) test suites certifying the codecs, package dependency boundary, conformance corpora, and four-host differential suites.

## Verification

```powershell
pwsh ./run.ps1
```

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
