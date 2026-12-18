# Stability

The version record of `Fuaran.Policy`, shipped at the `<Version>` declared in `Directory.Build.props`. Newest first.

## Versioning rules

The public surface comprises the wire specification (`spec/POLICY_SPEC.md`), the conformance corpus (`corpus/`), and every public type and module of `Fuaran.Policy`.

- **Wire format and content address (`fuaran-policy-sha256-v1`)**: Any change to canonical JSON rendering bytes or domain-separated SHA-256 pre-image layout changes existing content addresses and requires a new format version and content-address scheme identifier.
- **Closed unions and public records**: Adding a case to a closed union (`PolicyClause`, `EffectCeiling`, `DestinationPattern`, `RequestDestination`, `PolicyVerdict`) or adding a field to a public record breaks exhaustive pattern matches or record construction and advances the minor version while on `0.x` (major version from `1.0`).
- **Evaluation semantics**: Any change to the verdict answered for an accepted `(PolicyDocument, PolicyRequest)` input is breaking and must be recorded in `DECISIONS.md` with updated corpus vectors.
- **Additive extensions**: New helper functions or modules beside existing ones are additive; an untagged draft slot absorbs additive work without advancing its version number.

## 0.1.0

Draft (not yet tagged or published). Initial cut:

- **Normative specification and JSON schemas** (`spec/POLICY_SPEC.md`, `spec/policy-document.schema.json`, `spec/verdict-corpus.schema.json`): Cedar-shaped request record (`principal`, `action`, `resource`, `context`, pure `windowCounters`, optional single-use digest-bound `grant`), closed 12-case clause vocabulary (`allowList`, `denyList`, `allowPrefix`, `byteCeiling`, `atMost`, `atLeast`, `required`, `destination`, `countPerWindow`, `quantityPerWindow`, `minDwell`, `label`), three-way verdict lattice (`Allow`, `NeedsApproval(previewDigest)`, `Deny(guidance)`), fail-closed parse/type refusal semantics, `fuaran-policy-sha256-v1` canonical content addressing, and the integer-only `no_std` device profile.
- **Conformance corpus** (`corpus/`): manifest and six vector suites pinning canonical hash round-trips and wire refusals, every stateless clause kind and principal/program-author ceiling, egress destination rules (`ExactHost`, `HostSuffix`, `Local`, `Remote`), fail-closed parse/type refusals, fixed-window call-count/quantity/dwell limits, and three-way approval grant evaluation (valid, wrong-digest, wrong-policy, expired, self-approved, replayed, and non-lifting of `Deny`).
- **`Fuaran.Policy` library** (`src/Fuaran.Policy/`, Fable-clean): `PolicyHash`, `PolicyDocument`, `PolicyClause`, `PolicyRequest`, `WindowCounter`, `ApprovalGrantPresentation`, `PolicyVerdict`, `PolicyCodec`, and `PolicyEvaluator` (including `Fuaran.Core.PolicyGate` composition).

Dependencies: `FSharp.Core` `10.1.300`, `Fuaran.Core.Text` `0.48.0`, `Fuaran.Core.Wire` `0.48.0`, and `Fuaran.Core.Function` `0.48.0`. Ships `fable/` sources inside the NuGet package.
