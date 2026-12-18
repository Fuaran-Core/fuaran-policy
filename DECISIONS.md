# Decisions

Architectural and design decisions for `Fuaran.Policy`, numbered in order. Later decisions that refine or supersede an earlier decision note the amendment explicitly.

## D1 — Effect policy is explicit data installed at Core's gate seam (rulings P29, P38)

Effect governance across browser applications, server handlers, tool registries, API gateways, and embedded devices is expressed as a single declarative document (`PolicyDocument`) evaluated by a pure, total function (`PolicyEvaluator.evaluate`) rather than ad-hoc host closures.

- `Fuaran.Core` owns the generic mechanism: default-deny invocable registries (`CapabilityRegistry`, `FunctionRegistry`, `QueryRegistry`), `PolicyGate<'Ctx, 'Decl, 'Args>`, and the monotone `PolicyDecision` lattice (`Allow < NeedsApproval < Deny`). Core holds no domain clause vocabulary over arguments, network hosts, or time windows.
- `Fuaran.Policy` owns that clause vocabulary, its canonical wire representation, and its pure evaluator. Runtime loops and capability hosts take no direct dependency on `Fuaran.Policy`; each exposes a gate slot that the application host fills with `PolicyEvaluator`.
- When an effect is emitted by behaviour authored by a restricted principal (`context.programAuthor`, P38), the evaluator joins the host ceiling, the triggering `principal`'s ceiling, and `programAuthor`'s ceiling under `PolicyDecision.join`, ensuring lowered behaviour is never decided more loosely than its author's ceiling permits.

## D2 — Standalone Apache-2.0 repository and `Fuaran.Core.*`-only dependency boundary (rulings P30, P31, P32)

`Fuaran.Policy` lives in its own public Apache-2.0 repository (`Fuaran-Core/fuaran-policy`), separate from higher-level data disclosure or taint-tracking libraries, and depends solely on `FSharp.Core` and `Fuaran.Core.*`:

- Browser, server, tool-registry, and gateway hosts can adopt the effect-policy evaluator and its public specification without pulling in unrelated vertical or data-plane dependencies.
- Constrained device hosts can implement the exact same specification and conformance corpus in `no_std` Rust without an allocator.
- Package tests inspect the packed `.nupkg` `.nuspec` manifest on every gate run to enforce that no dependency outside `FSharp.Core` and `Fuaran.Core.*` enters the package closure, and that `fable/` sources are shipped for JavaScript/TypeScript transpilation.

## D3 — Pure caller-supplied clock and window counters, zero ambient state (ruling P33 principle)

`Fuaran.Core` requires every `PolicyGate.Decide` function to be total and side-effect free so a registry can preview decisions without performing effects or mutating state. Windowed limits (`countPerWindow`, `quantityPerWindow`, `minDwell`) therefore read no ambient clock and mutate no hidden store:

- The caller supplies `context.now` (an integer tick reading in the host clock's unit) and `windowCounters` (a pure map from `clauseId` to `WindowCounter`).
- Fixed windows `[since, since + windowTicks)` anchored at the window's first admission keep per-clause state constant-size (`since`, `count`, `quantitySince`, `quantity`, `lastAt`), avoiding unbounded event-history scans on constrained hardware.
- If a policy declares a windowed clause and the caller supplies no `now` reading, evaluation fails closed (`Deny` with `window-no-clock`), never open.
- `PolicyEvaluator.evaluateWithCounters` returns updated counters strictly when the final verdict is `Allow`; both `Deny` and ungranted `NeedsApproval` leave counters untouched so preview steps do not consume admission quota.

## D4 — Cedar-shaped request, fail-closed parse/type refusal, and one-way export alignment (ruling P34)

`Fuaran.Policy` adopts AWS Cedar's four-part request structure (`principal`, `action`, `resource`, `context`) with entity references (`{ entityType, id }`) and action groups (`classes`), while diverging deliberately on three safety-critical requirements that rule out using Cedar or Dogwood directly as the core engine:

1. **Fail-closed parse and type refusal**: In Cedar, a policy whose evaluation encounters a type or runtime error is skipped during evaluation, meaning an erroring `forbid` blocks nothing. In `Fuaran.Policy`, any malformed document, uncheckable JSON argument type (boolean, array, object, fractional number), non-canonical integer string (leading zeros, `-0`, whitespace, non-digits, >18 digits), negative quantity contribution, or unparseable destination URL on a constrained field **refuses immediately with `Deny`**.
2. **Three-way verdict with single-use digest-bound approval grants**: Beyond `Allow` and `Deny(guidance)`, `Fuaran.Policy` answers `NeedsApproval(previewDigest)`, where `previewDigest` (`sha256:<64 hex>`) binds `(policyHash, principal, programAuthor, action, resource, destination, payloadBytes, arguments)`. Presenting a valid, unconsumed, unexpired `grant` bound to that exact `previewDigest` lifts `NeedsApproval` to `Allow` and never lifts `Deny`; wrong-digest, wrong-policy, expired, self-approved, or replayed grants (`grantId` in `consumedGrantIds`) refuse with `Deny`.
3. **Integer-only `no_std` device profile**: All numeric bounds, byte ceilings, window lengths, counts, quantities, and timestamps are exact signed integers (`int32` / `int64`, with wire JSON number tokens bounded to exact IEEE-754 / RFC 8259 safe integers `±(2^53 - 1)` and string integer arguments supporting 18-digit canonical decimal), requiring zero floating-point hardware and zero heap allocation on the device profile.

Because every fixed-window bound is at least as permissive as a sliding window of equal duration, `Fuaran.Policy` supports sound one-way export to Cedar and Dogwood text (with explicit annotations where error handling, approval grants, and fixed windows differ), and hosts capable of running Cedar may compose a Cedar policy set as an additional tighten-only gate via `PolicyDecision.join`.

## D5 — Domain-separated canonical content addressing (`fuaran-policy-sha256-v1`)

Every `PolicyDocument` is serialized under `Fuaran.Core.Rendering.CrossHost` (UTF-8, zero whitespace, ordinal-sorted object keys, `$type` union discriminators, lowercase `\u00xx` escaping for all C0 control characters `U+0000`–`U+001F`, normalized sorted class/action sets, and strict member-omission for optional fields with no `null` tokens).

Its content address is computed over the domain-separated byte sequence:

```text
"fuaran-policy-sha256-v1\0" || utf8(canonical_json(policy))
```

and formatted as `fuaran-policy-sha256-v1:<64 lowercase hex>`. The trailing NUL byte (`0x00`) prevents prefix collisions with detached capability-envelope pre-images or untagged JSON digests, and `PolicyCodec.contentHashOfCanonicalText` refuses non-canonical JSON text so stored text and its parsed value always share one deterministic digest.

## D6 — Log-safe refusal guidance and strict closed-schema decoding

Refusal diagnostics (`DenialGuidance.Code` and `Message`) cite the **policy declaration** (action identifier, class name, constrained argument name, declared ceiling, window parameters, or grant failure code) and never echo raw caller-supplied argument strings or URL paths/queries, preventing sensitive payloads from leaking into audit logs. On the wire, object decoders reject unknown properties (`additionalProperties: false`) so a misspelt constraint field fails closed at policy load rather than silently dropping a guard.

## D7 — Zero-allocator `no_std` Rust device profile, zero-dependency TypeScript port, and four-host differential certification

To guarantee identical policy evaluation across server runtimes, browser bundles, proxy filters, and bare-metal microcontrollers without drift:

- **Rust (`rust/`, `fuaran-policy`)**: Compiled under `#![no_std]` and `#![forbid(unsafe_code)]` with zero default features (`default = []`), zero `alloc` requirement, zero floating-point instructions, and zero external crate dependencies. JSON parsing, UTF-16 ordinal key/set sorting, `fuaran-policy-sha256-v1` content addressing, `previewDigest` hashing, and three-way evaluation stream directly over caller-supplied or fixed-stack arenas (`FixedArenaStorage`) and a 108-byte stack `Sha256` state.
- **TypeScript (`ts/`, `@fuaran/policy`)**: Pure zero-dependency TypeScript using `bigint` for exact 64-bit integer bounds and 18-digit canonical decimal arguments, paired with a strict RFC 8259 reader that rejects `null` tokens, duplicate object keys, and unpaired UTF-16 surrogates (avoiding `JSON.parse` duplicate-key overwrite and 53-bit `Number` precision loss).
- **Four-host certification**: Beyond the static conformance corpus, a deterministic 32-bit `XorShift32` differential generator evaluates 10,200 seeded `(PolicyDocument, PolicyRequest, WindowCounters, ApprovalGrant)` vectors covering `Allow`, `NeedsApproval`, and 27 distinct fail-closed and policy `Deny` codes, asserting bit-for-bit agreement on `policyHash`, `verdict`, `previewDigest`, denial codes/alternatives, and `updatedCounters` across `.NET`, `Fable / Node`, `Rust no_std`, and `TypeScript`.

## D8 — Mechanised F\* gate model (`PolicyGate.fst`), one-way Cedar / Dogwood export, and tighten-only secondary gate composition

- **F\* gate proofs (`proofs/PolicyGate.fst`)**: Verified under the pinned F\* Custard prover (`--quake 3`, zero `admit` or `assume`), proving four core gate invariants: (1) `performed_effect_authorized` (and `single_use_grant_no_replay` across multi-step traces), ensuring every performed effect was decided `Allow` or carried an unconsumed, non-self-approved, unexpired single-use grant bound to the exact request `previewDigest`; (2) `policy_join_monotone`, `restricted_principal_monotone`, and `secondary_gate_tightens_only`, ensuring principal ceilings and secondary gates never loosen a host decision; (3) `unregistered_action_refused`, ensuring undeclared actions always fail closed (`Deny`) when `permitUndeclared = false`; and (4) `lowered_program_respects_author_ceiling`, ensuring lowered program effects never exceed their author's ceiling even when triggered by an unbounded principal.
- **One-way AWS Cedar and Dogwood export (`CedarExport`)**: Exports normalized `PolicyDocument`s to syntactically validated AWS Cedar (`permit` / `forbid` over `principal`, `action`, `resource`, `when`, `unless`) and Dogwood sliding-window policy text, returning structured `CedarDivergence` diagnostics for `FailClosedErrorsVsCedarSkip`, `NeedsApprovalMappedToForbidOrAdvice` (`@advice("needs-approval")` guarded by `context.approvalGrantValid == true`), `FixedVsSlidingWindowStrictness`, and `UnsupportedClauseDetail`.
- **Tighten-only secondary gate slot (`PolicyGate.composeSecondary`, `PolicyEvaluator.evaluateWithSecondary`)**: Hosts running an external Cedar or Dogwood authorizer compose it via monotone three-way join; when a secondary gate tightens a primary `Allow` to `NeedsApproval` or `Deny`, `evaluateWithSecondary` leaves `WindowCounters` untouched so rejected dispatches never consume admission quota.

## D9 — Offline `kid`-pinned capability envelopes (`ApprovalGrant` and `SignedEntitlement`), domain-separated pre-images, and F\*-proved `EntitlementFloor` non-lockout

`Fuaran.Policy` provides two offline, detached-signature capability-envelope formats (`spec/CAPABILITY_ENVELOPES.md`) built on the same `Rendering.CrossHost` canonical JSON and zero-network witness discipline:

1. **`kid`-pinned `KeyTable` and role separation (`Approver | Issuer | Worker`)**: Verification resolves `(KeyAlgorithm, PublicKeyBytes, KeyRole, RevokedAfter)` strictly from a trusted `KeyTable` by the signed claims' key identifier (`approverKeyId` or `keyId`). Any untrusted wire `header` (`alg: "none"`, `alg: "hmac-sha256"`, or spoofed header `kid`) is validated only for closed JSON shape and ignored during key and algorithm selection, defeating `alg=none` and asymmetric-to-HMAC algorithm-confusion attacks by construction. `ApprovalGrant` admits strictly `Approver` keys (refusing `Worker` and `Issuer` keys), and `SignedEntitlement` admits strictly `Issuer` keys (refusing `Worker` and `Approver` keys).
2. **Domain-separated canonical signing pre-images and zero cryptographic dependencies**: `ApprovalGrantClaims` sign `"fuaran-grant-v1\0" || utf8(canonical_json(claims))` and normalized `EntitlementClaims` sign `"fuaran-entitlement-v1\0" || utf8(canonical_json(claims))`, making cross-domain signature replay between grants and entitlements impossible. Cryptographic verification is supplied as a pure `SignatureVerifier` witness `(KeyAlgorithm -> byte[] -> byte[] -> byte[] -> bool)` alongside an injected integer clock `now` and pure `NonceObserved` predicate, keeping `Fuaran.Policy`, its `#![no_std]` Rust port (`rust/src/envelopes.rs`), and its TypeScript port (`ts/src/envelopes.ts`) free of network I/O and third-party cryptographic dependencies.
3. **Ungovernable `EntitlementFloor` and F\* proofs (`proofs/EntitlementFloor.fst`)**: Subscription expiry is a lifecycle state (`Active` when `now <= expiresAt`, `Grace` when `expiresAt < now <= graceUntil`, `Lapsed` when `now > graceUntil`), never an unhandled exception or data lockout. `EntitlementFloor` defines baseline data-sovereignty and cold-verification capabilities (`data.delete`, `data.export`, `data.read`, `verify.cold`) that `EntitlementFloor.validateGovernedFeatures` refuses to place under lockable governance, and `EntitlementFloor.fst` proves under F\* (`--quake 3`, zero `admit`) that: (1) `pin_ignores_untrusted_header_alg`, (2) `grant_refuses_worker_and_mismatched_digest`, and (3) `entitlement_floor_preserved_in_all_phases` (`floor ⊆ effectiveCapabilities` across `Active`, `Grace`, `Lapsed`, and every `MissingOrInvalid` fallback).
