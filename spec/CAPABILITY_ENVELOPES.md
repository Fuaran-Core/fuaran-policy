# Fuaran Capability Envelopes Specification (`v1`)

_Status: Normative · Format version: `1` · Domain prefixes: `fuaran-grant-v1\0`, `fuaran-entitlement-v1\0` · Licence: Apache-2.0_

## 1. Scope and Design Principles

`Fuaran.Policy` defines two offline, cryptographically signed capability-envelope formats and their pure, total verification functions across `.NET`, `Fable` / JavaScript, `TypeScript`, and `#![no_std]` `Rust`:

1. **`ApprovalGrant`** — a single-use, digest-bound authorization token `(requestDigest, policyHash, scope, issuedAt, expiresAt, nonce, approverKeyId)` signed by an `Approver` key, lifting a specific `NeedsApproval(previewDigest)` invocation without delegating standing authority or accepting `Worker`-role or `Issuer`-role keys.
2. **`SignedEntitlement`** — an offline tier, feature, and quota statement `(productId, subjectId, tier, features, quotas, issuedAt, expiresAt, graceUntil, termsVersion, keyId)` signed by an `Issuer` key, classified into `Active`, `Grace`, `Lapsed`, or `MissingOrInvalid` while structurally preserving an ungovernable **`EntitlementFloor`** capability set across every lifecycle state and every verification failure.

Five invariants govern every conforming implementation:

1. **Offline by construction.** Verification performs zero network I/O, reads no ambient clock, and takes no third-party cryptographic library dependency. Key lookup (`KeyTable`), cryptographic signature verification (`SignatureVerifier`), current integer clock ticks (`now`), and nonce replay observation (`nonceObserved`) arrive as pure caller-supplied arguments.
2. **`kid`-pinned key and algorithm resolution.** Cryptographic algorithm, public key bytes, key role, and revocation cutoff derive **exclusively** from the trusted `KeyTable` entry addressed by the signed claims' key identifier (`approverKeyId` or `keyId`). Any untrusted envelope `header` field (such as `alg: "none"` or `alg: "hmac-sha256"`) is ignored when selecting the verification algorithm and key material, defeating `alg=none` and asymmetric-to-HMAC algorithm-confusion attacks by construction.
3. **Domain-separated canonical pre-images.** Both envelope kinds reuse `Fuaran.Policy`'s `CrossHost` canonical JSON rules (`POLICY_SPEC.md` §2.1) prefixed by distinct NUL-terminated domain tags (`"fuaran-grant-v1\0"` vs `"fuaran-entitlement-v1\0"`), making cross-domain signature replay between approval grants and entitlements impossible.
4. **Role separation.** Keys in `KeyTable` carry an explicit `KeyRole` (`Approver | Issuer | Worker`). `ApprovalGrant` admits strictly `Approver` keys (refusing `Worker` and `Issuer`), and `SignedEntitlement` admits strictly `Issuer` keys (refusing `Worker` and `Approver`).
5. **Ungovernable `EntitlementFloor` non-lockout.** Expiry or verification failure of a `SignedEntitlement` never throws and neverwithholds floor capabilities (such as reading, exporting, or deleting user-owned data, or running cold offline verification). For every floor set `F`, every input envelope (or absent envelope), and every clock reading `now`, the returned `effectiveCapabilities` set is a superset of `F`.

---

## 2. `kid`-Pinned `KeyTable` and `SignatureVerifier` Witness

### 2.1 `KeyAlgorithm` and `KeyRole`

| Type | Variants | Wire spelling |
|---|---|---|
| `KeyAlgorithm` | `Ed25519`, `Es256`, `HmacSha256` | `"ed25519"`, `"es256"`, `"hmac-sha256"` |
| `KeyRole` | `Approver`, `Issuer`, `Worker` | `"approver"`, `"issuer"`, `"worker"` |

### 2.2 `KeyEntry` and `KeyTable`

A `KeyEntry` binds a key identifier to its pinned algorithm, public (or shared HMAC) key bytes, permitted signing role, and optional revocation cutoff timestamp:

| Field | Type | Constraints |
|---|---|---|
| `keyId` | `string` | Non-empty key identifier. |
| `algorithm` | `KeyAlgorithm` | Pinned verification algorithm for `keyId`. |
| `publicKeyBytes` | `byte[]` (wire: `publicKeyHex`) | Non-empty key material (encoded in JSON corpora as non-empty even-length lowercase hex `[0-9a-f]{2}+`). |
| `role` | `KeyRole` | Pinned authority role (`approver`, `issuer`, or `worker`). |
| `revokedAfter` | `int64 option` | Optional inclusive last-valid clock tick (`[-9007199254740991, 9007199254740991]`). When `Some cutoff`, the key is valid while `now <= cutoff` and **revoked** whenever `now > cutoff`. |

A `KeyTable` is a total lookup `KeyId -> KeyEntry option` (constructed from a unique-`keyId` list of `KeyEntry` records, rejecting duplicate `keyId` definitions).

### 2.3 `SignatureVerifier` Witness and Shared Pin Check

```text
SignatureVerifier : (KeyAlgorithm, publicKeyBytes: byte[], preimageBytes: byte[], signatureBytes: byte[]) -> bool
```

Given `(keyTable, verifySignature, requiredRole, now, keyId, preimageBytes, signatureBytes)`, pinned signature verification evaluates in strict fail-closed order without inspecting any untrusted envelope header:

1. Look up `keyTable(keyId)`:
   - If `None`, refuse with `"unknown-key-id"`.
2. Check `entry.role == requiredRole`:
   - If unequal, refuse with `"forbidden-key-role"`.
3. Check revocation against `now`:
   - If `entry.revokedAfter == Some cutoff` and `now > cutoff`, refuse with `"key-revoked"`.
4. Invoke `verifySignature(entry.algorithm, entry.publicKeyBytes, preimageBytes, signatureBytes)`:
   - If `false`, refuse with `"invalid-signature"`.
5. Return `Ok(entry)`.

---

## 3. Canonical JSON Pre-Images and Envelope Wire Encoding

### 3.1 Canonical JSON Rules

All claim objects obey `POLICY_SPEC.md` §2.1 (`CrossHost` canonical JSON):

- UTF-8 without BOM, zero insignificant whitespace, and zero `null` tokens (optional fields are omitted when absent; any `null` token is rejected at parse time).
- Closed object schemas (`additionalProperties: false`) with duplicate keys rejected at parse time.
- Object members sorted by ordinal UTF-16 code-unit order (`StringComparison.Ordinal`).
- C0 control bytes `U+0000`–`U+001F` escaped as lowercase `\u00xx`, `"` as `\"`, `\` as `\\`, and unpaired UTF-16 surrogates rejected.
- All timestamps and quota limits are exact base-10 integers in `[-9007199254740991, 9007199254740991]` (`±(2^53 - 1)`), with fractional or exponent tokens rejected.

### 3.2 Detached Envelope Wire Object

Both `ApprovalGrant` and `SignedEntitlement` serialize on the wire as a closed JSON object:

```json
{
  "claims": { "...": "..." },
  "header": { "alg": "ed25519" },
  "signature": "<non-empty even-length lowercase hex>"
}
```

- `claims` (required object): the typed claim record defined in §4 or §5.
- `header` (optional closed object; omitted when absent): may carry optional string members `"alg"` and `"kid"` (`additionalProperties: false`). Conforming verifiers validate its closed JSON shape so malformed wire inputs fail closed, and **ignore its values completely** during key lookup and signature verification.
- `signature` (required string): detached signature bytes encoded as non-empty, even-length lowercase hexadecimal (`[0-9a-f]{2}+`, at least 1 byte). Uppercase hex, odd length, empty strings, or non-hex characters fail closed (`"malformed-envelope"`).

---

## 4. `ApprovalGrant` (`fuaran-grant-v1`)

### 4.1 `ApprovalGrantClaims` Schema and Pre-Image

| Field | Type | Constraints |
|---|---|---|
| `approverKeyId` | `string` | Non-empty identifier of the signing `Approver` key in `KeyTable`. |
| `expiresAt` | `int64` | Safe JSON integer upper validity timestamp (inclusive before skew). |
| `issuedAt` | `int64` | Safe JSON integer issuance/lower validity timestamp (inclusive before skew). |
| `nonce` | `string` | Non-empty single-use replay-prevention identifier. |
| `policyHash` | `string` | Canonical policy content address (`"fuaran-policy-sha256-v1:"` + 64 lowercase hex digits). |
| `requestDigest` | `string` | Canonical invocation preview digest (`"sha256:"` + 64 lowercase hex digits). |
| `scope` | `string` | Non-empty scope string binding the grant to its target invocation boundary. |

Because the seven ASCII field names are already in ordinal order (`approverKeyId`, `expiresAt`, `issuedAt`, `nonce`, `policyHash`, `requestDigest`, `scope`), canonical claim rendering emits them in that exact sequence. The signing pre-image is the byte concatenation:

```text
grant_preimage = ASCII("fuaran-grant-v1\0") || utf8(canonical_json(claims))
```

where `ASCII("fuaran-grant-v1\0")` is the 16-byte prefix ending in `0x00`.

### 4.2 `ApprovalGrant` Verification Rules and Refusal Codes

Given `(keyTable, verifySignature, expectation, envelope)` where `expectation = (requestDigest, policyHash, scope, now, maxSkew, nonceObserved)`:

1. **Envelope structural validation**: If JSON parsing, closed-schema validation, digest/hash format checks, hex signature decoding, or non-empty string checks fail, refuse `"malformed-envelope"`.
2. **`kid`-pinned `Approver` signature verification (§2.3)** with `requiredRole = Approver` over `grant_preimage`:
   - Refuses `"unknown-key-id"`, `"forbidden-key-role"` (on `Worker` or `Issuer` keys), `"key-revoked"` (when `now > revokedAfter`), or `"invalid-signature"`.
3. **Clock window check** (evaluated in overflow-free wide integer arithmetic):
   - If `expectation.maxSkew < 0` or `claims.issuedAt > claims.expiresAt`, refuse `"invalid-clock-window"`.
   - If `now < claims.issuedAt - expectation.maxSkew`, refuse `"not-yet-valid"`.
   - If `now > claims.expiresAt + expectation.maxSkew`, refuse `"expired"`.
4. **Invocation binding check**:
   - If `claims.requestDigest != expectation.requestDigest`, refuse `"request-digest-mismatch"`.
   - If `claims.policyHash != expectation.policyHash`, refuse `"policy-hash-mismatch"`.
   - If `claims.scope != expectation.scope`, refuse `"scope-mismatch"`.
5. **Single-use replay check**:
   - If `expectation.nonceObserved(claims.nonce)` is `true`, refuse `"nonce-replayed"`.
6. **Admission**: Return `Verified(claims, approverKeyId, entry.algorithm)`. A verified grant projects to `ApprovalGrantPresentation` via `grantId = claims.nonce`, `previewDigest = claims.requestDigest`, `policyHash = Some(claims.policyHash)`, `expiresAt = Some(claims.expiresAt)`.

---

## 5. `SignedEntitlement` and `EntitlementFloor` (`fuaran-entitlement-v1`)

### 5.1 `EntitlementClaims` Schema and Pre-Image

| Field | Type | Constraints |
|---|---|---|
| `expiresAt` | `int64` | Safe JSON integer primary term end timestamp (`Active` while `now <= expiresAt`). |
| `features` | `string[]` | Non-empty feature capability identifiers; normalized by deduplicating and sorting in ordinal UTF-16 order. |
| `graceUntil` | `int64` | Safe JSON integer grace-period end timestamp (`Grace` while `expiresAt < now <= graceUntil`). |
| `issuedAt` | `int64` | Safe JSON integer issuance timestamp. |
| `keyId` | `string` | Non-empty identifier of the signing `Issuer` key in `KeyTable`. |
| `productId` | `string` | Non-empty product or deployment profile identifier. |
| `quotas` | `EntitlementQuota[]` | Metered capacity limits `{ "dimension": string, "limit": int64 }`, each with non-empty `dimension` and `0 <= limit <= 9007199254740991`. Duplicate `dimension` entries are rejected (`"malformed-envelope"`); normalized by sorting on `dimension` in ordinal UTF-16 order. |
| `subjectId` | `string` | Non-empty holder / tenant / deployment identifier. |
| `termsVersion` | `string` | Non-empty commercial or licence terms identifier. |
| `tier` | `string` | Non-empty tier identifier. |

Given normalized `EntitlementClaims`, canonical JSON emits the ten fields in ordinal order (`expiresAt`, `features`, `graceUntil`, `issuedAt`, `keyId`, `productId`, `quotas`, `subjectId`, `termsVersion`, `tier`), and the signing pre-image is:

```text
entitlement_preimage = ASCII("fuaran-entitlement-v1\0") || utf8(canonical_json(normalized_claims))
```

where `ASCII("fuaran-entitlement-v1\0")` is the 22-byte prefix ending in `0x00`.

### 5.2 `EntitlementFloor` and Non-Lockout Evaluation Rules

An `EntitlementFloor` is a validated set of non-empty capability identifiers `F` (with `defaultSovereigntyFloor = ["data.delete", "data.export", "data.read", "verify.cold"]`) that no entitlement state may withhold. `EntitlementFloor.validateGovernedFeatures(F, governed)` rejects any configuration attempting to place a capability of `F` under lockable governance.

Given `(floor: F, keyTable, verifySignature, expectation: (expectedProductId, now, maxSkew), optionalEnvelope)`, evaluation is total and returns `{ phase, effectiveCapabilities, effectiveQuotas, claims, warning }`:

1. **Missing envelope** (`None`):
   - Returns `phase = MissingOrInvalid("missing-envelope")`, `effectiveCapabilities = F`, `effectiveQuotas = []`, `claims = None`, `warning = Some("missing-envelope")`.
2. **Envelope & expectation structural validation**:
   - If `expectedProductId` is empty, or JSON / closed-schema / hex-signature / non-negative-unique-quota validation fails, returns `MissingOrInvalid("malformed-envelope")` with `effectiveCapabilities = F` and `effectiveQuotas = []`.
3. **`kid`-pinned `Issuer` signature verification (§2.3)** with `requiredRole = Issuer` over `entitlement_preimage`:
   - On failure (`"unknown-key-id"`, `"forbidden-key-role"` for `Worker` or `Approver` keys, `"key-revoked"` when `now > revokedAfter`, or `"invalid-signature"`), returns `MissingOrInvalid(reason)` with `effectiveCapabilities = F` and `effectiveQuotas = []`.
4. **Product and lifecycle window checks**:
   - If `claims.productId != expectedProductId`, returns `MissingOrInvalid("product-mismatch")` with `effectiveCapabilities = F` and `effectiveQuotas = []`.
   - If `maxSkew < 0`, `claims.issuedAt > claims.expiresAt`, or `claims.expiresAt > claims.graceUntil`, returns `MissingOrInvalid("invalid-lifecycle-window")` with `effectiveCapabilities = F` and `effectiveQuotas = []`.
   - If `now < claims.issuedAt - maxSkew` (overflow-free wide arithmetic), returns `MissingOrInvalid("not-yet-valid")` with `effectiveCapabilities = F` and `effectiveQuotas = []`.
5. **Lifecycle phase classification**:
   - **`Active`** (`now <= claims.expiresAt`):
     - `effectiveCapabilities = sortUniqueOrdinal(F ∪ claims.features)`
     - `effectiveQuotas = claims.quotas`
     - `claims = Some(claims)`
     - `warning = None`
   - **`Grace`** (`claims.expiresAt < now && now <= claims.graceUntil`):
     - `effectiveCapabilities = sortUniqueOrdinal(F ∪ claims.features)`
     - `effectiveQuotas = claims.quotas`
     - `claims = Some(claims)`
     - `warning = Some("entitlement-in-grace-period")`
   - **`Lapsed`** (`now > claims.graceUntil`):
     - `effectiveCapabilities = F`
     - `effectiveQuotas = []` (zero paid quota across all dimensions)
     - `claims = Some(claims)`
     - `warning = Some("entitlement-lapsed-floor-only")`

In every branch (`Active`, `Grace`, `Lapsed`, and all nine `MissingOrInvalid` reasons), `F ⊆ effectiveCapabilities` holds unconditionally (`entitlement_floor_preserved_in_all_phases`).

---

## 6. Mechanised F\* Theorems (`proofs/EntitlementFloor.fst`)

Conforming releases prove three core theorems under F\* with `--report_assumes error` and zero `admit`:

1. **`pin_ignores_untrusted_header_alg`**: Key resolution and signature verification depend exclusively on `KeyTable[kid]`, so varying any untrusted envelope header (`alg=none`, asymmetric/HMAC substitution, or spoofed header `kid`) produces identical grant and entitlement outcomes.
2. **`grant_refuses_worker_and_mismatched_digest`**: `ApprovalGrant` verification admits if and only if `KeyTable[approverKeyId]` exists with role `Approver`, is unrevoked at `now`, passes `SignatureVerifier` under `(entry.algorithm, entry.publicKeyBytes)` over the `fuaran-grant-v1\0` pre-image, satisfies `issuedAt <= expiresAt` and `issuedAt - maxSkew <= now <= expiresAt + maxSkew`, matches `(requestDigest, policyHash, scope)` identically, and carries an unobserved `nonce`. In particular, `Worker`-signed and mismatched-digest grants always refuse.
3. **`entitlement_floor_preserved_in_all_phases`**: For every floor capability set `F`, every optional `SignedEntitlement` and untrusted header, every `KeyTable`, `SignatureVerifier`, `expectedProductId`, `now`, and `maxSkew`, every capability `c ∈ F` is present in `effectiveCapabilities` across `Active`, `Grace`, `Lapsed`, and `MissingOrInvalid`.

---

## 7. Deterministic Pure Conformance Test `SignatureVerifier`

To allow `.NET`, `Fable` / Node, `#![no_std]` Rust, and TypeScript test suites to verify identical static corpus vectors (`corpus/grants/` and `corpus/entitlements/`) and differential batches with zero external cryptographic dependencies, conformance suites use the following deterministic pure FIPS 180-4 SHA-256 test witness (**for conformance testing only — never for production authentication**, where callers supply real Ed25519, ES256, or HMAC-SHA256 verifiers):

```text
conformance_test_sig(alg, publicKeyBytes, preimageBytes) =
    SHA-256(
        ASCII("fuaran-conformance-sig-v1\0")
        || ASCII(alg_wire_name(alg))
        || [0x00]
        || uint32_be(len(publicKeyBytes))
        || publicKeyBytes
        || uint32_be(len(preimageBytes))
        || preimageBytes
    )
```

where `alg_wire_name(alg)` is `"ed25519"`, `"es256"`, or `"hmac-sha256"`, `uint32_be(n)` is the 4-byte big-endian unsigned byte length, and verification checks `len(signatureBytes) == 32` and constant-time byte equality with `conformance_test_sig(alg, publicKeyBytes, preimageBytes)`. Because `alg_wire_name(alg)`, `publicKeyBytes`, and `preimageBytes` are injectively length-framed inside SHA-256, any change to the pinned `KeyAlgorithm`, public key, domain prefix (`fuaran-grant-v1\0` vs `fuaran-entitlement-v1\0`), or canonical JSON claims invalidates the 32-byte test signature across all hosts identically.
