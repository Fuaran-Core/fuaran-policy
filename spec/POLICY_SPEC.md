# Fuaran Policy Specification (`v1`)

_Status: Normative · Format version: `1` · Content-address scheme: `fuaran-policy-sha256-v1` · Licence: Apache-2.0_

## 1. Scope and Design Principles

`Fuaran.Policy` defines a portable, content-addressed effect-policy document format and a total, pure three-way evaluation function:

```text
evaluate : (PolicyDocument, PolicyRequest) -> PolicyVerdict
```

where `PolicyVerdict` forms the three-element lattice `Allow < NeedsApproval(previewDigest) < Deny(guidance)`.

Five invariants govern every conforming implementation (`.NET`, `Fable` / JavaScript, `TypeScript`, and `no_std` `Rust`):

1. **Policy as explicit data.** Governance is carried as a canonical, content-addressed JSON document (`PolicyDocument`), never hidden inside opaque host closures.
2. **Default-deny and monotone tightening.** Undeclared actions are refused unless `permitUndeclared` is explicitly `true`. Host ceilings, restricted principal ceilings, and lowered program-author ceilings combine strictly via lattice join (`max` in `Allow < NeedsApproval < Deny`): adding a ceiling or secondary gate can tighten a verdict and can never loosen one.
3. **Fail-closed parse and type refusal.** Any malformed policy, uncheckable JSON argument type (boolean, array, object, fractional or non-finite number), non-canonical integer string, negative quantity contribution, negative payload byte count, missing clock reading on a windowed clause, or unparseable network destination **refuses immediately (`Deny`)**. Unlike AWS Cedar — where a policy encountering an evaluation error is skipped — `Fuaran.Policy` never ignores an unreadable constraint input.
4. **Pure window counters and single-use digest-bound grants.** The evaluator reads no ambient clock, performs no I/O, and mutates no state. Window counters (`windowCounters`), current host clock ticks (`context.now`), presented single-use approval grants (`grant`), and previously spent grant identifiers (`consumedGrantIds`) arrive as pure data in `PolicyRequest`.
5. **Integer-only `no_std` device profile.** Every numeric quantity in a policy document, counter, and timestamp is an exact signed integer (`int32` or `int64`). No floating-point operation or dynamic history log is required to evaluate any clause.

---

## 2. Canonical Wire Encoding and Content Address (`fuaran-policy-sha256-v1`)

### 2.1 Canonical JSON Rules (`CrossHost` Rendering)

A canonical policy document (and canonical preview pre-image) is a UTF-8 byte sequence (with no byte-order mark) obeying:

- **Zero insignificant whitespace**: No spaces, tabs, carriage returns, or line feeds outside JSON string literals.
- **No `null` tokens**: Optional fields are represented exclusively by omitting the object member when absent; a literal `null` token anywhere in the document is rejected at parse time.
- **Lexicographic member ordering**: Every JSON object's members are sorted strictly by ordinal Unicode code-unit order (`StringComparison.Ordinal`) of their unescaped key names, recursively. Duplicate member names within any object are rejected at parse and encode time. Union variants carry `"$type"` (`0x24`), which sorts before all alphabetic field names.
- **Deterministic string escaping**: `"` (`U+0022`) and `\` (`U+005C`) are escaped as `\"` and `\\`. Every C0 control character `U+0000` through `U+001F` is escaped as lowercase six-character hexadecimal `\u00xx` (never `\n`, `\r`, `\t`, `\b`, or `\f` in canonical output, though strict readers accept standard JSON escapes on input). All other valid Unicode scalar values are emitted unescaped as UTF-8. Unpaired UTF-16 surrogates (`U+D800`–`U+DFFF`) are rejected.
- **Canonical integer tokens**: Every JSON number in a valid `PolicyDocument`, `WindowCounter`, or integer request slot is a base-10 integer within the exact IEEE-754 / RFC 8259 safe-integer range `[-9007199254740991, 9007199254740991]` (`-(2^53 - 1)` to `2^53 - 1`), written with no leading zeros, no `+` sign, no `-0`, no decimal point, and no exponent.
- **Normalized document sets**: In a canonical `PolicyDocument`:
  - `actions` are sorted by `actionId` in strict ordinal ascending order, with duplicate `actionId` entries rejected;
  - `requireApprovalClasses`, `hostCeiling.classes` (when `bounded`), `principalCeilings[*].ceiling.classes` (when `bounded`), `principalCeilings[*].requireApprovalClasses`, `egress.rules[*].actions`, and `actions[*].classes` are deduplicated and sorted in strict ordinal ascending order;
  - `exactHost.host` and `hostSuffix.suffix` values are trimmed, lowercased (ASCII), and stripped of a single trailing DNS root dot (`.`).

### 2.2 Content Address (`fuaran-policy-sha256-v1`)

Given the canonical UTF-8 JSON bytes `C` of a valid, normalized `PolicyDocument`, its content address is computed over the domain-separated byte sequence:

```text
preimage = ASCII("fuaran-policy-sha256-v1\0") || C
digest   = "fuaran-policy-sha256-v1:" || lowercase_hex(SHA-256(preimage))
```

where `ASCII("fuaran-policy-sha256-v1\0")` is the 24-byte prefix ending in NUL (`0x00`), and `lowercase_hex(...)` is 64 lowercase hexadecimal characters (`[0-9a-f]{64}`).

When hashing stored JSON text directly (`contentHashOfCanonicalText`), a conforming implementation MUST verify both that the text decodes to a valid `PolicyDocument` and that re-encoding that document produces the exact input bytes `C`; non-canonical text MUST be rejected rather than hashed directly.

### 2.3 Integer-Only `no_std` Device Profile

On constrained microcontroller targets (`no_std`, zero heap allocator):

- Decoders operate directly over canonical UTF-8 bytes (`C`) without floating-point parsing: any JSON number containing `.`, `e`, or `E` in a policy or request integer field is rejected immediately.
- Fixed-window counters require at most five scalar integers per windowed `clauseId` (`since: i64`, `count: i32`, `quantitySince: i64`, `quantity: i64`, `lastAt: Option<i64>`), bounded statically by the number of windowed clauses in the policy document.

---

## 3. Policy Document Schema (`PolicyDocument`)

Every object in a `PolicyDocument` is closed (`additionalProperties: false`): unknown fields MUST be rejected at decode time.

| Field | Type | Constraints |
|---|---|---|
| `formatVersion` | `int32` | Must equal `1`. Any other version is rejected. |
| `policyId` | `string` | Non-empty identifier of the policy document. |
| `permitUndeclared` | `bool` | When `false` (recommended default), any request naming an `action.id` absent from `actions` is denied (`undeclared-action`). |
| `hostCeiling` | `EffectCeiling` | Maximum effect classes permitted by the host deployment. |
| `requireApprovalClasses` | `string[]` | Sorted unique non-empty class names that elevate matching requests to at least `NeedsApproval`. |
| `principalCeilings` | `PrincipalCeiling[]` | Per-principal-type or per-principal-entity tightening ceilings. |
| `egress` | `EgressPolicy` | Document-wide destination baseline applied to every request. |
| `actions` | `ActionPolicy[]` | Declared actions sorted by unique non-empty `actionId`. |

### 3.1 `EffectCeiling` and `PrincipalCeiling`

- `EffectCeiling`:
  - `{"$type":"unbounded"}` — admits all effect classes.
  - `{"$type":"bounded","classes":["..."]}` — admits only actions whose effective classes are all members of `classes`; any class outside `classes` denies (`class-outside-ceiling`).
- `PrincipalCeiling`:
  - `principalType`: non-empty string matching `EntityRef.entityType`.
  - `principalId` (optional; omitted when absent): non-empty string matching `EntityRef.id`. When omitted, the ceiling applies to all principals of `principalType`.
  - `ceiling`: `EffectCeiling`.
  - `requireApprovalClasses`: sorted unique non-empty class names requiring approval for matching principals.

### 3.2 `EgressPolicy`, `EgressRule`, and `DestinationPattern`

- `DestinationPattern`:
  - `{"$type":"local"}` — matches `RequestDestination.Local` (same-origin / relative destination).
  - `{"$type":"remote"}` — matches any valid `RequestDestination.Remote(host)` with non-empty normalized `host`.
  - `{"$type":"exactHost","host":"api.example.com"}` — matches `RequestDestination.Remote(h)` iff `normalizeHost(h) == host`.
  - `{"$type":"hostSuffix","suffix":"example.com"}` — matches `RequestDestination.Remote(h)` iff `normalizeHost(h) == suffix` or `normalizeHost(h)` ends with `"." + suffix` (DNS label boundary: `example.com` matches `a.example.com`, never `notexample.com`).
- `EgressRule`:
  - `origin`: `DestinationPattern` (`exactHost`, `hostSuffix`, `local`, or `remote`).
  - `actions`: sorted unique non-empty action identifiers, or `"*"` to match any action. An empty `actions` array matches nothing.
- `EgressPolicy`:
  - `allowAnyOrigin`: `bool` — when `true`, any valid `Remote(host)` passes document-level egress (per-action `destination` clauses still apply).
  - `allowLocal`: `bool` — whether `Local` destinations pass document-level egress.
  - `allowNonNetwork`: `bool` — whether `NonNetwork(scheme)` destinations (e.g., `mailto`) pass document-level egress.
  - `rules`: `EgressRule[]` — positive allowlist consulted for `Remote(host)` when `allowAnyOrigin` is `false`.

---

## 4. Closed Clause Vocabulary (`PolicyClause`)

Each `ActionPolicy` carries `{ "actionId", "classes", "clauses", "requireApproval" }`. `clauses` is an ordered array of `$type`-tagged objects from the closed 12-case vocabulary below.

### 4.1 Argument Reading and Mandatory Fail-Closed Semantics

`request.context.arguments` MUST be a JSON object. For each member `(key, val)`:

- **Checkable scalar value**:
  - JSON `string` `s` -> scalar text `s`;
  - JSON integer `n` in `[-9007199254740991, 9007199254740991]` (with zero fractional part) -> canonical base-10 text of `n`.
- **Uncheckable value**: JSON `bool`, `array`, `object`, fractional number (e.g., `12.5`), or number outside safe integer bounds.
  - **Fail-closed rule**: If ANY clause on the evaluated action references `argument = key` (`allowList`, `denyList`, `allowPrefix`, `atMost`, `atLeast`, `required`, or `quantityPerWindow`) and `key` carries an uncheckable value, evaluation MUST immediately deny with code `argument-type-unexpected`.
- **Canonical integer parsing (`integerOf`)**:
  - Used by `atMost`, `atLeast`, and `quantityPerWindow` on checkable scalar text:
  - Optional leading `-`, followed by `1` to `18` ASCII digits (`[0-9]`), with no leading `'0'` when length > 1, no `"-0"`, and no whitespace or `+` sign.
  - Any present value failing `integerOf` MUST immediately deny (`argument-not-integer` for `atMost`/`atLeast`; `quantity-invalid` for `quantityPerWindow`, which additionally requires `n >= 0`).

Except for `required`, argument value clauses are vacuously satisfied when `argument` is absent from `request.context.arguments`; hosts requiring mandatory presence pair the bound with `{"$type":"required","argument":"..."}`.

### 4.2 The Twelve Clause Kinds

1. **`allowList`** — `{"$type":"allowList","argument":"<name>","permitted":["..."]}`
   - If `argument` is present, its scalar text must equal an element of `permitted` (ordinal equality); otherwise `Deny` (`argument-not-allowed`). Empty `permitted` denies any present value.
2. **`denyList`** — `{"$type":"denyList","argument":"<name>","refused":["..."]}`
   - If `argument` is present, its scalar text must not equal any element of `refused`; otherwise `Deny` (`argument-not-allowed`).
3. **`allowPrefix`** — `{"$type":"allowPrefix","argument":"<name>","prefixes":["..."]}`
   - If `argument` is present, its scalar text `v` must satisfy `underPrefix(p, v)` for at least one `p` in `prefixes`; otherwise `Deny` (`argument-not-allowed`).
   - `underPrefix(p, v)` holds iff:
     - `p` is non-empty;
     - `v` contains no NUL (`U+0000`), no adjacent path separators (`//`, `\\`, `/\`, `\/`), and no segment equal to `..` when split on `/` or `\`;
     - `v` starts with `p` (ordinal, no case folding or normalization), and either `p` ends with `'/'`, `v == p`, or `v[p.Length] == '/'`.
4. **`byteCeiling`** — `{"$type":"byteCeiling","maxBytes":<int32 >= 0>}`
   - Requires `0 <= request.context.payloadBytes <= maxBytes`; otherwise `Deny` (`payload-over-ceiling`, or `payload-bytes-invalid` if `payloadBytes < 0`).
5. **`atMost`** — `{"$type":"atMost","argument":"<name>","limit":<int64>}`
   - If `argument` is present, parses via `integerOf` (else `Deny` `argument-not-integer`) and requires `n <= limit` (else `Deny` `integer-above-maximum`).
6. **`atLeast`** — `{"$type":"atLeast","argument":"<name>","limit":<int64>}`
   - If `argument` is present, parses via `integerOf` (else `Deny` `argument-not-integer`) and requires `n >= limit` (else `Deny` `integer-below-minimum`).
7. **`required`** — `{"$type":"required","argument":"<name>"}`
   - Requires `argument` to be present in `request.context.arguments` with a checkable scalar value (`Deny` `argument-type-unexpected` if uncheckable; `Deny` `argument-required` if absent).
8. **`destination`** — `{"$type":"destination","allowed":[<DestinationPattern>...]}`
   - Constrains `request.context.destination` for this action:
     - `Rejected` -> always `Deny` (`destination-unparseable`);
     - `NonNetwork` -> `Deny` (`destination-not-allowed`);
     - `Absent` -> `Deny` (`destination-required`) when `allowed` is declared on the action;
     - `Local` or `Remote(host)` -> must match at least one `DestinationPattern` in `allowed`; otherwise `Deny` (`destination-not-allowed`).
9. **`countPerWindow`** — `{"$type":"countPerWindow","clauseId":"<id>","maxCount":<int32 >= 0>,"windowTicks":<int32 > 0>}`
   - Fixed window `[since, since + windowTicks)` using `request.context.now` (`Deny` `window-no-clock` if `now` is absent) and `counter = windowCounters[clauseId]` (defaulting to zeroed counter if absent; `Deny` `window-counter-invalid` if `counter.count < 0` or `counter.quantity < 0`).
   - `within(since, windowTicks, now)` is `true` when `now < since` (backwards clock treated conservatively as inside the open window) or `now - since < windowTicks` (evaluated without 64-bit signed overflow).
   - Active count is `counter.count` if `counter.count > 0 && within(counter.since, windowTicks, now)`, else `0` (rolling over to `since' = now`).
   - Requires `activeCount + 1 <= maxCount`; otherwise `Deny` (`count-over-window`).
10. **`quantityPerWindow`** — `{"$type":"quantityPerWindow","argument":"<name>","clauseId":"<id>","maxQuantity":<int64 >= 0>,"windowTicks":<int32 > 0>}`
    - Extracts contribution `qty` from `argument`: `0` if absent; otherwise must be checkable (`Deny` `argument-type-unexpected`) and parse via `integerOf` to `qty >= 0` (`Deny` `quantity-invalid` if non-integer or negative, preventing quota buy-back).
    - Active sum is `counter.quantity` if `counter.quantity > 0 && within(counter.quantitySince, windowTicks, now)`, else `0` (rolling over to `quantitySince' = now`).
    - Requires `activeSum + qty <= maxQuantity` (evaluated without 64-bit overflow); otherwise `Deny` (`quantity-over-window`).
11. **`minDwell`** — `{"$type":"minDwell","clauseId":"<id>","minTicks":<int32 > 0>}`
    - Requires `request.context.now` (`Deny` `window-no-clock` if absent). If `counter.lastAt` is `Some last` and `within(last, minTicks, now)` (i.e., `now - last < minTicks`, including backwards clock `now < last`), refuses `Deny` (`within-dwell`). Admits when `lastAt` is absent or `now - last >= minTicks`.
12. **`label`** — `{"$type":"label","label":"<tag>"}`
    - Declarative audit/classification tag carried under the policy content address; always admits at runtime.

---

## 5. Cedar-Shaped Request Record (`PolicyRequest`) and URL Classification

```json
{
  "action": { "classes": ["network.egress"], "id": "webhook.send" },
  "consumedGrantIds": ["grant-000"],
  "context": {
    "arguments": { "payloadKind": "json", "retries": 2 },
    "destination": { "$type": "remote", "host": "hooks.example.com" },
    "now": 1700000100,
    "payloadBytes": 512,
    "programAuthor": { "entityType": "Agent", "id": "planner-1" }
  },
  "grant": {
    "approver": { "entityType": "User", "id": "operator-1" },
    "expiresAt": 1700000600,
    "grantId": "grant-001",
    "policyHash": "fuaran-policy-sha256-v1:...",
    "previewDigest": "sha256:..."
  },
  "principal": { "entityType": "User", "id": "alice" },
  "resource": { "entityType": "Integration", "id": "outbound-hooks" },
  "windowCounters": {
    "webhook-rate": {
      "count": 1,
      "lastAt": 1700000050,
      "quantity": 0,
      "quantitySince": 1700000000,
      "since": 1700000000
    }
  }
}
```

`consumedGrantIds`, `grant`, `windowCounters`, `context.now`, and `context.programAuthor` may be omitted on input when empty/absent (defaulting to `[]`, `None`, `{}`, `None`, and `None` respectively).

### 5.1 URL-to-Destination Classification (`RequestDestination.classifyUrl`)

Hosts classifying raw URL strings into `RequestDestination` apply a scheme floor first; for network schemes (`http`, `https`, `ftp`, `sftp`), authority parsing treats `\` as `/`, discards userinfo strictly before the **last** `@` (defeating `https://trusted.example@evil.example/` credential-confusion attacks), strips `:port`, preserves bracketed IPv6 literals, normalizes hostnames to lowercase without a trailing root dot, and classifies hostless or malformed network URLs as `{"$type":"rejected"}`.

---

## 6. Evaluation Order, `previewDigest`, and Three-Way Grant Resolution

Given `(policy, request)`:

1. **Structural & fail-closed request validation**: Verify `policy` invariants (`formatVersion == 1`, valid bounds), non-empty `principal`, `action.id`, and `resource`, `context.payloadBytes >= 0` (`payload-bytes-invalid`), `context.arguments` is a JSON object with no unencodable UTF-16 surrogates or non-finite floats (`request-unencodable`), and every supplied `WindowCounter` has `count >= 0` and `quantity >= 0` (`window-counter-invalid`).
2. **Action registration**: Look up `action.id` in `policy.actions`. If absent and `policy.permitUndeclared == false`, return `Deny` (`undeclared-action`, listing declared `actionId`s in `alternatives`).
3. **Effective classes & monotone ceilings**: Let `effectiveClasses = sortUnique(request.action.classes ∪ declaredAction.classes)`. Join (via `Allow < NeedsApproval < Deny`):
   - Host ceiling (`policy.hostCeiling` + `policy.requireApprovalClasses`),
   - Every matching `PrincipalCeiling` for `request.principal`,
   - Every matching `PrincipalCeiling` for `request.context.programAuthor` (when present),
   - `declaredAction.requireApproval` (`NeedsApproval` when `true`).
   If the joined ceiling decision is `Deny`, return `Deny` immediately.
4. **Document-level `egress`**: Check `request.context.destination` against `policy.egress` (`destination-unparseable`, `destination-local-refused`, `destination-scheme-refused`, or `destination-host-refused`).
5. **Action `clauses` in declared order**: Evaluate every clause on `declaredAction` in order. Any failure returns `Deny` immediately (leaving `UpdatedCounters` equal to input `windowCounters`).
6. **`previewDigest` calculation**: Compute canonical JSON (`CrossHost` rendering) of:
   ```json
   {
     "action": { "classes": ["..."], "id": "..." },
     "arguments": { ... },
     "destination": { ... },
     "payloadBytes": 0,
     "policyHash": "fuaran-policy-sha256-v1:...",
     "principal": { "entityType": "...", "id": "..." },
     "programAuthor": { ... },
     "resource": { "entityType": "...", "id": "..." }
   }
   ```
   (omitting `"programAuthor"` when absent), prefix with `ASCII("fuaran-policy-preview-v1\0")`, and take `"sha256:" + lowercase_hex(SHA-256(preimage))`.
7. **Grant & verdict resolution**:
   - If `request.grant` is present (`g`):
     - If `g.grantId` is empty -> `Deny` (`grant-id-empty`);
     - If `g.grantId` is in `request.consumedGrantIds` -> `Deny` (`grant-replayed`);
     - If `g.previewDigest != previewDigest` -> `Deny` (`grant-digest-mismatch`);
     - If `g.policyHash` is present and `!= policyHash` -> `Deny` (`grant-policy-mismatch`);
     - If `g.approver` is present and equals `request.principal` or `request.context.programAuthor` -> `Deny` (`grant-self-approval`);
     - If `g.expiresAt` is present and (`request.context.now` is absent or `now > g.expiresAt`) -> `Deny` (`grant-expired`);
     - Otherwise `g` is valid -> return `Allow` (advancing `UpdatedCounters` for all evaluated windowed clauses).
   - If `request.grant` is absent:
     - If step 3 required approval -> return `NeedsApproval(previewDigest)` (leaving `UpdatedCounters` unchanged);
     - Otherwise -> return `Allow` (advancing `UpdatedCounters`).

---

## 7. Relationship to AWS Cedar and Dogwood

| Dimension | `Fuaran.Policy` | AWS Cedar / Dogwood |
|---|---|---|
| Request shape | `(principal, action, resource, context)` + pure `windowCounters` & `grant` | `(principal, action, resource, context)` (+ event history in Dogwood) |
| Verdict space | Three-way: `Allow`, `NeedsApproval(previewDigest)`, `Deny(guidance)` | Two-way: `Allow` or `Deny` |
| Evaluation error / bad input | **Fail-closed (`Deny`)** on any unreadable or mistyped constrained argument | Erroring policy is skipped (an erroring `forbid` does not block) |
| Windowed limits | Constant-space fixed-window counters per `clauseId`, integer ticks | Stateless in Cedar; sliding history scan in Dogwood |
| Device execution | Integer-only, `no_std`, zero heap allocation | Requires `std` allocator / disk log |

Because every limit satisfied over all sliding windows of duration `W` is also satisfied over fixed windows of duration `W`, a one-way export to Cedar/Dogwood produces a gateway policy at least as strict on stateless and windowed bounds while documenting the fail-closed error and three-way approval differences explicitly.
