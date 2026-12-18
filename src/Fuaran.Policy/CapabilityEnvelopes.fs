// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Policy

open System
open Fuaran.Core

/// Cryptographic signature algorithm pinned by a trusted `KeyTable` entry.
[<RequireQualifiedAccess>]
type KeyAlgorithm =
    /// Edwards-curve Digital Signature Algorithm over Curve25519 (RFC 8032).
    | Ed25519
    /// ECDSA over NIST P-256 with SHA-256 (RFC 7518 ES256).
    | Es256
    /// Keyed-Hash Message Authentication Code with SHA-256 (RFC 2104).
    | HmacSha256

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module KeyAlgorithm =

    /// Canonical wire spelling of a `KeyAlgorithm`.
    let wireName (alg: KeyAlgorithm) : string =
        match alg with
        | KeyAlgorithm.Ed25519 -> "ed25519"
        | KeyAlgorithm.Es256 -> "es256"
        | KeyAlgorithm.HmacSha256 -> "hmac-sha256"

    /// Parse a `KeyAlgorithm` from its canonical wire spelling.
    let tryParse (text: string) : Result<KeyAlgorithm, string> =
        match text with
        | "ed25519" -> Ok KeyAlgorithm.Ed25519
        | "es256" -> Ok KeyAlgorithm.Es256
        | "hmac-sha256" -> Ok KeyAlgorithm.HmacSha256
        | other -> Error("unknown key algorithm '" + (if isNull other then "" else other) + "'")

/// Signing authority role pinned to a `KeyEntry` in `KeyTable`.
[<RequireQualifiedAccess>]
type KeyRole =
    /// Authorized to sign single-use digest-bound `ApprovalGrant` envelopes.
    | Approver
    /// Authorized to sign offline `SignedEntitlement` envelopes.
    | Issuer
    /// Execution worker key; never authorized to sign approval grants or entitlements.
    | Worker

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module KeyRole =

    /// Canonical wire spelling of a `KeyRole`.
    let wireName (role: KeyRole) : string =
        match role with
        | KeyRole.Approver -> "approver"
        | KeyRole.Issuer -> "issuer"
        | KeyRole.Worker -> "worker"

    /// Parse a `KeyRole` from its canonical wire spelling.
    let tryParse (text: string) : Result<KeyRole, string> =
        match text with
        | "approver" -> Ok KeyRole.Approver
        | "issuer" -> Ok KeyRole.Issuer
        | "worker" -> Ok KeyRole.Worker
        | other -> Error("unknown key role '" + (if isNull other then "" else other) + "'")

/// Trusted `kid`-pinned key record mapping a key identifier to its algorithm, key bytes, role, and optional revocation cutoff.
type KeyEntry = {
    KeyId: string
    Algorithm: KeyAlgorithm
    PublicKeyBytes: byte[]
    Role: KeyRole
    /// Inclusive last-valid clock tick: when `Some cutoff`, the key is valid while `now <= cutoff` and revoked when `now > cutoff`.
    RevokedAfter: int64 option
}

/// Pure total lookup witness resolving a `KeyEntry` from a trusted `KeyTable` by key identifier.
type KeyLookup = string -> KeyEntry option

/// Caller-supplied pure cryptographic signature verification witness `(algorithm, publicKeyBytes, preimageBytes, signatureBytes) -> verified`.
type SignatureVerifier = KeyAlgorithm -> byte[] -> byte[] -> byte[] -> bool

/// Optional untrusted envelope header metadata carried on the wire; validated for closed JSON shape and ignored during key/algorithm resolution.
type UntrustedEnvelopeHeader = {
    Alg: string option
    Kid: string option
}

/// Signed claim payload of a single-use digest-bound `ApprovalGrant`.
type ApprovalGrantClaims = {
    RequestDigest: string
    PolicyHash: string
    Scope: string
    IssuedAt: int64
    ExpiresAt: int64
    Nonce: string
    ApproverKeyId: string
}

/// Detached-signature `ApprovalGrant` capability envelope.
type ApprovalGrant = {
    Claims: ApprovalGrantClaims
    SignatureBytes: byte[]
    UntrustedHeader: UntrustedEnvelopeHeader option
}

/// Invocation context against which an `ApprovalGrant` is verified.
type ApprovalGrantExpectation = {
    RequestDigest: string
    PolicyHash: string
    Scope: string
    Now: int64
    MaxSkew: int64
    NonceObserved: string -> bool
}

/// Closed refusal code vocabulary for `ApprovalGrant` verification.
[<RequireQualifiedAccess>]
type GrantRefusalReason =
    | MalformedEnvelope
    | UnknownKeyId
    | ForbiddenKeyRole
    | KeyRevoked
    | InvalidSignature
    | InvalidClockWindow
    | NotYetValid
    | Expired
    | RequestDigestMismatch
    | PolicyHashMismatch
    | ScopeMismatch
    | NonceReplayed

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module GrantRefusalReason =

    /// Stable wire refusal code string for a `GrantRefusalReason`.
    let code (reason: GrantRefusalReason) : string =
        match reason with
        | GrantRefusalReason.MalformedEnvelope -> "malformed-envelope"
        | GrantRefusalReason.UnknownKeyId -> "unknown-key-id"
        | GrantRefusalReason.ForbiddenKeyRole -> "forbidden-key-role"
        | GrantRefusalReason.KeyRevoked -> "key-revoked"
        | GrantRefusalReason.InvalidSignature -> "invalid-signature"
        | GrantRefusalReason.InvalidClockWindow -> "invalid-clock-window"
        | GrantRefusalReason.NotYetValid -> "not-yet-valid"
        | GrantRefusalReason.Expired -> "expired"
        | GrantRefusalReason.RequestDigestMismatch -> "request-digest-mismatch"
        | GrantRefusalReason.PolicyHashMismatch -> "policy-hash-mismatch"
        | GrantRefusalReason.ScopeMismatch -> "scope-mismatch"
        | GrantRefusalReason.NonceReplayed -> "nonce-replayed"

    /// Parse a `GrantRefusalReason` from its stable wire refusal code.
    let tryParse (text: string) : Result<GrantRefusalReason, string> =
        match text with
        | "malformed-envelope" -> Ok GrantRefusalReason.MalformedEnvelope
        | "unknown-key-id" -> Ok GrantRefusalReason.UnknownKeyId
        | "forbidden-key-role" -> Ok GrantRefusalReason.ForbiddenKeyRole
        | "key-revoked" -> Ok GrantRefusalReason.KeyRevoked
        | "invalid-signature" -> Ok GrantRefusalReason.InvalidSignature
        | "invalid-clock-window" -> Ok GrantRefusalReason.InvalidClockWindow
        | "not-yet-valid" -> Ok GrantRefusalReason.NotYetValid
        | "expired" -> Ok GrantRefusalReason.Expired
        | "request-digest-mismatch" -> Ok GrantRefusalReason.RequestDigestMismatch
        | "policy-hash-mismatch" -> Ok GrantRefusalReason.PolicyHashMismatch
        | "scope-mismatch" -> Ok GrantRefusalReason.ScopeMismatch
        | "nonce-replayed" -> Ok GrantRefusalReason.NonceReplayed
        | other -> Error("unknown grant refusal code '" + (if isNull other then "" else other) + "'")

/// Verified `ApprovalGrant` carrying normalized claims and pinned `KeyTable` provenance.
type VerifiedApprovalGrant = {
    Claims: ApprovalGrantClaims
    ApproverKeyId: string
    Algorithm: KeyAlgorithm
}

/// Outcome of pure `ApprovalGrant` verification.
[<RequireQualifiedAccess>]
type GrantVerificationResult =
    | Verified of VerifiedApprovalGrant
    | Refused of GrantRefusalReason

/// Metered non-negative capacity limit granted by a `SignedEntitlement`.
type EntitlementQuota = { Dimension: string; Limit: int64 }

/// Ungovernable baseline capability set retained across every entitlement lifecycle state and verification failure.
type EntitlementFloor =
    private
    | EntitlementFloor of string list

    /// Normalized, ordinal-sorted capability identifiers belonging to this floor.
    member this.Capabilities =
        let (EntitlementFloor caps) = this
        caps

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module EntitlementFloor =

    let private hasLoneSurrogate (s: string) : bool =
        match Hash.tryUtf8Bytes s with
        | Ok _ -> false
        | Error _ -> true

    /// Construct a validated `EntitlementFloor` from non-empty UTF-8-valid capability strings.
    let tryCreate (capabilities: seq<string>) : Result<EntitlementFloor, string> =
        if isNull (box capabilities) then
            Error "entitlement floor sequence is null"
        else
            let items = List.ofSeq capabilities

            if items |> List.exists (fun s -> isNull s || s.Length = 0 || hasLoneSurrogate s) then
                Error "entitlement floor capabilities must be non-empty valid UTF-8 strings"
            else
                Ok(EntitlementFloor(PolicyCodec.sortUniqueOrdinal items))

    /// Default data-sovereignty and cold-verification capability floor (`data.delete`, `data.export`, `data.read`, `verify.cold`).
    let defaultSovereigntyFloor: EntitlementFloor =
        EntitlementFloor [ "data.delete"; "data.export"; "data.read"; "verify.cold" ]

    /// Empty floor (only for callers declaring an explicit custom floor elsewhere; still obeys subset laws).
    let empty: EntitlementFloor = EntitlementFloor []

    /// Return the normalized capability list of `floor`.
    let capabilities (floor: EntitlementFloor) : string list = floor.Capabilities

    /// Return the capability `Set` of `floor`.
    let toSet (floor: EntitlementFloor) : Set<string> = Set.ofList floor.Capabilities

    /// Test whether `capability` belongs to `floor`.
    let contains (capability: string) (floor: EntitlementFloor) : bool =
        not (isNull capability) && (floor.Capabilities |> List.contains capability)

    /// Reject any governance declaration attempting to subject a floor capability to entitlement lockout.
    let validateGovernedFeatures (floor: EntitlementFloor) (governed: seq<string>) : Result<string list, string> =
        if isNull (box governed) then
            Error "governed features sequence is null"
        else
            let items = List.ofSeq governed

            if items |> List.exists (fun s -> isNull s || s.Length = 0 || hasLoneSurrogate s) then
                Error "governed feature identifiers must be non-empty valid UTF-8 strings"
            else
                let floorSet = Set.ofList floor.Capabilities

                match items |> List.tryFind floorSet.Contains with
                | Some overlap ->
                    Error(
                        "capability '"
                        + overlap
                        + "' belongs to EntitlementFloor and cannot be governed or locked out"
                    )
                | None -> Ok(PolicyCodec.sortUniqueOrdinal items)

/// Signed claim payload of an offline `SignedEntitlement`.
type EntitlementClaims = {
    ProductId: string
    SubjectId: string
    Tier: string
    Features: string list
    Quotas: EntitlementQuota list
    IssuedAt: int64
    ExpiresAt: int64
    GraceUntil: int64
    TermsVersion: string
    KeyId: string
}

/// Detached-signature `SignedEntitlement` capability envelope.
type SignedEntitlement = {
    Claims: EntitlementClaims
    SignatureBytes: byte[]
    UntrustedHeader: UntrustedEnvelopeHeader option
}

/// Evaluation context for offline `SignedEntitlement` verification and lifecycle classification.
type EntitlementExpectation = {
    ExpectedProductId: string
    Now: int64
    MaxSkew: int64
}

/// Closed reason vocabulary when an entitlement falls back to `MissingOrInvalid` (floor-only capabilities).
[<RequireQualifiedAccess>]
type EntitlementInvalidReason =
    | MissingEnvelope
    | MalformedEnvelope
    | UnknownKeyId
    | ForbiddenKeyRole
    | KeyRevoked
    | InvalidSignature
    | ProductMismatch
    | InvalidLifecycleWindow
    | NotYetValid

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module EntitlementInvalidReason =

    /// Stable wire code string for an `EntitlementInvalidReason`.
    let code (reason: EntitlementInvalidReason) : string =
        match reason with
        | EntitlementInvalidReason.MissingEnvelope -> "missing-envelope"
        | EntitlementInvalidReason.MalformedEnvelope -> "malformed-envelope"
        | EntitlementInvalidReason.UnknownKeyId -> "unknown-key-id"
        | EntitlementInvalidReason.ForbiddenKeyRole -> "forbidden-key-role"
        | EntitlementInvalidReason.KeyRevoked -> "key-revoked"
        | EntitlementInvalidReason.InvalidSignature -> "invalid-signature"
        | EntitlementInvalidReason.ProductMismatch -> "product-mismatch"
        | EntitlementInvalidReason.InvalidLifecycleWindow -> "invalid-lifecycle-window"
        | EntitlementInvalidReason.NotYetValid -> "not-yet-valid"

    /// Parse an `EntitlementInvalidReason` from its stable wire code.
    let tryParse (text: string) : Result<EntitlementInvalidReason, string> =
        match text with
        | "missing-envelope" -> Ok EntitlementInvalidReason.MissingEnvelope
        | "malformed-envelope" -> Ok EntitlementInvalidReason.MalformedEnvelope
        | "unknown-key-id" -> Ok EntitlementInvalidReason.UnknownKeyId
        | "forbidden-key-role" -> Ok EntitlementInvalidReason.ForbiddenKeyRole
        | "key-revoked" -> Ok EntitlementInvalidReason.KeyRevoked
        | "invalid-signature" -> Ok EntitlementInvalidReason.InvalidSignature
        | "product-mismatch" -> Ok EntitlementInvalidReason.ProductMismatch
        | "invalid-lifecycle-window" -> Ok EntitlementInvalidReason.InvalidLifecycleWindow
        | "not-yet-valid" -> Ok EntitlementInvalidReason.NotYetValid
        | other ->
            Error(
                "unknown entitlement invalid code '"
                + (if isNull other then "" else other)
                + "'"
            )

/// Lifecycle classification of a `SignedEntitlement` at a pure clock reading `Now`.
[<RequireQualifiedAccess>]
type EntitlementPhase =
    /// `Now <= ExpiresAt`: floor union signed features and full signed quotas are active.
    | Active
    /// `ExpiresAt < Now <= GraceUntil`: floor union signed features and full signed quotas remain active with a renewal warning.
    | Grace
    /// `Now > GraceUntil`: paid features and paid quotas lapse; `EntitlementFloor` capabilities remain unconditionally active.
    | Lapsed
    /// Absent, malformed, unverified, wrong-role, revoked, wrong-product, or not-yet-valid envelope: `EntitlementFloor` capabilities remain unconditionally active.
    | MissingOrInvalid of reason: EntitlementInvalidReason

/// Total evaluation result of `SignedEntitlement` verification, carrying the guaranteed floor-preserving effective capability set.
type EntitlementEvaluation = {
    Phase: EntitlementPhase
    EffectiveCapabilities: string list
    EffectiveQuotas: EntitlementQuota list
    Claims: EntitlementClaims option
    Warning: string option
}

[<RequireQualifiedAccess>]
module CapabilityEnvelopes =

    /// Domain-separation prefix (terminated by NUL) prepended to canonical `ApprovalGrantClaims` UTF-8 JSON before signing.
    [<Literal>]
    let GrantDomainSeparator = "fuaran-grant-v1\u0000"

    /// Domain-separation prefix (terminated by NUL) prepended to canonical `EntitlementClaims` UTF-8 JSON before signing.
    [<Literal>]
    let EntitlementDomainSeparator = "fuaran-entitlement-v1\u0000"

    /// Domain-separation prefix (terminated by NUL) used solely by the deterministic pure SHA-256 conformance test signature formula.
    [<Literal>]
    let ConformanceSigDomainSeparator = "fuaran-conformance-sig-v1\u0000"

    let private hexDigits = "0123456789abcdef"

    /// Constant-time byte-slice equality over equal-length arrays (returning `false` on `null` or length mismatch).
    let constantTimeEquals (left: byte[]) (right: byte[]) : bool =
        if isNull left || isNull right || left.Length <> right.Length then
            false
        else
            let n = left.Length
            let mutable diff = 0

            for i = 0 to n - 1 do
                diff <- diff ||| (int left.[i] ^^^ int right.[i])

            diff = 0

    /// Encode a byte array as lowercase hexadecimal characters (`0-9a-f`).
    let encodeLowerHex (bytes: byte[]) : string =
        if isNull bytes || bytes.Length = 0 then
            ""
        else
            let n = bytes.Length
            let chars = Array.zeroCreate<char> (n * 2)

            for i = 0 to n - 1 do
                let b = int bytes.[i]
                chars.[i * 2] <- hexDigits.[b >>> 4]
                chars.[i * 2 + 1] <- hexDigits.[b &&& 0x0F]

            String chars

    let private decodeHexNibble (c: char) : int =
        if c >= '0' && c <= '9' then int c - int '0'
        elif c >= 'a' && c <= 'f' then int c - int 'a' + 10
        else -1

    /// Decode a non-empty, even-length lowercase hexadecimal string (`[0-9a-f]{2}+`) into bytes.
    let tryDecodeLowerHex (hex: string) : Result<byte[], string> =
        if isNull hex || hex.Length = 0 then
            Error "hex string must be non-empty"
        elif hex.Length % 2 <> 0 then
            Error "hex string must have even length"
        else
            let byteLen = hex.Length / 2
            let out = Array.zeroCreate<byte> byteLen
            let mutable i = 0
            let mutable valid = true

            while i < byteLen && valid do
                let hi = decodeHexNibble hex.[i * 2]
                let lo = decodeHexNibble hex.[i * 2 + 1]

                if hi < 0 || lo < 0 then
                    valid <- false
                else
                    out.[i] <- byte ((hi <<< 4) ||| lo)
                    i <- i + 1

            if valid then
                Ok out
            else
                Error "hex string must contain only lowercase hexadecimal digits (0-9, a-f)"

    let private concatBytes (parts: byte[] list) : byte[] =
        let mutable total = 0

        for p in parts do
            total <- total + p.Length

        let out = Array.zeroCreate<byte> total
        let mutable offset = 0

        for p in parts do
            let n = p.Length

            for i = 0 to n - 1 do
                out.[offset + i] <- p.[i]

            offset <- offset + n

        out

    let private uint32Be (value: int) : byte[] =
        let u = uint32 value

        [|
            byte ((u >>> 24) &&& 0xFFu)
            byte ((u >>> 16) &&& 0xFFu)
            byte ((u >>> 8) &&& 0xFFu)
            byte (u &&& 0xFFu)
        |]

    let private tryUtf8 (label: string) (text: string) : Result<byte[], string> =
        if isNull text then
            Error(label + ": string is null")
        else
            match Hash.tryUtf8Bytes text with
            | Ok bytes -> Ok bytes
            | Error ill -> Error(label + ": ill-formed UTF-16 at index " + string ill.Index)

    /// Deterministic pure SHA-256 conformance test signature generator (`spec/CAPABILITY_ENVELOPES.md` section 7).
    /// Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
    let conformanceTestSign (algorithm: KeyAlgorithm) (publicKeyBytes: byte[]) (preimageBytes: byte[]) : byte[] =
        let prefix =
            match Hash.tryUtf8Bytes ConformanceSigDomainSeparator with
            | Ok b -> b
            | Error _ -> [||]

        let algBytes =
            match Hash.tryUtf8Bytes (KeyAlgorithm.wireName algorithm) with
            | Ok b -> b
            | Error _ -> [||]

        let frame =
            concatBytes [
                prefix
                algBytes
                [| 0uy |]
                uint32Be publicKeyBytes.Length
                publicKeyBytes
                uint32Be preimageBytes.Length
                preimageBytes
            ]

        Hash.sha256Bytes frame

    /// Deterministic pure SHA-256 conformance test `SignatureVerifier` (`spec/CAPABILITY_ENVELOPES.md` section 7).
    /// Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
    let conformanceTestVerifier: SignatureVerifier =
        fun algorithm publicKeyBytes preimageBytes signatureBytes ->
            if
                isNull publicKeyBytes
                || publicKeyBytes.Length = 0
                || isNull preimageBytes
                || isNull signatureBytes
                || signatureBytes.Length <> 32
            then
                false
            else
                let expected = conformanceTestSign algorithm publicKeyBytes preimageBytes
                constantTimeEquals expected signatureBytes

    // =========================================================================
    //  Closed-schema JSON helpers & KeyTable construction
    // =========================================================================

    let private expectClosedObject
        (path: string)
        (allowedKeys: Set<string>)
        (v: JVal)
        : Result<Map<string, JVal>, string> =
        match v with
        | JObj fields ->
            let rec loop (seen: Map<string, JVal>) rem =
                match rem with
                | [] -> Ok seen
                | (k, fv) :: rest ->
                    if seen.ContainsKey k then
                        Error(path + ": duplicate property '" + k + "'")
                    elif not (allowedKeys.Contains k) then
                        Error(path + ": unknown property '" + k + "'")
                    else
                        loop (seen.Add(k, fv)) rest

            loop Map.empty fields
        | other -> Error(path + ": expected object, got " + JVal.kindName other)

    let private requireField (path: string) (key: string) (m: Map<string, JVal>) : Result<JVal, string> =
        match Map.tryFind key m with
        | Some v -> Ok v
        | None -> Error(path + ": missing required property '" + key + "'")

    let private requireNonEmptyString (path: string) (s: string) : Result<string, string> =
        if isNull s || s.Length = 0 then
            Error(path + ": must be a non-empty string")
        else
            tryUtf8 path s |> Result.map (fun _ -> s)

    let private decodeStringField (path: string) (key: string) (m: Map<string, JVal>) : Result<string, string> =
        requireField path key m
        |> Result.bind (fun v ->
            match v with
            | JStr s -> requireNonEmptyString (path + "." + key) s
            | other -> Error(path + "." + key + ": expected string, got " + JVal.kindName other))

    let private decodeOptionalAnyStringField
        (path: string)
        (key: string)
        (m: Map<string, JVal>)
        : Result<string option, string> =
        match Map.tryFind key m with
        | None -> Ok None
        | Some(JStr s) -> tryUtf8 (path + "." + key) s |> Result.map (fun _ -> Some s)
        | Some other -> Error(path + "." + key + ": expected string, got " + JVal.kindName other)

    let private validateSafeTimestamp (path: string) (ts: int64) : Result<int64, string> =
        if ts < PolicyCodec.MinSafeJsonInteger || ts > PolicyCodec.MaxSafeJsonInteger then
            Error(path + ": integer exceeds safe JSON integer bounds")
        else
            Ok ts

    let private isLowerHex64 (s: string) : bool =
        not (isNull s)
        && s.Length = 64
        && s |> Seq.forall (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

    let private validateSha256Digest (path: string) (digest: string) : Result<string, string> =
        if isNull digest || not (digest.StartsWith "sha256:") then
            Error(path + ": must start with 'sha256:'")
        else
            let hex = digest.Substring 7

            if isLowerHex64 hex then
                Ok digest
            else
                Error(path + ": sha256 digest must carry 64 lowercase hexadecimal characters")

    let private validatePolicyHashString (path: string) (policyHash: string) : Result<string, string> =
        PolicyHash.tryParse policyHash
        |> Result.map PolicyHash.value
        |> Result.mapError (fun e -> path + ": " + e)

    /// Validate a `KeyEntry` record.
    let validateKeyEntry (path: string) (entry: KeyEntry) : Result<KeyEntry, string> =
        requireNonEmptyString (path + ".keyId") entry.KeyId
        |> Result.bind (fun kid ->
            if isNull entry.PublicKeyBytes || entry.PublicKeyBytes.Length = 0 then
                Error(path + ".publicKeyBytes: must be non-empty")
            else
                match entry.RevokedAfter with
                | None -> Ok entry
                | Some cutoff ->
                    validateSafeTimestamp (path + ".revokedAfter") cutoff
                    |> Result.map (fun validCutoff -> {
                        entry with
                            KeyId = kid
                            RevokedAfter = Some validCutoff
                    }))

    /// Build a `kid`-pinned `KeyLookup` table from a list of `KeyEntry` records, rejecting duplicate `keyId`s.
    let tryBuildKeyTable (entries: KeyEntry list) : Result<KeyLookup, string> =
        let rec loop idx (acc: Map<string, KeyEntry>) rem =
            match rem with
            | [] -> Ok(fun (kid: string) -> if isNull kid then None else Map.tryFind kid acc)
            | entry :: rest ->
                validateKeyEntry ("keys[" + string idx + "]") entry
                |> Result.bind (fun valid ->
                    if acc.ContainsKey valid.KeyId then
                        Error("keys[" + string idx + "]: duplicate keyId '" + valid.KeyId + "'")
                    else
                        loop (idx + 1) (acc.Add(valid.KeyId, valid)) rest)

        loop 0 Map.empty entries

    let private keyEntryAllowedKeys =
        Set.ofList [ "algorithm"; "keyId"; "publicKeyHex"; "revokedAfter"; "role" ]

    /// Decode a `KeyEntry` from its canonical JSON wire representation.
    let decodeKeyEntry (path: string) (v: JVal) : Result<KeyEntry, string> =
        expectClosedObject path keyEntryAllowedKeys v
        |> Result.bind (fun m ->
            decodeStringField path "keyId" m
            |> Result.bind (fun kid ->
                decodeStringField path "algorithm" m
                |> Result.bind KeyAlgorithm.tryParse
                |> Result.bind (fun alg ->
                    decodeStringField path "publicKeyHex" m
                    |> Result.bind (fun hex ->
                        tryDecodeLowerHex hex |> Result.mapError (fun e -> path + ".publicKeyHex: " + e))
                    |> Result.bind (fun pubBytes ->
                        decodeStringField path "role" m
                        |> Result.bind KeyRole.tryParse
                        |> Result.bind (fun role ->
                            (match Map.tryFind "revokedAfter" m with
                             | None -> Ok None
                             | Some rv -> PolicyCodec.decodeInt64 (path + ".revokedAfter") rv |> Result.map Some)
                            |> Result.map (fun revokedAfter -> {
                                KeyId = kid
                                Algorithm = alg
                                PublicKeyBytes = pubBytes
                                Role = role
                                RevokedAfter = revokedAfter
                            }))))))

    /// Decode a JSON array of `KeyEntry` objects and build a validated `KeyLookup`.
    let decodeKeyTable (v: JVal) : Result<KeyEntry list * KeyLookup, string> =
        match v with
        | JArr items ->
            let rec loop idx acc rem =
                match rem with
                | [] ->
                    let entries = List.rev acc
                    tryBuildKeyTable entries |> Result.map (fun lookup -> entries, lookup)
                | item :: rest ->
                    match decodeKeyEntry ("keys[" + string idx + "]") item with
                    | Ok entry -> loop (idx + 1) (entry :: acc) rest
                    | Error e -> Error e

            loop 0 [] items
        | other -> Error("keys: expected array, got " + JVal.kindName other)

    let private headerAllowedKeys = Set.ofList [ "alg"; "kid" ]

    let private decodeOptionalHeader
        (path: string)
        (m: Map<string, JVal>)
        : Result<UntrustedEnvelopeHeader option, string> =
        match Map.tryFind "header" m with
        | None -> Ok None
        | Some hv ->
            expectClosedObject (path + ".header") headerAllowedKeys hv
            |> Result.bind (fun hm ->
                decodeOptionalAnyStringField (path + ".header") "alg" hm
                |> Result.bind (fun alg ->
                    decodeOptionalAnyStringField (path + ".header") "kid" hm
                    |> Result.map (fun kid -> Some { Alg = alg; Kid = kid })))

    let private encodeHeader (h: UntrustedEnvelopeHeader) : Result<JVal, string> =
        let fields = [
            match h.Alg with
            | Some alg -> yield "alg", JStr alg
            | None -> ()
            match h.Kid with
            | Some kid -> yield "kid", JStr kid
            | None -> ()
        ]

        let checkOpt label opt =
            match opt with
            | None -> Ok()
            | Some s -> tryUtf8 label s |> Result.map ignore

        checkOpt "header.alg" h.Alg
        |> Result.bind (fun () -> checkOpt "header.kid" h.Kid)
        |> Result.map (fun () -> JObj fields)

    // =========================================================================
    //  Shared kid-pinned signature verification & overflow-free clock bounds
    // =========================================================================

    [<RequireQualifiedAccess>]
    type private PinnedKeyError =
        | UnknownKeyId
        | ForbiddenKeyRole
        | KeyRevoked
        | InvalidSignature

    /// Resolve `(Algorithm, PublicKeyBytes, Role, RevokedAfter)` strictly from `keyLookup keyId`, ignoring any untrusted header.
    let private verifyPinnedSignature
        (keyLookup: KeyLookup)
        (verifySignature: SignatureVerifier)
        (requiredRole: KeyRole)
        (now: int64)
        (keyId: string)
        (preimageBytes: byte[])
        (signatureBytes: byte[])
        : Result<KeyEntry, PinnedKeyError> =
        match keyLookup keyId with
        | None -> Error PinnedKeyError.UnknownKeyId
        | Some entry ->
            if entry.Role <> requiredRole then
                Error PinnedKeyError.ForbiddenKeyRole
            elif
                (match entry.RevokedAfter with
                 | Some cutoff -> now > cutoff
                 | None -> false)
            then
                Error PinnedKeyError.KeyRevoked
            elif
                isNull entry.PublicKeyBytes
                || entry.PublicKeyBytes.Length = 0
                || not (verifySignature entry.Algorithm entry.PublicKeyBytes preimageBytes signatureBytes)
            then
                Error PinnedKeyError.InvalidSignature
            else
                Ok entry

    /// Overflow-free test for `now < issuedAt - maxSkew` given `maxSkew >= 0`.
    let internal isBeforeWindow (now: int64) (issuedAt: int64) (maxSkew: int64) : bool =
        if now >= issuedAt then
            false
        elif issuedAt >= 0L && now < 0L && issuedAt > Int64.MaxValue + now then
            true
        else
            (issuedAt - now) > maxSkew

    /// Overflow-free test for `now > expiresAt + maxSkew` given `maxSkew >= 0`.
    let internal isAfterWindow (now: int64) (expiresAt: int64) (maxSkew: int64) : bool =
        if now <= expiresAt then
            false
        elif now >= 0L && expiresAt < 0L && now > Int64.MaxValue + expiresAt then
            true
        else
            (now - expiresAt) > maxSkew

    // =========================================================================
    //  ApprovalGrant (`fuaran-grant-v1`)
    // =========================================================================

    let private grantClaimsAllowedKeys =
        Set.ofList [
            "approverKeyId"
            "expiresAt"
            "issuedAt"
            "nonce"
            "policyHash"
            "requestDigest"
            "scope"
        ]

    let private envelopeAllowedKeys = Set.ofList [ "claims"; "header"; "signature" ]

    /// Validate an `ApprovalGrantClaims` record under `fuaran-grant-v1` structural rules.
    let normalizeGrantClaims (claims: ApprovalGrantClaims) : Result<ApprovalGrantClaims, string> =
        validateSha256Digest "claims.requestDigest" claims.RequestDigest
        |> Result.bind (fun reqDigest ->
            validatePolicyHashString "claims.policyHash" claims.PolicyHash
            |> Result.bind (fun polHash ->
                requireNonEmptyString "claims.scope" claims.Scope
                |> Result.bind (fun scope ->
                    validateSafeTimestamp "claims.issuedAt" claims.IssuedAt
                    |> Result.bind (fun issuedAt ->
                        validateSafeTimestamp "claims.expiresAt" claims.ExpiresAt
                        |> Result.bind (fun expiresAt ->
                            requireNonEmptyString "claims.nonce" claims.Nonce
                            |> Result.bind (fun nonce ->
                                requireNonEmptyString "claims.approverKeyId" claims.ApproverKeyId
                                |> Result.map (fun kid -> {
                                    RequestDigest = reqDigest
                                    PolicyHash = polHash
                                    Scope = scope
                                    IssuedAt = issuedAt
                                    ExpiresAt = expiresAt
                                    Nonce = nonce
                                    ApproverKeyId = kid
                                })))))))

    /// Encode `ApprovalGrantClaims` to a `JVal` after validation.
    let encodeGrantClaims (claims: ApprovalGrantClaims) : Result<JVal, string> =
        normalizeGrantClaims claims
        |> Result.bind (fun c ->
            PolicyCodec.encodeInt64 "claims.issuedAt" c.IssuedAt
            |> Result.bind (fun iat ->
                PolicyCodec.encodeInt64 "claims.expiresAt" c.ExpiresAt
                |> Result.map (fun exp ->
                    JObj [
                        "approverKeyId", JStr c.ApproverKeyId
                        "expiresAt", exp
                        "issuedAt", iat
                        "nonce", JStr c.Nonce
                        "policyHash", JStr c.PolicyHash
                        "requestDigest", JStr c.RequestDigest
                        "scope", JStr c.Scope
                    ])))

    /// Render `ApprovalGrantClaims` to canonical `Rendering.CrossHost` UTF-8 JSON text.
    let encodeGrantClaimsCanonical (claims: ApprovalGrantClaims) : Result<string, string> =
        encodeGrantClaims claims |> Result.bind (Canonical.tryWrite Rendering.CrossHost)

    /// Compute the domain-separated `fuaran-grant-v1\0` signing pre-image bytes for `ApprovalGrantClaims`.
    let grantSigningPreimage (claims: ApprovalGrantClaims) : Result<byte[], string> =
        encodeGrantClaimsCanonical claims
        |> Result.bind (fun canonicalJson -> tryUtf8 "fuaran-grant-v1 preimage" (GrantDomainSeparator + canonicalJson))

    /// Encode a detached `ApprovalGrant` envelope to `JVal`.
    let encodeGrantEnvelope (grant: ApprovalGrant) : Result<JVal, string> =
        if isNull grant.SignatureBytes || grant.SignatureBytes.Length = 0 then
            Error "grant.signature: signature bytes must be non-empty"
        else
            encodeGrantClaims grant.Claims
            |> Result.bind (fun claimsVal ->
                (match grant.UntrustedHeader with
                 | None -> Ok None
                 | Some h -> encodeHeader h |> Result.map Some)
                |> Result.map (fun headerOpt ->
                    JObj [
                        yield "claims", claimsVal
                        match headerOpt with
                        | Some hv -> yield "header", hv
                        | None -> ()
                        yield "signature", JStr(encodeLowerHex grant.SignatureBytes)
                    ]))

    /// Render a detached `ApprovalGrant` envelope to canonical `Rendering.CrossHost` UTF-8 JSON text.
    let encodeGrantEnvelopeCanonical (grant: ApprovalGrant) : Result<string, string> =
        encodeGrantEnvelope grant
        |> Result.bind (Canonical.tryWrite Rendering.CrossHost)

    /// Decode a detached `ApprovalGrant` envelope from a `JVal`.
    let decodeGrantEnvelope (v: JVal) : Result<ApprovalGrant, string> =
        expectClosedObject "grant" envelopeAllowedKeys v
        |> Result.bind (fun m ->
            requireField "grant" "claims" m
            |> Result.bind (expectClosedObject "grant.claims" grantClaimsAllowedKeys)
            |> Result.bind (fun cm ->
                decodeStringField "grant.claims" "requestDigest" cm
                |> Result.bind (fun reqDigest ->
                    decodeStringField "grant.claims" "policyHash" cm
                    |> Result.bind (fun polHash ->
                        decodeStringField "grant.claims" "scope" cm
                        |> Result.bind (fun scope ->
                            requireField "grant.claims" "issuedAt" cm
                            |> Result.bind (PolicyCodec.decodeInt64 "grant.claims.issuedAt")
                            |> Result.bind (fun issuedAt ->
                                requireField "grant.claims" "expiresAt" cm
                                |> Result.bind (PolicyCodec.decodeInt64 "grant.claims.expiresAt")
                                |> Result.bind (fun expiresAt ->
                                    decodeStringField "grant.claims" "nonce" cm
                                    |> Result.bind (fun nonce ->
                                        decodeStringField "grant.claims" "approverKeyId" cm
                                        |> Result.bind (fun kid ->
                                            normalizeGrantClaims {
                                                RequestDigest = reqDigest
                                                PolicyHash = polHash
                                                Scope = scope
                                                IssuedAt = issuedAt
                                                ExpiresAt = expiresAt
                                                Nonce = nonce
                                                ApproverKeyId = kid
                                            }))))))))
            |> Result.bind (fun claims ->
                decodeOptionalHeader "grant" m
                |> Result.bind (fun headerOpt ->
                    decodeStringField "grant" "signature" m
                    |> Result.bind (fun sigHex ->
                        tryDecodeLowerHex sigHex |> Result.mapError (fun e -> "grant.signature: " + e))
                    |> Result.map (fun sigBytes -> {
                        Claims = claims
                        SignatureBytes = sigBytes
                        UntrustedHeader = headerOpt
                    }))))

    /// Parse and decode a detached `ApprovalGrant` envelope from JSON text.
    let parseGrantEnvelope (jsonText: string) : Result<ApprovalGrant, string> =
        if isNull jsonText then
            Error "grant JSON text is null"
        else
            match Canonical.read jsonText with
            | Error err -> Error(DecodeError.describe err)
            | Ok jval -> decodeGrantEnvelope jval

    /// Verify a decoded `ApprovalGrant` against a `kid`-pinned `KeyLookup`, `SignatureVerifier`, and invocation `ApprovalGrantExpectation`.
    let verifyGrant
        (keyLookup: KeyLookup)
        (verifySignature: SignatureVerifier)
        (expected: ApprovalGrantExpectation)
        (grant: ApprovalGrant)
        : GrantVerificationResult =
        if isNull grant.SignatureBytes || grant.SignatureBytes.Length = 0 then
            GrantVerificationResult.Refused GrantRefusalReason.MalformedEnvelope
        else
            match normalizeGrantClaims grant.Claims with
            | Error _ -> GrantVerificationResult.Refused GrantRefusalReason.MalformedEnvelope
            | Ok claims ->
                match grantSigningPreimage claims with
                | Error _ -> GrantVerificationResult.Refused GrantRefusalReason.MalformedEnvelope
                | Ok preimageBytes ->
                    match
                        verifyPinnedSignature
                            keyLookup
                            verifySignature
                            KeyRole.Approver
                            expected.Now
                            claims.ApproverKeyId
                            preimageBytes
                            grant.SignatureBytes
                    with
                    | Error PinnedKeyError.UnknownKeyId ->
                        GrantVerificationResult.Refused GrantRefusalReason.UnknownKeyId
                    | Error PinnedKeyError.ForbiddenKeyRole ->
                        GrantVerificationResult.Refused GrantRefusalReason.ForbiddenKeyRole
                    | Error PinnedKeyError.KeyRevoked -> GrantVerificationResult.Refused GrantRefusalReason.KeyRevoked
                    | Error PinnedKeyError.InvalidSignature ->
                        GrantVerificationResult.Refused GrantRefusalReason.InvalidSignature
                    | Ok entry ->
                        if expected.MaxSkew < 0L || claims.IssuedAt > claims.ExpiresAt then
                            GrantVerificationResult.Refused GrantRefusalReason.InvalidClockWindow
                        elif isBeforeWindow expected.Now claims.IssuedAt expected.MaxSkew then
                            GrantVerificationResult.Refused GrantRefusalReason.NotYetValid
                        elif isAfterWindow expected.Now claims.ExpiresAt expected.MaxSkew then
                            GrantVerificationResult.Refused GrantRefusalReason.Expired
                        elif claims.RequestDigest <> expected.RequestDigest then
                            GrantVerificationResult.Refused GrantRefusalReason.RequestDigestMismatch
                        elif claims.PolicyHash <> expected.PolicyHash then
                            GrantVerificationResult.Refused GrantRefusalReason.PolicyHashMismatch
                        elif claims.Scope <> expected.Scope then
                            GrantVerificationResult.Refused GrantRefusalReason.ScopeMismatch
                        elif expected.NonceObserved claims.Nonce then
                            GrantVerificationResult.Refused GrantRefusalReason.NonceReplayed
                        else
                            GrantVerificationResult.Verified {
                                Claims = claims
                                ApproverKeyId = claims.ApproverKeyId
                                Algorithm = entry.Algorithm
                            }

    /// Parse and verify a detached `ApprovalGrant` JSON string in one fail-closed step.
    let verifyGrantJson
        (keyLookup: KeyLookup)
        (verifySignature: SignatureVerifier)
        (expected: ApprovalGrantExpectation)
        (jsonText: string)
        : GrantVerificationResult =
        match parseGrantEnvelope jsonText with
        | Error _ -> GrantVerificationResult.Refused GrantRefusalReason.MalformedEnvelope
        | Ok grant -> verifyGrant keyLookup verifySignature expected grant

    /// Project a `VerifiedApprovalGrant` into `PolicyRequest.Grant` (`ApprovalGrantPresentation`).
    let toGrantPresentation (approver: EntityRef option) (verified: VerifiedApprovalGrant) : ApprovalGrantPresentation = {
        GrantId = verified.Claims.Nonce
        PreviewDigest = verified.Claims.RequestDigest
        PolicyHash = Some verified.Claims.PolicyHash
        Approver = approver
        ExpiresAt = Some verified.Claims.ExpiresAt
    }

    // =========================================================================
    //  SignedEntitlement & EntitlementFloor (`fuaran-entitlement-v1`)
    // =========================================================================

    let private quotaAllowedKeys = Set.ofList [ "dimension"; "limit" ]

    let private entitlementClaimsAllowedKeys =
        Set.ofList [
            "expiresAt"
            "features"
            "graceUntil"
            "issuedAt"
            "keyId"
            "productId"
            "quotas"
            "subjectId"
            "termsVersion"
            "tier"
        ]

    let private normalizeQuotas (path: string) (quotas: EntitlementQuota list) : Result<EntitlementQuota list, string> =
        let rec loop idx (seen: Set<string>) acc rem =
            match rem with
            | [] ->
                let sorted =
                    acc
                    |> List.sortWith (fun a b -> String.CompareOrdinal(a.Dimension, b.Dimension))

                Ok sorted
            | (q: EntitlementQuota) :: rest ->
                let itemPath = path + "[" + string idx + "]"

                requireNonEmptyString (itemPath + ".dimension") q.Dimension
                |> Result.bind (fun dim ->
                    if seen.Contains dim then
                        Error(itemPath + ".dimension: duplicate quota dimension '" + dim + "'")
                    elif q.Limit < 0L then
                        Error(itemPath + ".limit: quota limit must be non-negative")
                    else
                        validateSafeTimestamp (itemPath + ".limit") q.Limit
                        |> Result.bind (fun lim ->
                            loop (idx + 1) (seen.Add dim) ({ Dimension = dim; Limit = lim } :: acc) rest))

        loop 0 Set.empty [] quotas

    let private normalizeFeatureList (path: string) (features: string list) : Result<string list, string> =
        let rec loop idx acc rem =
            match rem with
            | [] -> Ok(PolicyCodec.sortUniqueOrdinal acc)
            | f :: rest ->
                requireNonEmptyString (path + "[" + string idx + "]") f
                |> Result.bind (fun valid -> loop (idx + 1) (valid :: acc) rest)

        loop 0 [] features

    /// Validate and canonicalize `EntitlementClaims` (sorting/deduplicating `Features`, validating unique non-negative `Quotas` sorted by `Dimension`).
    let normalizeEntitlementClaims (claims: EntitlementClaims) : Result<EntitlementClaims, string> =
        requireNonEmptyString "claims.productId" claims.ProductId
        |> Result.bind (fun productId ->
            requireNonEmptyString "claims.subjectId" claims.SubjectId
            |> Result.bind (fun subjectId ->
                requireNonEmptyString "claims.tier" claims.Tier
                |> Result.bind (fun tier ->
                    normalizeFeatureList "claims.features" claims.Features
                    |> Result.bind (fun features ->
                        normalizeQuotas "claims.quotas" claims.Quotas
                        |> Result.bind (fun quotas ->
                            validateSafeTimestamp "claims.issuedAt" claims.IssuedAt
                            |> Result.bind (fun issuedAt ->
                                validateSafeTimestamp "claims.expiresAt" claims.ExpiresAt
                                |> Result.bind (fun expiresAt ->
                                    validateSafeTimestamp "claims.graceUntil" claims.GraceUntil
                                    |> Result.bind (fun graceUntil ->
                                        requireNonEmptyString "claims.termsVersion" claims.TermsVersion
                                        |> Result.bind (fun termsVersion ->
                                            requireNonEmptyString "claims.keyId" claims.KeyId
                                            |> Result.map (fun keyId -> {
                                                ProductId = productId
                                                SubjectId = subjectId
                                                Tier = tier
                                                Features = features
                                                Quotas = quotas
                                                IssuedAt = issuedAt
                                                ExpiresAt = expiresAt
                                                GraceUntil = graceUntil
                                                TermsVersion = termsVersion
                                                KeyId = keyId
                                            }))))))))))

    /// Encode normalized `EntitlementClaims` to `JVal`.
    let encodeEntitlementClaims (claims: EntitlementClaims) : Result<JVal, string> =
        normalizeEntitlementClaims claims
        |> Result.bind (fun c ->
            PolicyCodec.encodeInt64 "claims.issuedAt" c.IssuedAt
            |> Result.bind (fun iat ->
                PolicyCodec.encodeInt64 "claims.expiresAt" c.ExpiresAt
                |> Result.bind (fun exp ->
                    PolicyCodec.encodeInt64 "claims.graceUntil" c.GraceUntil
                    |> Result.bind (fun grace ->
                        let rec encodeQuotas acc (rem: EntitlementQuota list) =
                            match rem with
                            | [] -> Ok(List.rev acc)
                            | q :: rest ->
                                PolicyCodec.encodeInt64 "quota.limit" q.Limit
                                |> Result.bind (fun limVal ->
                                    let qObj = JObj [ "dimension", JStr q.Dimension; "limit", limVal ]
                                    encodeQuotas (qObj :: acc) rest)

                        encodeQuotas [] c.Quotas
                        |> Result.map (fun quotaVals ->
                            JObj [
                                "expiresAt", exp
                                "features", JArr(c.Features |> List.map JStr)
                                "graceUntil", grace
                                "issuedAt", iat
                                "keyId", JStr c.KeyId
                                "productId", JStr c.ProductId
                                "quotas", JArr quotaVals
                                "subjectId", JStr c.SubjectId
                                "termsVersion", JStr c.TermsVersion
                                "tier", JStr c.Tier
                            ])))))

    /// Render normalized `EntitlementClaims` to canonical `Rendering.CrossHost` UTF-8 JSON text.
    let encodeEntitlementClaimsCanonical (claims: EntitlementClaims) : Result<string, string> =
        encodeEntitlementClaims claims
        |> Result.bind (Canonical.tryWrite Rendering.CrossHost)

    /// Compute the domain-separated `fuaran-entitlement-v1\0` signing pre-image bytes for normalized `EntitlementClaims`.
    let entitlementSigningPreimage (claims: EntitlementClaims) : Result<byte[], string> =
        encodeEntitlementClaimsCanonical claims
        |> Result.bind (fun canonicalJson ->
            tryUtf8 "fuaran-entitlement-v1 preimage" (EntitlementDomainSeparator + canonicalJson))

    /// Encode a detached `SignedEntitlement` envelope to `JVal`.
    let encodeEntitlementEnvelope (entitlement: SignedEntitlement) : Result<JVal, string> =
        if isNull entitlement.SignatureBytes || entitlement.SignatureBytes.Length = 0 then
            Error "entitlement.signature: signature bytes must be non-empty"
        else
            encodeEntitlementClaims entitlement.Claims
            |> Result.bind (fun claimsVal ->
                (match entitlement.UntrustedHeader with
                 | None -> Ok None
                 | Some h -> encodeHeader h |> Result.map Some)
                |> Result.map (fun headerOpt ->
                    JObj [
                        yield "claims", claimsVal
                        match headerOpt with
                        | Some hv -> yield "header", hv
                        | None -> ()
                        yield "signature", JStr(encodeLowerHex entitlement.SignatureBytes)
                    ]))

    /// Render a detached `SignedEntitlement` envelope to canonical `Rendering.CrossHost` UTF-8 JSON text.
    let encodeEntitlementEnvelopeCanonical (entitlement: SignedEntitlement) : Result<string, string> =
        encodeEntitlementEnvelope entitlement
        |> Result.bind (Canonical.tryWrite Rendering.CrossHost)

    let private decodeStringArray (path: string) (v: JVal) : Result<string list, string> =
        match v with
        | JArr items ->
            let rec loop idx acc rem =
                match rem with
                | [] -> Ok(List.rev acc)
                | JStr s :: rest ->
                    requireNonEmptyString (path + "[" + string idx + "]") s
                    |> Result.bind (fun valid -> loop (idx + 1) (valid :: acc) rest)
                | other :: _ -> Error(path + "[" + string idx + "]: expected string, got " + JVal.kindName other)

            loop 0 [] items
        | other -> Error(path + ": expected array, got " + JVal.kindName other)

    let private decodeQuotaArray (path: string) (v: JVal) : Result<EntitlementQuota list, string> =
        match v with
        | JArr items ->
            let rec loop idx acc rem =
                match rem with
                | [] -> Ok(List.rev acc)
                | qVal :: rest ->
                    let itemPath = path + "[" + string idx + "]"

                    expectClosedObject itemPath quotaAllowedKeys qVal
                    |> Result.bind (fun qm ->
                        decodeStringField itemPath "dimension" qm
                        |> Result.bind (fun dim ->
                            requireField itemPath "limit" qm
                            |> Result.bind (PolicyCodec.decodeInt64 (itemPath + ".limit"))
                            |> Result.bind (fun lim -> loop (idx + 1) ({ Dimension = dim; Limit = lim } :: acc) rest)))

            loop 0 [] items
        | other -> Error(path + ": expected array, got " + JVal.kindName other)

    /// Decode a detached `SignedEntitlement` envelope from a `JVal`.
    let decodeEntitlementEnvelope (v: JVal) : Result<SignedEntitlement, string> =
        expectClosedObject "entitlement" envelopeAllowedKeys v
        |> Result.bind (fun m ->
            requireField "entitlement" "claims" m
            |> Result.bind (expectClosedObject "entitlement.claims" entitlementClaimsAllowedKeys)
            |> Result.bind (fun cm ->
                decodeStringField "entitlement.claims" "productId" cm
                |> Result.bind (fun productId ->
                    decodeStringField "entitlement.claims" "subjectId" cm
                    |> Result.bind (fun subjectId ->
                        decodeStringField "entitlement.claims" "tier" cm
                        |> Result.bind (fun tier ->
                            requireField "entitlement.claims" "features" cm
                            |> Result.bind (decodeStringArray "entitlement.claims.features")
                            |> Result.bind (fun features ->
                                requireField "entitlement.claims" "quotas" cm
                                |> Result.bind (decodeQuotaArray "entitlement.claims.quotas")
                                |> Result.bind (fun quotas ->
                                    requireField "entitlement.claims" "issuedAt" cm
                                    |> Result.bind (PolicyCodec.decodeInt64 "entitlement.claims.issuedAt")
                                    |> Result.bind (fun issuedAt ->
                                        requireField "entitlement.claims" "expiresAt" cm
                                        |> Result.bind (PolicyCodec.decodeInt64 "entitlement.claims.expiresAt")
                                        |> Result.bind (fun expiresAt ->
                                            requireField "entitlement.claims" "graceUntil" cm
                                            |> Result.bind (
                                                PolicyCodec.decodeInt64 "entitlement.claims.graceUntil"
                                            )
                                            |> Result.bind (fun graceUntil ->
                                                decodeStringField "entitlement.claims" "termsVersion" cm
                                                |> Result.bind (fun termsVersion ->
                                                    decodeStringField "entitlement.claims" "keyId" cm
                                                    |> Result.bind (fun keyId ->
                                                        normalizeEntitlementClaims {
                                                            ProductId = productId
                                                            SubjectId = subjectId
                                                            Tier = tier
                                                            Features = features
                                                            Quotas = quotas
                                                            IssuedAt = issuedAt
                                                            ExpiresAt = expiresAt
                                                            GraceUntil = graceUntil
                                                            TermsVersion = termsVersion
                                                            KeyId = keyId
                                                        })))))))))))
            |> Result.bind (fun claims ->
                decodeOptionalHeader "entitlement" m
                |> Result.bind (fun headerOpt ->
                    decodeStringField "entitlement" "signature" m
                    |> Result.bind (fun sigHex ->
                        tryDecodeLowerHex sigHex
                        |> Result.mapError (fun e -> "entitlement.signature: " + e))
                    |> Result.map (fun sigBytes -> {
                        Claims = claims
                        SignatureBytes = sigBytes
                        UntrustedHeader = headerOpt
                    }))))

    /// Parse and decode a detached `SignedEntitlement` envelope from JSON text.
    let parseEntitlementEnvelope (jsonText: string) : Result<SignedEntitlement, string> =
        if isNull jsonText then
            Error "entitlement JSON text is null"
        else
            match Canonical.read jsonText with
            | Error err -> Error(DecodeError.describe err)
            | Ok jval -> decodeEntitlementEnvelope jval

    let private fallbackEntitlement
        (floor: EntitlementFloor)
        (reason: EntitlementInvalidReason)
        : EntitlementEvaluation =
        {
            Phase = EntitlementPhase.MissingOrInvalid reason
            EffectiveCapabilities = floor.Capabilities
            EffectiveQuotas = []
            Claims = None
            Warning = Some(EntitlementInvalidReason.code reason)
        }

    /// Evaluate an optional `SignedEntitlement` against `floor`, `keyLookup`, `verifySignature`, and `expected`,
    /// preserving `floor` across `Active`, `Grace`, `Lapsed`, and `MissingOrInvalid`.
    let evaluateEntitlement
        (floor: EntitlementFloor)
        (keyLookup: KeyLookup)
        (verifySignature: SignatureVerifier)
        (expected: EntitlementExpectation)
        (entitlementOpt: SignedEntitlement option)
        : EntitlementEvaluation =
        match entitlementOpt with
        | None -> fallbackEntitlement floor EntitlementInvalidReason.MissingEnvelope
        | Some entitlement ->
            if
                isNull expected.ExpectedProductId
                || expected.ExpectedProductId.Length = 0
                || isNull entitlement.SignatureBytes
                || entitlement.SignatureBytes.Length = 0
            then
                fallbackEntitlement floor EntitlementInvalidReason.MalformedEnvelope
            else
                match normalizeEntitlementClaims entitlement.Claims with
                | Error _ -> fallbackEntitlement floor EntitlementInvalidReason.MalformedEnvelope
                | Ok claims ->
                    match entitlementSigningPreimage claims with
                    | Error _ -> fallbackEntitlement floor EntitlementInvalidReason.MalformedEnvelope
                    | Ok preimageBytes ->
                        match
                            verifyPinnedSignature
                                keyLookup
                                verifySignature
                                KeyRole.Issuer
                                expected.Now
                                claims.KeyId
                                preimageBytes
                                entitlement.SignatureBytes
                        with
                        | Error PinnedKeyError.UnknownKeyId ->
                            fallbackEntitlement floor EntitlementInvalidReason.UnknownKeyId
                        | Error PinnedKeyError.ForbiddenKeyRole ->
                            fallbackEntitlement floor EntitlementInvalidReason.ForbiddenKeyRole
                        | Error PinnedKeyError.KeyRevoked ->
                            fallbackEntitlement floor EntitlementInvalidReason.KeyRevoked
                        | Error PinnedKeyError.InvalidSignature ->
                            fallbackEntitlement floor EntitlementInvalidReason.InvalidSignature
                        | Ok _ ->
                            if claims.ProductId <> expected.ExpectedProductId then
                                fallbackEntitlement floor EntitlementInvalidReason.ProductMismatch
                            elif
                                expected.MaxSkew < 0L
                                || claims.IssuedAt > claims.ExpiresAt
                                || claims.ExpiresAt > claims.GraceUntil
                            then
                                fallbackEntitlement floor EntitlementInvalidReason.InvalidLifecycleWindow
                            elif isBeforeWindow expected.Now claims.IssuedAt expected.MaxSkew then
                                fallbackEntitlement floor EntitlementInvalidReason.NotYetValid
                            elif expected.Now <= claims.ExpiresAt then
                                {
                                    Phase = EntitlementPhase.Active
                                    EffectiveCapabilities =
                                        PolicyCodec.sortUniqueOrdinal (floor.Capabilities @ claims.Features)
                                    EffectiveQuotas = claims.Quotas
                                    Claims = Some claims
                                    Warning = None
                                }
                            elif expected.Now <= claims.GraceUntil then
                                {
                                    Phase = EntitlementPhase.Grace
                                    EffectiveCapabilities =
                                        PolicyCodec.sortUniqueOrdinal (floor.Capabilities @ claims.Features)
                                    EffectiveQuotas = claims.Quotas
                                    Claims = Some claims
                                    Warning = Some "entitlement-in-grace-period"
                                }
                            else
                                {
                                    Phase = EntitlementPhase.Lapsed
                                    EffectiveCapabilities = floor.Capabilities
                                    EffectiveQuotas = []
                                    Claims = Some claims
                                    Warning = Some "entitlement-lapsed-floor-only"
                                }

    /// Parse and evaluate an optional detached `SignedEntitlement` JSON string (`None` => `MissingEnvelope`),
    /// preserving `floor` across every valid lifecycle state and every malformed or invalid input.
    let evaluateEntitlementJson
        (floor: EntitlementFloor)
        (keyLookup: KeyLookup)
        (verifySignature: SignatureVerifier)
        (expected: EntitlementExpectation)
        (jsonTextOpt: string option)
        : EntitlementEvaluation =
        match jsonTextOpt with
        | None -> fallbackEntitlement floor EntitlementInvalidReason.MissingEnvelope
        | Some jsonText ->
            if isNull expected.ExpectedProductId || expected.ExpectedProductId.Length = 0 then
                fallbackEntitlement floor EntitlementInvalidReason.MalformedEnvelope
            else
                match parseEntitlementEnvelope jsonText with
                | Error _ -> fallbackEntitlement floor EntitlementInvalidReason.MalformedEnvelope
                | Ok entitlement -> evaluateEntitlement floor keyLookup verifySignature expected (Some entitlement)

    /// Test whether `capability` is granted by an `EntitlementEvaluation`.
    let hasCapability (capability: string) (evaluation: EntitlementEvaluation) : bool =
        not (isNull capability)
        && (evaluation.EffectiveCapabilities |> List.contains capability)

    /// Resolve the effective non-negative quota limit for `dimension` (`0L` when lapsed, missing, invalid, or ungranted).
    let effectiveQuotaLimit (dimension: string) (evaluation: EntitlementEvaluation) : int64 =
        if isNull dimension then
            0L
        else
            match evaluation.EffectiveQuotas |> List.tryFind (fun q -> q.Dimension = dimension) with
            | Some q -> q.Limit
            | None -> 0L
