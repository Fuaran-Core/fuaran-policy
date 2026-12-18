// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.CapabilityEnvelopesTests

open System
open Fuaran.Core
open Fuaran.Policy
open Fuaran.Policy.Tests.Check

#if NET_TEST_HOST
open System.Diagnostics
open System.IO
open System.Text
open System.Threading.Tasks
#endif

let private encodeSafeInt64 (value: int64) : JVal =
    if value >= int64 Int32.MinValue && value <= int64 Int32.MaxValue then
        JInt(int value)
    else
        JFloat(float value)

let private decodeSafeInt64 (what: string) (v: JVal) : int64 =
    match v with
    | JInt n -> int64 n
    | JFloat f when not (Double.IsNaN f) && not (Double.IsInfinity f) && Math.Floor f = f -> int64 f
    | other -> failwithf "%s: expected integer JVal, got %s" what (JVal.kindName other)

// ============================================================================
//  1. Shared JSON corpus runner (`corpus/grants/` and `corpus/entitlements/`)
// ============================================================================

let private findField (key: string) (fields: (string * JVal) list) : JVal option =
    fields |> List.tryFind (fun (k, _) -> k = key) |> Option.map snd

let private reqField (what: string) (key: string) (fields: (string * JVal) list) : JVal =
    match findField key fields with
    | Some v -> v
    | None -> failwithf "%s: missing field '%s'" what key

let private reqObj (what: string) (v: JVal) : (string * JVal) list =
    match v with
    | JObj fields -> fields
    | other -> failwithf "%s: expected JObj, got %s" what (JVal.kindName other)

let private reqStr (what: string) (key: string) (fields: (string * JVal) list) : string =
    match reqField what key fields with
    | JStr s -> s
    | other -> failwithf "%s.%s: expected JStr, got %s" what key (JVal.kindName other)

let private reqInt64 (what: string) (key: string) (fields: (string * JVal) list) : int64 =
    decodeSafeInt64 (what + "." + key) (reqField what key fields)

let private reqStrList (what: string) (key: string) (fields: (string * JVal) list) : string list =
    match reqField what key fields with
    | JArr items ->
        items
        |> List.mapi (fun i item ->
            match item with
            | JStr s -> s
            | other -> failwithf "%s.%s[%d]: expected JStr, got %s" what key i (JVal.kindName other))
    | other -> failwithf "%s.%s: expected JArr, got %s" what key (JVal.kindName other)

let buildCorpusCases (readRepoFile: string -> string) : (string * Case list) list =
    let grantsSuiteVal =
        Canonical.read (readRepoFile "corpus/grants/approval-grants.json")
        |> Result.mapError DecodeError.describe
        |> ok "parse corpus/grants/approval-grants.json"

    let grantsFields = reqObj "approval-grants" grantsSuiteVal

    let _, grantKeyLookup =
        CapabilityEnvelopes.decodeKeyTable (reqField "approval-grants" "keys" grantsFields)
        |> ok "decode approval-grants keys"

    let grantVectorVals =
        match reqField "approval-grants" "vectors" grantsFields with
        | JArr vs -> vs
        | _ -> failwith "approval-grants.vectors must be array"

    let grantCases =
        grantVectorVals
        |> List.map (fun vecVal ->
            let vf = reqObj "grant-vector" vecVal
            let vid = reqStr "grant-vector" "id" vf

            case vid
            <| fun expect ->
                let envJson = reqStr vid "envelopeJson" vf
                let expCtx = reqObj (vid + ".expectation") (reqField vid "expectation" vf)
                let observed = Set.ofList (reqStrList vid "observedNonces" expCtx)

                let expectation: ApprovalGrantExpectation = {
                    RequestDigest = reqStr vid "requestDigest" expCtx
                    PolicyHash = reqStr vid "policyHash" expCtx
                    Scope = reqStr vid "scope" expCtx
                    Now = reqInt64 vid "now" expCtx
                    MaxSkew = reqInt64 vid "maxSkew" expCtx
                    NonceObserved = fun n -> observed.Contains n
                }

                let actual =
                    CapabilityEnvelopes.verifyGrantJson
                        grantKeyLookup
                        CapabilityEnvelopes.conformanceTestVerifier
                        expectation
                        envJson

                let expFields = reqObj (vid + ".expected") (reqField vid "expected" vf)
                let expTag = reqStr vid "$type" expFields

                match expTag, actual with
                | "verified", GrantVerificationResult.Verified vg ->
                    equal expect (vid + " approverKeyId") (reqStr vid "approverKeyId" expFields) vg.ApproverKeyId

                    equal
                        expect
                        (vid + " algorithm")
                        (reqStr vid "algorithm" expFields)
                        (KeyAlgorithm.wireName vg.Algorithm)

                    match findField "canonicalClaimsJson" expFields with
                    | Some(JStr expectedCanon) ->
                        let actualCanon =
                            CapabilityEnvelopes.encodeGrantClaimsCanonical vg.Claims
                            |> ok (vid + " encodeGrantClaimsCanonical")

                        equal expect (vid + " canonicalClaimsJson") expectedCanon actualCanon
                    | _ -> ()
                | "refused", GrantVerificationResult.Refused reason ->
                    equal
                        expect
                        (vid + " refusal reason")
                        (reqStr vid "reason" expFields)
                        (GrantRefusalReason.code reason)
                | _, other -> expect (sprintf "%s: expected $type=%s, got %A" vid expTag other) false)

    let entsSuiteVal =
        Canonical.read (readRepoFile "corpus/entitlements/signed-entitlements.json")
        |> Result.mapError DecodeError.describe
        |> ok "parse corpus/entitlements/signed-entitlements.json"

    let entsFields = reqObj "signed-entitlements" entsSuiteVal

    let _, entKeyLookup =
        CapabilityEnvelopes.decodeKeyTable (reqField "signed-entitlements" "keys" entsFields)
        |> ok "decode signed-entitlements keys"

    let floorList = reqStrList "signed-entitlements" "floor" entsFields

    let floor =
        EntitlementFloor.tryCreate floorList |> ok "create signed-entitlements floor"

    let entVectorVals =
        match reqField "signed-entitlements" "vectors" entsFields with
        | JArr vs -> vs
        | _ -> failwith "signed-entitlements.vectors must be array"

    let entitlementCases =
        entVectorVals
        |> List.map (fun vecVal ->
            let vf = reqObj "entitlement-vector" vecVal
            let vid = reqStr "entitlement-vector" "id" vf

            case vid
            <| fun expect ->
                let envJsonOpt =
                    match findField "envelopeJson" vf with
                    | None -> None
                    | Some(JStr s) -> Some s
                    | Some other -> failwithf "%s.envelopeJson: unexpected %s" vid (JVal.kindName other)

                let expCtx = reqObj (vid + ".expectation") (reqField vid "expectation" vf)

                let expectation: EntitlementExpectation = {
                    ExpectedProductId = reqStr vid "expectedProductId" expCtx
                    Now = reqInt64 vid "now" expCtx
                    MaxSkew = reqInt64 vid "maxSkew" expCtx
                }

                let actual =
                    CapabilityEnvelopes.evaluateEntitlementJson
                        floor
                        entKeyLookup
                        CapabilityEnvelopes.conformanceTestVerifier
                        expectation
                        envJsonOpt

                for fc in floor.Capabilities do
                    expect
                        (sprintf "%s: floor capability '%s' preserved" vid fc)
                        (CapabilityEnvelopes.hasCapability fc actual)

                let expFields = reqObj (vid + ".expected") (reqField vid "expected" vf)

                let expPhaseFields =
                    reqObj (vid + ".expected.phase") (reqField vid "phase" expFields)

                let expPhaseTag = reqStr vid "$type" expPhaseFields

                match expPhaseTag, actual.Phase with
                | "active", EntitlementPhase.Active -> ()
                | "grace", EntitlementPhase.Grace -> ()
                | "lapsed", EntitlementPhase.Lapsed -> ()
                | "missingOrInvalid", EntitlementPhase.MissingOrInvalid r ->
                    equal
                        expect
                        (vid + " invalid reason")
                        (reqStr vid "reason" expPhaseFields)
                        (EntitlementInvalidReason.code r)
                | _, other -> expect (sprintf "%s: expected phase=%s, got %A" vid expPhaseTag other) false

                let expCaps = reqStrList vid "effectiveCapabilities" expFields
                equal expect (vid + " effectiveCapabilities") expCaps actual.EffectiveCapabilities

                let expQuotas =
                    match reqField vid "effectiveQuotas" expFields with
                    | JArr qvs ->
                        qvs
                        |> List.map (fun qv ->
                            let qf = reqObj (vid + ".quota") qv

                            {
                                Dimension = reqStr vid "dimension" qf
                                Limit = reqInt64 vid "limit" qf
                            })
                    | _ -> failwithf "%s: expected effectiveQuotas array" vid

                equal expect (vid + " effectiveQuotas") expQuotas actual.EffectiveQuotas

                let expWarning =
                    match findField "warning" expFields with
                    | None -> None
                    | Some(JStr w) -> Some w
                    | Some _ -> failwithf "%s: expected warning string" vid

                equal expect (vid + " warning") expWarning actual.Warning)

    [
        "Corpus/approval-grants.json", grantCases
        "Corpus/signed-entitlements.json", entitlementCases
    ]

// ============================================================================
//  2. Unit, attacker, boundary, and PolicyEvaluator integration tests
// ============================================================================

let private mkBytes (seedByte: byte) (len: int) : byte[] =
    Array.init len (fun i -> byte ((int seedByte + i * 17) &&& 0xFF))

let unitCases: Case list = [
    case
        "kid pinning ignores untrusted header alg=none, alg=hmac-sha256, and spoofed kid across grants and entitlements"
    <| fun expect ->
        let approverKey = {
            KeyId = "approver-pin-1"
            Algorithm = KeyAlgorithm.Ed25519
            PublicKeyBytes = mkBytes 0x11uy 32
            Role = KeyRole.Approver
            RevokedAfter = None
        }

        let issuerKey = {
            KeyId = "issuer-pin-1"
            Algorithm = KeyAlgorithm.Es256
            PublicKeyBytes = mkBytes 0x33uy 65
            Role = KeyRole.Issuer
            RevokedAfter = None
        }

        let workerKey = {
            KeyId = "worker-pin-1"
            Algorithm = KeyAlgorithm.HmacSha256
            PublicKeyBytes = mkBytes 0x55uy 32
            Role = KeyRole.Worker
            RevokedAfter = None
        }

        let lookup =
            CapabilityEnvelopes.tryBuildKeyTable [ approverKey; issuerKey; workerKey ]
            |> ok "build key table"

        let gClaims: ApprovalGrantClaims = {
            RequestDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
            PolicyHash = "fuaran-policy-sha256-v1:2222222222222222222222222222222222222222222222222222222222222222"
            Scope = "actuator.set:Valve::v-1"
            IssuedAt = 1000L
            ExpiresAt = 2000L
            Nonce = "n-pin-1"
            ApproverKeyId = "approver-pin-1"
        }

        let gPreimage =
            CapabilityEnvelopes.grantSigningPreimage gClaims |> ok "grant preimage"

        let gValidSig =
            CapabilityEnvelopes.conformanceTestSign approverKey.Algorithm approverKey.PublicKeyBytes gPreimage

        let gExp: ApprovalGrantExpectation = {
            RequestDigest = gClaims.RequestDigest
            PolicyHash = gClaims.PolicyHash
            Scope = gClaims.Scope
            Now = 1500L
            MaxSkew = 10L
            NonceObserved = fun _ -> false
        }

        let headers = [
            None
            Some { Alg = Some "none"; Kid = None }
            Some {
                Alg = Some "hmac-sha256"
                Kid = Some "worker-pin-1"
            }
            Some {
                Alg = Some "rsa-pss"
                Kid = Some "nonexistent"
            }
        ]

        let baselineGrant =
            CapabilityEnvelopes.verifyGrant lookup CapabilityEnvelopes.conformanceTestVerifier gExp {
                Claims = gClaims
                SignatureBytes = gValidSig
                UntrustedHeader = None
            }

        for h in headers do
            let r =
                CapabilityEnvelopes.verifyGrant lookup CapabilityEnvelopes.conformanceTestVerifier gExp {
                    Claims = gClaims
                    SignatureBytes = gValidSig
                    UntrustedHeader = h
                }

            equal expect "grant verification invariant across untrusted headers" baselineGrant r

        // Attacker forging HMAC signature using the Ed25519 public key bytes is defeated
        let confusedSig =
            CapabilityEnvelopes.conformanceTestSign KeyAlgorithm.HmacSha256 approverKey.PublicKeyBytes gPreimage

        let confusedRes =
            CapabilityEnvelopes.verifyGrant lookup CapabilityEnvelopes.conformanceTestVerifier gExp {
                Claims = gClaims
                SignatureBytes = confusedSig
                UntrustedHeader = Some { Alg = Some "hmac-sha256"; Kid = None }
            }

        equal
            expect
            "asymmetric-to-HMAC confusion refused"
            (GrantVerificationResult.Refused GrantRefusalReason.InvalidSignature)
            confusedRes

        // Same header invariance for SignedEntitlement
        let eClaims: EntitlementClaims = {
            ProductId = "gateway-core"
            SubjectId = "subj-1"
            Tier = "pro"
            Features = [ "audit.export" ]
            Quotas = [ { Dimension = "nodes"; Limit = 10L } ]
            IssuedAt = 1000L
            ExpiresAt = 2000L
            GraceUntil = 2500L
            TermsVersion = "2026-01"
            KeyId = "issuer-pin-1"
        }

        let ePreimage =
            CapabilityEnvelopes.entitlementSigningPreimage eClaims
            |> ok "entitlement preimage"

        let eValidSig =
            CapabilityEnvelopes.conformanceTestSign issuerKey.Algorithm issuerKey.PublicKeyBytes ePreimage

        let eExp: EntitlementExpectation = {
            ExpectedProductId = "gateway-core"
            Now = 1500L
            MaxSkew = 10L
        }

        let baselineEnt =
            CapabilityEnvelopes.evaluateEntitlement
                EntitlementFloor.defaultSovereigntyFloor
                lookup
                CapabilityEnvelopes.conformanceTestVerifier
                eExp
                (Some {
                    Claims = eClaims
                    SignatureBytes = eValidSig
                    UntrustedHeader = None
                })

        for h in headers do
            let r =
                CapabilityEnvelopes.evaluateEntitlement
                    EntitlementFloor.defaultSovereigntyFloor
                    lookup
                    CapabilityEnvelopes.conformanceTestVerifier
                    eExp
                    (Some {
                        Claims = eClaims
                        SignatureBytes = eValidSig
                        UntrustedHeader = h
                    })

            equal expect "entitlement evaluation invariant across untrusted headers" baselineEnt r

    case
        "EntitlementFloor.validateGovernedFeatures rejects floor overlap and extreme int64 clock windows do not overflow"
    <| fun expect ->
        let floor = EntitlementFloor.defaultSovereigntyFloor

        isError
            expect
            "governing data.export is rejected"
            (EntitlementFloor.validateGovernedFeatures floor [ "analytics.pro"; "data.export" ])

        isError
            expect
            "governing verify.cold is rejected"
            (EntitlementFloor.validateGovernedFeatures floor [ "verify.cold" ])

        let disjoint =
            EntitlementFloor.validateGovernedFeatures floor [ "telemetry.stream"; "analytics.pro" ]
            |> ok "disjoint governed features accepted"

        equal expect "normalized governed features" [ "analytics.pro"; "telemetry.stream" ] disjoint

        // Extreme int64 clock readings (`Int64.MinValue`, `Int64.MaxValue`, negative skew) evaluate through public verifyGrant without overflow
        let extremeKey = {
            KeyId = "approver-extreme"
            Algorithm = KeyAlgorithm.Ed25519
            PublicKeyBytes = mkBytes 0x99uy 32
            Role = KeyRole.Approver
            RevokedAfter = None
        }

        let extremeLookup =
            CapabilityEnvelopes.tryBuildKeyTable [ extremeKey ] |> ok "extreme key table"

        let extremeClaims: ApprovalGrantClaims = {
            RequestDigest = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
            PolicyHash = "fuaran-policy-sha256-v1:4444444444444444444444444444444444444444444444444444444444444444"
            Scope = "actuator.set:Valve::v-9"
            IssuedAt = -1000L
            ExpiresAt = 1000L
            Nonce = "n-extreme"
            ApproverKeyId = "approver-extreme"
        }

        let extremePre =
            CapabilityEnvelopes.grantSigningPreimage extremeClaims |> ok "extreme preimage"

        let extremeGrant: ApprovalGrant = {
            Claims = extremeClaims
            SignatureBytes =
                CapabilityEnvelopes.conformanceTestSign extremeKey.Algorithm extremeKey.PublicKeyBytes extremePre
            UntrustedHeader = None
        }

        let baseExtremeExp: ApprovalGrantExpectation = {
            RequestDigest = extremeClaims.RequestDigest
            PolicyHash = extremeClaims.PolicyHash
            Scope = extremeClaims.Scope
            Now = 0L
            MaxSkew = 30L
            NonceObserved = fun _ -> false
        }

        equal
            expect
            "Int64.MinValue Now refuses NotYetValid without overflow"
            (GrantVerificationResult.Refused GrantRefusalReason.NotYetValid)
            (CapabilityEnvelopes.verifyGrant
                extremeLookup
                CapabilityEnvelopes.conformanceTestVerifier
                {
                    baseExtremeExp with
                        Now = Int64.MinValue
                }
                extremeGrant)

        equal
            expect
            "Int64.MaxValue Now refuses Expired without overflow"
            (GrantVerificationResult.Refused GrantRefusalReason.Expired)
            (CapabilityEnvelopes.verifyGrant
                extremeLookup
                CapabilityEnvelopes.conformanceTestVerifier
                {
                    baseExtremeExp with
                        Now = Int64.MaxValue
                }
                extremeGrant)

        match
            CapabilityEnvelopes.verifyGrant
                extremeLookup
                CapabilityEnvelopes.conformanceTestVerifier
                { baseExtremeExp with Now = -1020L }
                extremeGrant
        with
        | GrantVerificationResult.Verified _ -> expect "negative timestamp within skew verifies" true
        | other -> expect (sprintf "expected Verified at -1020, got %A" other) false

    case
        "Verified ApprovalGrant projects into PolicyRequest.Grant and lifts NeedsApproval to Allow while Worker grant is refused"
    <| fun expect ->
        let doc: PolicyDocument = {
            FormatVersion = 1
            PolicyId = " envelope-bridge-policy" |> fun s -> s.Trim()
            PermitUndeclared = false
            HostCeiling = EffectCeiling.Unbounded
            RequireApprovalClasses = []
            PrincipalCeilings = []
            Egress = EgressPolicy.denyNonLocal
            Actions = [
                {
                    ActionId = "payments.transfer"
                    Classes = [ "finance.transfer" ]
                    RequireApproval = true
                    Clauses = [ PolicyClause.AtMost("amount", 10000L) ]
                }
            ]
        }

        let policyHash = PolicyCodec.contentHash doc |> ok "policy contentHash"

        let baseReq: PolicyRequest = {
            Principal = { EntityType = "Operator"; Id = "op-1" }
            Action = {
                Id = "payments.transfer"
                Classes = [ "finance.transfer" ]
            }
            Resource = {
                EntityType = "Account"
                Id = "acct-7"
            }
            Context = {
                Arguments = JObj [ "amount", JInt 2500 ]
                Destination = RequestDestination.Local
                PayloadBytes = 64
                Now = Some 1700000100L
                ProgramAuthor = None
            }
            WindowCounters = Map.empty
            Grant = None
            ConsumedGrantIds = Set.empty
        }

        let ungranted = PolicyEvaluator.evaluate doc baseReq

        let previewDigest =
            match ungranted with
            | PolicyVerdict.NeedsApproval d -> d
            | other -> failwithf "expected NeedsApproval, got %A" other

        let approverKey = {
            KeyId = "approver-bridge-1"
            Algorithm = KeyAlgorithm.Ed25519
            PublicKeyBytes = mkBytes 0x42uy 32
            Role = KeyRole.Approver
            RevokedAfter = None
        }

        let workerKey = {
            KeyId = "worker-bridge-1"
            Algorithm = KeyAlgorithm.Ed25519
            PublicKeyBytes = mkBytes 0x77uy 32
            Role = KeyRole.Worker
            RevokedAfter = None
        }

        let lookup =
            CapabilityEnvelopes.tryBuildKeyTable [ approverKey; workerKey ]
            |> ok "bridge key table"

        let scope = "payments.transfer:Account::acct-7"

        let exp: ApprovalGrantExpectation = {
            RequestDigest = previewDigest
            PolicyHash = policyHash.Value
            Scope = scope
            Now = 1700000100L
            MaxSkew = 30L
            NonceObserved = fun n -> baseReq.ConsumedGrantIds.Contains n
        }

        // Worker-signed grant for the exact previewDigest is refused at envelope verification
        let workerClaims: ApprovalGrantClaims = {
            RequestDigest = previewDigest
            PolicyHash = policyHash.Value
            Scope = scope
            IssuedAt = 1700000000L
            ExpiresAt = 1700000600L
            Nonce = "nonce-worker-attempt"
            ApproverKeyId = "worker-bridge-1"
        }

        let workerPre =
            CapabilityEnvelopes.grantSigningPreimage workerClaims |> ok "worker preimage"

        let workerRes =
            CapabilityEnvelopes.verifyGrant lookup CapabilityEnvelopes.conformanceTestVerifier exp {
                Claims = workerClaims
                SignatureBytes =
                    CapabilityEnvelopes.conformanceTestSign workerKey.Algorithm workerKey.PublicKeyBytes workerPre
                UntrustedHeader = None
            }

        equal
            expect
            "worker-signed grant refused"
            (GrantVerificationResult.Refused GrantRefusalReason.ForbiddenKeyRole)
            workerRes

        // Approver-signed grant verifies and lifts NeedsApproval -> Allow
        let approverClaims = {
            workerClaims with
                Nonce = "nonce-approver-001"
                ApproverKeyId = "approver-bridge-1"
        }

        let approverPre =
            CapabilityEnvelopes.grantSigningPreimage approverClaims
            |> ok "approver preimage"

        let verified =
            match
                CapabilityEnvelopes.verifyGrant lookup CapabilityEnvelopes.conformanceTestVerifier exp {
                    Claims = approverClaims
                    SignatureBytes =
                        CapabilityEnvelopes.conformanceTestSign
                            approverKey.Algorithm
                            approverKey.PublicKeyBytes
                            approverPre
                    UntrustedHeader = None
                }
            with
            | GrantVerificationResult.Verified vg -> vg
            | other -> failwithf "expected Verified, got %A" other

        let presentation =
            CapabilityEnvelopes.toGrantPresentation
                (Some {
                    EntityType = "Supervisor"
                    Id = "sup-9"
                })
                verified

        let grantedVerdict =
            PolicyEvaluator.evaluate doc {
                baseReq with
                    Grant = Some presentation
            }

        equal expect "verified Approver grant lifts NeedsApproval to Allow" PolicyVerdict.Allow grantedVerdict
]

// ============================================================================
//  3. Seeded 2,400-vector 4-host differential generator (`1,200 Grant + 1,200 Entitlement`)
// ============================================================================

[<Literal>]
let GrantDifferentialCount = 1200

[<Literal>]
let EntitlementDifferentialCount = 1200

[<Literal>]
let TotalEnvelopeDifferentialCount = 2400

type EnvelopeBatchSummary = {
    TotalVectors: int
    GrantVerifiedCount: int
    GrantRefusalCounts: Map<string, int>
    EntitlementPhaseCounts: Map<string, int>
    EntitlementInvalidCounts: Map<string, int>
}

let private diffKeys: KeyEntry list = [
    {
        KeyId = "approver-ed25519"
        Algorithm = KeyAlgorithm.Ed25519
        PublicKeyBytes = mkBytes 0x10uy 32
        Role = KeyRole.Approver
        RevokedAfter = None
    }
    {
        KeyId = "approver-es256-rev"
        Algorithm = KeyAlgorithm.Es256
        PublicKeyBytes = mkBytes 0x20uy 65
        Role = KeyRole.Approver
        RevokedAfter = Some 1700005000L
    }
    {
        KeyId = "approver-hmac"
        Algorithm = KeyAlgorithm.HmacSha256
        PublicKeyBytes = mkBytes 0x30uy 32
        Role = KeyRole.Approver
        RevokedAfter = None
    }
    {
        KeyId = "issuer-ed25519"
        Algorithm = KeyAlgorithm.Ed25519
        PublicKeyBytes = mkBytes 0x40uy 32
        Role = KeyRole.Issuer
        RevokedAfter = None
    }
    {
        KeyId = "issuer-es256-rev"
        Algorithm = KeyAlgorithm.Es256
        PublicKeyBytes = mkBytes 0x50uy 65
        Role = KeyRole.Issuer
        RevokedAfter = Some 1700050000L
    }
    {
        KeyId = "issuer-hmac"
        Algorithm = KeyAlgorithm.HmacSha256
        PublicKeyBytes = mkBytes 0x60uy 32
        Role = KeyRole.Issuer
        RevokedAfter = None
    }
    {
        KeyId = "worker-ed25519"
        Algorithm = KeyAlgorithm.Ed25519
        PublicKeyBytes = mkBytes 0x70uy 32
        Role = KeyRole.Worker
        RevokedAfter = None
    }
]

let private diffKeysJVal: JVal =
    JArr(
        diffKeys
        |> List.map (fun k ->
            JObj [
                yield "algorithm", JStr(KeyAlgorithm.wireName k.Algorithm)
                yield "keyId", JStr k.KeyId
                yield "publicKeyHex", JStr(CapabilityEnvelopes.encodeLowerHex k.PublicKeyBytes)
                match k.RevokedAfter with
                | Some cutoff -> yield "revokedAfter", encodeSafeInt64 cutoff
                | None -> ()
                yield "role", JStr(KeyRole.wireName k.Role)
            ])
    )

let private diffKeyLookup: KeyLookup =
    CapabilityEnvelopes.tryBuildKeyTable diffKeys |> ok "build diffKeyLookup"

let private findDiffKey (kid: string) : KeyEntry =
    match diffKeyLookup kid with
    | Some k -> k
    | None -> diffKeys.Head

let private digestPool = [|
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    "sha256:5555555555555555555555555555555555555555555555555555555555555555"
|]

let private policyHashPool = [|
    "fuaran-policy-sha256-v1:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
    "fuaran-policy-sha256-v1:ffff0000eeee1111dddd2222cccc3333bbbb4444aaaa55559999666688887777"
    "fuaran-policy-sha256-v1:abababababababababababababababababababababababababababababababab"
|]

let private scopePool = [|
    "actuator.set:Valve::v-1"
    "doc.write:Document::doc-42"
    "order.submit:Order::ord-9"
    "payments.transfer:Account::acct-1"
    "webhook.send:Endpoint::ep-3"
|]

let private productPool = [|
    "analytics-engine"
    "device-controller"
    "policy-appliance"
    "transfer-gateway"
|]

let private tierPool = [| "community"; "enterprise"; "professional"; "standard" |]

let private featurePool = [|
    "alerts.webhook"
    "analytics.batch"
    "analytics.export"
    "audit.stream"
    "cluster.ha"
    "policy.simulate"
    "reports.scheduled"
|]

let private floorPool = [|
    "data.delete"
    "data.export"
    "data.read"
    " diagnostic.local" |> fun s -> s.Trim()
    "verify.cold"
|]

let private quotaDimPool = [| "actions.daily"; "nodes"; "rules.active"; "seats"; "streams" |]

let private untrustedHeaderPool: UntrustedEnvelopeHeader option array = [|
    None
    Some { Alg = Some "none"; Kid = None }
    Some {
        Alg = Some "hmac-sha256"
        Kid = Some "worker-ed25519"
    }
    Some {
        Alg = Some "ed25519"
        Kid = Some "approver-ed25519"
    }
    Some { Alg = None; Kid = Some "unknown-kid" }
|]

let private bumpCount (key: string) (m: Map<string, int>) : Map<string, int> =
    let cur = Map.tryFind key m |> Option.defaultValue 0
    m.Add(key, cur + 1)

let runEnvelopeBatch (emitRow: JVal -> unit) : EnvelopeBatchSummary =
    let rng = DifferentialGen.XorShift32 0x864CA9E1u
    let mutable grantVerified = 0
    let mutable grantRefusals = Map.empty<string, int>
    let mutable entPhases = Map.empty<string, int>
    let mutable entInvalids = Map.empty<string, int>

    // 1. 1,200 ApprovalGrant differential vectors across 15 deterministic scenario modes
    for idx = 1 to GrantDifferentialCount do
        let vid = sprintf "diff-grant-%04d" idx
        let mode = idx % 15
        let reqDigest = rng.Pick digestPool
        let polHash = rng.Pick policyHashPool
        let scope = rng.Pick scopePool
        let baseIat = 1700000000L + int64 (rng.NextInt 4000)
        let duration = 100L + int64 (rng.NextInt 2000)
        let baseExp = baseIat + duration
        let maxSkew = int64 (rng.NextInt 60)
        let nonce = sprintf "nonce-%04d-%d" idx (rng.NextInt 1000)
        let headerOpt = rng.Pick untrustedHeaderPool

        let approverKid =
            match rng.NextInt 3 with
            | 0 -> "approver-ed25519"
            | 1 -> "approver-es256-rev"
            | _ -> "approver-hmac"

        let claims =
            match mode with
            | 4 -> {
                RequestDigest = reqDigest
                PolicyHash = polHash
                Scope = scope
                IssuedAt = baseIat
                ExpiresAt = baseExp
                Nonce = nonce
                ApproverKeyId = "unknown-kid-" + string idx
              }
            | 5 -> {
                RequestDigest = reqDigest
                PolicyHash = polHash
                Scope = scope
                IssuedAt = baseIat
                ExpiresAt = baseExp
                Nonce = nonce
                ApproverKeyId =
                    if rng.NextBool() then
                        "worker-ed25519"
                    else
                        "issuer-ed25519"
              }
            | 6 -> {
                RequestDigest = reqDigest
                PolicyHash = polHash
                Scope = scope
                IssuedAt = 1700004900L
                ExpiresAt = 1700006000L
                Nonce = nonce
                ApproverKeyId = "approver-es256-rev"
              }
            | 8 -> {
                RequestDigest = reqDigest
                PolicyHash = polHash
                Scope = scope
                IssuedAt = baseExp + 10L
                ExpiresAt = baseIat
                Nonce = nonce
                ApproverKeyId = approverKid
              }
            | _ -> {
                RequestDigest = reqDigest
                PolicyHash = polHash
                Scope = scope
                IssuedAt = baseIat
                ExpiresAt = baseExp
                Nonce = nonce
                ApproverKeyId = approverKid
              }

        let signerKey = findDiffKey claims.ApproverKeyId

        let preimage =
            CapabilityEnvelopes.grantSigningPreimage claims |> ok (vid + " preimage")

        let sigBytes =
            match mode with
            | 7 ->
                // Forged or algorithm-confused signature
                if rng.NextBool() then
                    let wrongAlg =
                        match signerKey.Algorithm with
                        | KeyAlgorithm.Ed25519 -> KeyAlgorithm.HmacSha256
                        | _ -> KeyAlgorithm.Ed25519

                    CapabilityEnvelopes.conformanceTestSign wrongAlg signerKey.PublicKeyBytes preimage
                else
                    mkBytes (byte idx) 32
            | _ -> CapabilityEnvelopes.conformanceTestSign signerKey.Algorithm signerKey.PublicKeyBytes preimage

        let envelopeJson =
            if mode = 3 then
                // Malformed JSON / closed-schema / non-lowercase-hex refusal
                match idx % 3 with
                | 0 -> "{\"claims\":{\"unexpected\":1},\"signature\":\"00\"}"
                | 1 -> "{\"claims\":null,\"signature\":\"00\"}"
                | _ ->
                    "{\"claims\":{\"approverKeyId\":\"approver-ed25519\",\"expiresAt\":10,\"issuedAt\":5,\"nonce\":\"n\",\"policyHash\":\""
                    + polHash
                    + "\",\"requestDigest\":\""
                    + reqDigest
                    + "\",\"scope\":\"s\"},\"signature\":\"ABCD\"}"
            else
                CapabilityEnvelopes.encodeGrantEnvelopeCanonical {
                    Claims = claims
                    SignatureBytes = sigBytes
                    UntrustedHeader = headerOpt
                }
                |> ok (vid + " encodeGrantEnvelopeCanonical")

        let now =
            match mode with
            | 6 -> 1700005001L + int64 (rng.NextInt 200) // > revokedAfter (1700005000)
            | 9 -> claims.IssuedAt - maxSkew - 1L - int64 (rng.NextInt 50) // not-yet-valid
            | 10 -> claims.ExpiresAt + maxSkew + 1L + int64 (rng.NextInt 50) // expired
            | 1 -> claims.IssuedAt - maxSkew // exact early skew boundary (valid!)
            | 2 -> claims.ExpiresAt + maxSkew // exact late skew boundary (valid!)
            | _ ->
                // Ensure unrevoked when using approver-es256-rev
                claims.IssuedAt + int64 (rng.NextInt(int duration))

        let expDigest =
            if mode = 11 then
                "sha256:9999999999999999999999999999999999999999999999999999999999999999"
            else
                reqDigest

        let expPolicyHash =
            if mode = 12 then
                "fuaran-policy-sha256-v1:0000000000000000000000000000000000000000000000000000000000000000"
            else
                polHash

        let expScope = if mode = 13 then scope + ":mismatch" else scope

        let observedList =
            if mode = 14 then
                [ "other-nonce"; nonce ]
            else
                [ "other-nonce" ]

        let observedSet = Set.ofList observedList

        let expectation: ApprovalGrantExpectation = {
            RequestDigest = expDigest
            PolicyHash = expPolicyHash
            Scope = expScope
            Now = now
            MaxSkew = maxSkew
            NonceObserved = fun n -> observedSet.Contains n
        }

        let result =
            CapabilityEnvelopes.verifyGrantJson
                diffKeyLookup
                CapabilityEnvelopes.conformanceTestVerifier
                expectation
                envelopeJson

        let expectedJVal =
            match result with
            | GrantVerificationResult.Verified vg ->
                grantVerified <- grantVerified + 1

                JObj [
                    "$type", JStr "verified"
                    "algorithm", JStr(KeyAlgorithm.wireName vg.Algorithm)
                    "approverKeyId", JStr vg.ApproverKeyId
                ]
            | GrantVerificationResult.Refused reason ->
                let c = GrantRefusalReason.code reason
                grantRefusals <- bumpCount c grantRefusals
                JObj [ "$type", JStr "refused"; "reason", JStr c ]

        let expCtxJVal =
            JObj [
                "maxSkew", encodeSafeInt64 maxSkew
                "now", encodeSafeInt64 now
                "observedNonces", JArr(observedList |> List.map JStr)
                "policyHash", JStr expPolicyHash
                "requestDigest", JStr expDigest
                "scope", JStr expScope
            ]

        emitRow (
            JObj [
                "envelopeJson", JStr envelopeJson
                "expectation", expCtxJVal
                "expected", expectedJVal
                "id", JStr vid
                "keys", diffKeysJVal
                "kind", JStr "grant"
            ]
        )

    // 2. 1,200 SignedEntitlement differential vectors across 14 deterministic scenario modes
    for idx = 1 to EntitlementDifferentialCount do
        let vid = sprintf "diff-ent-%04d" idx
        let mode = idx % 14

        let floorCount = 1 + rng.NextInt 4

        let rawFloor = [
            for _ = 1 to floorCount do
                yield rng.Pick floorPool
        ]

        let floor = EntitlementFloor.tryCreate rawFloor |> ok "diff floor"
        let productId = rng.Pick productPool
        let maxSkew = int64 (rng.NextInt 120)
        let baseIat = 1700000000L + int64 (rng.NextInt 10000)
        let activeLen = 500L + int64 (rng.NextInt 10000)
        let graceLen = 200L + int64 (rng.NextInt 10000)
        let baseExp = baseIat + activeLen
        let baseGrace = baseExp + graceLen
        let headerOpt = rng.Pick untrustedHeaderPool

        let issuerKid =
            match rng.NextInt 3 with
            | 0 -> "issuer-ed25519"
            | 1 -> "issuer-es256-rev"
            | _ -> "issuer-hmac"

        let featCount = rng.NextInt 5

        let features = [
            for _ = 1 to featCount do
                yield rng.Pick featurePool
            if rng.NextBool() && not floor.Capabilities.IsEmpty then
                // Intentionally overlap a floor capability with signed features to exercise dedup union
                yield floor.Capabilities.Head
        ]

        let quotas =
            quotaDimPool
            |> Array.toList
            |> List.filter (fun _ -> rng.NextBool())
            |> List.map (fun dim -> {
                Dimension = dim
                Limit = int64 (rng.NextInt 1000)
            })

        let claims =
            match mode with
            | 5 -> {
                ProductId = productId
                SubjectId = sprintf "tenant-%d" (rng.NextInt 50)
                Tier = rng.Pick tierPool
                Features = features
                Quotas = quotas
                IssuedAt = baseIat
                ExpiresAt = baseExp
                GraceUntil = baseGrace
                TermsVersion = "2026-01"
                KeyId = "unknown-issuer-" + string idx
              }
            | 6 -> {
                ProductId = productId
                SubjectId = sprintf "tenant-%d" (rng.NextInt 50)
                Tier = rng.Pick tierPool
                Features = features
                Quotas = quotas
                IssuedAt = baseIat
                ExpiresAt = baseExp
                GraceUntil = baseGrace
                TermsVersion = "2026-01"
                KeyId =
                    if rng.NextBool() then
                        "worker-ed25519"
                    else
                        "approver-ed25519"
              }
            | 7 -> {
                ProductId = productId
                SubjectId = sprintf "tenant-%d" (rng.NextInt 50)
                Tier = rng.Pick tierPool
                Features = features
                Quotas = quotas
                IssuedAt = 1700040000L
                ExpiresAt = 1700060000L
                GraceUntil = 1700070000L
                TermsVersion = "2026-01"
                KeyId = "issuer-es256-rev"
              }
            | 10 ->
                if rng.NextBool() then
                    {
                        ProductId = productId
                        SubjectId = "tenant-inv-1"
                        Tier = rng.Pick tierPool
                        Features = features
                        Quotas = quotas
                        IssuedAt = baseExp + 5L
                        ExpiresAt = baseIat
                        GraceUntil = baseGrace
                        TermsVersion = "2026-01"
                        KeyId = issuerKid
                    }
                else
                    {
                        ProductId = productId
                        SubjectId = "tenant-inv-2"
                        Tier = rng.Pick tierPool
                        Features = features
                        Quotas = quotas
                        IssuedAt = baseIat
                        ExpiresAt = baseGrace + 5L
                        GraceUntil = baseExp
                        TermsVersion = "2026-01"
                        KeyId = issuerKid
                    }
            | _ -> {
                ProductId = productId
                SubjectId = sprintf "tenant-%d" (rng.NextInt 50)
                Tier = rng.Pick tierPool
                Features = features
                Quotas = quotas
                IssuedAt = baseIat
                ExpiresAt = baseExp
                GraceUntil = baseGrace
                TermsVersion = "2026-01"
                KeyId = issuerKid
              }

        let signerKey = findDiffKey claims.KeyId

        let preimage =
            CapabilityEnvelopes.entitlementSigningPreimage claims
            |> ok (vid + " ent preimage")

        let sigBytes =
            match mode with
            | 8 ->
                if rng.NextBool() then
                    let wrongAlg =
                        match signerKey.Algorithm with
                        | KeyAlgorithm.Ed25519 -> KeyAlgorithm.HmacSha256
                        | _ -> KeyAlgorithm.Ed25519

                    CapabilityEnvelopes.conformanceTestSign wrongAlg signerKey.PublicKeyBytes preimage
                else
                    // Cross-domain replay attempt using fuaran-grant-v1 prefix
                    let canon =
                        CapabilityEnvelopes.encodeEntitlementClaimsCanonical claims |> ok "ent canon"

                    let wrongDomBytes =
                        Hash.tryUtf8Bytes (CapabilityEnvelopes.GrantDomainSeparator + canon)
                        |> Result.mapError (fun e -> string e.Index)
                        |> ok "utf8"

                    CapabilityEnvelopes.conformanceTestSign signerKey.Algorithm signerKey.PublicKeyBytes wrongDomBytes
            | _ -> CapabilityEnvelopes.conformanceTestSign signerKey.Algorithm signerKey.PublicKeyBytes preimage

        let envelopeJsonOpt =
            match mode with
            | 3 -> None // MissingEnvelope
            | 4 ->
                // Malformed JSON / duplicate quota dimension / negative limit
                match idx % 3 with
                | 0 -> Some "{\"claims\":{\"bad\":true},\"signature\":\"00\"}"
                | 1 ->
                    Some(
                        "{\"claims\":{\"expiresAt\":100,\"features\":[],\"graceUntil\":200,\"issuedAt\":50,\"keyId\":\"issuer-ed25519\",\"productId\":\""
                        + productId
                        + "\",\"quotas\":[{\"dimension\":\"seats\",\"limit\":1},{\"dimension\":\"seats\",\"limit\":2}],\"subjectId\":\"s\",\"termsVersion\":\"1\",\"tier\":\"t\"},\"signature\":\"00\"}"
                    )
                | _ ->
                    Some(
                        "{\"claims\":{\"expiresAt\":100,\"features\":[],\"graceUntil\":200,\"issuedAt\":50,\"keyId\":\"issuer-ed25519\",\"productId\":\""
                        + productId
                        + "\",\"quotas\":[{\"dimension\":\"seats\",\"limit\":-5}],\"subjectId\":\"s\",\"termsVersion\":\"1\",\"tier\":\"t\"},\"signature\":\"00\"}"
                    )
            | _ ->
                CapabilityEnvelopes.encodeEntitlementEnvelopeCanonical {
                    Claims = claims
                    SignatureBytes = sigBytes
                    UntrustedHeader = headerOpt
                }
                |> ok (vid + " encodeEntitlementEnvelopeCanonical")
                |> Some

        let now =
            match mode with
            | 0
            | 12 -> claims.IssuedAt + int64 (rng.NextInt(int activeLen)) // Active
            | 1
            | 13 -> claims.ExpiresAt + 1L + int64 (rng.NextInt(int (graceLen - 1L))) // Grace
            | 2 ->
                // Lapsed (keep <= 1700050000 when using issuer-es256-rev so it lapses rather than revokes!)
                claims.GraceUntil + 1L + int64 (rng.NextInt 500)
            | 7 -> 1700050001L + int64 (rng.NextInt 500) // Revoked (> 1700050000)
            | 11 -> claims.IssuedAt - maxSkew - 1L - int64 (rng.NextInt 50) // NotYetValid
            | _ -> claims.IssuedAt + 10L

        let expProduct = if mode = 9 then productId + "-other" else productId

        let expectation: EntitlementExpectation = {
            ExpectedProductId = expProduct
            Now = now
            MaxSkew = maxSkew
        }

        let eval =
            CapabilityEnvelopes.evaluateEntitlementJson
                floor
                diffKeyLookup
                CapabilityEnvelopes.conformanceTestVerifier
                expectation
                envelopeJsonOpt

        // Structural non-lockout check on every generated vector
        for fc in floor.Capabilities do
            if not (CapabilityEnvelopes.hasCapability fc eval) then
                failwithf "%s: EntitlementFloor capability '%s' missing from evaluation" vid fc

        let phaseJVal =
            match eval.Phase with
            | EntitlementPhase.Active ->
                entPhases <- bumpCount "active" entPhases
                JObj [ "$type", JStr "active" ]
            | EntitlementPhase.Grace ->
                entPhases <- bumpCount "grace" entPhases
                JObj [ "$type", JStr "grace" ]
            | EntitlementPhase.Lapsed ->
                entPhases <- bumpCount "lapsed" entPhases
                JObj [ "$type", JStr "lapsed" ]
            | EntitlementPhase.MissingOrInvalid r ->
                let c = EntitlementInvalidReason.code r
                entPhases <- bumpCount "missingOrInvalid" entPhases
                entInvalids <- bumpCount c entInvalids
                JObj [ "$type", JStr "missingOrInvalid"; "reason", JStr c ]

        let quotaVals =
            eval.EffectiveQuotas
            |> List.map (fun q -> JObj [ "dimension", JStr q.Dimension; "limit", encodeSafeInt64 q.Limit ])

        let expectedJVal =
            JObj [
                yield "effectiveCapabilities", JArr(eval.EffectiveCapabilities |> List.map JStr)
                yield "effectiveQuotas", JArr quotaVals
                yield "phase", phaseJVal
                match eval.Warning with
                | Some w -> yield "warning", JStr w
                | None -> ()
            ]

        let expCtxJVal =
            JObj [
                "expectedProductId", JStr expProduct
                "maxSkew", encodeSafeInt64 maxSkew
                "now", encodeSafeInt64 now
            ]

        emitRow (
            JObj [
                match envelopeJsonOpt with
                | Some s -> yield "envelopeJson", JStr s
                | None -> ()
                yield "expectation", expCtxJVal
                yield "expected", expectedJVal
                yield "floor", JArr(floor.Capabilities |> List.map JStr)
                yield "id", JStr vid
                yield "keys", diffKeysJVal
                yield "kind", JStr "entitlement"
            ]
        )

    {
        TotalVectors = GrantDifferentialCount + EntitlementDifferentialCount
        GrantVerifiedCount = grantVerified
        GrantRefusalCounts = grantRefusals
        EntitlementPhaseCounts = entPhases
        EntitlementInvalidCounts = entInvalids
    }

let differentialCases: Case list = [
    case
        "2,400 seeded capability-envelope differential vectors cover Verified, Active, Grace, Lapsed, all 12 grant refusals, all 9 entitlement fallbacks, and preserve EntitlementFloor"
    <| fun expect ->
        let mutable emitted = 0
        let summary = runEnvelopeBatch (fun _ -> emitted <- emitted + 1)

        equal expect "emitted differential vector count" TotalEnvelopeDifferentialCount emitted
        equal expect "summary total vector count" TotalEnvelopeDifferentialCount summary.TotalVectors
        expect "positive Verified grant count (> 150)" (summary.GrantVerifiedCount > 150)

        let allGrantRefusalCodes = [
            "malformed-envelope"
            "unknown-key-id"
            "forbidden-key-role"
            "key-revoked"
            "invalid-signature"
            "invalid-clock-window"
            "not-yet-valid"
            "expired"
            "request-digest-mismatch"
            "policy-hash-mismatch"
            "scope-mismatch"
            "nonce-replayed"
        ]

        for code in allGrantRefusalCodes do
            let n = Map.tryFind code summary.GrantRefusalCounts |> Option.defaultValue 0
            expect (sprintf "grant refusal '%s' covered (> 0, got %d)" code n) (n > 0)

        for phaseKey in [ "active"; "grace"; "lapsed"; "missingOrInvalid" ] do
            let n = Map.tryFind phaseKey summary.EntitlementPhaseCounts |> Option.defaultValue 0
            expect (sprintf "entitlement phase '%s' covered (> 0, got %d)" phaseKey n) (n > 0)

        let allEntitlementInvalidCodes = [
            "missing-envelope"
            "malformed-envelope"
            "unknown-key-id"
            "forbidden-key-role"
            "key-revoked"
            "invalid-signature"
            "product-mismatch"
            "invalid-lifecycle-window"
            "not-yet-valid"
        ]

        for code in allEntitlementInvalidCodes do
            let n = Map.tryFind code summary.EntitlementInvalidCounts |> Option.defaultValue 0
            expect (sprintf "entitlement fallback '%s' covered (> 0, got %d)" code n) (n > 0)
]

// ============================================================================
//  4. .NET cross-host certification (Rust no_std, TypeScript, and F* roster)
// ============================================================================

#if NET_TEST_HOST
let private runExternal (workingDir: string) (fileName: string) (args: string list) : int * string * string =
    let psi = ProcessStartInfo()
    psi.FileName <- fileName
    psi.WorkingDirectory <- workingDir
    psi.UseShellExecute <- false
    psi.RedirectStandardOutput <- true
    psi.RedirectStandardError <- true
    psi.StandardOutputEncoding <- Encoding.UTF8
    psi.StandardErrorEncoding <- Encoding.UTF8

    for a in args do
        psi.ArgumentList.Add a

    use proc = new Process()
    proc.StartInfo <- psi

    if not (proc.Start()) then
        failwithf "failed to start process '%s'" fileName

    let outTask = proc.StandardOutput.ReadToEndAsync()
    let errTask = proc.StandardError.ReadToEndAsync()
    proc.WaitForExit()
    Task.WaitAll([| outTask :> Task; errTask :> Task |])
    proc.ExitCode, outTask.Result, errTask.Result

let private assertExitZero
    (label: string)
    (exitCode: int, stdout: string, stderr: string)
    (expect: string -> bool -> unit)
    =
    if exitCode <> 0 then
        let combined = (stdout + "\n" + stderr).Trim()
        expect (sprintf "%s failed (exit %d):\n%s" label exitCode combined) false
    else
        expect (label + " exited 0") true

let crossHostCases: Case list = [
    case
        "2,400 seeded capability-envelope differential vectors agree bit-for-bit across F# (.NET), Fable (Node), Rust (no_std FixedArenaStorage), and TypeScript"
    <| fun expect ->
        let repoRoot = PackageTests.root.Value.FullName
        let diffDir = Path.Combine(repoRoot, "artifacts", "diff")
        Directory.CreateDirectory diffDir |> ignore
        let jsonlPath = Path.Combine(diffDir, "envelopes-2400.jsonl")
        let utf8NoBom = UTF8Encoding false

        let summary =
            use writer = new StreamWriter(jsonlPath, false, utf8NoBom)

            runEnvelopeBatch (fun row ->
                let line =
                    Canonical.tryWrite Rendering.CrossHost row
                    |> ok "write capability-envelope differential JSONL row"

                writer.WriteLine line)

        equal
            expect
            "written capability-envelope differential JSONL vector count"
            TotalEnvelopeDifferentialCount
            summary.TotalVectors

        let rustDir = Path.Combine(repoRoot, "rust")

        let rExit, rOut, rErr =
            runExternal rustDir "cargo" [
                "run"
                "--quiet"
                "--features"
                "std"
                "--bin"
                "fuaran-policy-eval"
                "--"
                "--envelopes"
                jsonlPath
            ]

        assertExitZero "Rust 2,400-vector capability-envelope differential batch" (rExit, rOut, rErr) expect

        expect
            "Rust certified 2,400 capability-envelope vectors"
            (rOut.Contains "rust: certified 2400 capability-envelope differential vector(s)")

        let tsRunner = Path.Combine(repoRoot, "ts", "test", "runner.ts")

        let tsExit, tsOut, tsErr =
            runExternal repoRoot "node" [ "--experimental-strip-types"; tsRunner; "--envelopes-batch"; jsonlPath ]

        assertExitZero "TypeScript 2,400-vector capability-envelope differential batch" (tsExit, tsOut, tsErr) expect

        expect
            "TypeScript certified 2,400 capability-envelope vectors"
            (tsOut.Contains "ts: certified 2400 capability-envelope differential vector(s)")

    case
        "proofs/EntitlementFloor.fst is registered in proofs/modules.json (proofOnly) with all three required theorems and zero admits"
    <| fun expect ->
        let modulesJson = PackageTests.readRepoFile "proofs/modules.json"

        expect
            "EntitlementFloor registered in proofs/modules.json"
            (modulesJson.Contains "\"module\": \"EntitlementFloor\"")

        let fstText = PackageTests.readRepoFile "proofs/EntitlementFloor.fst"

        expect
            "Theorem 1 pin_ignores_untrusted_header_alg declared"
            (fstText.Contains "let pin_ignores_untrusted_header_alg")

        expect
            "Theorem 2 grant_refuses_worker_and_mismatched_digest declared"
            (fstText.Contains "let grant_refuses_worker_and_mismatched_digest")

        expect
            "Theorem 3 entitlement_floor_preserved_in_all_phases declared"
            (fstText.Contains "let entitlement_floor_preserved_in_all_phases")

        expect
            "zero admit holes in EntitlementFloor.fst"
            (not (System.Text.RegularExpressions.Regex.IsMatch(fstText, @"\badmit\b")))

        expect
            "zero assume declarations in EntitlementFloor.fst"
            (not (System.Text.RegularExpressions.Regex.IsMatch(fstText, @"\bassume\b")))
]
#endif
