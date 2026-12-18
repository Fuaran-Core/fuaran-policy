// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.DifferentialGen

open Fuaran.Core
open Fuaran.Policy
open Fuaran.Policy.Tests.Check

type XorShift32(seed: uint32) =
    let mutable state = if seed = 0u then 0x9E3779B9u else seed

    member _.NextUInt32() : uint32 =
        let mutable x = state
        x <- x ^^^ (x <<< 13)
        x <- x ^^^ (x >>> 17)
        x <- x ^^^ (x <<< 5)
        state <- x
        x

    member this.NextInt(bound: int) : int =
        if bound <= 1 then
            0
        else
            int (this.NextUInt32() % uint32 bound)

    member this.NextBool() : bool = (this.NextUInt32() &&& 1u) = 1u

    member this.Pick<'T>(items: 'T array) : 'T = items.[this.NextInt items.Length]

let private classPool = [|
    "actuator.write"
    "commerce.write"
    "files.read"
    "files.write"
    "finance.read"
    "finance.transfer"
    "meter.write"
    "network.egress"
    "sensor.read"
    "telemetry.emit"
|]

let private actionPool = [|
    "actuator.set"
    "doc.read"
    "doc.write"
    "files.fetch"
    "meter.record"
    "order.submit"
    "payments.transfer"
    "telemetry.log"
    "webhook.send"
|]

let private principalTypes = [| "Admin"; "Agent"; "Device"; "Service"; "Technician"; "User" |]
let private principalIds = [| "alice"; "bob"; "d-01"; "op-1"; "planner-1"; "svc-core" |]
let private resourceTypes = [| "Account"; "Chiller"; "Document"; "Endpoint"; "Meter"; "Order" |]
let private resourceIds = [| "res-1"; "res-2"; "res-42"; "valve-7" |]

let private hostPool = [|
    "api.example.com"
    "hooks.example.com"
    "sub.hooks.example.com"
    "ledger.example.com"
    "untrusted.invalid"
|]

let private argNames = [| "amount"; "channel"; "format"; "path"; "sku"; "units" |]

let private pickSubset (rng: XorShift32) (maxCount: int) (pool: string array) : string list =
    let count = rng.NextInt(maxCount + 1)
    let mutable acc = []

    for _ = 1 to count do
        acc <- rng.Pick pool :: acc

    acc

let private randomDestPattern (rng: XorShift32) : DestinationPattern =
    match rng.NextInt 4 with
    | 0 -> DestinationPattern.Local
    | 1 -> DestinationPattern.Remote
    | 2 -> DestinationPattern.ExactHost(rng.Pick hostPool)
    | _ -> DestinationPattern.HostSuffix "hooks.example.com"

let private randomCeiling (rng: XorShift32) : EffectCeiling =
    if rng.NextInt 5 < 3 then
        EffectCeiling.Unbounded
    else
        let count = 5 + rng.NextInt 5
        let mutable cls = []

        for _ = 1 to count do
            cls <- rng.Pick classPool :: cls

        EffectCeiling.Bounded cls

let private randomClause (rng: XorShift32) (actionIdx: int) (clauseIdx: int) : PolicyClause =
    let cid = "c" + string actionIdx + "_" + string clauseIdx

    match rng.NextInt 12 with
    | 0 ->
        PolicyClause.AllowList(
            "channel",
            match rng.NextInt 3 with
            | 0 -> []
            | 1 -> [ "api"; "web" ]
            | _ -> [ "api"; "batch"; "cli"; "web" ]
        )
    | 1 -> PolicyClause.DenyList("format", [ "raw"; "unsafe" ])
    | 2 -> PolicyClause.AllowPrefix("path", [ "/srv/data/"; "/srv/public" ])
    | 3 -> PolicyClause.ByteCeiling(64 * (1 + rng.NextInt 16))
    | 4 -> PolicyClause.AtMost("units", int64 (10 + rng.NextInt 500))
    | 5 -> PolicyClause.AtLeast("units", int64 (-20 + rng.NextInt 30))
    | 6 -> PolicyClause.Required(rng.Pick [| "sku"; "units"; "channel" |])
    | 7 ->
        let n = 1 + rng.NextInt 3
        let mutable pats = []

        for _ = 1 to n do
            pats <- randomDestPattern rng :: pats

        PolicyClause.Destination pats
    | 8 -> PolicyClause.CountPerWindow(cid, 1 + rng.NextInt 4, 100 * (1 + rng.NextInt 10))
    | 9 -> PolicyClause.QuantityPerWindow(cid, "amount", int64 (50 + rng.NextInt 500), 100 * (1 + rng.NextInt 10))
    | 10 -> PolicyClause.MinDwell(cid, 10 * (1 + rng.NextInt 20))
    | _ -> PolicyClause.Label("tag-" + string (rng.NextInt 8))

let private generatePolicy (rng: XorShift32) (policyIndex: int) : PolicyDocument =
    let actionCount = 1 + rng.NextInt 5
    let startIdx = rng.NextInt actionPool.Length
    let mutable actions = []

    for a = 0 to actionCount - 1 do
        let aid = actionPool.[(startIdx + a) % actionPool.Length]
        let clsCount = 1 + rng.NextInt 3
        let mutable aClasses = []

        for _ = 1 to clsCount do
            aClasses <- rng.Pick classPool :: aClasses

        let clauseCount = rng.NextInt 5
        let mutable clauses = []

        for c = 0 to clauseCount - 1 do
            clauses <- randomClause rng a c :: clauses

        actions <-
            {
                ActionId = aid
                Classes = aClasses
                RequireApproval = (rng.NextInt 4 = 0)
                Clauses = List.rev clauses
            }
            :: actions

    let pcCount = rng.NextInt 3
    let mutable pCeilings = []

    for _ = 1 to pcCount do
        let pType = rng.Pick principalTypes
        let pId = if rng.NextBool() then None else Some(rng.Pick principalIds)

        pCeilings <-
            {
                PrincipalType = pType
                PrincipalId = pId
                Ceiling = randomCeiling rng
                RequireApprovalClasses = pickSubset rng 2 classPool
            }
            :: pCeilings

    let ruleCount = rng.NextInt 3
    let mutable rules = []

    for _ = 1 to ruleCount do
        let rActs =
            if rng.NextInt 3 = 0 then
                [ EgressPolicy.AnyAction ]
            else
                [ rng.Pick actionPool; rng.Pick actionPool ]

        rules <-
            {
                Origin = randomDestPattern rng
                Actions = rActs
            }
            :: rules

    let rawDoc = {
        FormatVersion = 1
        PolicyId = "diff-policy-" + string policyIndex
        PermitUndeclared = (rng.NextInt 4 = 0)
        HostCeiling = randomCeiling rng
        RequireApprovalClasses = pickSubset rng 2 classPool
        PrincipalCeilings = List.rev pCeilings
        Egress = {
            AllowAnyOrigin = (rng.NextInt 2 = 0)
            AllowLocal = (rng.NextInt 8 <> 0)
            AllowNonNetwork = (rng.NextInt 3 = 0)
            Rules = List.rev rules
        }
        Actions = List.rev actions
    }

    match PolicyCodec.normalizeDocument rawDoc with
    | Ok norm -> norm
    | Error msg -> failwithf "generated invalid policy %d: %s" policyIndex msg

let private randomArgumentValue (rng: XorShift32) (argName: string) : JVal =
    // Deliberately mixes valid scalars, edge-case canonical strings, and fail-closed uncheckable types
    match rng.NextInt 24 with
    | 0 -> JBool(rng.NextBool())
    | 1 -> JArr [ JStr "nested" ]
    | 2 -> JObj [ "k", JInt 1 ]
    | 3 -> JFloat 12.5
    | _ ->
        match argName with
        | "channel" ->
            rng.Pick [|
                JStr "api"
                JStr "web"
                JStr "api"
                JStr "web"
                JStr "cli"
                JStr "unauthorized"
            |]
        | "format" -> rng.Pick [| JStr "json"; JStr "csv"; JStr "json"; JStr "raw"; JStr "unsafe" |]
        | "path" ->
            rng.Pick [|
                JStr "/srv/data/report.json"
                JStr "/srv/public"
                JStr "/srv/public/file.txt"
                JStr "/srv/data/sub/ok.csv"
                JStr "/srv/data/../secret.txt"
                JStr "/srv/data//double.txt"
                JStr "/etc/passwd"
            |]
        | "units" ->
            rng.Pick [|
                JInt 15
                JInt 25
                JInt 50
                JInt 100
                JStr "42"
                JInt -25
                JInt 950
                JStr "007"
                JStr "-0"
                JStr " 12 "
                JStr "not-an-int"
                JStr "1000000000000000000"
            |]
        | "amount" -> rng.Pick [| JInt 10; JInt 25; JInt 40; JStr "30"; JInt 900; JStr "-5"; JStr "bad-qty" |]
        | _ -> rng.Pick [| JStr "sku-100"; JStr "sku-200"; JInt 99 |]

let private collectWindowClauseIds (policy: PolicyDocument) : string array =
    policy.Actions
    |> List.collect (fun ap ->
        ap.Clauses
        |> List.choose (function
            | PolicyClause.CountPerWindow(cid, _, _)
            | PolicyClause.QuantityPerWindow(cid, _, _, _)
            | PolicyClause.MinDwell(cid, _) -> Some cid
            | _ -> None))
    |> List.distinct
    |> List.toArray

let private generateRequest
    (rng: XorShift32)
    (policy: PolicyDocument)
    (policyHash: PolicyHash)
    (windowIds: string array)
    : PolicyRequest =
    let principal = {
        EntityType = rng.Pick principalTypes
        Id = rng.Pick principalIds
    }

    let actionId =
        if rng.NextInt 6 = 0 then
            "undeclared.custom"
        else
            let declared = policy.Actions |> List.toArray
            (rng.Pick declared).ActionId

    let extraClasses = if rng.NextInt 4 = 0 then [ rng.Pick classPool ] else []

    let resource = {
        EntityType = rng.Pick resourceTypes
        Id = rng.Pick resourceIds
    }

    let mutable argFields = []

    for i = 0 to argNames.Length - 1 do
        let aName = argNames.[i]

        if rng.NextInt 3 <> 0 then
            argFields <- (aName, randomArgumentValue rng aName) :: argFields

    let destination =
        match rng.NextInt 12 with
        | 0 -> RequestDestination.Absent
        | 1
        | 2
        | 3
        | 4
        | 5
        | 6 -> RequestDestination.Local
        | 7
        | 8
        | 9 -> RequestDestination.Remote(rng.Pick hostPool)
        | 10 -> RequestDestination.NonNetwork "mailto"
        | _ -> RequestDestination.Rejected

    let payloadBytes = if rng.NextInt 25 = 0 then -4 else rng.NextInt 1200

    let nowOpt =
        if rng.NextInt 7 = 0 then
            None
        else
            Some(int64 (1000 + rng.NextInt 5000))

    let programAuthor =
        if rng.NextInt 3 = 0 then
            Some {
                EntityType = rng.Pick principalTypes
                Id = rng.Pick principalIds
            }
        else
            None

    let mutable counters = Map.empty

    if windowIds.Length > 0 && rng.NextBool() then
        let cid = rng.Pick windowIds
        let since = int64 (900 + rng.NextInt 3000)

        let count = if rng.NextInt 30 = 0 then -1 else rng.NextInt 5

        let qty = int64 (rng.NextInt 400)
        let lastAt = if rng.NextBool() then Some since else None

        counters <-
            counters.Add(
                cid,
                {
                    Since = since
                    Count = count
                    QuantitySince = since
                    Quantity = qty
                    LastAt = lastAt
                }
            )

    let consumed =
        if rng.NextInt 3 = 0 then
            Set.ofList [ "grant-spent-1"; "grant-spent-2" ]
        else
            Set.empty

    let baseReq: PolicyRequest = {
        Principal = principal
        Action = {
            Id = actionId
            Classes = extraClasses
        }
        Resource = resource
        Context = {
            Arguments = JObj(List.rev argFields)
            Destination = destination
            PayloadBytes = payloadBytes
            Now = nowOpt
            ProgramAuthor = programAuthor
        }
        WindowCounters = counters
        Grant = None
        ConsumedGrantIds = consumed
    }

    // Decide whether to attach a valid or adversarial approval grant
    if rng.NextInt 3 <> 0 then
        baseReq
    else
        let previewVerdict = PolicyEvaluator.evaluate policy baseReq

        let realDigest =
            match previewVerdict with
            | PolicyVerdict.NeedsApproval d -> d
            | _ -> "sha256:" + String.replicate 64 "a"

        let approver = {
            EntityType = "Admin"
            Id = "approver-root"
        }

        let grantOpt =
            match rng.NextInt 7 with
            | 0
            | 1 ->
                // Valid single-use grant bound to realDigest and policyHash
                Some {
                    GrantId = "grant-fresh-" + string (rng.NextInt 1000)
                    PreviewDigest = realDigest
                    PolicyHash = Some policyHash.Value
                    Approver =
                        if approver = principal || Some approver = programAuthor then
                            None
                        else
                            Some approver
                    ExpiresAt = nowOpt |> Option.map (fun t -> t + 600L)
                }
            | 2 ->
                // Wrong preview digest
                Some {
                    GrantId = "grant-bad-digest"
                    PreviewDigest = "sha256:" + String.replicate 64 "f"
                    PolicyHash = Some policyHash.Value
                    Approver = None
                    ExpiresAt = None
                }
            | 3 ->
                // Replayed grant
                Some {
                    GrantId = "grant-spent-1"
                    PreviewDigest = realDigest
                    PolicyHash = Some policyHash.Value
                    Approver = None
                    ExpiresAt = None
                }
            | 4 ->
                // Wrong policy hash
                Some {
                    GrantId = "grant-wrong-policy"
                    PreviewDigest = realDigest
                    PolicyHash = Some("fuaran-policy-sha256-v1:" + String.replicate 64 "b")
                    Approver = None
                    ExpiresAt = None
                }
            | 5 ->
                // Self-approved by principal
                Some {
                    GrantId = "grant-self"
                    PreviewDigest = realDigest
                    PolicyHash = Some policyHash.Value
                    Approver = Some principal
                    ExpiresAt = None
                }
            | _ ->
                // Expired grant
                Some {
                    GrantId = "grant-expired"
                    PreviewDigest = realDigest
                    PolicyHash = Some policyHash.Value
                    Approver = None
                    ExpiresAt = Some 500L
                }

        { baseReq with Grant = grantOpt }

/// Encode a `PolicyRequest` to canonical `JVal` wire form for cross-host JSONL differential execution.
let encodeRequest (req: PolicyRequest) : Result<JVal, string> =
    let ctxFields = [
        yield "arguments", req.Context.Arguments
        yield "destination", PolicyCodec.encodeRequestDestination req.Context.Destination
        match req.Context.Now with
        | Some now ->
            yield
                "now",
                (if now >= int64 System.Int32.MinValue && now <= int64 System.Int32.MaxValue then
                     JInt(int now)
                 else
                     JFloat(float now))
        | None -> ()
        yield "payloadBytes", JInt req.Context.PayloadBytes
        match req.Context.ProgramAuthor with
        | Some author -> yield "programAuthor", PolicyCodec.encodeEntityRef author
        | None -> ()
    ]

    let counterResults =
        req.WindowCounters
        |> Map.toList
        |> List.map (fun (cid, wc) ->
            PolicyCodec.encodeWindowCounter ("windowCounters." + cid) wc
            |> Result.map (fun jv -> cid, jv))

    let rec collectOk acc rem =
        match rem with
        | [] -> Ok(List.rev acc)
        | Ok x :: rest -> collectOk (x :: acc) rest
        | Error e :: _ -> Error e

    collectOk [] counterResults
    |> Result.map (fun counterPairs ->
        let topFields = [
            yield
                "action",
                JObj [
                    "classes", JArr(req.Action.Classes |> List.map JStr)
                    "id", JStr req.Action.Id
                ]
            if not req.ConsumedGrantIds.IsEmpty then
                yield "consumedGrantIds", JArr(req.ConsumedGrantIds |> Set.toList |> List.map JStr)
            yield "context", JObj ctxFields
            match req.Grant with
            | None -> ()
            | Some g ->
                let gFields = [
                    match g.Approver with
                    | Some a -> yield "approver", PolicyCodec.encodeEntityRef a
                    | None -> ()
                    match g.ExpiresAt with
                    | Some exp ->
                        yield
                            "expiresAt",
                            (if exp >= int64 System.Int32.MinValue && exp <= int64 System.Int32.MaxValue then
                                 JInt(int exp)
                             else
                                 JFloat(float exp))
                    | None -> ()
                    yield "grantId", JStr g.GrantId
                    match g.PolicyHash with
                    | Some ph -> yield "policyHash", JStr ph
                    | None -> ()
                    yield "previewDigest", JStr g.PreviewDigest
                ]

                yield "grant", JObj gFields
            yield "principal", PolicyCodec.encodeEntityRef req.Principal
            yield "resource", PolicyCodec.encodeEntityRef req.Resource
            if not counterPairs.IsEmpty then
                yield "windowCounters", JObj counterPairs
        ]

        JObj topFields)

/// Encode a `PolicyEvaluation` summary (`policyHash`, `verdict` without prose message, `updatedCounters`) to canonical `JVal`.
let encodeExpectedEvaluation (eval: PolicyEvaluation) : Result<JVal, string> =
    let verdictVal =
        match eval.Verdict with
        | PolicyVerdict.Allow -> Canonical.typed "allow" []
        | PolicyVerdict.NeedsApproval digest -> Canonical.typed "needsApproval" [ "previewDigest", JStr digest ]
        | PolicyVerdict.Deny g ->
            Canonical.typed "deny" [ "alternatives", JArr(g.Alternatives |> List.map JStr); "code", JStr g.Code ]

    let counterResults =
        eval.UpdatedCounters
        |> Map.toList
        |> List.map (fun (cid, wc) ->
            PolicyCodec.encodeWindowCounter ("updatedCounters." + cid) wc
            |> Result.map (fun jv -> cid, jv))

    let rec collectOk acc rem =
        match rem with
        | [] -> Ok(List.rev acc)
        | Ok x :: rest -> collectOk (x :: acc) rest
        | Error e :: _ -> Error e

    collectOk [] counterResults
    |> Result.map (fun counterPairs ->
        JObj [
            "policyHash", JStr eval.PolicyHash.Value
            "updatedCounters", JObj counterPairs
            "verdict", verdictVal
        ])

[<Literal>]
let PolicyCount = 204

[<Literal>]
let RequestsPerPolicy = 50

[<Literal>]
let TotalVectorCount = 10200

[<Literal>]
let Seed = 0x20260844u

type DifferentialBatchSummary = {
    VectorCount: int
    AllowCount: int
    NeedsApprovalCount: int
    DenyCount: int
    DistinctDenyCodes: Set<string>
    TranscriptSha256: string
}

/// Generate and evaluate all 10,200 deterministic vectors, invoking `onVector` per vector and returning the aggregate transcript digest.
let runBatch (onVector: string -> JVal -> JVal -> JVal -> unit) : DifferentialBatchSummary =
    let rng = XorShift32 Seed
    let mutable allowCount = 0
    let mutable approvalCount = 0
    let mutable denyCount = 0
    let mutable denyCodes = Set.empty
    let transcriptLines = ResizeArray<string>(TotalVectorCount)
    let pTotal = PolicyCount
    let rTotal = RequestsPerPolicy

    for p = 0 to pTotal - 1 do
        let policy = generatePolicy rng p

        let policyHash =
            PolicyCodec.contentHash policy |> ok (sprintf "hash diff-policy-%d" p)

        let policyJVal =
            PolicyCodec.encodeDocument policy |> ok (sprintf "encode diff-policy-%d" p)

        let windowIds = collectWindowClauseIds policy

        for r = 0 to rTotal - 1 do
            let vid = "diff-" + string p + "-" + string r
            let req = generateRequest rng policy policyHash windowIds
            let reqJVal = encodeRequest req |> ok (vid + " encodeRequest")
            let eval = PolicyEvaluator.evaluateWithCounters policy req

            match eval.Verdict with
            | PolicyVerdict.Allow -> allowCount <- allowCount + 1
            | PolicyVerdict.NeedsApproval _ -> approvalCount <- approvalCount + 1
            | PolicyVerdict.Deny g ->
                denyCount <- denyCount + 1
                denyCodes <- denyCodes.Add g.Code

            let expJVal = encodeExpectedEvaluation eval |> ok (vid + " encodeExpected")

            let expCanon =
                Canonical.tryWrite Rendering.CrossHost expJVal
                |> ok (vid + " canonicalExpected")

            transcriptLines.Add(vid + ":" + expCanon)
            onVector vid policyJVal reqJVal expJVal

    let transcriptText = System.String.Join("\n", transcriptLines)

    let digest =
        match Hash.trySha256Hex transcriptText with
        | Ok hex -> "sha256:" + hex
        | Error ill -> failwithf "ill-formed UTF-16 in differential transcript at %d" ill.Index

    {
        VectorCount = transcriptLines.Count
        AllowCount = allowCount
        NeedsApprovalCount = approvalCount
        DenyCount = denyCount
        DistinctDenyCodes = denyCodes
        TranscriptSha256 = digest
    }

let runBatchSummary () : DifferentialBatchSummary = runBatch (fun _ _ _ _ -> ())

/// Pinned SHA-256 transcript digest across all 10,200 deterministic seeded differential evaluations,
/// certifying bit-for-bit agreement between F# (.NET) and Fable (Node).
[<Literal>]
let ExpectedTranscriptSha256 =
    "sha256:ed26801859cd686720efabf0f5db91644edad83a4f92b01530ff5877ee8d88c6"

let cases: Case list = [
    case
        "10,200 seeded random vectors cover Allow, NeedsApproval, and >= 25 Deny codes and match pinned transcript SHA-256"
    <| fun expect ->
        let summary = runBatch (fun _ _ _ _ -> ())
        equal expect "total generated differential vectors" TotalVectorCount summary.VectorCount
        expect (sprintf "non-vacuous Allow count (%d >= 1000)" summary.AllowCount) (summary.AllowCount >= 1000)

        expect
            (sprintf "non-vacuous NeedsApproval count (%d >= 500)" summary.NeedsApprovalCount)
            (summary.NeedsApprovalCount >= 500)

        expect (sprintf "non-vacuous Deny count (%d >= 2000)" summary.DenyCount) (summary.DenyCount >= 2000)

        expect
            (sprintf "distinct fail-closed and policy denial codes (%d >= 25)" summary.DistinctDenyCodes.Count)
            (summary.DistinctDenyCodes.Count >= 25)

        equal
            expect
            "10,200-vector cross-host (.NET == Fable/Node) deterministic transcript SHA-256"
            ExpectedTranscriptSha256
            summary.TranscriptSha256
]
