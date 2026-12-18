// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Policy

open System
open Fuaran.Core

[<RequireQualifiedAccess>]
module PolicyEvaluator =

    type private ParsedArguments = {
        Scalars: Map<string, string>
        Uncheckable: Set<string>
    }

    let private readScalar (v: JVal) : string option =
        match v with
        | JStr text -> Some text
        | JInt n -> Some(string n)
        | JFloat f ->
            if
                not (Double.IsNaN f)
                && not (Double.IsInfinity f)
                && f >= -9007199254740991.0
                && f <= 9007199254740991.0
                && Math.Floor f = f
            then
                Some(string (int64 f))
            else
                None
        | JBool _
        | JArr _
        | JObj _ -> None

    let private parseArguments (arguments: JVal) : Result<ParsedArguments, PolicyVerdict> =
        match arguments with
        | JObj members ->
            let rec loop (scalars: Map<string, string>) (uncheckable: Set<string>) rem =
                match rem with
                | [] ->
                    Ok {
                        Scalars = scalars
                        Uncheckable = uncheckable
                    }
                | (k, _) :: _ when isNull k || scalars.ContainsKey k || uncheckable.Contains k ->
                    Error(
                        PolicyVerdict.deny
                            "arguments-malformed"
                            "Request context.arguments contains a null or duplicate argument name."
                    )
                | (k, v) :: rest ->
                    match readScalar v with
                    | Some text -> loop (scalars.Add(k, text)) uncheckable rest
                    | None -> loop scalars (uncheckable.Add k) rest

            loop Map.empty Set.empty members
        | _ -> Error(PolicyVerdict.deny "arguments-not-object" "Request context.arguments must be a JSON object.")

    /// Ordinal path-prefix match refusing traversal (`..`), empty segments (`//`, `\\`), and NUL (`\u0000`).
    let underPrefix (prefix: string) (value: string) : bool =
        if isNull prefix || isNull value || prefix.Length = 0 then
            false
        else
            let isSep (c: char) = c = '/' || c = '\\'

            let traverses =
                value.Split([| '/'; '\\' |]) |> Array.exists (fun segment -> segment = "..")

            let emptySegment =
                value |> Seq.pairwise |> Seq.exists (fun (l, r) -> isSep l && isSep r)

            let hasNul = value |> Seq.exists (fun c -> c = '\u0000')

            not traverses
            && not emptySegment
            && not hasNul
            && value.Length >= prefix.Length
            && value.Substring(0, prefix.Length) = prefix
            && (prefix.[prefix.Length - 1] = '/'
                || value.Length = prefix.Length
                || value.[prefix.Length] = '/')

    let private destinationMatchesPattern (pattern: DestinationPattern) (destination: RequestDestination) : bool =
        match pattern, destination with
        | DestinationPattern.Local, RequestDestination.Local -> true
        | DestinationPattern.Remote, RequestDestination.Remote host -> RequestDestination.normalizeHost host <> ""
        | DestinationPattern.ExactHost expected, RequestDestination.Remote host ->
            let normExpected = RequestDestination.normalizeHost expected
            let normHost = RequestDestination.normalizeHost host
            normExpected <> "" && normHost = normExpected
        | DestinationPattern.HostSuffix suffix, RequestDestination.Remote host ->
            let normSuffix = RequestDestination.normalizeHost suffix
            let normHost = RequestDestination.normalizeHost host

            normSuffix <> ""
            && (normHost = normSuffix || normHost.EndsWith("." + normSuffix))
        | _ -> false

    /// Overflow-free fixed-window membership test (`windowTicks > 0`): `true` when `now < since` (backwards clock) or `now - since < windowTicks`.
    let internal withinWindow (since: int64) (windowTicks: int) (now: int64) : bool =
        let w = int64 windowTicks

        if now < since then true
        elif since <= Int64.MaxValue - w then now < since + w
        else true

    let private saturatingAddNonNegative (a: int64) (b: int64) : int64 =
        if a > Int64.MaxValue - b then Int64.MaxValue else a + b

    type private CeilingDecision =
        | CeilingAllow
        | CeilingNeedsApproval
        | CeilingDeny of PolicyVerdict

    let private joinCeiling (left: CeilingDecision) (right: CeilingDecision) : CeilingDecision =
        match left, right with
        | CeilingDeny d, _ -> CeilingDeny d
        | _, CeilingDeny d -> CeilingDeny d
        | CeilingNeedsApproval, _
        | _, CeilingNeedsApproval -> CeilingNeedsApproval
        | CeilingAllow, CeilingAllow -> CeilingAllow

    let private evaluateCeiling
        (label: string)
        (ceiling: EffectCeiling)
        (requireApprovalClasses: string list)
        (effectiveClasses: string list)
        : CeilingDecision =
        let exceeding =
            match ceiling with
            | EffectCeiling.Unbounded -> []
            | EffectCeiling.Bounded permitted ->
                let allowedSet = Set.ofList permitted
                effectiveClasses |> List.filter (fun c -> not (allowedSet.Contains c))

        match exceeding with
        | first :: _ ->
            let permitted =
                match ceiling with
                | EffectCeiling.Unbounded -> []
                | EffectCeiling.Bounded cs -> cs

            CeilingDeny(
                PolicyVerdict.denyWith
                    "class-outside-ceiling"
                    ("Effect class '" + first + "' exceeds the " + label + " ceiling.")
                    permitted
            )
        | [] ->
            let approvalSet = Set.ofList requireApprovalClasses

            if effectiveClasses |> List.exists approvalSet.Contains then
                CeilingNeedsApproval
            else
                CeilingAllow

    let private matchesPrincipal (entity: EntityRef) (pc: PrincipalCeiling) : bool =
        pc.PrincipalType = entity.EntityType
        && (match pc.PrincipalId with
            | None -> true
            | Some pid -> pid = entity.Id)

    let private checkEgress
        (egress: EgressPolicy)
        (actionId: string)
        (destination: RequestDestination)
        : Result<unit, PolicyVerdict> =
        match destination with
        | RequestDestination.Absent -> Ok()
        | RequestDestination.Rejected ->
            Error(
                PolicyVerdict.deny
                    "destination-unparseable"
                    "Destination could not be parsed or failed the scheme floor."
            )
        | RequestDestination.Local ->
            if egress.AllowLocal then
                Ok()
            else
                Error(
                    PolicyVerdict.deny
                        "destination-local-refused"
                        ("Action '" + actionId + "' is not permitted to target a local destination.")
                )
        | RequestDestination.NonNetwork _ ->
            if egress.AllowNonNetwork then
                Ok()
            else
                Error(
                    PolicyVerdict.deny
                        "destination-scheme-refused"
                        ("Action '" + actionId + "' is not permitted to target a non-network URI scheme.")
                )
        | RequestDestination.Remote host ->
            let normHost = RequestDestination.normalizeHost host

            if normHost = "" then
                Error(PolicyVerdict.deny "destination-unparseable" "Remote destination carries an empty hostname.")
            elif egress.AllowAnyOrigin then
                Ok()
            else
                let permitted =
                    egress.Rules
                    |> List.exists (fun r ->
                        (List.contains actionId r.Actions
                         || List.contains EgressPolicy.AnyAction r.Actions)
                        && destinationMatchesPattern r.Origin (RequestDestination.Remote normHost))

                if permitted then
                    Ok()
                else
                    Error(
                        PolicyVerdict.deny
                            "destination-host-refused"
                            ("Action '" + actionId + "' is not permitted to reach the requested remote host.")
                    )

    let private evaluateClause
        (args: ParsedArguments)
        (ctx: RequestContext)
        (counters: Map<string, WindowCounter>)
        (clause: PolicyClause)
        : Result<Map<string, WindowCounter>, PolicyVerdict> =
        match clause with
        | PolicyClause.Label _ -> Ok counters

        | PolicyClause.ByteCeiling maxBytes ->
            if maxBytes < 0 then
                Error(PolicyVerdict.deny "clause-invalid" "Declared byteCeiling maxBytes cannot be negative.")
            elif ctx.PayloadBytes <= maxBytes then
                Ok counters
            else
                Error(
                    PolicyVerdict.deny
                        "payload-over-ceiling"
                        ("Request payload exceeds declared byte ceiling of "
                         + string maxBytes
                         + " bytes.")
                )

        | PolicyClause.Required arg ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Required argument '" + arg + "' has an uncheckable JSON value type.")
                )
            elif args.Scalars.ContainsKey arg then
                Ok counters
            else
                Error(PolicyVerdict.deny "argument-required" ("Required argument '" + arg + "' is missing."))

        | PolicyClause.AllowList(arg, permitted) ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Constrained argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                match Map.tryFind arg args.Scalars with
                | None -> Ok counters
                | Some v when List.contains v permitted -> Ok counters
                | Some _ ->
                    Error(
                        PolicyVerdict.denyWith
                            "argument-not-allowed"
                            ("Argument '" + arg + "' is outside its declared allowList.")
                            permitted
                    )

        | PolicyClause.DenyList(arg, refused) ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Constrained argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                match Map.tryFind arg args.Scalars with
                | None -> Ok counters
                | Some v when not (List.contains v refused) -> Ok counters
                | Some _ ->
                    Error(
                        PolicyVerdict.deny
                            "argument-not-allowed"
                            ("Argument '" + arg + "' matched a refused entry in its declared denyList.")
                    )

        | PolicyClause.AllowPrefix(arg, prefixes) ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Constrained argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                match Map.tryFind arg args.Scalars with
                | None -> Ok counters
                | Some v when prefixes |> List.exists (fun p -> underPrefix p v) -> Ok counters
                | Some _ ->
                    Error(
                        PolicyVerdict.denyWith
                            "argument-not-allowed"
                            ("Argument '" + arg + "' is not strictly under any declared path prefix.")
                            prefixes
                    )

        | PolicyClause.AtMost(arg, limit) ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Constrained integer argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                match Map.tryFind arg args.Scalars with
                | None -> Ok counters
                | Some text ->
                    match PolicyCodec.parseCanonicalInteger text with
                    | None ->
                        Error(
                            PolicyVerdict.deny
                                "argument-not-integer"
                                ("Argument '" + arg + "' is not a canonical base-10 integer.")
                        )
                    | Some n when n <= limit -> Ok counters
                    | Some _ ->
                        Error(
                            PolicyVerdict.deny
                                "integer-above-maximum"
                                ("Argument '" + arg + "' exceeds declared maximum " + string limit + ".")
                        )

        | PolicyClause.AtLeast(arg, limit) ->
            if args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Constrained integer argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                match Map.tryFind arg args.Scalars with
                | None -> Ok counters
                | Some text ->
                    match PolicyCodec.parseCanonicalInteger text with
                    | None ->
                        Error(
                            PolicyVerdict.deny
                                "argument-not-integer"
                                ("Argument '" + arg + "' is not a canonical base-10 integer.")
                        )
                    | Some n when n >= limit -> Ok counters
                    | Some _ ->
                        Error(
                            PolicyVerdict.deny
                                "integer-below-minimum"
                                ("Argument '" + arg + "' is below declared minimum " + string limit + ".")
                        )

        | PolicyClause.Destination allowed ->
            match ctx.Destination with
            | RequestDestination.Rejected ->
                Error(
                    PolicyVerdict.deny
                        "destination-unparseable"
                        "Destination could not be parsed or failed the scheme floor."
                )
            | RequestDestination.Absent ->
                Error(
                    PolicyVerdict.deny
                        "destination-required"
                        "Action declares a destination constraint, but the request carries no destination."
                )
            | RequestDestination.NonNetwork _ ->
                Error(
                    PolicyVerdict.deny
                        "destination-not-allowed"
                        "Action destination constraint does not admit non-network URI schemes."
                )
            | dest ->
                if allowed |> List.exists (fun p -> destinationMatchesPattern p dest) then
                    Ok counters
                else
                    Error(
                        PolicyVerdict.deny
                            "destination-not-allowed"
                            "Request destination does not match any allowed destination pattern on this action."
                    )

        | PolicyClause.MinDwell(clauseId, minTicks) ->
            if minTicks <= 0 then
                Error(
                    PolicyVerdict.deny "window-invalid" ("Clause '" + clauseId + "' declares a non-positive minDwell.")
                )
            else
                match ctx.Now with
                | None ->
                    Error(
                        PolicyVerdict.deny
                            "window-no-clock"
                            ("Windowed clause '" + clauseId + "' cannot be judged without context.now.")
                    )
                | Some now ->
                    let current =
                        Map.tryFind clauseId counters |> Option.defaultValue WindowCounter.empty

                    match current.LastAt with
                    | Some last when withinWindow last minTicks now ->
                        Error(
                            PolicyVerdict.deny
                                "within-dwell"
                                ("Clause '"
                                 + clauseId
                                 + "' requires a minimum dwell of "
                                 + string minTicks
                                 + " ticks.")
                        )
                    | _ ->
                        let updated = { current with LastAt = Some now }
                        Ok(counters.Add(clauseId, updated))

        | PolicyClause.CountPerWindow(clauseId, maxCount, windowTicks) ->
            if windowTicks <= 0 || maxCount < 0 then
                Error(
                    PolicyVerdict.deny
                        "window-invalid"
                        ("Clause '" + clauseId + "' declares invalid countPerWindow bounds.")
                )
            else
                match ctx.Now with
                | None ->
                    Error(
                        PolicyVerdict.deny
                            "window-no-clock"
                            ("Windowed clause '" + clauseId + "' cannot be judged without context.now.")
                    )
                | Some now ->
                    let current =
                        Map.tryFind clauseId counters |> Option.defaultValue WindowCounter.empty

                    let since, activeCount =
                        if current.Count > 0 && withinWindow current.Since windowTicks now then
                            current.Since, current.Count
                        else
                            now, 0

                    if int64 activeCount + 1L > int64 maxCount then
                        Error(
                            PolicyVerdict.deny
                                "count-over-window"
                                ("Clause '"
                                 + clauseId
                                 + "' allows at most "
                                 + string maxCount
                                 + " admissions per "
                                 + string windowTicks
                                 + " ticks.")
                        )
                    else
                        let nextCount =
                            if activeCount = Int32.MaxValue then
                                Int32.MaxValue
                            else
                                activeCount + 1

                        let updated = {
                            current with
                                Since = since
                                Count = nextCount
                                LastAt = Some now
                        }

                        Ok(counters.Add(clauseId, updated))

        | PolicyClause.QuantityPerWindow(clauseId, arg, maxQuantity, windowTicks) ->
            if windowTicks <= 0 || maxQuantity < 0L then
                Error(
                    PolicyVerdict.deny
                        "window-invalid"
                        ("Clause '" + clauseId + "' declares invalid quantityPerWindow bounds.")
                )
            elif args.Uncheckable.Contains arg then
                Error(
                    PolicyVerdict.deny
                        "argument-type-unexpected"
                        ("Quantity argument '" + arg + "' has an uncheckable JSON value type.")
                )
            else
                let contributionResult =
                    match Map.tryFind arg args.Scalars with
                    | None -> Ok 0L
                    | Some text ->
                        match PolicyCodec.parseCanonicalInteger text with
                        | Some n when n >= 0L -> Ok n
                        | _ ->
                            Error(
                                PolicyVerdict.deny
                                    "quantity-invalid"
                                    ("Quantity argument '"
                                     + arg
                                     + "' must be a non-negative canonical base-10 integer.")
                            )

                match contributionResult, ctx.Now with
                | Error denyVerdict, _ -> Error denyVerdict
                | Ok _, None ->
                    Error(
                        PolicyVerdict.deny
                            "window-no-clock"
                            ("Windowed clause '" + clauseId + "' cannot be judged without context.now.")
                    )
                | Ok qty, Some now ->
                    let current =
                        Map.tryFind clauseId counters |> Option.defaultValue WindowCounter.empty

                    let qSince, activeSum =
                        if current.Quantity > 0L && withinWindow current.QuantitySince windowTicks now then
                            current.QuantitySince, current.Quantity
                        else
                            now, 0L

                    if activeSum > maxQuantity || qty > maxQuantity - activeSum then
                        Error(
                            PolicyVerdict.deny
                                "quantity-over-window"
                                ("Clause '"
                                 + clauseId
                                 + "' allows at most "
                                 + string maxQuantity
                                 + " of '"
                                 + arg
                                 + "' per "
                                 + string windowTicks
                                 + " ticks.")
                        )
                    else
                        let updated = {
                            current with
                                QuantitySince = qSince
                                Quantity = saturatingAddNonNegative activeSum qty
                                LastAt = Some now
                        }

                        Ok(counters.Add(clauseId, updated))

    let private validateGrant
        (policyHash: PolicyHash)
        (expectedPreviewDigest: string)
        (request: PolicyRequest)
        (grant: ApprovalGrantPresentation)
        : Result<unit, PolicyVerdict> =
        if isNull grant.GrantId || grant.GrantId.Length = 0 then
            Error(PolicyVerdict.deny "grant-id-empty" "Presented approval grant carries an empty grantId.")
        elif request.ConsumedGrantIds.Contains grant.GrantId then
            Error(PolicyVerdict.deny "grant-replayed" "Presented single-use approval grant has already been consumed.")
        elif grant.PreviewDigest <> expectedPreviewDigest then
            Error(
                PolicyVerdict.deny
                    "grant-digest-mismatch"
                    "Presented approval grant previewDigest does not match this request."
            )
        else
            match grant.PolicyHash with
            | Some ph when ph <> policyHash.Value ->
                Error(
                    PolicyVerdict.deny
                        "grant-policy-mismatch"
                        "Presented approval grant was issued against a different policyHash."
                )
            | _ ->
                let selfApproved =
                    match grant.Approver with
                    | None -> false
                    | Some approver ->
                        approver = request.Principal
                        || (match request.Context.ProgramAuthor with
                            | Some author -> approver = author
                            | None -> false)

                if selfApproved then
                    Error(
                        PolicyVerdict.deny
                            "grant-self-approval"
                            "Request principal or program author cannot self-approve a restricted action."
                    )
                else
                    match grant.ExpiresAt, request.Context.Now with
                    | None, _ -> Ok()
                    | Some _, None ->
                        Error(
                            PolicyVerdict.deny
                                "grant-expired"
                                "Expiring approval grant cannot be verified without context.now."
                        )
                    | Some exp, Some now when now > exp ->
                        Error(PolicyVerdict.deny "grant-expired" "Presented approval grant has expired.")
                    | Some _, Some _ -> Ok()

    /// Pure total evaluation returning the three-way `PolicyVerdict`, `UpdatedCounters` (advanced solely on `Allow`), and `PolicyHash`.
    let evaluateWithCounters (policy: PolicyDocument) (request: PolicyRequest) : PolicyEvaluation =
        let unchanged (hash: PolicyHash) (verdict: PolicyVerdict) : PolicyEvaluation = {
            Verdict = verdict
            UpdatedCounters = request.WindowCounters
            PolicyHash = hash
        }

        match PolicyCodec.normalizeDocument policy with
        | Error reason ->
            let fallbackHash = PolicyHash.ofVerifiedHex (String.replicate 64 "0")
            unchanged fallbackHash (PolicyVerdict.deny "policy-invalid" ("Invalid policy document: " + reason))
        | Ok normPolicy ->
            match PolicyCodec.contentHash normPolicy with
            | Error reason ->
                let fallbackHash = PolicyHash.ofVerifiedHex (String.replicate 64 "0")
                unchanged fallbackHash (PolicyVerdict.deny "policy-unencodable" reason)
            | Ok policyHash ->
                if
                    isNull request.Principal.EntityType
                    || request.Principal.EntityType = ""
                    || isNull request.Principal.Id
                    || request.Principal.Id = ""
                then
                    unchanged policyHash (PolicyVerdict.deny "principal-invalid" "Request principal must be non-empty.")
                elif isNull request.Action.Id || request.Action.Id = "" then
                    unchanged policyHash (PolicyVerdict.deny "action-invalid" "Request action.id must be non-empty.")
                elif
                    isNull request.Resource.EntityType
                    || request.Resource.EntityType = ""
                    || isNull request.Resource.Id
                    || request.Resource.Id = ""
                then
                    unchanged policyHash (PolicyVerdict.deny "resource-invalid" "Request resource must be non-empty.")
                elif request.Context.PayloadBytes < 0 then
                    unchanged
                        policyHash
                        (PolicyVerdict.deny "payload-bytes-invalid" "Request context.payloadBytes cannot be negative.")
                elif request.WindowCounters |> Map.exists (fun _ c -> c.Count < 0 || c.Quantity < 0L) then
                    unchanged
                        policyHash
                        (PolicyVerdict.deny
                            "window-counter-invalid"
                            "Window counter carries a negative count or negative cumulative quantity.")
                else
                    match parseArguments request.Context.Arguments with
                    | Error denyVerdict -> unchanged policyHash denyVerdict
                    | Ok parsedArgs ->
                        let declaredAction =
                            normPolicy.Actions |> List.tryFind (fun a -> a.ActionId = request.Action.Id)

                        match declaredAction with
                        | None when not normPolicy.PermitUndeclared ->
                            let knownActions = normPolicy.Actions |> List.map (fun a -> a.ActionId)

                            unchanged
                                policyHash
                                (PolicyVerdict.denyWith
                                    "undeclared-action"
                                    ("Action '"
                                     + request.Action.Id
                                     + "' is not declared in policy '"
                                     + normPolicy.PolicyId
                                     + "'.")
                                    knownActions)
                        | _ ->
                            let effectiveClasses =
                                match declaredAction with
                                | Some ap -> PolicyCodec.sortUniqueOrdinal (request.Action.Classes @ ap.Classes)
                                | None -> PolicyCodec.sortUniqueOrdinal request.Action.Classes

                            let hostDecision =
                                evaluateCeiling
                                    "host"
                                    normPolicy.HostCeiling
                                    normPolicy.RequireApprovalClasses
                                    effectiveClasses

                            let principalDecisions =
                                normPolicy.PrincipalCeilings
                                |> List.filter (matchesPrincipal request.Principal)
                                |> List.map (fun pc ->
                                    evaluateCeiling
                                        ("principal '" + pc.PrincipalType + "'")
                                        pc.Ceiling
                                        pc.RequireApprovalClasses
                                        effectiveClasses)

                            let authorDecisions =
                                match request.Context.ProgramAuthor with
                                | None -> []
                                | Some author ->
                                    normPolicy.PrincipalCeilings
                                    |> List.filter (matchesPrincipal author)
                                    |> List.map (fun pc ->
                                        evaluateCeiling
                                            ("program author '" + pc.PrincipalType + "'")
                                            pc.Ceiling
                                            pc.RequireApprovalClasses
                                            effectiveClasses)

                            let actionApprovalDecision =
                                match declaredAction with
                                | Some ap when ap.RequireApproval -> CeilingNeedsApproval
                                | _ -> CeilingAllow

                            let combinedCeiling =
                                (hostDecision :: principalDecisions
                                 @ authorDecisions
                                 @ [ actionApprovalDecision ])
                                |> List.fold joinCeiling CeilingAllow

                            match combinedCeiling with
                            | CeilingDeny denyVerdict -> unchanged policyHash denyVerdict
                            | CeilingAllow
                            | CeilingNeedsApproval ->
                                let requiresApproval = (combinedCeiling = CeilingNeedsApproval)

                                match checkEgress normPolicy.Egress request.Action.Id request.Context.Destination with
                                | Error denyVerdict -> unchanged policyHash denyVerdict
                                | Ok() ->
                                    let clauses =
                                        match declaredAction with
                                        | Some ap -> ap.Clauses
                                        | None -> []

                                    let clauseOutcome =
                                        clauses
                                        |> List.fold
                                            (fun state clause ->
                                                state
                                                |> Result.bind (fun accCounters ->
                                                    evaluateClause parsedArgs request.Context accCounters clause))
                                            (Ok request.WindowCounters)

                                    match clauseOutcome with
                                    | Error denyVerdict -> unchanged policyHash denyVerdict
                                    | Ok nextCounters ->
                                        match PolicyCodec.previewDigest policyHash effectiveClasses request with
                                        | Error reason ->
                                            unchanged
                                                policyHash
                                                (PolicyVerdict.deny
                                                    "request-unencodable"
                                                    ("Request cannot be canonically digested: " + reason))
                                        | Ok digest ->
                                            match request.Grant with
                                            | Some grant ->
                                                match validateGrant policyHash digest request grant with
                                                | Error denyVerdict -> unchanged policyHash denyVerdict
                                                | Ok() -> {
                                                    Verdict = PolicyVerdict.Allow
                                                    UpdatedCounters = nextCounters
                                                    PolicyHash = policyHash
                                                  }
                                            | None ->
                                                if requiresApproval then
                                                    unchanged policyHash (PolicyVerdict.NeedsApproval digest)
                                                else
                                                    {
                                                        Verdict = PolicyVerdict.Allow
                                                        UpdatedCounters = nextCounters
                                                        PolicyHash = policyHash
                                                    }

    /// Pure total evaluation returning the three-way `PolicyVerdict`.
    let evaluate (policy: PolicyDocument) (request: PolicyRequest) : PolicyVerdict =
        (evaluateWithCounters policy request).Verdict

    /// Adapt a `PolicyDocument` and request projection into a `Fuaran.Core.PolicyGate` for installation on any Core registry.
    let toCoreGate<'Ctx, 'Decl, 'Args>
        (policy: PolicyDocument)
        (toRequest: 'Ctx -> 'Decl -> 'Args -> PolicyRequest)
        : Fuaran.Core.PolicyGate<'Ctx, 'Decl, 'Args> =
        {
            Policy = policy.PolicyId
            Decide =
                fun ctx decl args ->
                    let req = toRequest ctx decl args
                    evaluate policy req |> PolicyVerdict.toCoreDecision
        }

    /// Compose primary evaluation with a tighten-only secondary `PolicyVerdict` gate (such as a host-side AWS Cedar or Dogwood authorizer).
    /// Window counters advance solely when both gates admit (`Allow`).
    let evaluateWithSecondary
        (secondaryGate: PolicyRequest -> PolicyVerdict)
        (policy: PolicyDocument)
        (request: PolicyRequest)
        : PolicyEvaluation =
        let primaryEval = evaluateWithCounters policy request
        let secondaryVerdict = secondaryGate request
        let joined = PolicyVerdict.join primaryEval.Verdict secondaryVerdict

        {
            Verdict = joined
            UpdatedCounters =
                match joined with
                | PolicyVerdict.Allow -> primaryEval.UpdatedCounters
                | PolicyVerdict.NeedsApproval _
                | PolicyVerdict.Deny _ -> request.WindowCounters
            PolicyHash = primaryEval.PolicyHash
        }

[<RequireQualifiedAccess>]
module PolicyGate =

    /// Compose a primary `Fuaran.Core.PolicyGate` with a secondary `Fuaran.Core.PolicyGate` via monotone three-way decision join (`Allow < NeedsApproval < Deny`).
    /// The secondary gate can tighten `Allow` to `NeedsApproval` or `Deny`, and `NeedsApproval` to `Deny`, and can never loosen a primary refusal.
    let composeSecondary<'Ctx, 'Decl, 'Args>
        (primary: Fuaran.Core.PolicyGate<'Ctx, 'Decl, 'Args>)
        (secondary: Fuaran.Core.PolicyGate<'Ctx, 'Decl, 'Args>)
        : Fuaran.Core.PolicyGate<'Ctx, 'Decl, 'Args> =
        {
            Policy = primary.Policy + "+" + secondary.Policy
            Decide =
                fun ctx decl args ->
                    let primaryDecision = primary.Decide ctx decl args
                    let secondaryDecision = secondary.Decide ctx decl args
                    PolicyDecision.join primaryDecision secondaryDecision
        }

    /// Compose a primary `PolicyVerdict` gate with a tighten-only secondary `PolicyVerdict` gate via `PolicyVerdict.join`.
    let composeSecondaryVerdict
        (primary: PolicyRequest -> PolicyVerdict)
        (secondary: PolicyRequest -> PolicyVerdict)
        : PolicyRequest -> PolicyVerdict =
        fun request -> PolicyVerdict.join (primary request) (secondary request)
