// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Policy

open System
open Fuaran.Core

[<RequireQualifiedAccess>]
module PolicyCodec =

    /// Minimum exact IEEE-754 / RFC 8259 safe integer (`-(2^53 - 1)`).
    [<Literal>]
    let MinSafeJsonInteger = -9007199254740991L

    /// Maximum exact IEEE-754 / RFC 8259 safe integer (`2^53 - 1`).
    [<Literal>]
    let MaxSafeJsonInteger = 9007199254740991L

    /// Domain-separation prefix (terminated by NUL) prepended to canonical preview JSON before SHA-256.
    [<Literal>]
    let PreviewDomainSeparator = "fuaran-policy-preview-v1\u0000"

    let internal sortUniqueOrdinal (items: string list) : string list =
        items |> List.distinct |> List.sortWith (fun a b -> String.CompareOrdinal(a, b))

    /// Parse a canonical base-10 integer string (`optional '-'` + 1..18 ASCII digits, no leading zero, no `-0`, no whitespace).
    let parseCanonicalInteger (value: string) : int64 option =
        if isNull value then
            None
        else
            let negative = value.StartsWith "-"
            let digits = if negative then value.Substring 1 else value

            if
                digits.Length = 0
                || digits.Length > 18
                || not (digits |> Seq.forall (fun c -> c >= '0' && c <= '9'))
                || (digits.Length > 1 && digits.[0] = '0')
                || (negative && digits = "0")
            then
                None
            else
                let magnitude =
                    digits |> Seq.fold (fun acc c -> acc * 10L + int64 (int c - int '0')) 0L

                Some(if negative then -magnitude else magnitude)

    let internal encodeInt64 (path: string) (value: int64) : Result<JVal, string> =
        if value < MinSafeJsonInteger || value > MaxSafeJsonInteger then
            Error(path + ": integer exceeds safe JSON integer bounds")
        elif value >= int64 Int32.MinValue && value <= int64 Int32.MaxValue then
            Ok(JInt(int value))
        else
            Ok(JFloat(float value))

    let internal decodeInt64 (path: string) (v: JVal) : Result<int64, string> =
        match v with
        | JInt n -> Ok(int64 n)
        | JFloat f ->
            if
                not (Double.IsNaN f)
                && not (Double.IsInfinity f)
                && f >= -9007199254740991.0
                && f <= 9007199254740991.0
                && Math.Floor f = f
            then
                Ok(int64 f)
            else
                Error(path + ": expected exact safe integer")
        | other -> Error(path + ": expected integer, got " + JVal.kindName other)

    let internal decodeInt32 (path: string) (v: JVal) : Result<int, string> =
        decodeInt64 path v
        |> Result.bind (fun n ->
            if n >= int64 Int32.MinValue && n <= int64 Int32.MaxValue then
                Ok(int n)
            else
                Error(path + ": integer out of 32-bit range"))

    let private validateNonEmptyString (path: string) (s: string) : Result<string, string> =
        if isNull s || s.Length = 0 then
            Error(path + ": must be a non-empty string")
        else
            Ok s

    let private validateNonEmptyStrings (path: string) (xs: string list) : Result<string list, string> =
        let rec loop idx acc remaining =
            match remaining with
            | [] -> Ok(List.rev acc)
            | x :: rest ->
                match validateNonEmptyString (path + "[" + string idx + "]") x with
                | Ok valid -> loop (idx + 1) (valid :: acc) rest
                | Error e -> Error e

        loop 0 [] xs

    let private normalizeDestinationPattern
        (path: string)
        (pattern: DestinationPattern)
        : Result<DestinationPattern, string> =
        match pattern with
        | DestinationPattern.Local -> Ok DestinationPattern.Local
        | DestinationPattern.Remote -> Ok DestinationPattern.Remote
        | DestinationPattern.ExactHost host ->
            let normalized = RequestDestination.normalizeHost host

            if normalized = "" then
                Error(path + ".host: normalized hostname must be non-empty")
            else
                Ok(DestinationPattern.ExactHost normalized)
        | DestinationPattern.HostSuffix suffix ->
            let normalized = RequestDestination.normalizeHost suffix

            if normalized = "" then
                Error(path + ".suffix: normalized host suffix must be non-empty")
            else
                Ok(DestinationPattern.HostSuffix normalized)

    let private normalizeEffectCeiling (path: string) (ceiling: EffectCeiling) : Result<EffectCeiling, string> =
        match ceiling with
        | EffectCeiling.Unbounded -> Ok EffectCeiling.Unbounded
        | EffectCeiling.Bounded classes ->
            validateNonEmptyStrings (path + ".classes") classes
            |> Result.map (fun valid -> EffectCeiling.Bounded(sortUniqueOrdinal valid))

    let private normalizePrincipalCeiling (path: string) (pc: PrincipalCeiling) : Result<PrincipalCeiling, string> =
        validateNonEmptyString (path + ".principalType") pc.PrincipalType
        |> Result.bind (fun pType ->
            (match pc.PrincipalId with
             | None -> Ok None
             | Some pid -> validateNonEmptyString (path + ".principalId") pid |> Result.map Some)
            |> Result.bind (fun pId ->
                normalizeEffectCeiling (path + ".ceiling") pc.Ceiling
                |> Result.bind (fun ceil ->
                    validateNonEmptyStrings (path + ".requireApprovalClasses") pc.RequireApprovalClasses
                    |> Result.map (fun reqClasses -> {
                        PrincipalType = pType
                        PrincipalId = pId
                        Ceiling = ceil
                        RequireApprovalClasses = sortUniqueOrdinal reqClasses
                    }))))

    let private normalizeEgressRule (path: string) (rule: EgressRule) : Result<EgressRule, string> =
        normalizeDestinationPattern (path + ".origin") rule.Origin
        |> Result.bind (fun origin ->
            validateNonEmptyStrings (path + ".actions") rule.Actions
            |> Result.map (fun actions -> {
                Origin = origin
                Actions = sortUniqueOrdinal actions
            }))

    let private normalizeClause (path: string) (clause: PolicyClause) : Result<PolicyClause, string> =
        match clause with
        | PolicyClause.AllowList(arg, permitted) ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.bind (fun a ->
                if permitted |> List.exists isNull then
                    Error(path + ".permitted: contains null string")
                else
                    Ok(PolicyClause.AllowList(a, permitted)))
        | PolicyClause.DenyList(arg, refused) ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.bind (fun a ->
                if refused |> List.exists isNull then
                    Error(path + ".refused: contains null string")
                else
                    Ok(PolicyClause.DenyList(a, refused)))
        | PolicyClause.AllowPrefix(arg, prefixes) ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.bind (fun a ->
                if prefixes |> List.exists isNull then
                    Error(path + ".prefixes: contains null string")
                else
                    Ok(PolicyClause.AllowPrefix(a, prefixes)))
        | PolicyClause.ByteCeiling maxBytes ->
            if maxBytes < 0 then
                Error(path + ".maxBytes: must be non-negative")
            else
                Ok(PolicyClause.ByteCeiling maxBytes)
        | PolicyClause.AtMost(arg, limit) ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.bind (fun a ->
                if limit < MinSafeJsonInteger || limit > MaxSafeJsonInteger then
                    Error(path + ".limit: exceeds safe JSON integer bounds")
                else
                    Ok(PolicyClause.AtMost(a, limit)))
        | PolicyClause.AtLeast(arg, limit) ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.bind (fun a ->
                if limit < MinSafeJsonInteger || limit > MaxSafeJsonInteger then
                    Error(path + ".limit: exceeds safe JSON integer bounds")
                else
                    Ok(PolicyClause.AtLeast(a, limit)))
        | PolicyClause.Required arg ->
            validateNonEmptyString (path + ".argument") arg
            |> Result.map PolicyClause.Required
        | PolicyClause.Destination allowed ->
            let rec loop idx acc rem =
                match rem with
                | [] -> Ok(PolicyClause.Destination(List.rev acc))
                | p :: rest ->
                    match normalizeDestinationPattern (path + ".allowed[" + string idx + "]") p with
                    | Ok norm -> loop (idx + 1) (norm :: acc) rest
                    | Error e -> Error e

            loop 0 [] allowed
        | PolicyClause.CountPerWindow(clauseId, maxCount, windowTicks) ->
            validateNonEmptyString (path + ".clauseId") clauseId
            |> Result.bind (fun cid ->
                if maxCount < 0 then
                    Error(path + ".maxCount: must be non-negative")
                elif windowTicks <= 0 then
                    Error(path + ".windowTicks: must be positive")
                else
                    Ok(PolicyClause.CountPerWindow(cid, maxCount, windowTicks)))
        | PolicyClause.QuantityPerWindow(clauseId, arg, maxQuantity, windowTicks) ->
            validateNonEmptyString (path + ".clauseId") clauseId
            |> Result.bind (fun cid ->
                validateNonEmptyString (path + ".argument") arg
                |> Result.bind (fun a ->
                    if maxQuantity < 0L || maxQuantity > MaxSafeJsonInteger then
                        Error(path + ".maxQuantity: must be in [0, 9007199254740991]")
                    elif windowTicks <= 0 then
                        Error(path + ".windowTicks: must be positive")
                    else
                        Ok(PolicyClause.QuantityPerWindow(cid, a, maxQuantity, windowTicks))))
        | PolicyClause.MinDwell(clauseId, minTicks) ->
            validateNonEmptyString (path + ".clauseId") clauseId
            |> Result.bind (fun cid ->
                if minTicks <= 0 then
                    Error(path + ".minTicks: must be positive")
                else
                    Ok(PolicyClause.MinDwell(cid, minTicks)))
        | PolicyClause.Label label -> validateNonEmptyString (path + ".label") label |> Result.map PolicyClause.Label

    let private mapIndexedResults
        (prefix: string)
        (f: string -> 'a -> Result<'b, string>)
        (items: 'a list)
        : Result<'b list, string> =
        let rec loop idx acc rem =
            match rem with
            | [] -> Ok(List.rev acc)
            | item :: rest ->
                match f (prefix + "[" + string idx + "]") item with
                | Ok mapped -> loop (idx + 1) (mapped :: acc) rest
                | Error e -> Error e

        loop 0 [] items

    let private normalizeActionPolicy (path: string) (ap: ActionPolicy) : Result<ActionPolicy, string> =
        validateNonEmptyString (path + ".actionId") ap.ActionId
        |> Result.bind (fun actionId ->
            validateNonEmptyStrings (path + ".classes") ap.Classes
            |> Result.bind (fun classes ->
                mapIndexedResults (path + ".clauses") normalizeClause ap.Clauses
                |> Result.map (fun clauses -> {
                    ActionId = actionId
                    Classes = sortUniqueOrdinal classes
                    RequireApproval = ap.RequireApproval
                    Clauses = clauses
                })))

    /// Validate and canonicalize a `PolicyDocument` (sorting/deduplicating sets, normalizing hostnames, sorting actions by unique `actionId`).
    let normalizeDocument (doc: PolicyDocument) : Result<PolicyDocument, string> =
        if doc.FormatVersion <> 1 then
            Error("formatVersion: expected 1, got " + string doc.FormatVersion)
        else
            validateNonEmptyString "policyId" doc.PolicyId
            |> Result.bind (fun policyId ->
                normalizeEffectCeiling "hostCeiling" doc.HostCeiling
                |> Result.bind (fun hostCeiling ->
                    validateNonEmptyStrings "requireApprovalClasses" doc.RequireApprovalClasses
                    |> Result.bind (fun reqClasses ->
                        mapIndexedResults "principalCeilings" normalizePrincipalCeiling doc.PrincipalCeilings
                        |> Result.bind (fun pCeilings ->
                            mapIndexedResults "egress.rules" normalizeEgressRule doc.Egress.Rules
                            |> Result.bind (fun egressRules ->
                                mapIndexedResults "actions" normalizeActionPolicy doc.Actions
                                |> Result.bind (fun actions ->
                                    let sortedActions =
                                        actions
                                        |> List.sortWith (fun a b ->
                                            String.CompareOrdinal(a.ActionId, b.ActionId))

                                    let duplicate =
                                        sortedActions
                                        |> List.pairwise
                                        |> List.tryFind (fun (a, b) -> a.ActionId = b.ActionId)

                                    match duplicate with
                                    | Some(dup, _) -> Error("actions: duplicate actionId '" + dup.ActionId + "'")
                                    | None ->
                                        Ok {
                                            FormatVersion = 1
                                            PolicyId = policyId
                                            PermitUndeclared = doc.PermitUndeclared
                                            HostCeiling = hostCeiling
                                            RequireApprovalClasses = sortUniqueOrdinal reqClasses
                                            PrincipalCeilings = pCeilings
                                            Egress = {
                                                AllowAnyOrigin = doc.Egress.AllowAnyOrigin
                                                AllowLocal = doc.Egress.AllowLocal
                                                AllowNonNetwork = doc.Egress.AllowNonNetwork
                                                Rules = egressRules
                                            }
                                            Actions = sortedActions
                                        }))))))

    // =========================================================================
    //  Encoding
    // =========================================================================

    let encodeEntityRef (entity: EntityRef) : JVal =
        JObj [ "entityType", JStr entity.EntityType; "id", JStr entity.Id ]

    let private encodeEffectCeiling (ceiling: EffectCeiling) : JVal =
        match ceiling with
        | EffectCeiling.Unbounded -> Canonical.typed "unbounded" []
        | EffectCeiling.Bounded classes -> Canonical.typed "bounded" [ "classes", JArr(classes |> List.map JStr) ]

    let private encodePrincipalCeiling (pc: PrincipalCeiling) : JVal =
        let fields = [
            yield "ceiling", encodeEffectCeiling pc.Ceiling
            match pc.PrincipalId with
            | Some pid -> yield "principalId", JStr pid
            | None -> ()
            yield "principalType", JStr pc.PrincipalType
            yield "requireApprovalClasses", JArr(pc.RequireApprovalClasses |> List.map JStr)
        ]

        JObj fields

    let private encodeDestinationPattern (pattern: DestinationPattern) : JVal =
        match pattern with
        | DestinationPattern.Local -> Canonical.typed "local" []
        | DestinationPattern.Remote -> Canonical.typed "remote" []
        | DestinationPattern.ExactHost host -> Canonical.typed "exactHost" [ "host", JStr host ]
        | DestinationPattern.HostSuffix suffix -> Canonical.typed "hostSuffix" [ "suffix", JStr suffix ]

    let private encodeEgressRule (rule: EgressRule) : JVal =
        JObj [
            "actions", JArr(rule.Actions |> List.map JStr)
            "origin", encodeDestinationPattern rule.Origin
        ]

    let private encodeEgressPolicy (egress: EgressPolicy) : JVal =
        JObj [
            "allowAnyOrigin", JBool egress.AllowAnyOrigin
            "allowLocal", JBool egress.AllowLocal
            "allowNonNetwork", JBool egress.AllowNonNetwork
            "rules", JArr(egress.Rules |> List.map encodeEgressRule)
        ]

    let private encodeClause (path: string) (clause: PolicyClause) : Result<JVal, string> =
        match clause with
        | PolicyClause.AllowList(arg, permitted) ->
            Ok(Canonical.typed "allowList" [ "argument", JStr arg; "permitted", JArr(permitted |> List.map JStr) ])
        | PolicyClause.DenyList(arg, refused) ->
            Ok(Canonical.typed "denyList" [ "argument", JStr arg; "refused", JArr(refused |> List.map JStr) ])
        | PolicyClause.AllowPrefix(arg, prefixes) ->
            Ok(Canonical.typed "allowPrefix" [ "argument", JStr arg; "prefixes", JArr(prefixes |> List.map JStr) ])
        | PolicyClause.ByteCeiling maxBytes -> Ok(Canonical.typed "byteCeiling" [ "maxBytes", JInt maxBytes ])
        | PolicyClause.AtMost(arg, limit) ->
            encodeInt64 (path + ".limit") limit
            |> Result.map (fun lim -> Canonical.typed "atMost" [ "argument", JStr arg; "limit", lim ])
        | PolicyClause.AtLeast(arg, limit) ->
            encodeInt64 (path + ".limit") limit
            |> Result.map (fun lim -> Canonical.typed "atLeast" [ "argument", JStr arg; "limit", lim ])
        | PolicyClause.Required arg -> Ok(Canonical.typed "required" [ "argument", JStr arg ])
        | PolicyClause.Destination allowed ->
            Ok(Canonical.typed "destination" [ "allowed", JArr(allowed |> List.map encodeDestinationPattern) ])
        | PolicyClause.CountPerWindow(clauseId, maxCount, windowTicks) ->
            Ok(
                Canonical.typed "countPerWindow" [
                    "clauseId", JStr clauseId
                    "maxCount", JInt maxCount
                    "windowTicks", JInt windowTicks
                ]
            )
        | PolicyClause.QuantityPerWindow(clauseId, arg, maxQuantity, windowTicks) ->
            encodeInt64 (path + ".maxQuantity") maxQuantity
            |> Result.map (fun maxQ ->
                Canonical.typed "quantityPerWindow" [
                    "argument", JStr arg
                    "clauseId", JStr clauseId
                    "maxQuantity", maxQ
                    "windowTicks", JInt windowTicks
                ])
        | PolicyClause.MinDwell(clauseId, minTicks) ->
            Ok(Canonical.typed "minDwell" [ "clauseId", JStr clauseId; "minTicks", JInt minTicks ])
        | PolicyClause.Label label -> Ok(Canonical.typed "label" [ "label", JStr label ])

    let private encodeActionPolicy (path: string) (ap: ActionPolicy) : Result<JVal, string> =
        mapIndexedResults (path + ".clauses") encodeClause ap.Clauses
        |> Result.map (fun clauses ->
            JObj [
                "actionId", JStr ap.ActionId
                "classes", JArr(ap.Classes |> List.map JStr)
                "clauses", JArr clauses
                "requireApproval", JBool ap.RequireApproval
            ])

    /// Encode a `PolicyDocument` (after normalization and validation) to a `JVal`.
    let encodeDocument (doc: PolicyDocument) : Result<JVal, string> =
        normalizeDocument doc
        |> Result.bind (fun norm ->
            mapIndexedResults "actions" encodeActionPolicy norm.Actions
            |> Result.map (fun actions ->
                JObj [
                    "actions", JArr actions
                    "egress", encodeEgressPolicy norm.Egress
                    "formatVersion", JInt norm.FormatVersion
                    "hostCeiling", encodeEffectCeiling norm.HostCeiling
                    "permitUndeclared", JBool norm.PermitUndeclared
                    "policyId", JStr norm.PolicyId
                    "principalCeilings", JArr(norm.PrincipalCeilings |> List.map encodePrincipalCeiling)
                    "requireApprovalClasses", JArr(norm.RequireApprovalClasses |> List.map JStr)
                ]))

    /// Render a `PolicyDocument` to its canonical UTF-8 JSON text under `Rendering.CrossHost`.
    let encodeCanonical (doc: PolicyDocument) : Result<string, string> =
        encodeDocument doc |> Result.bind (Canonical.tryWrite Rendering.CrossHost)

    /// Compute the `fuaran-policy-sha256-v1` content address of a `PolicyDocument`.
    let contentHash (doc: PolicyDocument) : Result<PolicyHash, string> =
        encodeCanonical doc
        |> Result.bind (fun canonical ->
            match Hash.trySha256Hex (PolicyHash.DomainSeparator + canonical) with
            | Ok hex -> Ok(PolicyHash.ofVerifiedHex hex)
            | Error ill -> Error("ill-formed UTF-16 at index " + string ill.Index))

    // =========================================================================
    //  Closed-schema decoding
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

    let private requireString (path: string) (key: string) (m: Map<string, JVal>) : Result<string, string> =
        requireField path key m
        |> Result.bind (fun v ->
            match v with
            | JStr s -> Ok s
            | other -> Error(path + "." + key + ": expected string, got " + JVal.kindName other))

    let private requireNonEmptyString (path: string) (key: string) (m: Map<string, JVal>) : Result<string, string> =
        requireString path key m
        |> Result.bind (validateNonEmptyString (path + "." + key))

    let private optionalString (path: string) (key: string) (m: Map<string, JVal>) : Result<string option, string> =
        match Map.tryFind key m with
        | None -> Ok None
        | Some(JStr s) -> Ok(Some s)
        | Some other -> Error(path + "." + key + ": expected string, got " + JVal.kindName other)

    let private optionalNonEmptyString
        (path: string)
        (key: string)
        (m: Map<string, JVal>)
        : Result<string option, string> =
        optionalString path key m
        |> Result.bind (fun opt ->
            match opt with
            | None -> Ok None
            | Some s -> validateNonEmptyString (path + "." + key) s |> Result.map Some)

    let private requireBool (path: string) (key: string) (m: Map<string, JVal>) : Result<bool, string> =
        requireField path key m
        |> Result.bind (fun v ->
            match v with
            | JBool b -> Ok b
            | other -> Error(path + "." + key + ": expected bool, got " + JVal.kindName other))

    let private requireArray (path: string) (key: string) (m: Map<string, JVal>) : Result<JVal list, string> =
        requireField path key m
        |> Result.bind (fun v ->
            match v with
            | JArr items -> Ok items
            | other -> Error(path + "." + key + ": expected array, got " + JVal.kindName other))

    let private decodeStringArray (path: string) (items: JVal list) : Result<string list, string> =
        mapIndexedResults
            path
            (fun itemPath item ->
                match item with
                | JStr s -> Ok s
                | other -> Error(itemPath + ": expected string, got " + JVal.kindName other))
            items

    let private requireTypeTag (path: string) (v: JVal) : Result<string * (string * JVal) list, string> =
        match v with
        | JObj fields ->
            match fields |> List.tryFind (fun (k, _) -> k = "$type") with
            | Some(_, JStr tag) -> Ok(tag, fields)
            | Some(_, other) -> Error(path + ".$type: expected string, got " + JVal.kindName other)
            | None -> Error(path + ": missing required discriminator '$type'")
        | other -> Error(path + ": expected object, got " + JVal.kindName other)

    let decodeEntityRef (path: string) (v: JVal) : Result<EntityRef, string> =
        expectClosedObject path (Set.ofList [ "entityType"; "id" ]) v
        |> Result.bind (fun m ->
            requireNonEmptyString path "entityType" m
            |> Result.bind (fun et ->
                requireNonEmptyString path "id" m
                |> Result.map (fun id -> { EntityType = et; Id = id })))

    let private decodeEffectCeiling (path: string) (v: JVal) : Result<EffectCeiling, string> =
        requireTypeTag path v
        |> Result.bind (fun (tag, _) ->
            match tag with
            | "unbounded" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> EffectCeiling.Unbounded)
            | "bounded" ->
                expectClosedObject path (Set.ofList [ "$type"; "classes" ]) v
                |> Result.bind (requireArray path "classes")
                |> Result.bind (decodeStringArray (path + ".classes"))
                |> Result.map EffectCeiling.Bounded
            | unknown -> Error(path + ".$type: unknown effectCeiling tag '" + unknown + "'"))

    let private decodePrincipalCeiling (path: string) (v: JVal) : Result<PrincipalCeiling, string> =
        expectClosedObject path (Set.ofList [ "ceiling"; "principalId"; "principalType"; "requireApprovalClasses" ]) v
        |> Result.bind (fun m ->
            requireNonEmptyString path "principalType" m
            |> Result.bind (fun pType ->
                optionalNonEmptyString path "principalId" m
                |> Result.bind (fun pId ->
                    requireField path "ceiling" m
                    |> Result.bind (decodeEffectCeiling (path + ".ceiling"))
                    |> Result.bind (fun ceil ->
                        requireArray path "requireApprovalClasses" m
                        |> Result.bind (decodeStringArray (path + ".requireApprovalClasses"))
                        |> Result.map (fun reqClasses -> {
                            PrincipalType = pType
                            PrincipalId = pId
                            Ceiling = ceil
                            RequireApprovalClasses = reqClasses
                        })))))

    let private decodeDestinationPattern (path: string) (v: JVal) : Result<DestinationPattern, string> =
        requireTypeTag path v
        |> Result.bind (fun (tag, _) ->
            match tag with
            | "local" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> DestinationPattern.Local)
            | "remote" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> DestinationPattern.Remote)
            | "exactHost" ->
                expectClosedObject path (Set.ofList [ "$type"; "host" ]) v
                |> Result.bind (requireNonEmptyString path "host")
                |> Result.map DestinationPattern.ExactHost
            | "hostSuffix" ->
                expectClosedObject path (Set.ofList [ "$type"; "suffix" ]) v
                |> Result.bind (requireNonEmptyString path "suffix")
                |> Result.map DestinationPattern.HostSuffix
            | unknown -> Error(path + ".$type: unknown destinationPattern tag '" + unknown + "'"))

    let private decodeEgressRule (path: string) (v: JVal) : Result<EgressRule, string> =
        expectClosedObject path (Set.ofList [ "actions"; "origin" ]) v
        |> Result.bind (fun m ->
            requireField path "origin" m
            |> Result.bind (decodeDestinationPattern (path + ".origin"))
            |> Result.bind (fun origin ->
                requireArray path "actions" m
                |> Result.bind (decodeStringArray (path + ".actions"))
                |> Result.map (fun actions -> { Origin = origin; Actions = actions })))

    let private decodeEgressPolicy (path: string) (v: JVal) : Result<EgressPolicy, string> =
        expectClosedObject path (Set.ofList [ "allowAnyOrigin"; "allowLocal"; "allowNonNetwork"; "rules" ]) v
        |> Result.bind (fun m ->
            requireBool path "allowAnyOrigin" m
            |> Result.bind (fun anyOrigin ->
                requireBool path "allowLocal" m
                |> Result.bind (fun allowLocal ->
                    requireBool path "allowNonNetwork" m
                    |> Result.bind (fun allowNonNet ->
                        requireArray path "rules" m
                        |> Result.bind (mapIndexedResults (path + ".rules") decodeEgressRule)
                        |> Result.map (fun rules -> {
                            AllowAnyOrigin = anyOrigin
                            AllowLocal = allowLocal
                            AllowNonNetwork = allowNonNet
                            Rules = rules
                        })))))

    let private decodeClause (path: string) (v: JVal) : Result<PolicyClause, string> =
        requireTypeTag path v
        |> Result.bind (fun (tag, _) ->
            match tag with
            | "allowList" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument"; "permitted" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "argument" m
                    |> Result.bind (fun arg ->
                        requireArray path "permitted" m
                        |> Result.bind (decodeStringArray (path + ".permitted"))
                        |> Result.map (fun permitted -> PolicyClause.AllowList(arg, permitted))))
            | "denyList" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument"; "refused" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "argument" m
                    |> Result.bind (fun arg ->
                        requireArray path "refused" m
                        |> Result.bind (decodeStringArray (path + ".refused"))
                        |> Result.map (fun refused -> PolicyClause.DenyList(arg, refused))))
            | "allowPrefix" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument"; "prefixes" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "argument" m
                    |> Result.bind (fun arg ->
                        requireArray path "prefixes" m
                        |> Result.bind (decodeStringArray (path + ".prefixes"))
                        |> Result.map (fun prefixes -> PolicyClause.AllowPrefix(arg, prefixes))))
            | "byteCeiling" ->
                expectClosedObject path (Set.ofList [ "$type"; "maxBytes" ]) v
                |> Result.bind (requireField path "maxBytes")
                |> Result.bind (decodeInt32 (path + ".maxBytes"))
                |> Result.map PolicyClause.ByteCeiling
            | "atMost" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument"; "limit" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "argument" m
                    |> Result.bind (fun arg ->
                        requireField path "limit" m
                        |> Result.bind (decodeInt64 (path + ".limit"))
                        |> Result.map (fun lim -> PolicyClause.AtMost(arg, lim))))
            | "atLeast" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument"; "limit" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "argument" m
                    |> Result.bind (fun arg ->
                        requireField path "limit" m
                        |> Result.bind (decodeInt64 (path + ".limit"))
                        |> Result.map (fun lim -> PolicyClause.AtLeast(arg, lim))))
            | "required" ->
                expectClosedObject path (Set.ofList [ "$type"; "argument" ]) v
                |> Result.bind (requireNonEmptyString path "argument")
                |> Result.map PolicyClause.Required
            | "destination" ->
                expectClosedObject path (Set.ofList [ "$type"; "allowed" ]) v
                |> Result.bind (requireArray path "allowed")
                |> Result.bind (mapIndexedResults (path + ".allowed") decodeDestinationPattern)
                |> Result.map PolicyClause.Destination
            | "countPerWindow" ->
                expectClosedObject path (Set.ofList [ "$type"; "clauseId"; "maxCount"; "windowTicks" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "clauseId" m
                    |> Result.bind (fun cid ->
                        requireField path "maxCount" m
                        |> Result.bind (decodeInt32 (path + ".maxCount"))
                        |> Result.bind (fun maxC ->
                            requireField path "windowTicks" m
                            |> Result.bind (decodeInt32 (path + ".windowTicks"))
                            |> Result.map (fun win -> PolicyClause.CountPerWindow(cid, maxC, win)))))
            | "quantityPerWindow" ->
                expectClosedObject
                    path
                    (Set.ofList [ "$type"; "argument"; "clauseId"; "maxQuantity"; "windowTicks" ])
                    v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "clauseId" m
                    |> Result.bind (fun cid ->
                        requireNonEmptyString path "argument" m
                        |> Result.bind (fun arg ->
                            requireField path "maxQuantity" m
                            |> Result.bind (decodeInt64 (path + ".maxQuantity"))
                            |> Result.bind (fun maxQ ->
                                requireField path "windowTicks" m
                                |> Result.bind (decodeInt32 (path + ".windowTicks"))
                                |> Result.map (fun win -> PolicyClause.QuantityPerWindow(cid, arg, maxQ, win))))))
            | "minDwell" ->
                expectClosedObject path (Set.ofList [ "$type"; "clauseId"; "minTicks" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "clauseId" m
                    |> Result.bind (fun cid ->
                        requireField path "minTicks" m
                        |> Result.bind (decodeInt32 (path + ".minTicks"))
                        |> Result.map (fun ticks -> PolicyClause.MinDwell(cid, ticks))))
            | "label" ->
                expectClosedObject path (Set.ofList [ "$type"; "label" ]) v
                |> Result.bind (requireNonEmptyString path "label")
                |> Result.map PolicyClause.Label
            | unknown -> Error(path + ".$type: unknown policyClause tag '" + unknown + "'"))

    let private decodeActionPolicy (path: string) (v: JVal) : Result<ActionPolicy, string> =
        expectClosedObject path (Set.ofList [ "actionId"; "classes"; "clauses"; "requireApproval" ]) v
        |> Result.bind (fun m ->
            requireNonEmptyString path "actionId" m
            |> Result.bind (fun actionId ->
                requireArray path "classes" m
                |> Result.bind (decodeStringArray (path + ".classes"))
                |> Result.bind (fun classes ->
                    requireBool path "requireApproval" m
                    |> Result.bind (fun reqApproval ->
                        requireArray path "clauses" m
                        |> Result.bind (mapIndexedResults (path + ".clauses") decodeClause)
                        |> Result.map (fun clauses -> {
                            ActionId = actionId
                            Classes = classes
                            RequireApproval = reqApproval
                            Clauses = clauses
                        })))))

    /// Strictly decode and validate a `PolicyDocument` from a `JVal`, refusing unknown fields or invalid bounds.
    let decodeDocument (v: JVal) : Result<PolicyDocument, string> =
        expectClosedObject
            "$"
            (Set.ofList [
                "actions"
                "egress"
                "formatVersion"
                "hostCeiling"
                "permitUndeclared"
                "policyId"
                "principalCeilings"
                "requireApprovalClasses"
            ])
            v
        |> Result.bind (fun m ->
            requireField "$" "formatVersion" m
            |> Result.bind (decodeInt32 "$.formatVersion")
            |> Result.bind (fun fmtVer ->
                requireNonEmptyString "$" "policyId" m
                |> Result.bind (fun policyId ->
                    requireBool "$" "permitUndeclared" m
                    |> Result.bind (fun permitUndeclared ->
                        requireField "$" "hostCeiling" m
                        |> Result.bind (decodeEffectCeiling "$.hostCeiling")
                        |> Result.bind (fun hostCeiling ->
                            requireArray "$" "requireApprovalClasses" m
                            |> Result.bind (decodeStringArray "$.requireApprovalClasses")
                            |> Result.bind (fun reqClasses ->
                                requireArray "$" "principalCeilings" m
                                |> Result.bind (mapIndexedResults "$.principalCeilings" decodePrincipalCeiling)
                                |> Result.bind (fun pCeilings ->
                                    requireField "$" "egress" m
                                    |> Result.bind (decodeEgressPolicy "$.egress")
                                    |> Result.bind (fun egress ->
                                        requireArray "$" "actions" m
                                        |> Result.bind (mapIndexedResults "$.actions" decodeActionPolicy)
                                        |> Result.bind (fun actions ->
                                            normalizeDocument {
                                                FormatVersion = fmtVer
                                                PolicyId = policyId
                                                PermitUndeclared = permitUndeclared
                                                HostCeiling = hostCeiling
                                                RequireApprovalClasses = reqClasses
                                                PrincipalCeilings = pCeilings
                                                Egress = egress
                                                Actions = actions
                                            })))))))))

    /// Parse JSON text strictly and decode a normalized `PolicyDocument`.
    let parseDocument (jsonText: string) : Result<PolicyDocument, string> =
        if isNull jsonText then
            Error "policy JSON text is null"
        else
            match Canonical.read jsonText with
            | Error err -> Error("JSON parse failure: " + DecodeError.describe err)
            | Ok jval -> decodeDocument jval

    /// Compute the `fuaran-policy-sha256-v1` digest of stored JSON text, refusing non-canonical or unnormalized text.
    let contentHashOfCanonicalText (text: string) : Result<PolicyHash, string> =
        if isNull text then
            Error "policy JSON text is null"
        elif not (Canonical.isCanonical Rendering.CrossHost text) then
            Error "policy JSON text is not canonical under CrossHost rendering"
        else
            parseDocument text
            |> Result.bind (fun doc ->
                encodeCanonical doc
                |> Result.bind (fun expected ->
                    if expected <> text then
                        Error "policy JSON text is not in normalized canonical policy form"
                    else
                        match Hash.trySha256Hex (PolicyHash.DomainSeparator + text) with
                        | Ok hex -> Ok(PolicyHash.ofVerifiedHex hex)
                        | Error ill -> Error("ill-formed UTF-16 at index " + string ill.Index)))

    // =========================================================================
    //  Request, WindowCounter, PreviewDigest, and Verdict codecs
    // =========================================================================

    let encodeRequestDestination (dest: RequestDestination) : JVal =
        match dest with
        | RequestDestination.Absent -> Canonical.typed "absent" []
        | RequestDestination.Local -> Canonical.typed "local" []
        | RequestDestination.Remote host -> Canonical.typed "remote" [ "host", JStr host ]
        | RequestDestination.NonNetwork scheme -> Canonical.typed "nonNetwork" [ "scheme", JStr scheme ]
        | RequestDestination.Rejected -> Canonical.typed "rejected" []

    let decodeRequestDestination (path: string) (v: JVal) : Result<RequestDestination, string> =
        requireTypeTag path v
        |> Result.bind (fun (tag, _) ->
            match tag with
            | "absent" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> RequestDestination.Absent)
            | "local" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> RequestDestination.Local)
            | "remote" ->
                expectClosedObject path (Set.ofList [ "$type"; "host" ]) v
                |> Result.bind (requireString path "host")
                |> Result.map RequestDestination.Remote
            | "nonNetwork" ->
                expectClosedObject path (Set.ofList [ "$type"; "scheme" ]) v
                |> Result.bind (requireString path "scheme")
                |> Result.map RequestDestination.NonNetwork
            | "rejected" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> RequestDestination.Rejected)
            | unknown -> Error(path + ".$type: unknown requestDestination tag '" + unknown + "'"))

    let encodeWindowCounter (path: string) (counter: WindowCounter) : Result<JVal, string> =
        encodeInt64 (path + ".since") counter.Since
        |> Result.bind (fun sinceVal ->
            encodeInt64 (path + ".quantitySince") counter.QuantitySince
            |> Result.bind (fun qSinceVal ->
                encodeInt64 (path + ".quantity") counter.Quantity
                |> Result.bind (fun qVal ->
                    (match counter.LastAt with
                     | None -> Ok None
                     | Some last -> encodeInt64 (path + ".lastAt") last |> Result.map Some)
                    |> Result.map (fun lastOpt ->
                        JObj [
                            yield "count", JInt counter.Count
                            match lastOpt with
                            | Some l -> yield "lastAt", l
                            | None -> ()
                            yield "quantity", qVal
                            yield "quantitySince", qSinceVal
                            yield "since", sinceVal
                        ]))))

    let decodeWindowCounter (path: string) (v: JVal) : Result<WindowCounter, string> =
        expectClosedObject path (Set.ofList [ "count"; "lastAt"; "quantity"; "quantitySince"; "since" ]) v
        |> Result.bind (fun m ->
            requireField path "since" m
            |> Result.bind (decodeInt64 (path + ".since"))
            |> Result.bind (fun since ->
                requireField path "count" m
                |> Result.bind (decodeInt32 (path + ".count"))
                |> Result.bind (fun count ->
                    requireField path "quantitySince" m
                    |> Result.bind (decodeInt64 (path + ".quantitySince"))
                    |> Result.bind (fun qSince ->
                        requireField path "quantity" m
                        |> Result.bind (decodeInt64 (path + ".quantity"))
                        |> Result.bind (fun qty ->
                            (match Map.tryFind "lastAt" m with
                             | None -> Ok None
                             | Some lv -> decodeInt64 (path + ".lastAt") lv |> Result.map Some)
                            |> Result.map (fun lastAt -> {
                                Since = since
                                Count = count
                                QuantitySince = qSince
                                Quantity = qty
                                LastAt = lastAt
                            }))))))

    let decodeGrantPresentation (path: string) (v: JVal) : Result<ApprovalGrantPresentation, string> =
        expectClosedObject path (Set.ofList [ "approver"; "expiresAt"; "grantId"; "policyHash"; "previewDigest" ]) v
        |> Result.bind (fun m ->
            requireString path "grantId" m
            |> Result.bind (fun grantId ->
                requireString path "previewDigest" m
                |> Result.bind (fun previewDigest ->
                    optionalString path "policyHash" m
                    |> Result.bind (fun policyHash ->
                        (match Map.tryFind "approver" m with
                         | None -> Ok None
                         | Some av -> decodeEntityRef (path + ".approver") av |> Result.map Some)
                        |> Result.bind (fun approver ->
                            (match Map.tryFind "expiresAt" m with
                             | None -> Ok None
                             | Some ev -> decodeInt64 (path + ".expiresAt") ev |> Result.map Some)
                            |> Result.map (fun expiresAt -> {
                                GrantId = grantId
                                PreviewDigest = previewDigest
                                PolicyHash = policyHash
                                Approver = approver
                                ExpiresAt = expiresAt
                            }))))))

    let decodeRequest (v: JVal) : Result<PolicyRequest, string> =
        expectClosedObject
            "$"
            (Set.ofList [
                "action"
                "consumedGrantIds"
                "context"
                "grant"
                "principal"
                "resource"
                "windowCounters"
            ])
            v
        |> Result.bind (fun m ->
            requireField "$" "principal" m
            |> Result.bind (decodeEntityRef "$.principal")
            |> Result.bind (fun principal ->
                requireField "$" "action" m
                |> Result.bind (fun av ->
                    expectClosedObject "$.action" (Set.ofList [ "classes"; "id" ]) av
                    |> Result.bind (fun am ->
                        requireString "$.action" "id" am
                        |> Result.bind (fun aid ->
                            requireArray "$.action" "classes" am
                            |> Result.bind (decodeStringArray "$.action.classes")
                            |> Result.map (fun aclasses -> { Id = aid; Classes = aclasses }))))
                |> Result.bind (fun action ->
                    requireField "$" "resource" m
                    |> Result.bind (decodeEntityRef "$.resource")
                    |> Result.bind (fun resource ->
                        requireField "$" "context" m
                        |> Result.bind (fun cv ->
                            expectClosedObject
                                "$.context"
                                (Set.ofList [ "arguments"; "destination"; "now"; "payloadBytes"; "programAuthor" ])
                                cv
                            |> Result.bind (fun cm ->
                                requireField "$.context" "arguments" cm
                                |> Result.bind (fun arguments ->
                                    requireField "$.context" "destination" cm
                                    |> Result.bind (decodeRequestDestination "$.context.destination")
                                    |> Result.bind (fun destination ->
                                        requireField "$.context" "payloadBytes" cm
                                        |> Result.bind (decodeInt32 "$.context.payloadBytes")
                                        |> Result.bind (fun payloadBytes ->
                                            (match Map.tryFind "now" cm with
                                             | None -> Ok None
                                             | Some nv -> decodeInt64 "$.context.now" nv |> Result.map Some)
                                            |> Result.bind (fun now ->
                                                (match Map.tryFind "programAuthor" cm with
                                                 | None -> Ok None
                                                 | Some pav ->
                                                     decodeEntityRef "$.context.programAuthor" pav
                                                     |> Result.map Some)
                                                |> Result.map (fun programAuthor -> {
                                                    Arguments = arguments
                                                    Destination = destination
                                                    PayloadBytes = payloadBytes
                                                    Now = now
                                                    ProgramAuthor = programAuthor
                                                })))))))
                        |> Result.bind (fun ctx ->
                            (match Map.tryFind "windowCounters" m with
                             | None -> Ok Map.empty
                             | Some(JObj entries) ->
                                 let rec loop (acc: Map<string, WindowCounter>) rem =
                                     match rem with
                                     | [] -> Ok acc
                                     | (cid, cv) :: rest ->
                                         if acc.ContainsKey cid then
                                             Error("$.windowCounters: duplicate clauseId '" + cid + "'")
                                         else
                                             match decodeWindowCounter ("$.windowCounters." + cid) cv with
                                             | Ok counter -> loop (acc.Add(cid, counter)) rest
                                             | Error e -> Error e

                                 loop Map.empty entries
                             | Some other -> Error("$.windowCounters: expected object, got " + JVal.kindName other))
                            |> Result.bind (fun counters ->
                                (match Map.tryFind "grant" m with
                                 | None -> Ok None
                                 | Some gv -> decodeGrantPresentation "$.grant" gv |> Result.map Some)
                                |> Result.bind (fun grant ->
                                    (match Map.tryFind "consumedGrantIds" m with
                                     | None -> Ok Set.empty
                                     | Some(JArr items) ->
                                         decodeStringArray "$.consumedGrantIds" items |> Result.map Set.ofList
                                     | Some other ->
                                         Error("$.consumedGrantIds: expected array, got " + JVal.kindName other))
                                    |> Result.map (fun consumed -> {
                                        Principal = principal
                                        Action = action
                                        Resource = resource
                                        Context = ctx
                                        WindowCounters = counters
                                        Grant = grant
                                        ConsumedGrantIds = consumed
                                    }))))))))

    /// Parse JSON text strictly and decode a `PolicyRequest`.
    let parseRequest (jsonText: string) : Result<PolicyRequest, string> =
        if isNull jsonText then
            Error "request JSON text is null"
        else
            match Canonical.read jsonText with
            | Error err -> Error("JSON parse failure: " + DecodeError.describe err)
            | Ok jval -> decodeRequest jval

    /// Compute the domain-separated `sha256:` preview digest binding policy hash, principal, author, action, resource, destination, payloadBytes, and arguments.
    let previewDigest
        (policyHash: PolicyHash)
        (effectiveClasses: string list)
        (request: PolicyRequest)
        : Result<string, string> =
        let fields = [
            yield
                "action",
                JObj [
                    "classes", JArr(sortUniqueOrdinal effectiveClasses |> List.map JStr)
                    "id", JStr request.Action.Id
                ]
            yield "arguments", request.Context.Arguments
            yield "destination", encodeRequestDestination request.Context.Destination
            yield "payloadBytes", JInt request.Context.PayloadBytes
            yield "policyHash", JStr policyHash.Value
            yield "principal", encodeEntityRef request.Principal
            match request.Context.ProgramAuthor with
            | Some author -> yield "programAuthor", encodeEntityRef author
            | None -> ()
            yield "resource", encodeEntityRef request.Resource
        ]

        Canonical.tryWrite Rendering.CrossHost (JObj fields)
        |> Result.bind (fun canonical ->
            match Hash.trySha256Hex (PreviewDomainSeparator + canonical) with
            | Ok hex -> Ok("sha256:" + hex)
            | Error ill -> Error("ill-formed UTF-16 at index " + string ill.Index))

    /// Encode a `PolicyVerdict` to its canonical `JVal` wire form.
    let encodeVerdict (verdict: PolicyVerdict) : JVal =
        match verdict with
        | PolicyVerdict.Allow -> Canonical.typed "allow" []
        | PolicyVerdict.NeedsApproval digest -> Canonical.typed "needsApproval" [ "previewDigest", JStr digest ]
        | PolicyVerdict.Deny g ->
            Canonical.typed "deny" [
                "alternatives", JArr(g.Alternatives |> List.map JStr)
                "code", JStr g.Code
                "message", JStr g.Message
            ]

    /// Decode a `PolicyVerdict` from its `JVal` wire form.
    let decodeVerdict (path: string) (v: JVal) : Result<PolicyVerdict, string> =
        requireTypeTag path v
        |> Result.bind (fun (tag, _) ->
            match tag with
            | "allow" ->
                expectClosedObject path (Set.ofList [ "$type" ]) v
                |> Result.map (fun _ -> PolicyVerdict.Allow)
            | "needsApproval" ->
                expectClosedObject path (Set.ofList [ "$type"; "previewDigest" ]) v
                |> Result.bind (requireNonEmptyString path "previewDigest")
                |> Result.map PolicyVerdict.NeedsApproval
            | "deny" ->
                expectClosedObject path (Set.ofList [ "$type"; "alternatives"; "code"; "message" ]) v
                |> Result.bind (fun m ->
                    requireNonEmptyString path "code" m
                    |> Result.bind (fun code ->
                        requireNonEmptyString path "message" m
                        |> Result.bind (fun msg ->
                            requireArray path "alternatives" m
                            |> Result.bind (decodeStringArray (path + ".alternatives"))
                            |> Result.map (fun alts ->
                                PolicyVerdict.Deny {
                                    Code = code
                                    Message = msg
                                    Alternatives = alts
                                }))))
            | unknown -> Error(path + ".$type: unknown verdict tag '" + unknown + "'"))
