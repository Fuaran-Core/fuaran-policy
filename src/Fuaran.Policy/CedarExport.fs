// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Policy

open System

/// Semantic divergence category emitted when exporting a `PolicyDocument` to two-way AWS Cedar and Dogwood text.
[<RequireQualifiedAccess>]
type CedarDivergenceKind =
    /// `Fuaran.Policy` fails closed (`Deny`) on malformed, missing, or mistyped arguments and unparseable destinations; Cedar skips erroring policies.
    | FailClosedErrorsVsCedarSkip
    /// `Fuaran.Policy` returns three-way `NeedsApproval(previewDigest)` lifted by a single-use digest-bound grant; Cedar and Dogwood are two-way (`Allow` or `Deny`).
    | NeedsApprovalMappedToForbidOrAdvice
    /// `Fuaran.Policy` evaluates constant-space fixed windows; Cedar is stateless and Dogwood evaluates sliding history windows (at least as strict as fixed windows of equal duration).
    | FixedVsSlidingWindowStrictness
    /// Clause-level detail (such as `AllowPrefix` traversal/NUL segment normalization or non-identifier attribute names) requires pre-normalized context attributes in Cedar.
    | UnsupportedClauseDetail

/// Structured divergence note explaining where exported AWS Cedar or Dogwood semantics differ from `Fuaran.Policy`.
type CedarDivergence = {
    Kind: CedarDivergenceKind
    Target: string
    Summary: string
}

/// Configuration options for one-way AWS Cedar and Dogwood export.
type CedarExportOptions = {
    /// Optional Cedar entity namespace prepended to `Action` and principal entity types (for example `Some "Gateway"` -> `Gateway::Action::"..."`).
    Namespace: string option
    /// Context boolean attribute checked on `@advice("needs-approval")` `forbid ... unless` guards (`"approvalGrantValid"` by default).
    ApprovalGuardAttribute: string
}

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module CedarExportOptions =

    /// Default export options: unqualified `Action::"..."` entity references and `context.approvalGrantValid` approval guard attribute.
    let defaults: CedarExportOptions = {
        Namespace = None
        ApprovalGuardAttribute = "approvalGrantValid"
    }

/// One-way AWS Cedar and Dogwood policy export bundle paired with its content address and structured divergence diagnostics.
type CedarExportResult = {
    PolicyId: string
    PolicyHash: PolicyHash
    CedarText: string
    DogwoodText: string
    CedarStatementCount: int
    DogwoodStatementCount: int
    Divergences: CedarDivergence list
}

[<RequireQualifiedAccess>]
module CedarExport =

    let private reservedKeywords =
        Set.ofList [ "true"; "false"; "if"; "then"; "else"; "in"; "like"; "has"; "is" ]

    let private isAsciiLetter (c: char) =
        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')

    let private isAsciiDigit (c: char) = c >= '0' && c <= '9'

    let private isIdentStart (c: char) = isAsciiLetter c || c = '_'

    let private isIdentContinue (c: char) = isIdentStart c || isAsciiDigit c

    /// True when `name` is a valid bare Cedar identifier and not a reserved Cedar keyword.
    let isValidCedarIdentifier (name: string) : bool =
        not (isNull name)
        && name.Length > 0
        && isIdentStart name.[0]
        && (name |> Seq.forall isIdentContinue)
        && not (reservedKeywords.Contains name)

    /// Deterministically map an arbitrary policy token into a valid Cedar identifier.
    let sanitizeIdentifier (raw: string) : string =
        if isValidCedarIdentifier raw then
            raw
        else
            let chars =
                if isNull raw || raw.Length = 0 then
                    "_"
                else
                    raw
                    |> Seq.map (fun c -> if isIdentContinue c then c else '_')
                    |> Seq.toArray
                    |> String

            let prefixed = if isIdentStart chars.[0] then chars else "attr_" + chars

            if reservedKeywords.Contains prefixed then
                "attr_" + prefixed
            else
                prefixed

    let private hex4 (n: int) : string =
        let hexDigit d =
            if d < 10 then
                char (int '0' + d)
            else
                char (int 'a' + (d - 10))

        String [|
            hexDigit ((n >>> 12) &&& 0xF)
            hexDigit ((n >>> 8) &&& 0xF)
            hexDigit ((n >>> 4) &&& 0xF)
            hexDigit (n &&& 0xF)
        |]

    /// Escape a string literal for inclusion inside Cedar double quotes.
    let escapeCedarString (value: string) : string =
        if isNull value then
            ""
        else
            let sb = Text.StringBuilder(value.Length + 4)

            for c in value do
                match c with
                | '\\' -> sb.Append "\\\\" |> ignore
                | '"' -> sb.Append "\\\"" |> ignore
                | '\n' -> sb.Append "\\n" |> ignore
                | '\r' -> sb.Append "\\r" |> ignore
                | '\t' -> sb.Append "\\t" |> ignore
                | _ when int c < 0x20 -> sb.Append("\\u{" + hex4 (int c) + "}") |> ignore
                | _ -> sb.Append c |> ignore

            sb.ToString()

    /// Escape literal characters (including wildcard asterisks) for a Cedar `like` pattern prefix before appending a trailing wildcard.
    let private escapeCedarLikeLiteral (value: string) : string =
        if isNull value then
            ""
        else
            let sb = Text.StringBuilder(value.Length + 4)

            for c in value do
                match c with
                | '\\' -> sb.Append "\\\\" |> ignore
                | '"' -> sb.Append "\\\"" |> ignore
                | '*' -> sb.Append "\\*" |> ignore
                | '\n' -> sb.Append "\\n" |> ignore
                | '\r' -> sb.Append "\\r" |> ignore
                | '\t' -> sb.Append "\\t" |> ignore
                | _ when int c < 0x20 -> sb.Append("\\u{" + hex4 (int c) + "}") |> ignore
                | _ -> sb.Append c |> ignore

            sb.ToString()

    let private qualifyEntityType (nsOpt: string option) (rawType: string) : string =
        let cleanType =
            rawType.Split([| "::" |], StringSplitOptions.RemoveEmptyEntries)
            |> Array.map sanitizeIdentifier
            |> String.concat "::"
            |> fun s -> if s = "" then "Entity" else s

        match nsOpt with
        | None -> cleanType
        | Some ns when String.IsNullOrWhiteSpace ns -> cleanType
        | Some ns ->
            let cleanNs =
                ns.Split([| "::" |], StringSplitOptions.RemoveEmptyEntries)
                |> Array.map sanitizeIdentifier
                |> String.concat "::"

            if cleanNs = "" then
                cleanType
            else
                cleanNs + "::" + cleanType

    let private formatEntityLiteral (nsOpt: string option) (entityType: string) (id: string) : string =
        qualifyEntityType nsOpt entityType + "::\"" + escapeCedarString id + "\""

    let private formatActionLiteral (nsOpt: string option) (actionId: string) : string =
        formatEntityLiteral nsOpt "Action" actionId

    let private formatActionScope (nsOpt: string option) (actionIds: string list) : string =
        match actionIds with
        | [ single ] -> "action == " + formatActionLiteral nsOpt single
        | many ->
            let items = many |> List.map (formatActionLiteral nsOpt) |> String.concat ", "
            "action in [" + items + "]"

    let private divergenceTag (kind: CedarDivergenceKind) : string =
        match kind with
        | CedarDivergenceKind.FailClosedErrorsVsCedarSkip -> "FailClosedErrorsVsCedarSkip"
        | CedarDivergenceKind.NeedsApprovalMappedToForbidOrAdvice -> "NeedsApprovalMappedToForbidOrAdvice"
        | CedarDivergenceKind.FixedVsSlidingWindowStrictness -> "FixedVsSlidingWindowStrictness"
        | CedarDivergenceKind.UnsupportedClauseDetail -> "UnsupportedClauseDetail"

    let private renderDestinationPattern (pattern: DestinationPattern) : string =
        match pattern with
        | DestinationPattern.Local -> "context.destinationKind == \"local\""
        | DestinationPattern.Remote ->
            "(context.destinationKind == \"remote\" && context has destinationHost && context.destinationHost != \"\")"
        | DestinationPattern.ExactHost host ->
            "(context.destinationKind == \"remote\" && context has destinationHost && context.destinationHost == \""
            + escapeCedarString host
            + "\")"
        | DestinationPattern.HostSuffix suffix ->
            let wild = "*." + escapeCedarLikeLiteral suffix

            "(context.destinationKind == \"remote\" && context has destinationHost && (context.destinationHost == \""
            + escapeCedarString suffix
            + "\" || context.destinationHost like \""
            + wild
            + "\"))"

    let private renderStatement
        (annotations: (string * string) list)
        (effectKw: string)
        (principalScope: string)
        (actionScope: string)
        (resourceScope: string)
        (whenExprs: string list)
        (unlessExprs: string list)
        : string =
        let annotLines =
            annotations
            |> List.map (fun (k, v) -> "@" + sanitizeIdentifier k + "(\"" + escapeCedarString v + "\")")

        let headerLines = [
            effectKw + " ("
            "    " + principalScope + ","
            "    " + actionScope + ","
            "    " + resourceScope
            ")"
        ]

        let whenBlock =
            match whenExprs with
            | [] -> []
            | exprs -> [ "when {"; "    " + String.concat " &&\n    " exprs; "}" ]

        let unlessBlock =
            match unlessExprs with
            | [] -> []
            | exprs -> [ "unless {"; "    " + String.concat " &&\n    " exprs; "}" ]

        let allLines = annotLines @ headerLines @ whenBlock @ unlessBlock

        match List.rev allLines with
        | [] -> ""
        | last :: revInit -> (List.rev ((last + ";") :: revInit)) |> String.concat "\n"

    /// Export a `PolicyDocument` to AWS Cedar policy syntax and Dogwood temporal policy text with explicit divergence diagnostics.
    let exportWith (options: CedarExportOptions) (document: PolicyDocument) : Result<CedarExportResult, string> =
        PolicyCodec.normalizeDocument document
        |> Result.bind (fun normDoc ->
            PolicyCodec.contentHash normDoc
            |> Result.map (fun policyHash ->
                let ns = options.Namespace
                let approvalAttr = sanitizeIdentifier options.ApprovalGuardAttribute
                let divergences = ResizeArray<CedarDivergence>()
                let seenDivergences = Collections.Generic.HashSet<string>()

                let addDivergence (kind: CedarDivergenceKind) (target: string) (summary: string) =
                    let key = divergenceTag kind + "|" + target + "|" + summary

                    if seenDivergences.Add key then
                        divergences.Add {
                            Kind = kind
                            Target = target
                            Summary = summary
                        }

                addDivergence
                    CedarDivergenceKind.FailClosedErrorsVsCedarSkip
                    normDoc.PolicyId
                    "Fuaran.Policy fails closed (Deny) on malformed, missing, or mistyped arguments and unparseable destinations; AWS Cedar skips policies that encounter evaluation errors, so exported permit statements guard presence positively and forbid statements enforce structural payload and destination floors."

                let argAccess (actionId: string) (arg: string) : string * string =
                    let ident = sanitizeIdentifier arg

                    if ident <> arg then
                        addDivergence
                            CedarDivergenceKind.UnsupportedClauseDetail
                            (actionId + "." + arg)
                            ("Argument '"
                             + arg
                             + "' is not a bare Cedar identifier and is projected as context.arguments."
                             + ident
                             + " alongside context.arguments has \""
                             + escapeCedarString arg
                             + "\".")

                    let hasExpr =
                        "context has arguments && context.arguments has \""
                        + escapeCedarString arg
                        + "\""

                    let valExpr = "context.arguments." + ident
                    hasExpr, valExpr

                let cedarStatements = ResizeArray<string>()
                let dogwoodOnlyStatements = ResizeArray<string>()

                // 1. Per-action permit statements
                for ap in normDoc.Actions do
                    let labels =
                        ap.Clauses
                        |> List.choose (function
                            | PolicyClause.Label lbl -> Some lbl
                            | _ -> None)

                    let annotations = [
                        yield "id", normDoc.PolicyId + "-permit-" + ap.ActionId
                        if not labels.IsEmpty then
                            yield "label", String.concat "," labels
                    ]

                    let whenConds = ResizeArray<string>()
                    whenConds.Add "context has payloadBytes && context.payloadBytes >= 0"

                    for clause in ap.Clauses do
                        match clause with
                        | PolicyClause.Label _ -> ()
                        | PolicyClause.ByteCeiling maxBytes ->
                            whenConds.Add("context.payloadBytes <= " + string maxBytes)
                        | PolicyClause.Required arg ->
                            let hasExpr, _ = argAccess ap.ActionId arg
                            whenConds.Add("(" + hasExpr + ")")
                        | PolicyClause.AllowList(arg, permitted) ->
                            let hasExpr, valExpr = argAccess ap.ActionId arg

                            match permitted with
                            | [] -> whenConds.Add("!(" + hasExpr + ")")
                            | items ->
                                let listLit =
                                    items
                                    |> List.map (fun s -> "\"" + escapeCedarString s + "\"")
                                    |> String.concat ", "

                                whenConds.Add("(!(" + hasExpr + ") || " + valExpr + " in [" + listLit + "])")
                        | PolicyClause.DenyList(arg, refused) ->
                            let hasExpr, valExpr = argAccess ap.ActionId arg

                            match refused with
                            | [] -> ()
                            | items ->
                                let listLit =
                                    items
                                    |> List.map (fun s -> "\"" + escapeCedarString s + "\"")
                                    |> String.concat ", "

                                whenConds.Add("(!(" + hasExpr + ") || !(" + valExpr + " in [" + listLit + "]))")
                        | PolicyClause.AllowPrefix(arg, prefixes) ->
                            let hasExpr, valExpr = argAccess ap.ActionId arg

                            addDivergence
                                CedarDivergenceKind.UnsupportedClauseDetail
                                (ap.ActionId + "." + arg)
                                ("AllowPrefix on '"
                                 + arg
                                 + "' enforces NUL-free, backslash-normalized, non-traversing ('..') segment boundaries in Fuaran.Policy; Cedar 'like' patterns approximate prefix bounds over pre-normalized path strings.")

                            let validPrefixes = prefixes |> List.filter (fun p -> p.Length > 0)

                            match validPrefixes with
                            | [] -> whenConds.Add("!(" + hasExpr + ")")
                            | nonEmpty ->
                                let prefixDisj =
                                    nonEmpty
                                    |> List.map (fun p ->
                                        if p.EndsWith "/" then
                                            valExpr + " like \"" + escapeCedarLikeLiteral p + "*\""
                                        else
                                            "("
                                            + valExpr
                                            + " == \""
                                            + escapeCedarString p
                                            + "\" || "
                                            + valExpr
                                            + " like \""
                                            + escapeCedarLikeLiteral (p + "/")
                                            + "*\")")
                                    |> String.concat " || "

                                whenConds.Add(
                                    "(!("
                                    + hasExpr
                                    + ") || (("
                                    + prefixDisj
                                    + ") && !("
                                    + valExpr
                                    + " like \"*..*\") && !("
                                    + valExpr
                                    + " like \"*//*\")))"
                                )
                        | PolicyClause.AtLeast(arg, limit) ->
                            let hasExpr, valExpr = argAccess ap.ActionId arg
                            whenConds.Add("(!(" + hasExpr + ") || " + valExpr + " >= " + string limit + ")")
                        | PolicyClause.AtMost(arg, limit) ->
                            let hasExpr, valExpr = argAccess ap.ActionId arg
                            whenConds.Add("(!(" + hasExpr + ") || " + valExpr + " <= " + string limit + ")")
                        | PolicyClause.Destination allowed ->
                            match allowed with
                            | [] -> whenConds.Add "false"
                            | pats ->
                                let disj = pats |> List.map renderDestinationPattern |> String.concat " || "
                                whenConds.Add("(context has destinationKind && (" + disj + "))")
                        | PolicyClause.CountPerWindow _
                        | PolicyClause.QuantityPerWindow _
                        | PolicyClause.MinDwell _ -> ()

                    cedarStatements.Add(
                        renderStatement
                            annotations
                            "permit"
                            "principal"
                            ("action == " + formatActionLiteral ns ap.ActionId)
                            "resource"
                            (List.ofSeq whenConds)
                            []
                    )

                if normDoc.PermitUndeclared then
                    addDivergence
                        CedarDivergenceKind.UnsupportedClauseDetail
                        normDoc.PolicyId
                        "Policy sets permitUndeclared=true; exported wildcard permit statement admits actions not explicitly enumerated unless blocked by ceiling or egress forbid statements."

                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-permit-undeclared" ]
                            "permit"
                            "principal"
                            "action"
                            "resource" [ "context has payloadBytes && context.payloadBytes >= 0" ] []
                    )

                // 2. Fail-closed payload & unparseable destination floor
                cedarStatements.Add(
                    renderStatement
                        [ "id", normDoc.PolicyId + "-forbid-fail-closed-floor" ]
                        "forbid"
                        "principal"
                        "action"
                        "resource" [
                            "!(context has payloadBytes) || context.payloadBytes < 0 || (context has destinationKind && context.destinationKind == \"rejected\")"
                        ] []
                )

                // 3. Host ceiling forbid rules
                match normDoc.HostCeiling with
                | EffectCeiling.Unbounded -> ()
                | EffectCeiling.Bounded permitted ->
                    let permittedSet = Set.ofList permitted

                    let exceedingActions =
                        normDoc.Actions
                        |> List.filter (fun ap -> ap.Classes |> List.exists (fun c -> not (permittedSet.Contains c)))
                        |> List.map (fun ap -> ap.ActionId)

                    if not exceedingActions.IsEmpty then
                        cedarStatements.Add(
                            renderStatement
                                [ "id", normDoc.PolicyId + "-forbid-host-ceiling-actions" ]
                                "forbid"
                                "principal"
                                (formatActionScope ns exceedingActions)
                                "resource" [] []
                        )

                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-forbid-host-ceiling-dynamic" ]
                            "forbid"
                            "principal"
                            "action"
                            "resource" [ "context has exceedsHostCeiling && context.exceedsHostCeiling == true" ] []
                    )

                // 4. Principal & lowered program-author ceiling / approval rules
                let mutable hasApprovalMapping = false

                normDoc.PrincipalCeilings
                |> List.iteri (fun idx pc ->
                    let pScope =
                        match pc.PrincipalId with
                        | Some pid -> "principal == " + formatEntityLiteral ns pc.PrincipalType pid
                        | None -> "principal is " + qualifyEntityType ns pc.PrincipalType

                    let authorCond =
                        match pc.PrincipalId with
                        | Some pid ->
                            "context has programAuthor && context.programAuthor.entityType == \""
                            + escapeCedarString pc.PrincipalType
                            + "\" && context.programAuthor.id == \""
                            + escapeCedarString pid
                            + "\""
                        | None ->
                            "context has programAuthor && context.programAuthor.entityType == \""
                            + escapeCedarString pc.PrincipalType
                            + "\""

                    match pc.Ceiling with
                    | EffectCeiling.Unbounded -> ()
                    | EffectCeiling.Bounded permitted ->
                        let permittedSet = Set.ofList permitted

                        let exceedingActions =
                            normDoc.Actions
                            |> List.filter (fun ap ->
                                ap.Classes |> List.exists (fun c -> not (permittedSet.Contains c)))
                            |> List.map (fun ap -> ap.ActionId)

                        if not exceedingActions.IsEmpty then
                            cedarStatements.Add(
                                renderStatement
                                    [ "id", normDoc.PolicyId + "-forbid-principal-ceiling-" + string idx ]
                                    "forbid"
                                    pScope
                                    (formatActionScope ns exceedingActions)
                                    "resource" [] []
                            )

                            cedarStatements.Add(
                                renderStatement
                                    [ "id", normDoc.PolicyId + "-forbid-author-ceiling-" + string idx ]
                                    "forbid"
                                    "principal"
                                    (formatActionScope ns exceedingActions)
                                    "resource" [ authorCond ] []
                            )

                    if not pc.RequireApprovalClasses.IsEmpty then
                        hasApprovalMapping <- true
                        let reqSet = Set.ofList pc.RequireApprovalClasses

                        let approvalActions =
                            normDoc.Actions
                            |> List.filter (fun ap -> ap.Classes |> List.exists reqSet.Contains)
                            |> List.map (fun ap -> ap.ActionId)

                        if not approvalActions.IsEmpty then
                            let grantCond =
                                "context has " + approvalAttr + " && context." + approvalAttr + " == true"

                            cedarStatements.Add(
                                renderStatement
                                    [
                                        "id", normDoc.PolicyId + "-approval-principal-" + string idx
                                        "advice", "needs-approval"
                                    ]
                                    "forbid"
                                    pScope
                                    (formatActionScope ns approvalActions)
                                    "resource" [] [ grantCond ]
                            )

                            cedarStatements.Add(
                                renderStatement
                                    [
                                        "id", normDoc.PolicyId + "-approval-author-" + string idx
                                        "advice", "needs-approval"
                                    ]
                                    "forbid"
                                    "principal"
                                    (formatActionScope ns approvalActions)
                                    "resource" [ authorCond ] [ grantCond ]
                            ))

                // 5. Document-level & action-level NeedsApproval forbid-unless-grant rules
                let hostApprovalSet = Set.ofList normDoc.RequireApprovalClasses

                if not normDoc.RequireApprovalClasses.IsEmpty then
                    hasApprovalMapping <- true

                let hostOrActionApprovalActions =
                    normDoc.Actions
                    |> List.filter (fun ap ->
                        ap.RequireApproval || (ap.Classes |> List.exists hostApprovalSet.Contains))
                    |> List.map (fun ap -> ap.ActionId)

                if not hostOrActionApprovalActions.IsEmpty then
                    hasApprovalMapping <- true

                    let grantCond =
                        "context has " + approvalAttr + " && context." + approvalAttr + " == true"

                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-approval-actions"; "advice", "needs-approval" ]
                            "forbid"
                            "principal"
                            (formatActionScope ns hostOrActionApprovalActions)
                            "resource" [] [ grantCond ]
                    )

                if hasApprovalMapping then
                    addDivergence
                        CedarDivergenceKind.NeedsApprovalMappedToForbidOrAdvice
                        normDoc.PolicyId
                        ("Three-way NeedsApproval(previewDigest) has no native third verdict in two-way Cedar or Dogwood; exported forbid rules carry @advice(\"needs-approval\") and block execution unless context."
                         + approvalAttr
                         + " == true (verified single-use digest-bound grant).")

                // 6. Document-level egress forbid rules
                if not normDoc.Egress.AllowLocal then
                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-forbid-egress-local" ]
                            "forbid"
                            "principal"
                            "action"
                            "resource" [ "context has destinationKind && context.destinationKind == \"local\"" ] []
                    )

                if not normDoc.Egress.AllowNonNetwork then
                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-forbid-egress-non-network" ]
                            "forbid"
                            "principal"
                            "action"
                            "resource" [ "context has destinationKind && context.destinationKind == \"nonNetwork\"" ] []
                    )

                if not normDoc.Egress.AllowAnyOrigin then
                    let remoteRuleExprs =
                        normDoc.Egress.Rules
                        |> List.choose (fun rule ->
                            if rule.Actions.IsEmpty then
                                None
                            else
                                match rule.Origin with
                                | DestinationPattern.Local -> None
                                | origin ->
                                    let actMatch =
                                        if List.contains EgressPolicy.AnyAction rule.Actions then
                                            "true"
                                        else
                                            formatActionScope ns rule.Actions

                                    let hostMatch = renderDestinationPattern origin

                                    Some(
                                        if actMatch = "true" then
                                            hostMatch
                                        else
                                            "(" + actMatch + " && " + hostMatch + ")"
                                    ))

                    let unlessRemote =
                        match remoteRuleExprs with
                        | [] -> []
                        | exprs -> [ String.concat " || " exprs ]

                    cedarStatements.Add(
                        renderStatement
                            [ "id", normDoc.PolicyId + "-forbid-egress-remote" ]
                            "forbid"
                            "principal"
                            "action"
                            "resource"
                            [ "context has destinationKind && context.destinationKind == \"remote\"" ]
                            unlessRemote
                    )

                // 7. Windowed limits: pre-projected counters in Cedar, sliding history windows in Dogwood
                let statelessAndNonWindowCedar = ResizeArray<string>(cedarStatements)

                for ap in normDoc.Actions do
                    let actLit = formatActionLiteral ns ap.ActionId

                    for clause in ap.Clauses do
                        match clause with
                        | PolicyClause.CountPerWindow(clauseId, maxCount, windowTicks) ->
                            let cidIdent = sanitizeIdentifier clauseId

                            addDivergence
                                CedarDivergenceKind.FixedVsSlidingWindowStrictness
                                (ap.ActionId + ":" + clauseId)
                                ("Fixed-window countPerWindow '"
                                 + clauseId
                                 + "' ("
                                 + string maxCount
                                 + " per "
                                 + string windowTicks
                                 + " ticks) runs in constant space in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters."
                                 + cidIdent
                                 + ", while Dogwood enforces a sliding history window of length "
                                 + string windowTicks
                                 + " (strictly at least as tight as fixed windows).")

                            cedarStatements.Add(
                                renderStatement
                                    [ "id", normDoc.PolicyId + "-window-count-" + clauseId ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && context has windowCounters && context.windowCounters has \""
                                        + escapeCedarString clauseId
                                        + "\" && context.windowCounters."
                                        + cidIdent
                                        + ".activeCount + 1 <= "
                                        + string maxCount
                                    ]
                            )

                            dogwoodOnlyStatements.Add(
                                renderStatement
                                    [
                                        "id", normDoc.PolicyId + "-dogwood-count-" + clauseId
                                        "window", "sliding:" + string windowTicks
                                    ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && history.window("
                                        + string windowTicks
                                        + ").count("
                                        + actLit
                                        + ") + 1 <= "
                                        + string maxCount
                                    ]
                            )

                        | PolicyClause.QuantityPerWindow(clauseId, arg, maxQuantity, windowTicks) ->
                            let cidIdent = sanitizeIdentifier clauseId
                            let hasExpr, valExpr = argAccess ap.ActionId arg

                            addDivergence
                                CedarDivergenceKind.FixedVsSlidingWindowStrictness
                                (ap.ActionId + ":" + clauseId)
                                ("Fixed-window quantityPerWindow '"
                                 + clauseId
                                 + "' ("
                                 + string maxQuantity
                                 + " of '"
                                 + arg
                                 + "' per "
                                 + string windowTicks
                                 + " ticks) runs in constant space in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters."
                                 + cidIdent
                                 + ", while Dogwood enforces a sliding history sum over window "
                                 + string windowTicks
                                 + " (strictly at least as tight as fixed windows).")

                            cedarStatements.Add(
                                renderStatement
                                    [ "id", normDoc.PolicyId + "-window-quantity-" + clauseId ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && context has windowCounters && context.windowCounters has \""
                                        + escapeCedarString clauseId
                                        + "\" && ((! ("
                                        + hasExpr
                                        + ") && context.windowCounters."
                                        + cidIdent
                                        + ".activeQuantity <= "
                                        + string maxQuantity
                                        + ") || ("
                                        + hasExpr
                                        + " && "
                                        + valExpr
                                        + " >= 0 && context.windowCounters."
                                        + cidIdent
                                        + ".activeQuantity + "
                                        + valExpr
                                        + " <= "
                                        + string maxQuantity
                                        + "))"
                                    ]
                            )

                            dogwoodOnlyStatements.Add(
                                renderStatement
                                    [
                                        "id", normDoc.PolicyId + "-dogwood-quantity-" + clauseId
                                        "window", "sliding:" + string windowTicks
                                    ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && ((! ("
                                        + hasExpr
                                        + ") && history.window("
                                        + string windowTicks
                                        + ").sum("
                                        + actLit
                                        + ", \""
                                        + escapeCedarString arg
                                        + "\") <= "
                                        + string maxQuantity
                                        + ") || ("
                                        + hasExpr
                                        + " && "
                                        + valExpr
                                        + " >= 0 && history.window("
                                        + string windowTicks
                                        + ").sum("
                                        + actLit
                                        + ", \""
                                        + escapeCedarString arg
                                        + "\") + "
                                        + valExpr
                                        + " <= "
                                        + string maxQuantity
                                        + "))"
                                    ]
                            )

                        | PolicyClause.MinDwell(clauseId, minTicks) ->
                            let cidIdent = sanitizeIdentifier clauseId

                            addDivergence
                                CedarDivergenceKind.FixedVsSlidingWindowStrictness
                                (ap.ActionId + ":" + clauseId)
                                ("MinDwell '"
                                 + clauseId
                                 + "' ("
                                 + string minTicks
                                 + " ticks) uses a single lastAt timestamp in Fuaran.Policy; stateless Cedar requires pre-projected context.windowCounters."
                                 + cidIdent
                                 + ", while Dogwood queries history.last("
                                 + ap.ActionId
                                 + ").timestamp.")

                            cedarStatements.Add(
                                renderStatement
                                    [ "id", normDoc.PolicyId + "-window-dwell-" + clauseId ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && (!(context has windowCounters && context.windowCounters has \""
                                        + escapeCedarString clauseId
                                        + "\" && context.windowCounters."
                                        + cidIdent
                                        + " has lastAt) || context.now - context.windowCounters."
                                        + cidIdent
                                        + ".lastAt >= "
                                        + string minTicks
                                        + ")"
                                    ]
                            )

                            dogwoodOnlyStatements.Add(
                                renderStatement
                                    [
                                        "id", normDoc.PolicyId + "-dogwood-dwell-" + clauseId
                                        "window", "dwell:" + string minTicks
                                    ]
                                    "forbid"
                                    "principal"
                                    ("action == " + actLit)
                                    "resource" [] [
                                        "context has now && (!history.last("
                                        + actLit
                                        + ").exists() || context.now - history.last("
                                        + actLit
                                        + ").timestamp >= "
                                        + string minTicks
                                        + ")"
                                    ]
                            )

                        | _ -> ()

                let divList = List.ofSeq divergences

                let buildHeader (targetLang: string) =
                    let baseLines = [
                        "// Target: " + targetLang + " (one-way export from Fuaran.Policy)"
                        "// PolicyId: " + normDoc.PolicyId
                        "// PolicyHash: " + policyHash.Value
                    ]

                    let divLines =
                        divList
                        |> List.map (fun d ->
                            "// Divergence [" + divergenceTag d.Kind + "] (" + d.Target + "): " + d.Summary)

                    String.concat "\n" (baseLines @ divLines)

                let cedarBody = String.concat "\n\n" (List.ofSeq cedarStatements)

                let dogwoodAllStatements =
                    (List.ofSeq statelessAndNonWindowCedar) @ (List.ofSeq dogwoodOnlyStatements)

                let dogwoodBody = String.concat "\n\n" dogwoodAllStatements

                {
                    PolicyId = normDoc.PolicyId
                    PolicyHash = policyHash
                    CedarText = buildHeader "AWS Cedar" + "\n\n" + cedarBody + "\n"
                    DogwoodText = buildHeader "Dogwood" + "\n\n" + dogwoodBody + "\n"
                    CedarStatementCount = cedarStatements.Count
                    DogwoodStatementCount = dogwoodAllStatements.Length
                    Divergences = divList
                }))

    /// Export a `PolicyDocument` to AWS Cedar and Dogwood text using `CedarExportOptions.defaults`.
    let export (document: PolicyDocument) : Result<CedarExportResult, string> =
        exportWith CedarExportOptions.defaults document

    // =========================================================================
    //  Structural AWS Cedar / Dogwood Policy Syntax Validator
    // =========================================================================

    type private CToken =
        | TAt
        | TIdent of string
        | TStr of string
        | TInt of string
        | TLParen
        | TRParen
        | TLBrace
        | TRBrace
        | TLBracket
        | TRBracket
        | TComma
        | TSemi
        | TColonColon
        | TDot
        | TOp of string

    let private tokenizeCedar (text: string) : Result<CToken list, string> =
        if isNull text then
            Error "Cedar policy text is null"
        else
            let tokens = ResizeArray<CToken>()
            let n = text.Length
            let mutable i = 0
            let mutable err: string option = None

            while i < n && err.IsNone do
                let c = text.[i]

                if Char.IsWhiteSpace c then
                    i <- i + 1
                elif c = '/' && i + 1 < n && text.[i + 1] = '/' then
                    i <- i + 2

                    while i < n && text.[i] <> '\n' do
                        i <- i + 1
                elif c = '@' then
                    tokens.Add TAt
                    i <- i + 1
                elif c = '(' then
                    tokens.Add TLParen
                    i <- i + 1
                elif c = ')' then
                    tokens.Add TRParen
                    i <- i + 1
                elif c = '{' then
                    tokens.Add TLBrace
                    i <- i + 1
                elif c = '}' then
                    tokens.Add TRBrace
                    i <- i + 1
                elif c = '[' then
                    tokens.Add TLBracket
                    i <- i + 1
                elif c = ']' then
                    tokens.Add TRBracket
                    i <- i + 1
                elif c = ',' then
                    tokens.Add TComma
                    i <- i + 1
                elif c = ';' then
                    tokens.Add TSemi
                    i <- i + 1
                elif c = ':' && i + 1 < n && text.[i + 1] = ':' then
                    tokens.Add TColonColon
                    i <- i + 2
                elif c = '.' then
                    tokens.Add TDot
                    i <- i + 1
                elif c = '"' then
                    let sb = Text.StringBuilder()
                    i <- i + 1
                    let mutable closed = false

                    while i < n && not closed && err.IsNone do
                        let sc = text.[i]

                        if sc = '"' then
                            closed <- true
                            i <- i + 1
                        elif sc = '\\' then
                            if i + 1 >= n then
                                err <- Some "unterminated escape in string literal"
                            else
                                let esc = text.[i + 1]

                                match esc with
                                | '\\'
                                | '"'
                                | 'n'
                                | 'r'
                                | 't'
                                | '0'
                                | '*' ->
                                    sb.Append esc |> ignore
                                    i <- i + 2
                                | 'u' ->
                                    if i + 3 < n && text.[i + 2] = '{' then
                                        let mutable k = i + 3

                                        while k < n && text.[k] <> '}' do
                                            k <- k + 1

                                        if k < n && k > i + 3 then
                                            i <- k + 1
                                        else
                                            err <- Some "malformed \\u{...} escape in string literal"
                                    else
                                        err <- Some "expected '{' after \\u in Cedar string literal"
                                | other -> err <- Some("unsupported string escape '\\" + string other + "'")
                        elif sc = '\n' || sc = '\r' then
                            err <- Some "unescaped newline inside string literal"
                        else
                            sb.Append sc |> ignore
                            i <- i + 1

                    if not closed && err.IsNone then
                        err <- Some "unterminated string literal"
                    elif err.IsNone then
                        tokens.Add(TStr(sb.ToString()))
                elif isAsciiDigit c || (c = '-' && i + 1 < n && isAsciiDigit text.[i + 1]) then
                    let start = i

                    if c = '-' then
                        i <- i + 1

                    while i < n && isAsciiDigit text.[i] do
                        i <- i + 1

                    tokens.Add(TInt(text.Substring(start, i - start)))
                elif isIdentStart c then
                    let start = i
                    i <- i + 1

                    while i < n && isIdentContinue text.[i] do
                        i <- i + 1

                    tokens.Add(TIdent(text.Substring(start, i - start)))
                elif
                    i + 1 < n
                    && (let two = text.Substring(i, 2)
                        two = "&&" || two = "||" || two = "==" || two = "!=" || two = "<=" || two = ">=")
                then
                    tokens.Add(TOp(text.Substring(i, 2)))
                    i <- i + 2
                elif c = '!' || c = '<' || c = '>' || c = '+' || c = '-' then
                    tokens.Add(TOp(string c))
                    i <- i + 1
                else
                    err <- Some("unexpected character '" + string c + "' at offset " + string i)

            match err with
            | Some e -> Error e
            | None -> Ok(List.ofSeq tokens)

    let private splitTopLevelScope (tokens: CToken list) : Result<CToken list * CToken list * CToken list, string> =
        let rec loop depth (current: CToken list) (parts: CToken list list) rem =
            match rem with
            | [] ->
                if depth <> 0 then
                    Error "unbalanced brackets inside policy scope header"
                else
                    let allParts = List.rev (List.rev current :: parts)

                    match allParts with
                    | [ p; a; r ] -> Ok(p, a, r)
                    | _ ->
                        Error(
                            "policy scope header must contain exactly 3 comma-separated clauses (principal, action, resource), got "
                            + string allParts.Length
                        )
            | TLParen :: rest -> loop (depth + 1) (TLParen :: current) parts rest
            | TRParen :: rest ->
                if depth <= 0 then
                    Error "unexpected ')' in scope clause"
                else
                    loop (depth - 1) (TRParen :: current) parts rest
            | TLBracket :: rest -> loop (depth + 1) (TLBracket :: current) parts rest
            | TRBracket :: rest ->
                if depth <= 0 then
                    Error "unexpected ']' in scope clause"
                else
                    loop (depth - 1) (TRBracket :: current) parts rest
            | TComma :: rest when depth = 0 -> loop 0 [] (List.rev current :: parts) rest
            | tok :: rest -> loop depth (tok :: current) parts rest

        loop 0 [] [] tokens

    let private validateEntityTypeAndOptionalId (rem: CToken list) : Result<CToken list, string> =
        let rec readPath afterIdent tokens =
            match tokens with
            | TColonColon :: TIdent _ :: rest when afterIdent -> readPath true rest
            | TColonColon :: TStr _ :: rest when afterIdent -> Ok(true, rest)
            | _ -> Ok(false, tokens)

        match rem with
        | TIdent _ :: rest -> readPath true rest |> Result.map snd
        | _ -> Error "expected Cedar entity type identifier"

    let private validateScopeClause (expectedVar: string) (clauseTokens: CToken list) : Result<unit, string> =
        match clauseTokens with
        | [] -> Error("empty " + expectedVar + " scope clause")
        | TIdent v :: rest when v = expectedVar ->
            match rest with
            | [] -> Ok()
            | TOp "==" :: entityTokens ->
                validateEntityTypeAndOptionalId entityTokens
                |> Result.bind (fun leftover ->
                    if leftover.IsEmpty then
                        Ok()
                    else
                        Error("unexpected trailing tokens in " + expectedVar + " == scope clause"))
            | TIdent "is" :: typeTokens ->
                validateEntityTypeAndOptionalId typeTokens
                |> Result.bind (fun leftover ->
                    if leftover.IsEmpty then
                        Ok()
                    else
                        Error("unexpected trailing tokens in " + expectedVar + " is scope clause"))
            | TIdent "in" :: TLBracket :: listTokens ->
                let rec parseEntities acc =
                    validateEntityTypeAndOptionalId acc
                    |> Result.bind (fun afterEnt ->
                        match afterEnt with
                        | [ TRBracket ] -> Ok()
                        | TComma :: more -> parseEntities more
                        | _ -> Error("malformed entity list in " + expectedVar + " in [...] scope clause"))

                parseEntities listTokens
            | TIdent "in" :: entityTokens ->
                validateEntityTypeAndOptionalId entityTokens
                |> Result.bind (fun leftover ->
                    if leftover.IsEmpty then
                        Ok()
                    else
                        Error("unexpected trailing tokens in " + expectedVar + " in scope clause"))
            | _ -> Error("unsupported scope constraint on " + expectedVar)
        | _ -> Error("scope clause must start with '" + expectedVar + "'")

    let private validateBalancedExpression (exprTokens: CToken list) : Result<unit, string> =
        if exprTokens.IsEmpty then
            Error "condition block expression cannot be empty"
        else
            let rec check (stack: char list) rem =
                match rem with
                | [] ->
                    if stack.IsEmpty then
                        Ok()
                    else
                        Error "unbalanced parentheses or brackets inside condition block"
                | TLParen :: rest -> check (')' :: stack) rest
                | TLBracket :: rest -> check (']' :: stack) rest
                | TLBrace :: rest -> check ('}' :: stack) rest
                | TRParen :: rest ->
                    match stack with
                    | ')' :: tail -> check tail rest
                    | _ -> Error "mismatched ')' inside condition block"
                | TRBracket :: rest ->
                    match stack with
                    | ']' :: tail -> check tail rest
                    | _ -> Error "mismatched ']' inside condition block"
                | TRBrace :: rest ->
                    match stack with
                    | '}' :: tail -> check tail rest
                    | _ -> Error "mismatched '}' inside condition block"
                | TSemi :: _ -> Error "unexpected ';' inside condition block"
                | _ :: rest -> check stack rest

            check [] exprTokens

    /// Validate that `policyText` consists of one or more syntactically well-formed Cedar / Dogwood statements, returning the statement count.
    let validateCedarSyntax (policyText: string) : Result<int, string> =
        tokenizeCedar policyText
        |> Result.bind (fun allTokens ->
            let rec parseAnnotations (seen: Set<string>) tokens =
                match tokens with
                | TAt :: TIdent name :: TLParen :: TStr _ :: TRParen :: rest ->
                    if reservedKeywords.Contains name then
                        Error("annotation name '@" + name + "' cannot be a reserved keyword")
                    elif seen.Contains name then
                        Error("duplicate annotation '@" + name + "' on policy statement")
                    else
                        parseAnnotations (seen.Add name) rest
                | TAt :: _ -> Error "malformed policy annotation (expected @ident(\"...\"))"
                | _ -> Ok tokens

            let rec readUntilMatchingParen depth acc tokens =
                match tokens with
                | [] -> Error "unterminated '(' in policy scope header"
                | TLParen :: rest -> readUntilMatchingParen (depth + 1) (TLParen :: acc) rest
                | TRParen :: rest when depth = 0 -> Ok(List.rev acc, rest)
                | TRParen :: rest -> readUntilMatchingParen (depth - 1) (TRParen :: acc) rest
                | tok :: rest -> readUntilMatchingParen depth (tok :: acc) rest

            let rec readUntilMatchingBrace depth acc tokens =
                match tokens with
                | [] -> Error "unterminated '{' in policy condition block"
                | TLBrace :: rest -> readUntilMatchingBrace (depth + 1) (TLBrace :: acc) rest
                | TRBrace :: rest when depth = 0 -> Ok(List.rev acc, rest)
                | TRBrace :: rest -> readUntilMatchingBrace (depth - 1) (TRBrace :: acc) rest
                | tok :: rest -> readUntilMatchingBrace depth (tok :: acc) rest

            let rec parseConditions tokens =
                match tokens with
                | TIdent kw :: TLBrace :: rest when kw = "when" || kw = "unless" ->
                    readUntilMatchingBrace 0 [] rest
                    |> Result.bind (fun (body, afterBrace) ->
                        validateBalancedExpression body
                        |> Result.bind (fun () -> parseConditions afterBrace))
                | TSemi :: rest -> Ok rest
                | _ -> Error "expected 'when { ... }', 'unless { ... }', or ';' after policy scope"

            let rec parseStatements count tokens =
                match tokens with
                | [] ->
                    if count = 0 then
                        Error "policy text contains zero statements"
                    else
                        Ok count
                | _ ->
                    parseAnnotations Set.empty tokens
                    |> Result.bind (fun afterAnnots ->
                        match afterAnnots with
                        | TIdent effectKw :: TLParen :: afterLParen when effectKw = "permit" || effectKw = "forbid" ->
                            readUntilMatchingParen 0 [] afterLParen
                            |> Result.bind (fun (scopeTokens, afterScope) ->
                                splitTopLevelScope scopeTokens
                                |> Result.bind (fun (pClause, aClause, rClause) ->
                                    validateScopeClause "principal" pClause
                                    |> Result.bind (fun () ->
                                        validateScopeClause "action" aClause
                                        |> Result.bind (fun () ->
                                            validateScopeClause "resource" rClause
                                            |> Result.bind (fun () ->
                                                parseConditions afterScope
                                                |> Result.bind (fun remaining ->
                                                    parseStatements (count + 1) remaining))))))
                        | _ -> Error "expected 'permit (' or 'forbid (' at start of policy statement")

            parseStatements 0 allTokens)
