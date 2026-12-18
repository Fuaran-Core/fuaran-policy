// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.CedarExportTests

open Fuaran.Core
open Fuaran.Policy
open Fuaran.Policy.Tests.Check

let internal goldenChillerPolicy: PolicyDocument = {
    FormatVersion = 1
    PolicyId = "device-chiller-envelope"
    PermitUndeclared = false
    HostCeiling = EffectCeiling.Bounded [ "actuator.write"; "sensor.read" ]
    RequireApprovalClasses = []
    PrincipalCeilings = [
        {
            PrincipalType = "Technician"
            PrincipalId = None
            Ceiling = EffectCeiling.Bounded [ "sensor.read" ]
            RequireApprovalClasses = []
        }
    ]
    Egress = EgressPolicy.denyNonLocal
    Actions = [
        {
            ActionId = "chiller.readTemp"
            Classes = [ "sensor.read" ]
            RequireApproval = false
            Clauses = [ PolicyClause.Label "telemetry-safe" ]
        }
        {
            ActionId = "chiller.setSetpoint"
            Classes = [ "actuator.write" ]
            RequireApproval = false
            Clauses = [
                PolicyClause.Required "setpointMilliC"
                PolicyClause.AtLeast("setpointMilliC", -30000L)
                PolicyClause.AtMost("setpointMilliC", 8000L)
                PolicyClause.ByteCeiling 256
                PolicyClause.MinDwell("setpoint-dwell", 5000)
                PolicyClause.CountPerWindow("setpoint-rate", 6, 60000)
            ]
        }
    ]
}

let internal goldenGatewayPolicy: PolicyDocument = {
    FormatVersion = 1
    PolicyId = "outbound-transfer-gateway"
    PermitUndeclared = false
    HostCeiling = EffectCeiling.Bounded [ "files.read"; "finance.transfer"; "webhook.egress" ]
    RequireApprovalClasses = [ "finance.transfer" ]
    PrincipalCeilings = [
        {
            PrincipalType = "Agent"
            PrincipalId = Some "planner-1"
            Ceiling = EffectCeiling.Bounded [ "files.read"; "finance.transfer"; "webhook.egress" ]
            RequireApprovalClasses = [ "webhook.egress" ]
        }
    ]
    Egress = {
        AllowAnyOrigin = false
        AllowLocal = true
        AllowNonNetwork = false
        Rules = [
            {
                Origin = DestinationPattern.ExactHost "ledger.example.com"
                Actions = [ "payments.transfer" ]
            }
            {
                Origin = DestinationPattern.HostSuffix "hooks.example.com"
                Actions = [ "webhook.dispatch" ]
            }
        ]
    }
    Actions = [
        {
            ActionId = "files.fetch"
            Classes = [ "files.read" ]
            RequireApproval = false
            Clauses = [
                PolicyClause.Required "path"
                PolicyClause.AllowPrefix("path", [ "/srv/reports/"; "/srv/public" ])
                PolicyClause.DenyList("format", [ "raw-dump" ])
            ]
        }
        {
            ActionId = "payments.transfer"
            Classes = [ "finance.transfer" ]
            RequireApproval = true
            Clauses = [
                PolicyClause.Required "amountMinor"
                PolicyClause.AllowList("currency", [ "GBP"; "EUR" ])
                PolicyClause.AtLeast("amountMinor", 1L)
                PolicyClause.AtMost("amountMinor", 100000L)
                PolicyClause.Destination [ DestinationPattern.ExactHost "ledger.example.com" ]
                PolicyClause.QuantityPerWindow("hourly-spend", "amountMinor", 250000L, 3600)
            ]
        }
        {
            ActionId = "webhook.dispatch"
            Classes = [ "webhook.egress" ]
            RequireApproval = false
            Clauses = [
                PolicyClause.ByteCeiling 4096
                PolicyClause.Destination [ DestinationPattern.HostSuffix "hooks.example.com" ]
            ]
        }
    ]
}

let private normalizeLineEndings (s: string) : string = s.Replace("\r\n", "\n")

let buildCases (readRepoFile: string -> string) : Case list = [
    case "CedarExport exports golden device chiller policy to valid Cedar and Dogwood with window and error divergences"
    <| fun expect ->
        let exported =
            CedarExport.export goldenChillerPolicy |> ok "export goldenChillerPolicy"

        let cedarCount =
            CedarExport.validateCedarSyntax exported.CedarText
            |> ok "validate chiller Cedar syntax"

        let dogwoodCount =
            CedarExport.validateCedarSyntax exported.DogwoodText
            |> ok "validate chiller Dogwood syntax"

        equal expect "Cedar statement count matches validator" exported.CedarStatementCount cedarCount
        equal expect "Dogwood statement count matches validator" exported.DogwoodStatementCount dogwoodCount

        let kinds = exported.Divergences |> List.map (fun d -> d.Kind) |> Set.ofList

        expect "emits FailClosedErrorsVsCedarSkip" (kinds.Contains CedarDivergenceKind.FailClosedErrorsVsCedarSkip)

        expect
            "emits FixedVsSlidingWindowStrictness"
            (kinds.Contains CedarDivergenceKind.FixedVsSlidingWindowStrictness)

        expect
            "does not emit NeedsApprovalMappedToForbidOrAdvice when no approval rule exists"
            (not (kinds.Contains CedarDivergenceKind.NeedsApprovalMappedToForbidOrAdvice))

        let expectedCedar =
            normalizeLineEndings (readRepoFile "corpus/cedar/device-chiller-envelope.cedar")

        let expectedDogwood =
            normalizeLineEndings (readRepoFile "corpus/cedar/device-chiller-envelope.dogwood")

        equal expect "golden chiller Cedar text" expectedCedar (normalizeLineEndings exported.CedarText)
        equal expect "golden chiller Dogwood text" expectedDogwood (normalizeLineEndings exported.DogwoodText)

    case "CedarExport exports golden approval gateway policy with all 4 divergence classes and golden corpus match"
    <| fun expect ->
        let exported =
            CedarExport.export goldenGatewayPolicy |> ok "export goldenGatewayPolicy"

        let cedarCount =
            CedarExport.validateCedarSyntax exported.CedarText
            |> ok "validate gateway Cedar syntax"

        let dogwoodCount =
            CedarExport.validateCedarSyntax exported.DogwoodText
            |> ok "validate gateway Dogwood syntax"

        equal expect "Cedar statement count" exported.CedarStatementCount cedarCount
        equal expect "Dogwood statement count" exported.DogwoodStatementCount dogwoodCount

        let kinds = exported.Divergences |> List.map (fun d -> d.Kind) |> Set.ofList

        equal
            expect
            "all four divergence classes emitted on gateway policy"
            (Set.ofList [
                CedarDivergenceKind.FailClosedErrorsVsCedarSkip
                CedarDivergenceKind.NeedsApprovalMappedToForbidOrAdvice
                CedarDivergenceKind.FixedVsSlidingWindowStrictness
                CedarDivergenceKind.UnsupportedClauseDetail
            ])
            kinds

        let expectedCedar =
            normalizeLineEndings (readRepoFile "corpus/cedar/outbound-transfer-gateway.cedar")

        let expectedDogwood =
            normalizeLineEndings (readRepoFile "corpus/cedar/outbound-transfer-gateway.dogwood")

        equal expect "golden gateway Cedar text" expectedCedar (normalizeLineEndings exported.CedarText)
        equal expect "golden gateway Dogwood text" expectedDogwood (normalizeLineEndings exported.DogwoodText)

    case "every policy across all corpus suites exports cleanly to syntactically valid Cedar and Dogwood"
    <| fun expect ->
        let manifestVal =
            Canonical.read (readRepoFile "corpus/manifest.json")
            |> Result.mapError DecodeError.describe
            |> ok "read manifest"

        let suiteFiles =
            match manifestVal with
            | JObj fields ->
                match fields |> List.tryFind (fun (k, _) -> k = "suites") with
                | Some(_, JArr items) ->
                    items
                    |> List.choose (function
                        | JStr s -> Some s
                        | _ -> None)
                | _ -> []
            | _ -> []

        let mutable exportedCount = 0

        for suiteFile in suiteFiles do
            let suiteVal =
                Canonical.read (readRepoFile ("corpus/" + suiteFile))
                |> Result.mapError DecodeError.describe
                |> ok ("parse " + suiteFile)

            match suiteVal with
            | JObj fields ->
                match fields |> List.tryFind (fun (k, _) -> k = "policies") with
                | Some(_, JObj pFields) ->
                    for (pid, pv) in pFields do
                        let doc = PolicyCodec.decodeDocument pv |> ok (suiteFile + ":" + pid)

                        let res =
                            CedarExport.exportWith
                                {
                                    CedarExportOptions.defaults with
                                        Namespace = Some "Guard"
                                }
                                doc
                            |> ok ("export " + pid)

                        let cCount =
                            CedarExport.validateCedarSyntax res.CedarText |> ok ("validate Cedar " + pid)

                        let dCount =
                            CedarExport.validateCedarSyntax res.DogwoodText
                            |> ok ("validate Dogwood " + pid)

                        expect (pid + " emits >= 1 Cedar statement") (cCount >= 1)
                        expect (pid + " emits >= 1 Dogwood statement") (dCount >= 1)
                        exportedCount <- exportedCount + 1
                | _ -> ()
            | _ -> ()

        expect "exported every corpus suite policy" (exportedCount >= 5)

    case "CedarExport.validateCedarSyntax rejects malformed Cedar statements"
    <| fun expect ->
        isError expect "empty policy text refused" (CedarExport.validateCedarSyntax "   // comment only\n")

        isError
            expect
            "missing trailing semicolon refused"
            (CedarExport.validateCedarSyntax "permit (principal, action, resource)")

        isError
            expect
            "invalid effect keyword refused"
            (CedarExport.validateCedarSyntax "allow (principal, action, resource);")

        isError
            expect
            "swapped principal/action scope order refused"
            (CedarExport.validateCedarSyntax "permit (action, principal, resource);")

        isError
            expect
            "duplicate annotation on statement refused"
            (CedarExport.validateCedarSyntax "@id(\"a\") @id(\"b\") permit (principal, action, resource);")

        isError
            expect
            "unbalanced condition braces refused"
            (CedarExport.validateCedarSyntax "forbid (principal, action, resource) when { context.x == 1 ;")

    case "PolicyGate.composeSecondary and PolicyEvaluator.evaluateWithSecondary strictly tighten and protect counters"
    <| fun expect ->
        let allowGate: Fuaran.Core.PolicyGate<unit, string, int> =
            Fuaran.Core.PolicyGate.ignoringContext "allow" (fun _ _ -> PolicyDecision.Allow)

        let approvalGate: Fuaran.Core.PolicyGate<unit, string, int> =
            Fuaran.Core.PolicyGate.ignoringContext "approval" (fun _ _ -> PolicyDecision.NeedsApproval)

        let denyGate: Fuaran.Core.PolicyGate<unit, string, int> =
            Fuaran.Core.PolicyGate.ignoringContext "deny" (fun _ _ -> PolicyDecision.deny "cedar-forbid")

        let allowThenApproval = PolicyGate.composeSecondary allowGate approvalGate
        let approvalThenAllow = PolicyGate.composeSecondary approvalGate allowGate
        let approvalThenDeny = PolicyGate.composeSecondary approvalGate denyGate
        let denyThenAllow = PolicyGate.composeSecondary denyGate allowGate

        equal expect "composed gate name" "allow+approval" allowThenApproval.Policy

        equal
            expect
            "Allow + NeedsApproval -> NeedsApproval"
            PolicyDecision.NeedsApproval
            (allowThenApproval.Decide () "a" 1)

        equal
            expect
            "NeedsApproval + Allow never loosens"
            PolicyDecision.NeedsApproval
            (approvalThenAllow.Decide () "a" 1)

        equal expect "NeedsApproval + Deny -> Deny" 2 (PolicyDecision.rank (approvalThenDeny.Decide () "a" 1))
        equal expect "Deny + Allow never loosens" 2 (PolicyDecision.rank (denyThenAllow.Decide () "a" 1))

        // Counter protection when secondary Cedar gate refuses an action primary allowed
        let req: PolicyRequest = {
            Principal = { EntityType = "Operator"; Id = "op-1" }
            Action = {
                Id = "chiller.setSetpoint"
                Classes = []
            }
            Resource = { EntityType = "Chiller"; Id = "c-1" }
            Context = {
                Arguments = JObj [ "setpointMilliC", JInt 2000 ]
                Destination = RequestDestination.Local
                PayloadBytes = 64
                Now = Some 10000L
                ProgramAuthor = None
            }
            WindowCounters = Map.empty
            Grant = None
            ConsumedGrantIds = Set.empty
        }

        let primaryOnly = PolicyEvaluator.evaluateWithCounters goldenChillerPolicy req
        equal expect "primary admits valid chiller setpoint" PolicyVerdict.Allow primaryOnly.Verdict
        expect "primary advances chiller counters" (not primaryOnly.UpdatedCounters.IsEmpty)

        let tightenedByCedar =
            PolicyEvaluator.evaluateWithSecondary
                (fun _ -> PolicyVerdict.deny "cedar-secondary-deny" "Secondary Cedar policy refused.")
                goldenChillerPolicy
                req

        equal expect "secondary Cedar denial tightens Allow to Deny" 2 (PolicyVerdict.rank tightenedByCedar.Verdict)

        equal
            expect
            "secondary Cedar denial leaves window counters untouched"
            Map.empty
            tightenedByCedar.UpdatedCounters
]
