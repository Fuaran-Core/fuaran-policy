// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.UnitTests

open System
open Fuaran.Core
open Fuaran.Policy
open Fuaran.Policy.Tests.Check

let private defaultSchemeFloor (url: string) : string option =
    let trimmed = url.Trim()

    if
        trimmed.ToLowerInvariant().StartsWith "javascript:"
        || trimmed.ToLowerInvariant().StartsWith "data:"
    then
        None
    else
        Some trimmed

let cases: Case list = [
    case "RequestDestination.classifyUrl defends against last-@ credential confusion and strips query paths"
    <| fun expect ->
        let confused =
            RequestDestination.classifyUrl
                defaultSchemeFloor
                "https://trusted.example@EVIL.EXAMPLE.:8443/exfiltrate?secret=token123"

        equal
            expect
            "credential-confusion URL resolves to actual authority host"
            (RequestDestination.Remote "evil.example")
            confused

        equal expect "describe omits path and query" "evil.example" (RequestDestination.describe confused)

        let backslashAuthority =
            RequestDestination.classifyUrl defaultSchemeFloor "https:\\\\api.example.com\\v1"

        equal expect "backslash authority normalized" (RequestDestination.Remote "api.example.com") backslashAuthority

        let ipv6 =
            RequestDestination.classifyUrl defaultSchemeFloor "https://[2001:DB8::1]:443/status"

        equal expect "bracketed IPv6 literal preserved" (RequestDestination.Remote "[2001:db8::1]") ipv6

        let relative =
            RequestDestination.classifyUrl defaultSchemeFloor "/orders/42?tab=items"

        equal expect "relative route is Local" RequestDestination.Local relative

        let protoRelative =
            RequestDestination.classifyUrl defaultSchemeFloor "//attacker.example/path"

        equal expect "protocol-relative URL fails closed as Rejected" RequestDestination.Rejected protoRelative

        let dangerousScheme =
            RequestDestination.classifyUrl defaultSchemeFloor "javascript:alert(1)"

        equal expect "rejected scheme floor maps to Rejected" RequestDestination.Rejected dangerousScheme

        let hostless =
            RequestDestination.classifyUrl defaultSchemeFloor "https:///missing-host"

        equal expect "hostless network scheme maps to Rejected" RequestDestination.Rejected hostless

        let mailto =
            RequestDestination.classifyUrl defaultSchemeFloor "mailto:ops@example.com"

        equal expect "mailto maps to NonNetwork" (RequestDestination.NonNetwork "mailto") mailto

    case "64-bit extreme timestamps and 18-digit saturating quantities never wrap around"
    <| fun expect ->
        let policy: PolicyDocument = {
            FormatVersion = 1
            PolicyId = "extreme-int64"
            PermitUndeclared = false
            HostCeiling = EffectCeiling.Unbounded
            RequireApprovalClasses = []
            PrincipalCeilings = []
            Egress = EgressPolicy.denyNonLocal
            Actions = [
                {
                    ActionId = "meter.record"
                    Classes = [ "meter.write" ]
                    RequireApproval = false
                    Clauses = [
                        PolicyClause.MinDwell("extreme-dwell", 100)
                        PolicyClause.QuantityPerWindow("extreme-qty", "units", 9007199254740991L, 1000)
                    ]
                }
            ]
        }

        let nearMaxRequest: PolicyRequest = {
            Principal = { EntityType = "Sensor"; Id = "s1" }
            Action = { Id = "meter.record"; Classes = [] }
            Resource = { EntityType = "Meter"; Id = "m1" }
            Context = {
                Arguments = JObj [ "units", JStr "999999999999999999" ]
                Destination = RequestDestination.Absent
                PayloadBytes = 16
                Now = Some Int64.MaxValue
                ProgramAuthor = None
            }
            WindowCounters =
                Map.ofList [
                    "extreme-dwell",
                    {
                        WindowCounter.empty with
                            LastAt = Some(Int64.MaxValue - 50L)
                    }
                ]
            Grant = None
            ConsumedGrantIds = Set.empty
        }

        equal
            expect
            "near-Int64.MaxValue dwell refuses without overflow"
            (Some "within-dwell")
            (match PolicyEvaluator.evaluate policy nearMaxRequest with
             | PolicyVerdict.Deny g -> Some g.Code
             | _ -> None)

        let hugeQtyRequest = {
            nearMaxRequest with
                WindowCounters =
                    Map.ofList [
                        "extreme-dwell",
                        {
                            WindowCounter.empty with
                                LastAt = Some Int64.MinValue
                        }
                    ]
        }

        equal
            expect
            "18-digit canonical string quantity above maxQuantity refuses without wraparound"
            (Some "quantity-over-window")
            (match PolicyEvaluator.evaluate policy hugeQtyRequest with
             | PolicyVerdict.Deny g -> Some g.Code
             | _ -> None)

    case "PolicyVerdict lattice laws and Fuaran.Core RegistryPolicy integration via toCoreGate"
    <| fun expect ->
        let allow = PolicyVerdict.Allow

        let approvalA =
            PolicyVerdict.NeedsApproval "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

        let approvalB =
            PolicyVerdict.NeedsApproval "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

        let denyA = PolicyVerdict.deny "first-deny" "First refusal"
        let denyB = PolicyVerdict.deny "second-deny" "Second refusal"

        equal expect "Allow is identity of join (left)" approvalA (PolicyVerdict.join allow approvalA)
        equal expect "Allow is identity of join (right)" approvalA (PolicyVerdict.join approvalA allow)
        equal expect "Deny absorbs NeedsApproval" denyA (PolicyVerdict.join approvalA denyA)

        equal
            expect
            "join keeps left verdict on equal NeedsApproval rank"
            approvalA
            (PolicyVerdict.join approvalA approvalB)

        equal expect "join keeps left verdict on equal Deny rank" denyA (PolicyVerdict.join denyA denyB)

        let policy: PolicyDocument = {
            FormatVersion = 1
            PolicyId = "core-seam-policy"
            PermitUndeclared = false
            HostCeiling = EffectCeiling.Bounded [ "read"; "write" ]
            RequireApprovalClasses = [ "write" ]
            PrincipalCeilings = []
            Egress = EgressPolicy.denyNonLocal
            Actions = [
                {
                    ActionId = "doc.read"
                    Classes = [ "read" ]
                    RequireApproval = false
                    Clauses = []
                }
                {
                    ActionId = "doc.write"
                    Classes = [ "write" ]
                    RequireApproval = true
                    Clauses = [ PolicyClause.ByteCeiling 512 ]
                }
            ]
        }

        let gate =
            PolicyEvaluator.toCoreGate<EntityRef, string, int> policy (fun principal actionId payloadBytes -> {
                Principal = principal
                Action = { Id = actionId; Classes = [] }
                Resource = {
                    EntityType = "Document"
                    Id = "doc-1"
                }
                Context = {
                    Arguments = JObj []
                    Destination = RequestDestination.Local
                    PayloadBytes = payloadBytes
                    Now = None
                    ProgramAuthor = None
                }
                WindowCounters = Map.empty
                Grant = None
                ConsumedGrantIds = Set.empty
            })

        let regPolicy = RegistryPolicy.none |> RegistryPolicy.withGate gate
        let alice = { EntityType = "User"; Id = "alice" }

        equal
            expect
            "Core RegistryPolicy admits doc.read"
            PolicyDecision.Allow
            (RegistryPolicy.decide regPolicy alice "doc.read" 64)

        equal
            expect
            "Core RegistryPolicy holds doc.write for approval within byte ceiling"
            PolicyDecision.NeedsApproval
            (RegistryPolicy.decide regPolicy alice "doc.write" 256)

        let overCeilingDecision = RegistryPolicy.decide regPolicy alice "doc.write" 1024

        equal
            expect
            "Core RegistryPolicy denies doc.write above byte ceiling"
            2
            (PolicyDecision.rank overCeilingDecision)

        equal expect "Core Grant never lifts Deny" overCeilingDecision (PolicyDecision.lifted true overCeilingDecision)

    case "PolicyHash.tryParse enforces scheme prefix and 64 lowercase hexadecimal digits"
    <| fun expect ->
        let valid = "fuaran-policy-sha256-v1:" + String.replicate 64 "a"
        let parsed = PolicyHash.tryParse valid |> ok "valid PolicyHash"
        equal expect "PolicyHash.value round-trip" valid (PolicyHash.value parsed)
        equal expect "PolicyHash.Hex extracts 64 hex chars" (String.replicate 64 "a") parsed.Hex

        isError
            expect
            "uppercase hex rejected"
            (PolicyHash.tryParse ("fuaran-policy-sha256-v1:" + String.replicate 64 "A"))

        isError expect "wrong prefix rejected" (PolicyHash.tryParse ("sha256:" + String.replicate 64 "a"))
        isError expect "short hex rejected" (PolicyHash.tryParse ("fuaran-policy-sha256-v1:" + String.replicate 63 "a"))
]
