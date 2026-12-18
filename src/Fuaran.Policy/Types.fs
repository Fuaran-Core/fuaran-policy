// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Policy

open Fuaran.Core

/// Content address of a canonical policy document under the `fuaran-policy-sha256-v1` scheme.
type PolicyHash =
    private
    | PolicyHash of string

    /// Full scheme-prefixed content address (`fuaran-policy-sha256-v1:` followed by 64 lowercase hex digits).
    member this.Value =
        let (PolicyHash v) = this
        v

    /// The 64 lowercase hexadecimal SHA-256 digits after the scheme prefix.
    member this.Hex =
        let (PolicyHash v) = this
        v.Substring 24

    override this.ToString() = this.Value

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module PolicyHash =

    /// Canonical scheme identifier for version 1 policy content addresses.
    [<Literal>]
    let Scheme = "fuaran-policy-sha256-v1"

    [<Literal>]
    let internal Prefix = "fuaran-policy-sha256-v1:"

    /// Domain-separation prefix (terminated by NUL) prepended to canonical UTF-8 policy JSON before SHA-256.
    [<Literal>]
    let DomainSeparator = "fuaran-policy-sha256-v1\u0000"

    let private isLowerHex (s: string) : bool =
        s.Length = 64
        && s |> Seq.forall (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

    /// Build a `PolicyHash` from verified 64-character lowercase SHA-256 hex.
    let internal ofVerifiedHex (hex: string) : PolicyHash = PolicyHash(Prefix + hex)

    /// Parse and validate a `fuaran-policy-sha256-v1:` content address string.
    let tryParse (text: string) : Result<PolicyHash, string> =
        if isNull text then
            Error "policy hash is null"
        elif not (text.StartsWith Prefix) then
            Error("policy hash must start with '" + Prefix + "'")
        else
            let hex = text.Substring Prefix.Length

            if isLowerHex hex then
                Ok(PolicyHash text)
            else
                Error "policy hash digest must be 64 lowercase hexadecimal characters"

    /// Render a `PolicyHash` to its canonical string representation.
    let value (hash: PolicyHash) : string = hash.Value

/// Cedar-shaped entity reference (`EntityType::"Id"`).
type EntityRef = { EntityType: string; Id: string }

/// Action identifier and invocation-declared effect classes.
type ActionRef = { Id: string; Classes: string list }

/// Effect-class ceiling for a host or a restricted principal.
[<RequireQualifiedAccess>]
type EffectCeiling =
    /// All effect classes are permitted by this ceiling.
    | Unbounded
    /// Only the listed effect classes are permitted.
    | Bounded of classes: string list

/// Tightening ceiling for a specific principal type (and optional principal identifier).
type PrincipalCeiling = {
    PrincipalType: string
    PrincipalId: string option
    Ceiling: EffectCeiling
    RequireApprovalClasses: string list
}

/// Closed destination-matching vocabulary for egress rules and action destination clauses.
[<RequireQualifiedAccess>]
type DestinationPattern =
    /// Matches same-origin / local destinations (`RequestDestination.Local`).
    | Local
    /// Matches any valid remote network host (`RequestDestination.Remote`).
    | Remote
    /// Matches a single normalized network hostname.
    | ExactHost of host: string
    /// Matches a normalized hostname or any subdomain at a strict `.` label boundary.
    | HostSuffix of suffix: string

/// Document-level positive egress rule granting an origin to named actions (or `*` for all actions).
type EgressRule = {
    Origin: DestinationPattern
    Actions: string list
}

/// Document-level egress baseline applied to every request.
type EgressPolicy = {
    AllowAnyOrigin: bool
    AllowLocal: bool
    AllowNonNetwork: bool
    Rules: EgressRule list
}

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module EgressPolicy =

    /// Action wildcard matching any action identifier in an `EgressRule`.
    [<Literal>]
    let AnyAction = "*"

    /// Default-deny non-local egress baseline: permits local destinations and refuses remote or hostless schemes.
    let denyNonLocal: EgressPolicy = {
        AllowAnyOrigin = false
        AllowLocal = true
        AllowNonNetwork = false
        Rules = []
    }

/// Closed 12-case argument, destination, byte-ceiling, and fixed-window policy clause vocabulary.
[<RequireQualifiedAccess>]
type PolicyClause =
    /// Permits only values listed in `permitted` when `argument` is present.
    | AllowList of argument: string * permitted: string list
    /// Refuses any value listed in `refused` when `argument` is present.
    | DenyList of argument: string * refused: string list
    /// Permits only path values strictly under one of `prefixes` (refusing `..`, empty segments, and NUL).
    | AllowPrefix of argument: string * prefixes: string list
    /// Upper bound on `context.payloadBytes` (inclusive).
    | ByteCeiling of maxBytes: int
    /// Inclusive upper integer bound on `argument` (fail-closed on non-integer or unexpected JSON type).
    | AtMost of argument: string * limit: int64
    /// Inclusive lower integer bound on `argument` (fail-closed on non-integer or unexpected JSON type).
    | AtLeast of argument: string * limit: int64
    /// Requires `argument` to be present with a checkable scalar value.
    | Required of argument: string
    /// Restricts `context.destination` to match at least one pattern in `allowed`.
    | Destination of allowed: DestinationPattern list
    /// Maximum number of admissions within a fixed window of `windowTicks` host clock units.
    | CountPerWindow of clauseId: string * maxCount: int * windowTicks: int
    /// Maximum cumulative non-negative integer sum of `argument` within a fixed window of `windowTicks`.
    | QuantityPerWindow of clauseId: string * argument: string * maxQuantity: int64 * windowTicks: int
    /// Minimum elapsed host clock units between consecutive admissions.
    | MinDwell of clauseId: string * minTicks: int
    /// Informational audit or classification tag carried under the policy content hash.
    | Label of label: string

/// Per-action declaration inside a `PolicyDocument`.
type ActionPolicy = {
    ActionId: string
    Classes: string list
    RequireApproval: bool
    Clauses: PolicyClause list
}

/// Top-level canonical policy document (`formatVersion = 1`).
type PolicyDocument = {
    FormatVersion: int
    PolicyId: string
    PermitUndeclared: bool
    HostCeiling: EffectCeiling
    RequireApprovalClasses: string list
    PrincipalCeilings: PrincipalCeiling list
    Egress: EgressPolicy
    Actions: ActionPolicy list
}

/// Classified destination of an effect or outbound request.
[<RequireQualifiedAccess>]
type RequestDestination =
    /// The action carries no network or scheme destination.
    | Absent
    /// Same-origin or local relative destination.
    | Local
    /// Network destination with extracted hostname.
    | Remote of host: string
    /// Hostless non-network URI scheme (for example `mailto`).
    | NonNetwork of scheme: string
    /// Unparseable URL, rejected scheme, or missing authority host (always fails closed).
    | Rejected

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module RequestDestination =

    let private networkSchemes = Set.ofList [ "http"; "https"; "ftp"; "sftp" ]

    /// Normalize a hostname: trim whitespace, lowercase ASCII, and strip a single trailing root dot.
    let normalizeHost (host: string) : string =
        if isNull host then
            ""
        else
            let trimmed = host.Trim().ToLowerInvariant()

            if trimmed.EndsWith "." then
                trimmed.Substring(0, trimmed.Length - 1)
            else
                trimmed

    /// Log-safe description of a destination (never includes URL path, query, or fragment).
    let describe (destination: RequestDestination) : string =
        match destination with
        | RequestDestination.Absent -> "none"
        | RequestDestination.Local -> "local"
        | RequestDestination.Remote host -> normalizeHost host
        | RequestDestination.NonNetwork scheme -> scheme.Trim().ToLowerInvariant() + ":"
        | RequestDestination.Rejected -> "unparseable"

    let private schemeOf (url: string) : string option =
        let mutable colon = -1
        let mutable stop = -1
        let mutable i = 0

        while i < url.Length && colon < 0 && stop < 0 do
            match url.[i] with
            | ':' -> colon <- i
            | '/'
            | '?'
            | '#'
            | '\\' -> stop <- i
            | _ -> ()

            i <- i + 1

        if colon <= 0 || (stop >= 0 && stop < colon) then
            None
        else
            Some(url.Substring(0, colon).Trim().ToLowerInvariant())

    let private authorityHost (schemeLen: int) (url: string) : string option =
        let mutable i = schemeLen + 1
        let mutable slashes = 0

        while i < url.Length && (url.[i] = '/' || url.[i] = '\\') do
            slashes <- slashes + 1
            i <- i + 1

        if slashes <> 2 then
            None
        else
            let start = i
            let mutable j = i

            let isEnd (c: char) =
                c = '/' || c = '\\' || c = '?' || c = '#'

            while j < url.Length && not (isEnd url.[j]) do
                j <- j + 1

            let authority = url.Substring(start, j - start)

            let afterUserInfo =
                let at = authority.LastIndexOf '@'
                if at >= 0 then authority.Substring(at + 1) else authority

            if afterUserInfo = "" then
                None
            elif afterUserInfo.StartsWith "[" then
                let close = afterUserInfo.IndexOf ']'

                if close <= 1 then
                    None
                else
                    let rest = afterUserInfo.Substring(close + 1)

                    if rest = "" || rest.StartsWith ":" then
                        Some(afterUserInfo.Substring(0, close + 1).ToLowerInvariant())
                    else
                        None
            else
                let port = afterUserInfo.IndexOf ':'

                let rawHost =
                    if port >= 0 then
                        afterUserInfo.Substring(0, port)
                    else
                        afterUserInfo

                let normalized = normalizeHost rawHost
                if normalized = "" then None else Some normalized

    /// Classify a URL string into a `RequestDestination` after applying a caller-supplied `schemeFloor`.
    /// Protocol-relative URLs (`//host` or `\\host`) without an explicit scheme are rejected unless the floor rejects first.
    let classifyUrl (schemeFloor: string -> string option) (url: string) : RequestDestination =
        if isNull url then
            RequestDestination.Rejected
        else
            match schemeFloor url with
            | None -> RequestDestination.Rejected
            | Some safe ->
                if safe = "" then
                    RequestDestination.Local
                elif
                    safe.Length >= 2
                    && (safe.[0] = '/' || safe.[0] = '\\')
                    && (safe.[1] = '/' || safe.[1] = '\\')
                then
                    RequestDestination.Rejected
                else
                    match schemeOf safe with
                    | None -> RequestDestination.Local
                    | Some scheme when networkSchemes.Contains scheme ->
                        match authorityHost scheme.Length safe with
                        | Some host -> RequestDestination.Remote host
                        | None -> RequestDestination.Rejected
                    | Some scheme -> RequestDestination.NonNetwork scheme

/// Pure constant-space counter state for a single windowed `clauseId`.
type WindowCounter = {
    Since: int64
    Count: int
    QuantitySince: int64
    Quantity: int64
    LastAt: int64 option
}

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module WindowCounter =

    /// Zeroed counter for a clause with no prior admissions.
    let empty: WindowCounter = {
        Since = 0L
        Count = 0
        QuantitySince = 0L
        Quantity = 0L
        LastAt = None
    }

/// Single-use digest-bound approval grant presented with a `PolicyRequest`.
type ApprovalGrantPresentation = {
    GrantId: string
    PreviewDigest: string
    PolicyHash: string option
    Approver: EntityRef option
    ExpiresAt: int64 option
}

/// Request context carrying arguments, classified destination, payload size, clock reading, and optional lowered-program author.
type RequestContext = {
    Arguments: JVal
    Destination: RequestDestination
    PayloadBytes: int
    Now: int64 option
    ProgramAuthor: EntityRef option
}

/// Cedar-shaped policy evaluation request (`principal`, `action`, `resource`, `context`, pure `windowCounters`, optional `grant`).
type PolicyRequest = {
    Principal: EntityRef
    Action: ActionRef
    Resource: EntityRef
    Context: RequestContext
    WindowCounters: Map<string, WindowCounter>
    Grant: ApprovalGrantPresentation option
    ConsumedGrantIds: Set<string>
}

/// Log-safe denial reason with stable machine code, human guidance sentence, and permitted alternatives.
type DenialGuidance = {
    Code: string
    Message: string
    Alternatives: string list
}

/// Three-way policy verdict lattice: `Allow` (rank 0), `NeedsApproval` (rank 1), `Deny` (rank 2).
[<RequireQualifiedAccess>]
type PolicyVerdict =
    /// The request is admitted now.
    | Allow
    /// The request requires single-use human approval bound to `previewDigest` (`sha256:` + 64 lowercase hex).
    | NeedsApproval of previewDigest: string
    /// The request is refused with log-safe guidance.
    | Deny of guidance: DenialGuidance

[<RequireQualifiedAccess>]
[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module PolicyVerdict =

    /// Build a `Deny` verdict with `code`, `message`, and no alternatives.
    let deny (code: string) (message: string) : PolicyVerdict =
        PolicyVerdict.Deny {
            Code = code
            Message = message
            Alternatives = []
        }

    /// Build a `Deny` verdict with `code`, `message`, and permitted `alternatives`.
    let denyWith (code: string) (message: string) (alternatives: string list) : PolicyVerdict =
        PolicyVerdict.Deny {
            Code = code
            Message = message
            Alternatives = alternatives
        }

    /// Restriction rank in the three-way lattice: `Allow` = 0, `NeedsApproval` = 1, `Deny` = 2.
    let rank (verdict: PolicyVerdict) : int =
        match verdict with
        | PolicyVerdict.Allow -> 0
        | PolicyVerdict.NeedsApproval _ -> 1
        | PolicyVerdict.Deny _ -> 2

    /// Monotone conjunction of two verdicts: the more restrictive verdict wins, keeping the left verdict on equal rank.
    let join (left: PolicyVerdict) (right: PolicyVerdict) : PolicyVerdict =
        if rank right > rank left then right else left

    /// Monotone conjunction across a list of verdicts (`Allow` when empty).
    let all (verdicts: PolicyVerdict list) : PolicyVerdict =
        verdicts |> List.fold join PolicyVerdict.Allow

    /// Project a `PolicyVerdict` to `Fuaran.Core.PolicyDecision` for direct installation at a Core registry seam.
    let toCoreDecision (verdict: PolicyVerdict) : PolicyDecision =
        match verdict with
        | PolicyVerdict.Allow -> PolicyDecision.Allow
        | PolicyVerdict.NeedsApproval _ -> PolicyDecision.NeedsApproval
        | PolicyVerdict.Deny g ->
            PolicyDecision.Deny {
                Message = "[" + g.Code + "] " + g.Message
                Alternatives = g.Alternatives
            }

/// Complete pure evaluation outcome pairing the `PolicyVerdict`, updated `WindowCounters` (moved only on `Allow`), and `PolicyHash`.
type PolicyEvaluation = {
    Verdict: PolicyVerdict
    UpdatedCounters: Map<string, WindowCounter>
    PolicyHash: PolicyHash
}
