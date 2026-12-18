// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.CorpusSuite

open Fuaran.Core
open Fuaran.Policy
open Fuaran.Policy.Tests.Check

let private requireObj (what: string) (v: JVal) : Map<string, JVal> =
    match v with
    | JObj fields -> Map.ofList fields
    | other -> failwithf "%s: expected object, got %s" what (JVal.kindName other)

let private requireField (what: string) (key: string) (m: Map<string, JVal>) : JVal =
    match Map.tryFind key m with
    | Some v -> v
    | None -> failwithf "%s: missing field '%s'" what key

let private requireStr (what: string) (key: string) (m: Map<string, JVal>) : string =
    match requireField what key m with
    | JStr s -> s
    | other -> failwithf "%s.%s: expected string, got %s" what key (JVal.kindName other)

let private requireStrList (what: string) (key: string) (m: Map<string, JVal>) : string list =
    match requireField what key m with
    | JArr items ->
        items
        |> List.mapi (fun i item ->
            match item with
            | JStr s -> s
            | other -> failwithf "%s.%s[%d]: expected string, got %s" what key i (JVal.kindName other))
    | other -> failwithf "%s.%s: expected array, got %s" what key (JVal.kindName other)

let private extractOneOfTypeConsts (what: string) (defNode: JVal) : Set<string> =
    let defMap = requireObj what defNode

    match requireField what "oneOf" defMap with
    | JArr variants ->
        variants
        |> List.map (fun variant ->
            let vm = requireObj (what + ".oneOf") variant

            let props =
                requireField (what + ".properties") "properties" vm
                |> requireObj (what + ".properties")

            let typeProp =
                requireField (what + ".$type") "$type" props |> requireObj (what + ".$type")

            requireStr (what + ".$type") "const" typeProp)
        |> Set.ofList
    | other -> failwithf "%s.oneOf: expected array, got %s" what (JVal.kindName other)

let rec private allObjectDefsDisallowAdditionalProps (v: JVal) : bool =
    match v with
    | JObj fields ->
        let m = Map.ofList fields

        let selfClosed =
            match Map.tryFind "type" m, Map.tryFind "properties" m with
            | Some(JStr "object"), Some _ ->
                match Map.tryFind "additionalProperties" m with
                | Some(JBool false) -> true
                | _ -> false
            | _ -> true

        selfClosed
        && (fields
            |> List.forall (fun (_, child) -> allObjectDefsDisallowAdditionalProps child))
    | JArr items -> items |> List.forall allObjectDefsDisallowAdditionalProps
    | _ -> true

/// Build the schema-validation and corpus conformance checks using a host-supplied repository file reader.
let buildCases (readRepoFile: string -> string) : (string * Case list) list =
    let schemaCases = [
        case "spec/policy-document.schema.json parses and pins closed clause, ceiling, and destination vocabularies"
        <| fun expect ->
            let raw = readRepoFile "spec/policy-document.schema.json"

            let root =
                Canonical.read raw
                |> Result.mapError DecodeError.describe
                |> ok "parse policy schema"

            expect
                "every object definition in policy-document.schema.json sets additionalProperties=false"
                (allObjectDefsDisallowAdditionalProps root)

            let rootMap = requireObj "policy-schema" root

            let defs =
                requireField "policy-schema" "$defs" rootMap |> requireObj "policy-schema.$defs"

            let clauseTags =
                extractOneOfTypeConsts "policyClause" (requireField "$defs" "policyClause" defs)

            let expectedClauses =
                Set.ofList [
                    "allowList"
                    "denyList"
                    "allowPrefix"
                    "byteCeiling"
                    "atMost"
                    "atLeast"
                    "required"
                    "destination"
                    "countPerWindow"
                    "quantityPerWindow"
                    "minDwell"
                    "label"
                ]

            equal expect "closed 12-case PolicyClause schema tags" expectedClauses clauseTags

            let ceilingTags =
                extractOneOfTypeConsts "effectCeiling" (requireField "$defs" "effectCeiling" defs)

            equal expect "closed EffectCeiling schema tags" (Set.ofList [ "unbounded"; "bounded" ]) ceilingTags

            let destTags =
                extractOneOfTypeConsts "destinationPattern" (requireField "$defs" "destinationPattern" defs)

            equal
                expect
                "closed DestinationPattern schema tags"
                (Set.ofList [ "local"; "remote"; "exactHost"; "hostSuffix" ])
                destTags

        case "spec/verdict-corpus.schema.json parses and pins vector, destination, and verdict discriminators"
        <| fun expect ->
            let raw = readRepoFile "spec/verdict-corpus.schema.json"

            let root =
                Canonical.read raw
                |> Result.mapError DecodeError.describe
                |> ok "parse corpus schema"

            let rootMap = requireObj "corpus-schema" root

            let defs =
                requireField "corpus-schema" "$defs" rootMap |> requireObj "corpus-schema.$defs"

            let vectorTags =
                extractOneOfTypeConsts "corpusVector" (requireField "$defs" "corpusVector" defs)

            equal expect "corpus vector tags" (Set.ofList [ "canonicalHash"; "decodeReject"; "verdict" ]) vectorTags

            let reqDestTags =
                extractOneOfTypeConsts "requestDestination" (requireField "$defs" "requestDestination" defs)

            equal
                expect
                "requestDestination tags"
                (Set.ofList [ "absent"; "local"; "remote"; "nonNetwork"; "rejected" ])
                reqDestTags

            let verdictTags =
                extractOneOfTypeConsts "expectedVerdict" (requireField "$defs" "expectedVerdict" defs)

            equal expect "expectedVerdict tags" (Set.ofList [ "allow"; "needsApproval"; "deny" ]) verdictTags
    ]

    let manifestRaw = readRepoFile "corpus/manifest.json"

    let manifestVal =
        Canonical.read manifestRaw
        |> Result.mapError DecodeError.describe
        |> ok "parse corpus/manifest.json"

    let manifestMap = requireObj "manifest" manifestVal
    let suiteFiles = requireStrList "manifest" "suites" manifestMap

    let requiredTags =
        requireStrList "manifest" "requiredTags" manifestMap |> Set.ofList

    let manifestScheme = requireStr "manifest" "contentAddressScheme" manifestMap

    let allVectorIds = ResizeArray<string>()
    let observedTags = ResizeArray<string>()

    let suiteCaseGroups =
        suiteFiles
        |> List.map (fun suiteFile ->
            let suitePath = "corpus/" + suiteFile
            let suiteRaw = readRepoFile suitePath

            let suiteVal =
                Canonical.read suiteRaw
                |> Result.mapError DecodeError.describe
                |> ok ("parse " + suitePath)

            let suiteMap = requireObj suitePath suiteVal
            let suiteName = requireStr suitePath "suite" suiteMap

            let policiesMap =
                match Map.tryFind "policies" suiteMap with
                | None -> Map.empty
                | Some pObj ->
                    requireObj (suitePath + ".policies") pObj
                    |> Map.map (fun pid pv ->
                        PolicyCodec.decodeDocument pv |> ok (sprintf "%s policy '%s'" suitePath pid))

            let vectors =
                match requireField suitePath "vectors" suiteMap with
                | JArr vs -> vs
                | other -> failwithf "%s.vectors: expected array, got %s" suitePath (JVal.kindName other)

            let vectorCases =
                vectors
                |> List.map (fun vecVal ->
                    let vm = requireObj (suitePath + ".vector") vecVal
                    let vid = requireStr suitePath "id" vm
                    let vtype = requireStr vid "$type" vm
                    let vtags = requireStrList vid "tags" vm
                    allVectorIds.Add vid

                    for t in vtags do
                        observedTags.Add t

                    case (suiteName + "/" + vid)
                    <| fun expect ->
                        expect (vid + " declares at least one coverage tag") (not vtags.IsEmpty)

                        match vtype with
                        | "canonicalHash" ->
                            let allowedKeys =
                                Set.ofList [ "$type"; "canonicalJson"; "expectedHash"; "id"; "inputJson"; "tags" ]

                            expect (vid + " has no extra keys") (vm |> Map.forall (fun k _ -> allowedKeys.Contains k))

                            let inputJson = requireStr vid "inputJson" vm
                            let expectedCanonical = requireStr vid "canonicalJson" vm
                            let expectedHash = requireStr vid "expectedHash" vm

                            let doc = PolicyCodec.parseDocument inputJson |> ok (vid + " parseDocument")

                            let actualCanonical =
                                PolicyCodec.encodeCanonical doc |> ok (vid + " encodeCanonical")

                            equal expect (vid + " canonical JSON") expectedCanonical actualCanonical

                            let actualHash = PolicyCodec.contentHash doc |> ok (vid + " contentHash")
                            equal expect (vid + " contentHash") expectedHash actualHash.Value

                            let fromCanonical =
                                PolicyCodec.contentHashOfCanonicalText actualCanonical
                                |> ok (vid + " contentHashOfCanonicalText")

                            equal expect (vid + " contentHashOfCanonicalText") expectedHash fromCanonical.Value

                            if inputJson <> expectedCanonical then
                                isError
                                    expect
                                    (vid + " non-canonical inputJson refused by contentHashOfCanonicalText")
                                    (PolicyCodec.contentHashOfCanonicalText inputJson)

                            let reparsed =
                                PolicyCodec.parseDocument actualCanonical |> ok (vid + " reparse canonical")

                            equal expect (vid + " canonical round-trip document equality") doc reparsed

                        | "decodeReject" ->
                            let allowedKeys = Set.ofList [ "$type"; "id"; "inputJson"; "tags" ]

                            expect (vid + " has no extra keys") (vm |> Map.forall (fun k _ -> allowedKeys.Contains k))

                            let inputJson = requireStr vid "inputJson" vm

                            isError
                                expect
                                (vid + " parseDocument refuses invalid input")
                                (PolicyCodec.parseDocument inputJson)

                            isError
                                expect
                                (vid + " contentHashOfCanonicalText refuses invalid input")
                                (PolicyCodec.contentHashOfCanonicalText inputJson)

                        | "verdict" ->
                            let allowedKeys =
                                Set.ofList [
                                    "$type"
                                    "expectedCounters"
                                    "expectedVerdict"
                                    "id"
                                    "policyRef"
                                    "request"
                                    "tags"
                                ]

                            expect (vid + " has no extra keys") (vm |> Map.forall (fun k _ -> allowedKeys.Contains k))

                            let policyRef = requireStr vid "policyRef" vm

                            let policy =
                                match Map.tryFind policyRef policiesMap with
                                | Some p -> p
                                | None -> failwithf "%s references unknown policyRef '%s'" vid policyRef

                            let reqVal = requireField vid "request" vm
                            let request = PolicyCodec.decodeRequest reqVal |> ok (vid + " decodeRequest")
                            let evaluation = PolicyEvaluator.evaluateWithCounters policy request

                            let roundTrippedVerdict =
                                PolicyCodec.encodeVerdict evaluation.Verdict
                                |> PolicyCodec.decodeVerdict (vid + ".verdict")
                                |> ok (vid + " verdict wire round-trip")

                            equal expect (vid + " verdict wire round-trip") evaluation.Verdict roundTrippedVerdict

                            let expMap =
                                requireField vid "expectedVerdict" vm |> requireObj (vid + ".expectedVerdict")

                            let expTag = requireStr (vid + ".expectedVerdict") "$type" expMap

                            match expTag, evaluation.Verdict with
                            | "allow", PolicyVerdict.Allow -> ()
                            | "needsApproval", PolicyVerdict.NeedsApproval actualDigest ->
                                let expectedDigest = requireStr (vid + ".expectedVerdict") "previewDigest" expMap
                                equal expect (vid + " previewDigest") expectedDigest actualDigest

                                equal
                                    expect
                                    (vid + " NeedsApproval leaves counters untouched")
                                    request.WindowCounters
                                    evaluation.UpdatedCounters
                            | "deny", PolicyVerdict.Deny guidance ->
                                let expectedCode = requireStr (vid + ".expectedVerdict") "code" expMap
                                equal expect (vid + " denial code") expectedCode guidance.Code
                                expect (vid + " denial message is non-empty") (guidance.Message.Length > 0)

                                match Map.tryFind "alternatives" expMap with
                                | Some _ ->
                                    let expectedAlts = requireStrList (vid + ".expectedVerdict") "alternatives" expMap
                                    equal expect (vid + " denial alternatives") expectedAlts guidance.Alternatives
                                | None -> ()

                                equal
                                    expect
                                    (vid + " Deny leaves counters untouched")
                                    request.WindowCounters
                                    evaluation.UpdatedCounters
                            | _, actual ->
                                expect (sprintf "%s: expected verdict tag '%s', got %A" vid expTag actual) false

                            match Map.tryFind "expectedCounters" vm with
                            | None -> ()
                            | Some expCountersVal ->
                                let expCountersMap =
                                    requireObj (vid + ".expectedCounters") expCountersVal
                                    |> Map.map (fun cid cv ->
                                        PolicyCodec.decodeWindowCounter (vid + ".expectedCounters." + cid) cv
                                        |> ok (vid + " decode expectedCounter " + cid))

                                equal
                                    expect
                                    (vid + " updated window counters")
                                    expCountersMap
                                    evaluation.UpdatedCounters

                        | other -> failwithf "%s has unknown vector $type '%s'" vid other)

            "Corpus." + suiteName, vectorCases)

    let coverageCases = [
        case "corpus manifest scheme, unique vector identifiers, and 100% required-tag coverage"
        <| fun expect ->
            equal expect "manifest contentAddressScheme" PolicyHash.Scheme manifestScheme
            let ids = List.ofSeq allVectorIds
            let distinctIds = List.distinct ids
            equal expect "every vector id across all corpus suites is unique" distinctIds.Length ids.Length

            let covered = Set.ofSeq observedTags
            let missing = Set.difference requiredTags covered
            equal expect "missing required coverage tags in corpus" Set.empty missing
    ]

    ("Spec.Schemas", schemaCases) :: suiteCaseGroups
    @ [ "Corpus.Coverage", coverageCases ]
