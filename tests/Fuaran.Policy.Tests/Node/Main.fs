// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.NodeMain

open Fable.Core
open Fuaran.Policy.Tests.Check

[<Import("readFileSync", "node:fs")>]
let private readFileSync (path: string, encoding: string) : string = jsNative

[<Emit("process.exitCode = $0")>]
let private exitWith (code: int) : unit = jsNative

exitWith 1

let private readRepoFile (relativePath: string) : string = readFileSync (relativePath, "utf8")

let private run () =
    let suites =
        CorpusSuite.buildCases readRepoFile
        @ CapabilityEnvelopesTests.buildCorpusCases readRepoFile
        @ [
            "Unit", UnitTests.cases
            "CapabilityEnvelopes.Unit", CapabilityEnvelopesTests.unitCases
            "CedarExport", CedarExportTests.buildCases readRepoFile
            "Differential", DifferentialGen.cases
            "CapabilityEnvelopes.Differential", CapabilityEnvelopesTests.differentialCases
        ]

    let mutable failed = 0
    let mutable count = 0

    for (label, cases) in suites do
        failed <- failed + runAll label cases
        count <- count + List.length cases

    if failed > 0 then
        printfn "fable: %d of %d case(s) failed" failed count
    elif count = 0 then
        printfn "fable: no case ran"
    else
        printfn "fable: every shared case passed (%d)" count
        exitWith 0

run ()
