// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.Program

open Expecto
open Fuaran.Policy.Tests.Check

let private ofCases (label: string) (cases: Case list) =
    testList label [
        for c in cases ->
            testCase c.Name (fun () ->
                match c.Run() with
                | [] -> ()
                | failures -> failtestf "%s" (String.concat "\n" failures))
    ]

let private allTests () =
    let corpusGroups = CorpusSuite.buildCases PackageTests.readRepoFile

    let envelopeCorpusGroups =
        CapabilityEnvelopesTests.buildCorpusCases PackageTests.readRepoFile

    testList "Fuaran.Policy" [
        for (label, cases) in corpusGroups do
            yield ofCases label cases
        for (label, cases) in envelopeCorpusGroups do
            yield ofCases label cases
        yield ofCases "Unit" UnitTests.cases
        yield ofCases "CapabilityEnvelopes.Unit" CapabilityEnvelopesTests.unitCases
        yield ofCases "CedarExport" (CedarExportTests.buildCases PackageTests.readRepoFile)
        yield ofCases "Differential" DifferentialGen.cases
        yield ofCases "CapabilityEnvelopes.Differential" CapabilityEnvelopesTests.differentialCases
        yield ofCases "Package" PackageTests.cases
        yield
            testSequenced (
                testList "CrossHostSuites" [
                    ofCases "CrossHost" CrossHostTests.cases
                    ofCases "CapabilityEnvelopes.CrossHost" CapabilityEnvelopesTests.crossHostCases
                ]
            )
    ]

[<EntryPoint>]
let main argv =
    runTestsWithCLIArgs [] argv (allTests ())
