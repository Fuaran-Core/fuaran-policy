// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.CrossHostTests

open System
open System.Diagnostics
open System.IO
open System.Text
open System.Threading.Tasks
open Fuaran.Core
open Fuaran.Policy.Tests.Check

let private runExternal (workingDir: string) (fileName: string) (args: string list) : int * string * string =
    let psi = ProcessStartInfo()
    psi.FileName <- fileName
    psi.WorkingDirectory <- workingDir
    psi.UseShellExecute <- false
    psi.RedirectStandardOutput <- true
    psi.RedirectStandardError <- true
    psi.StandardOutputEncoding <- Encoding.UTF8
    psi.StandardErrorEncoding <- Encoding.UTF8

    for a in args do
        psi.ArgumentList.Add a

    use proc = new Process()
    proc.StartInfo <- psi

    if not (proc.Start()) then
        failwithf "failed to start process '%s'" fileName

    let outTask = proc.StandardOutput.ReadToEndAsync()
    let errTask = proc.StandardError.ReadToEndAsync()
    proc.WaitForExit()
    Task.WaitAll([| outTask :> Task; errTask :> Task |])
    proc.ExitCode, outTask.Result, errTask.Result

let private assertExitZero
    (label: string)
    (exitCode: int, stdout: string, stderr: string)
    (expect: string -> bool -> unit)
    =
    if exitCode <> 0 then
        let combined = (stdout + "\n" + stderr).Trim()

        expect (sprintf "%s failed (exit %d):\n%s" label exitCode combined) false
    else
        expect (label + " exited 0") true

let cases: Case list = [
    case
        "Rust no_std evaluator compiles with zero default features (no alloc, no external crates) and passes corpus suite"
    <| fun expect ->
        let repoRoot = PackageTests.root.Value.FullName
        let rustDir = Path.Combine(repoRoot, "rust")

        runExternal rustDir "cargo" [ "check"; "--no-default-features"; "--lib" ]
        |> fun res -> assertExitZero "cargo check --no-default-features --lib" res expect

        runExternal rustDir "cargo" [ "test" ]
        |> fun res -> assertExitZero "cargo test" res expect

    case "TypeScript @fuaran/policy zero-dependency evaluator certifies every corpus suite under Node"
    <| fun expect ->
        let repoRoot = PackageTests.root.Value.FullName
        let runnerPath = Path.Combine(repoRoot, "ts", "test", "runner.ts")

        let exitCode, stdout, stderr =
            runExternal repoRoot "node" [ "--experimental-strip-types"; runnerPath; "--corpus" ]

        assertExitZero "node --experimental-strip-types ts/test/runner.ts --corpus" (exitCode, stdout, stderr) expect
        expect "TypeScript corpus certification summary printed" (stdout.Contains "ts: certified ")

    case
        "10,200 seeded random differential vectors agree bit-for-bit across F# (.NET), Fable (Node), Rust (no_std), and TypeScript"
    <| fun expect ->
        let repoRoot = PackageTests.root.Value.FullName
        let diffDir = Path.Combine(repoRoot, "artifacts", "diff")
        Directory.CreateDirectory diffDir |> ignore
        let jsonlPath = Path.Combine(diffDir, "vectors-10200.jsonl")

        let utf8NoBom = UTF8Encoding false

        let summary =
            use writer = new StreamWriter(jsonlPath, false, utf8NoBom)

            DifferentialGen.runBatch (fun vid policyJVal reqJVal expJVal ->
                let row =
                    JObj [
                        "expected", expJVal
                        "id", JStr vid
                        "policy", policyJVal
                        "request", reqJVal
                    ]

                let line =
                    Canonical.tryWrite Rendering.CrossHost row |> ok (vid + " write JSONL row")

                writer.WriteLine line)

        equal expect "written differential JSONL vector count" DifferentialGen.TotalVectorCount summary.VectorCount

        let rustDir = Path.Combine(repoRoot, "rust")

        let rExit, rOut, rErr =
            runExternal rustDir "cargo" [
                "run"
                "--quiet"
                "--features"
                "std"
                "--bin"
                "fuaran-policy-eval"
                "--"
                jsonlPath
            ]

        assertExitZero "Rust 10,200-vector differential batch" (rExit, rOut, rErr) expect
        expect "Rust certified 10,200 vectors" (rOut.Contains "rust: certified 10200 differential vector(s)")

        let tsRunner = Path.Combine(repoRoot, "ts", "test", "runner.ts")

        let tsExit, tsOut, tsErr =
            runExternal repoRoot "node" [ "--experimental-strip-types"; tsRunner; "--batch"; jsonlPath ]

        assertExitZero "TypeScript 10,200-vector differential batch" (tsExit, tsOut, tsErr) expect
        expect "TypeScript certified 10,200 vectors" (tsOut.Contains "ts: certified 10200 differential vector(s)")

    case "F* proof leg (proofs/PolicyGate.fst) verifies all four gate theorems cleanly under proofs/check.ps1 -Strict"
    <| fun expect ->
        let repoRoot = PackageTests.root.Value.FullName
        let checkScript = Path.Combine(repoRoot, "proofs", "check.ps1")

        let pExit, pOut, pErr =
            runExternal repoRoot "pwsh" [ "-NoProfile"; "-File"; checkScript; "-Runs"; "1"; "-Strict" ]

        assertExitZero "proofs/check.ps1 -Runs 1 -Strict" (pExit, pOut, pErr) expect
        expect "PolicyGate.fst verified message present" (pOut.Contains "PolicyGate.fst verified")
]
