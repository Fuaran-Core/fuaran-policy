// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.Check

/// A named check shared across the Expecto (.NET) and Fable (Node) runners.
type Case = {
    Name: string
    Run: unit -> string list
}

/// Build a named check handed `expect what holds`.
let case (name: string) (body: (string -> bool -> unit) -> unit) : Case = {
    Name = name
    Run =
        fun () ->
            let failures = ResizeArray<string>()

            try
                body (fun what holds ->
                    if not holds then
                        failures.Add what)
            with ex ->
                failures.Add(sprintf "raised: %s" ex.Message)

            List.ofSeq failures
}

/// Assert structural equality, reporting expected and actual values on mismatch.
let equal (expect: string -> bool -> unit) (what: string) (expected: 'T) (actual: 'T) : unit =
    expect (sprintf "%s: expected %A, got %A" what expected actual) (expected = actual)

/// Unwrap an `Ok` result or fail the check immediately.
let ok (what: string) (result: Result<'a, 'e>) : 'a =
    match result with
    | Ok value -> value
    | Error err -> failwithf "%s failed: %A" what err

/// Assert a `Result` is `Error`.
let isError (expect: string -> bool -> unit) (what: string) (result: Result<'a, 'e>) : unit =
    match result with
    | Error _ -> expect what true
    | Ok value -> expect (sprintf "%s: expected Error, got Ok %A" what value) false

/// Execute a list of checks and return the count of failed cases.
let runAll (label: string) (cases: Case list) : int =
    let mutable failed = 0

    for c in cases do
        match c.Run() with
        | [] -> printfn "PASS %s: %s" label c.Name
        | failures ->
            failed <- failed + 1
            printfn "FAIL %s: %s" label c.Name

            for f in failures do
                printfn "     %s" f

    printfn "%s: %d case(s), %d failed" label (List.length cases) failed
    failed
