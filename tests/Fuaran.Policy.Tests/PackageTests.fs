// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

module Fuaran.Policy.Tests.PackageTests

open System
open System.IO
open System.IO.Compression
open System.Xml.Linq
open Fuaran.Core
open Fuaran.Policy.Tests.Check

let rec private findRoot (dir: DirectoryInfo) : DirectoryInfo =
    if File.Exists(Path.Combine(dir.FullName, "Fuaran.Policy.slnx")) then
        dir
    else
        match dir.Parent with
        | null -> failwith "no Fuaran.Policy.slnx found above test base directory"
        | parent -> findRoot parent

let internal root = lazy (findRoot (DirectoryInfo AppContext.BaseDirectory))

let internal readRepoFile (relativePath: string) : string =
    let normalized = relativePath.Replace('/', Path.DirectorySeparatorChar)
    File.ReadAllText(Path.Combine(root.Value.FullName, normalized))

let private attribute (name: string) (element: XElement) : string =
    match element.Attribute(XName.Get name) with
    | null -> failwith $"<{element.Name.LocalName}> has no {name} attribute"
    | found -> found.Value

let private version () : string =
    XDocument.Load(Path.Combine(root.Value.FullName, "Directory.Build.props")).Descendants(XName.Get "Version")
    |> Seq.map (fun e -> e.Value.Trim())
    |> Seq.tryHead
    |> Option.defaultWith (fun () -> failwith "Directory.Build.props declares no <Version>")

let private fsharpCoreVersion () : string =
    XDocument
        .Load(Path.Combine(root.Value.FullName, "Directory.Build.props"))
        .Descendants(XName.Get "FSharpCoreVersion")
    |> Seq.map (fun e -> e.Value.Trim())
    |> Seq.head

let private coreVersion () : string =
    XDocument
        .Load(Path.Combine(root.Value.FullName, "Directory.Packages.props"))
        .Descendants(XName.Get "FuaranCoreVersion")
    |> Seq.map (fun e -> e.Value.Trim())
    |> Seq.head

let private nupkg (id: string) : string =
    let path =
        Path.Combine(root.Value.FullName, "artifacts", "pack", $"{id}.{version ()}.nupkg")

    if not (File.Exists path) then
        failwith $"no packed nupkg at {path}: run pwsh ./run.ps1 so the pack stage runs before tests"

    path

let private nuspec (id: string) : XDocument =
    use zip = ZipFile.OpenRead(nupkg id)
    let entry = zip.Entries |> Seq.find (fun e -> e.FullName = $"{id}.nuspec")
    use stream = entry.Open()
    XDocument.Load stream

let private dependencies (id: string) : Set<string * string> =
    (nuspec id).Descendants()
    |> Seq.filter (fun e -> e.Name.LocalName = "dependency")
    |> Seq.map (fun e -> attribute "id" e, attribute "version" e)
    |> Set.ofSeq

let cases: Case list = [
    case "Fuaran.Policy.nupkg depends solely on FSharp.Core and pinned Fuaran.Core.* packages"
    <| fun expect ->
        let expected =
            Set.ofList [
                "FSharp.Core", fsharpCoreVersion ()
                "Fuaran.Core.Text", coreVersion ()
                "Fuaran.Core.Wire", coreVersion ()
                "Fuaran.Core.Function", coreVersion ()
            ]

        equal
            expect
            "exact .nuspec dependency set and versions of Fuaran.Policy"
            expected
            (dependencies "Fuaran.Policy")

    case "Fuaran.Policy.nupkg packs its project file and every compiled source file under fable/"
    <| fun expect ->
        let id = "Fuaran.Policy"
        use zip = ZipFile.OpenRead(nupkg id)
        let shipped = zip.Entries |> Seq.map (fun e -> e.FullName) |> Set.ofSeq
        let project = Path.Combine(root.Value.FullName, "src", id, $"{id}.fsproj")

        let compiled =
            XDocument.Load(project).Descendants(XName.Get "Compile")
            |> Seq.map (attribute "Include")
            |> List.ofSeq

        expect $"{id} compiles at least one source file" (not compiled.IsEmpty)

        for file in $"{id}.fsproj" :: compiled do
            expect $"fable/{file} is packed in {id}.nupkg" (shipped.Contains $"fable/{file}")

    case "every JSON suite file on disk in corpus/ is registered in corpus/manifest.json"
    <| fun expect ->
        let corpusDir = Path.Combine(root.Value.FullName, "corpus")

        let onDisk =
            Directory.GetFiles(corpusDir, "*.json")
            |> Array.map Path.GetFileName
            |> Array.filter (fun f -> f <> "manifest.json")
            |> Set.ofArray

        let manifestVal =
            Canonical.read (readRepoFile "corpus/manifest.json")
            |> Result.mapError DecodeError.describe
            |> ok "parse corpus/manifest.json"

        let listed =
            match manifestVal with
            | JObj fields ->
                match fields |> List.tryFind (fun (k, _) -> k = "suites") with
                | Some(_, JArr items) ->
                    items
                    |> List.choose (function
                        | JStr s -> Some s
                        | _ -> None)
                    |> Set.ofList
                | _ -> Set.empty
            | _ -> Set.empty

        equal expect "corpus/*.json files on disk match corpus/manifest.json suites" listed onDisk
]
