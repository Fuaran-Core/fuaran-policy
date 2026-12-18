// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifyUrl,
  composeSecondaryEvaluator,
  conformanceTestVerifier,
  contentHash,
  contentHashOfCanonicalText,
  decodeDocument,
  decodeKeyTable,
  decodeRequest,
  decodeWindowCounter,
  denyVerdict,
  encodeCanonical,
  encodeGrantClaimsCanonical,
  evaluateEntitlementJson,
  evaluateWithCounters,
  parseDocument,
  parseStrictJson,
  trySha256Hex,
  verifyGrantJson,
} from "../src/index.ts";
import type { JVal, KeyLookup, PolicyDocument, WindowCounter } from "../src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..", "..");
const corpusDir = join(repoRoot, "corpus");

function assert(cond: boolean, message: string): void {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, message: string): void {
  if (actual !== expected) {
    throw new Error(
      `ASSERTION FAILED (${message}): actual=${String(actual)} expected=${String(expected)}`,
    );
  }
}

function requireObj(what: string, v: JVal): Map<string, JVal> {
  if (v.kind !== "obj") throw new Error(`${what}: expected obj, got ${v.kind}`);
  return new Map(v.fields);
}

function requireStr(what: string, key: string, m: Map<string, JVal>): string {
  const v = m.get(key);
  if (!v || v.kind !== "str") throw new Error(`${what}.${key}: expected string`);
  return v.value;
}

function requireStrList(what: string, key: string, m: Map<string, JVal>): string[] {
  const v = m.get(key);
  if (!v || v.kind !== "arr") throw new Error(`${what}.${key}: expected array`);
  return v.items.map((it, i) => {
    if (it.kind !== "str") throw new Error(`${what}.${key}[${i}]: expected string`);
    return it.value;
  });
}

function countersEqual(
  actual: ReadonlyMap<string, WindowCounter>,
  expected: ReadonlyMap<string, WindowCounter>,
): boolean {
  if (actual.size !== expected.size) return false;
  for (const [cid, exp] of expected) {
    const act = actual.get(cid);
    if (!act) return false;
    if (
      act.since !== exp.since ||
      act.count !== exp.count ||
      act.quantitySince !== exp.quantitySince ||
      act.quantity !== exp.quantity ||
      act.lastAt !== exp.lastAt
    ) {
      return false;
    }
  }
  return true;
}

function runCorpusAndUnitTests(): void {
  assertEqual(
    trySha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "NIST SHA-256 empty",
  );
  assertEqual(
    trySha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "NIST SHA-256 abc",
  );

  // Unit tests for URL classification
  const floor = (u: string): string | undefined => {
    const t = u.trim();
    return t.toLowerCase().startsWith("javascript:") ? undefined : t;
  };
  const confused = classifyUrl(
    floor,
    "https://trusted.example@EVIL.EXAMPLE.:8443/exfiltrate?secret=1",
  );
  assert(confused.$type === "remote" && confused.host === "evil.example", "last-@ authority");
  assert(classifyUrl(floor, "//attacker.example/p").$type === "rejected", "protocol-relative");
  assert(classifyUrl(floor, "https:///no-host").$type === "rejected", "triple-slash rejected");

  const manifestRaw = readFileSync(join(corpusDir, "manifest.json"), "utf8");
  const mParsed = parseStrictJson(manifestRaw);
  assert(mParsed.ok, "parse manifest.json");
  const mMap = requireObj("manifest", mParsed.value);
  const suites = requireStrList("manifest", "suites", mMap);

  let vectorCount = 0;

  for (const suiteFile of suites) {
    const raw = readFileSync(join(corpusDir, suiteFile), "utf8");
    const sParsed = parseStrictJson(raw);
    assert(sParsed.ok, `parse ${suiteFile}`);
    const sMap = requireObj(suiteFile, sParsed.value);

    const policies = new Map<string, PolicyDocument>();
    const pNode = sMap.get("policies");
    if (pNode) {
      const pMap = requireObj(`${suiteFile}.policies`, pNode);
      for (const [pid, pv] of pMap) {
        const dec = decodeDocument(pv);
        if (!dec.ok) throw new Error(`${suiteFile} policy '${pid}': ${dec.error}`);
        policies.set(pid, dec.value);
      }
    }

    const vNode = sMap.get("vectors");
    if (!vNode || vNode.kind !== "arr") throw new Error(`${suiteFile}: missing vectors array`);

    for (const vecVal of vNode.items) {
      vectorCount++;
      const vm = requireObj(`${suiteFile}.vector`, vecVal);
      const vid = requireStr(suiteFile, "id", vm);
      const vtype = requireStr(vid, "$type", vm);

      if (vtype === "canonicalHash") {
        const inputJson = requireStr(vid, "inputJson", vm);
        const expectedCanonical = requireStr(vid, "canonicalJson", vm);
        const expectedHash = requireStr(vid, "expectedHash", vm);

        const docRes = parseDocument(inputJson);
        if (!docRes.ok) throw new Error(`${vid} parseDocument: ${docRes.error}`);
        const canonRes = encodeCanonical(docRes.value);
        if (!canonRes.ok) throw new Error(`${vid} encodeCanonical: ${canonRes.error}`);
        assertEqual(canonRes.value, expectedCanonical, `${vid} canonicalJson`);

        const hashRes = contentHash(docRes.value);
        if (!hashRes.ok) throw new Error(`${vid} contentHash: ${hashRes.error}`);
        assertEqual(hashRes.value, expectedHash, `${vid} contentHash`);

        const canonTextHash = contentHashOfCanonicalText(canonRes.value);
        if (!canonTextHash.ok) throw new Error(`${vid} contentHashOfCanonicalText`);
        assertEqual(canonTextHash.value, expectedHash, `${vid} contentHashOfCanonicalText`);

        if (inputJson !== expectedCanonical) {
          assert(
            !contentHashOfCanonicalText(inputJson).ok,
            `${vid} non-canonical input must be refused`,
          );
        }
      } else if (vtype === "decodeReject") {
        const inputJson = requireStr(vid, "inputJson", vm);
        assert(!parseDocument(inputJson).ok, `${vid} parseDocument must reject`);
        assert(
          !contentHashOfCanonicalText(inputJson).ok,
          `${vid} contentHashOfCanonicalText must reject`,
        );
      } else if (vtype === "verdict") {
        const policyRef = requireStr(vid, "policyRef", vm);
        const policy = policies.get(policyRef);
        if (!policy) throw new Error(`${vid}: unknown policyRef '${policyRef}'`);
        const reqVal = vm.get("request");
        if (!reqVal) throw new Error(`${vid}: missing request`);
        const reqRes = decodeRequest(reqVal);
        if (!reqRes.ok) throw new Error(`${vid} decodeRequest: ${reqRes.error}`);

        const evaluation = evaluateWithCounters(policy, reqRes.value);
        const expNode = vm.get("expectedVerdict");
        if (!expNode) throw new Error(`${vid}: missing expectedVerdict`);
        const expMap = requireObj(`${vid}.expectedVerdict`, expNode);
        const expTag = requireStr(vid, "$type", expMap);

        if (expTag === "allow") {
          assertEqual(evaluation.verdict.$type, "allow", `${vid} verdict allow`);
        } else if (expTag === "needsApproval") {
          assertEqual(evaluation.verdict.$type, "needsApproval", `${vid} verdict needsApproval`);
          if (evaluation.verdict.$type === "needsApproval") {
            assertEqual(
              evaluation.verdict.previewDigest,
              requireStr(vid, "previewDigest", expMap),
              `${vid} previewDigest`,
            );
          }
          assert(
            countersEqual(evaluation.updatedCounters, reqRes.value.windowCounters),
            `${vid} needsApproval keeps counters unchanged`,
          );
        } else if (expTag === "deny") {
          assertEqual(evaluation.verdict.$type, "deny", `${vid} verdict deny`);
          if (evaluation.verdict.$type === "deny") {
            assertEqual(
              evaluation.verdict.guidance.code,
              requireStr(vid, "code", expMap),
              `${vid} deny code`,
            );
            if (expMap.has("alternatives")) {
              const expAlts = requireStrList(vid, "alternatives", expMap);
              assertEqual(
                JSON.stringify(evaluation.verdict.guidance.alternatives),
                JSON.stringify(expAlts),
                `${vid} deny alternatives`,
              );
            }
          }
          assert(
            countersEqual(evaluation.updatedCounters, reqRes.value.windowCounters),
            `${vid} deny keeps counters unchanged`,
          );
        } else {
          throw new Error(`${vid}: unknown expectedVerdict tag '${expTag}'`);
        }

        const expCNode = vm.get("expectedCounters");
        if (expCNode) {
          const expCMap = requireObj(`${vid}.expectedCounters`, expCNode);
          const expectedCounters = new Map<string, WindowCounter>();
          for (const [cid, cv] of expCMap) {
            const wcRes = decodeWindowCounter(`${vid}.${cid}`, cv);
            if (!wcRes.ok) throw new Error(`${vid} decode expectedCounter '${cid}'`);
            expectedCounters.set(cid, wcRes.value);
          }
          assert(
            countersEqual(evaluation.updatedCounters, expectedCounters),
            `${vid} updatedCounters match`,
          );
        }

        // Verify secondary tighten-only composition never loosens primary decision
        const secondaryDeny = composeSecondaryEvaluator(
          () => denyVerdict("cedar-forbid", "Secondary Cedar gate refused."),
          policy,
          reqRes.value,
        );
        assertEqual(secondaryDeny.verdict.$type, "deny", `${vid} secondary deny tightens`);
        assert(
          countersEqual(secondaryDeny.updatedCounters, reqRes.value.windowCounters),
          `${vid} secondary refusal prevents counter advance`,
        );
      } else {
        throw new Error(`${vid}: unknown vector $type '${vtype}'`);
      }
    }
  }

  // Certify capability-envelope corpora (corpus/grants/ and corpus/entitlements/)
  const grantsRaw = readFileSync(join(corpusDir, "grants", "approval-grants.json"), "utf8");
  const grantsParsed = parseStrictJson(grantsRaw);
  assert(grantsParsed.ok, "parse corpus/grants/approval-grants.json");
  const grantsMap = requireObj("approval-grants", grantsParsed.value);
  const grantsKeysNode = grantsMap.get("keys");
  if (!grantsKeysNode) throw new Error("approval-grants: missing keys");
  const grantsKeys = decodeKeyTable(grantsKeysNode);
  if (!grantsKeys.ok) throw new Error(`approval-grants keys: ${grantsKeys.error}`);
  const grantsVecs = grantsMap.get("vectors");
  if (!grantsVecs || grantsVecs.kind !== "arr") throw new Error("approval-grants: missing vectors");

  let envelopeVectorCount = 0;
  for (const gv of grantsVecs.items) {
    assertGrantVector(grantsKeys.value.lookup, requireObj("grant-vector", gv));
    envelopeVectorCount++;
  }

  const entsRaw = readFileSync(
    join(corpusDir, "entitlements", "signed-entitlements.json"),
    "utf8",
  );
  const entsParsed = parseStrictJson(entsRaw);
  assert(entsParsed.ok, "parse corpus/entitlements/signed-entitlements.json");
  const entsMap = requireObj("signed-entitlements", entsParsed.value);
  const entsKeysNode = entsMap.get("keys");
  if (!entsKeysNode) throw new Error("signed-entitlements: missing keys");
  const entsKeys = decodeKeyTable(entsKeysNode);
  if (!entsKeys.ok) throw new Error(`signed-entitlements keys: ${entsKeys.error}`);
  const entsFloor = requireStrList("signed-entitlements", "floor", entsMap);
  const entsVecs = entsMap.get("vectors");
  if (!entsVecs || entsVecs.kind !== "arr") {
    throw new Error("signed-entitlements: missing vectors");
  }

  for (const ev of entsVecs.items) {
    assertEntitlementVector(entsFloor, entsKeys.value.lookup, requireObj("ent-vector", ev));
    envelopeVectorCount++;
  }

  console.log(
    `ts: certified ${vectorCount} policy corpus vector(s) and ${envelopeVectorCount} capability-envelope vector(s) bit-for-bit`,
  );
}

function requireIntField(what: string, key: string, m: Map<string, JVal>): bigint {
  const v = m.get(key);
  if (!v) throw new Error(`${what}.${key}: missing integer`);
  if (v.kind === "int") return v.value;
  if (v.kind === "float" && Number.isInteger(v.value)) return BigInt(v.value);
  throw new Error(`${what}.${key}: expected integer`);
}

function assertGrantVector(lookup: KeyLookup, vm: Map<string, JVal>): void {
  const vid = requireStr("grant", "id", vm);
  const envelopeJson = requireStr(vid, "envelopeJson", vm);
  const expCtxNode = vm.get("expectation");
  if (!expCtxNode) throw new Error(`${vid}: missing expectation`);
  const expCtx = requireObj(`${vid}.expectation`, expCtxNode);
  const observed = new Set(requireStrList(`${vid}.expectation`, "observedNonces", expCtx));

  const res = verifyGrantJson(
    lookup,
    conformanceTestVerifier,
    {
      requestDigest: requireStr(vid, "requestDigest", expCtx),
      policyHash: requireStr(vid, "policyHash", expCtx),
      scope: requireStr(vid, "scope", expCtx),
      now: requireIntField(vid, "now", expCtx),
      maxSkew: requireIntField(vid, "maxSkew", expCtx),
      nonceObserved: (n) => observed.has(n),
    },
    envelopeJson,
  );

  const expNode = vm.get("expected");
  if (!expNode) throw new Error(`${vid}: missing expected`);
  const expMap = requireObj(`${vid}.expected`, expNode);
  const expTag = requireStr(vid, "$type", expMap);
  assertEqual(res.$type, expTag, `${vid} grant result $type`);

  if (expTag === "verified" && res.$type === "verified") {
    assertEqual(
      res.grant.approverKeyId,
      requireStr(vid, "approverKeyId", expMap),
      `${vid} approverKeyId`,
    );
    assertEqual(res.grant.algorithm, requireStr(vid, "algorithm", expMap), `${vid} algorithm`);
    if (expMap.has("canonicalClaimsJson")) {
      const canon = encodeGrantClaimsCanonical(res.grant.claims);
      if (!canon.ok) throw new Error(`${vid} canonicalClaims: ${canon.error}`);
      assertEqual(
        canon.value,
        requireStr(vid, "canonicalClaimsJson", expMap),
        `${vid} canonicalClaimsJson`,
      );
    }
  } else if (expTag === "refused" && res.$type === "refused") {
    assertEqual(res.reason, requireStr(vid, "reason", expMap), `${vid} refusal reason`);
  }
}

function assertEntitlementVector(
  floor: readonly string[],
  lookup: KeyLookup,
  vm: Map<string, JVal>,
): void {
  const vid = requireStr("entitlement", "id", vm);
  const envNode = vm.get("envelopeJson");
  let envelopeJson: string | undefined;
  if (envNode !== undefined) {
    if (envNode.kind !== "str") throw new Error(`${vid}.envelopeJson: expected string`);
    envelopeJson = envNode.value;
  }

  const expCtxNode = vm.get("expectation");
  if (!expCtxNode) throw new Error(`${vid}: missing expectation`);
  const expCtx = requireObj(`${vid}.expectation`, expCtxNode);

  const evalRes = evaluateEntitlementJson(
    floor,
    lookup,
    conformanceTestVerifier,
    {
      expectedProductId: requireStr(vid, "expectedProductId", expCtx),
      now: requireIntField(vid, "now", expCtx),
      maxSkew: requireIntField(vid, "maxSkew", expCtx),
    },
    envelopeJson,
  );

  // Every evaluation MUST preserve every capability in floor
  for (const fc of floor) {
    assert(evalRes.effectiveCapabilities.includes(fc), `${vid} floor preserved '${fc}'`);
  }

  const expNode = vm.get("expected");
  if (!expNode) throw new Error(`${vid}: missing expected`);
  const expMap = requireObj(`${vid}.expected`, expNode);

  const expPhaseNode = expMap.get("phase");
  if (!expPhaseNode) throw new Error(`${vid}: missing expected.phase`);
  const expPhase = requireObj(`${vid}.expected.phase`, expPhaseNode);
  const expPhaseTag = requireStr(vid, "$type", expPhase);
  assertEqual(evalRes.phase.$type, expPhaseTag, `${vid} phase $type`);
  if (expPhaseTag === "missingOrInvalid" && evalRes.phase.$type === "missingOrInvalid") {
    assertEqual(
      evalRes.phase.reason,
      requireStr(vid, "reason", expPhase),
      `${vid} invalid reason`,
    );
  }

  const expCaps = requireStrList(vid, "effectiveCapabilities", expMap);
  assertEqual(
    JSON.stringify(evalRes.effectiveCapabilities),
    JSON.stringify(expCaps),
    `${vid} effectiveCapabilities`,
  );

  const expQuotasNode = expMap.get("effectiveQuotas");
  if (!expQuotasNode || expQuotasNode.kind !== "arr") {
    throw new Error(`${vid}: missing expected.effectiveQuotas`);
  }
  const expQuotas = expQuotasNode.items.map((qv, qi) => {
    const qm = requireObj(`${vid}.effectiveQuotas[${qi}]`, qv);
    return {
      dimension: requireStr(vid, "dimension", qm),
      limit: requireIntField(vid, "limit", qm).toString(),
    };
  });
  const actQuotas = evalRes.effectiveQuotas.map((q) => ({
    dimension: q.dimension,
    limit: q.limit.toString(),
  }));
  assertEqual(JSON.stringify(actQuotas), JSON.stringify(expQuotas), `${vid} effectiveQuotas`);

  const expWarnNode = expMap.get("warning");
  const expWarning =
    expWarnNode === undefined
      ? undefined
      : expWarnNode.kind === "str"
        ? expWarnNode.value
        : (() => {
            throw new Error(`${vid}.warning: expected string`);
          })();
  assertEqual(evalRes.warning, expWarning, `${vid} warning`);
}

function runBatchDifferential(jsonlPath: string): void {
  const raw = readFileSync(jsonlPath, "utf8");
  const lines = raw.split(/\r?\n/);
  let count = 0;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed === "") continue;
    const parsed = parseStrictJson(trimmed);
    if (!parsed.ok) throw new Error(`line ${i + 1}: JSON parse error: ${parsed.error}`);
    const row = requireObj(`line ${i + 1}`, parsed.value);
    const id = requireStr(`line ${i + 1}`, "id", row);
    const pNode = row.get("policy");
    const rNode = row.get("request");
    const eNode = row.get("expected");
    if (!pNode || !rNode || !eNode) throw new Error(`${id}: missing policy/request/expected`);

    const pRes = decodeDocument(pNode);
    if (!pRes.ok) throw new Error(`${id}: decodeDocument: ${pRes.error}`);
    const rRes = decodeRequest(rNode);
    if (!rRes.ok) throw new Error(`${id}: decodeRequest: ${rRes.error}`);

    const evalRes = evaluateWithCounters(pRes.value, rRes.value);
    const expMap = requireObj(`${id}.expected`, eNode);
    assertEqual(evalRes.policyHash, requireStr(id, "policyHash", expMap), `${id} policyHash`);

    const expVNode = expMap.get("verdict");
    if (!expVNode) throw new Error(`${id}: missing expected.verdict`);
    const expV = requireObj(`${id}.verdict`, expVNode);
    const expTag = requireStr(id, "$type", expV);
    assertEqual(evalRes.verdict.$type, expTag, `${id} verdict tag`);

    if (expTag === "needsApproval" && evalRes.verdict.$type === "needsApproval") {
      assertEqual(
        evalRes.verdict.previewDigest,
        requireStr(id, "previewDigest", expV),
        `${id} previewDigest`,
      );
    } else if (expTag === "deny" && evalRes.verdict.$type === "deny") {
      assertEqual(
        evalRes.verdict.guidance.code,
        requireStr(id, "code", expV),
        `${id} denial code`,
      );
      if (expV.has("alternatives")) {
        const expAlts = requireStrList(id, "alternatives", expV);
        assertEqual(
          JSON.stringify(evalRes.verdict.guidance.alternatives),
          JSON.stringify(expAlts),
          `${id} denial alternatives`,
        );
      }
    }

    const expCNode = expMap.get("updatedCounters");
    if (expCNode) {
      const expCMap = requireObj(`${id}.updatedCounters`, expCNode);
      const expectedCounters = new Map<string, WindowCounter>();
      for (const [cid, cv] of expCMap) {
        const wcRes = decodeWindowCounter(`${id}.${cid}`, cv);
        if (!wcRes.ok) throw new Error(`${id}: decode expectedCounter '${cid}'`);
        expectedCounters.set(cid, wcRes.value);
      }
      assert(
        countersEqual(evalRes.updatedCounters, expectedCounters),
        `${id} updatedCounters mismatch`,
      );
    }
    count++;
  }

  console.log(`ts: certified ${count} differential vector(s) bit-for-bit`);
}

function runEnvelopesBatchDifferential(jsonlPath: string): void {
  const raw = readFileSync(jsonlPath, "utf8");
  const lines = raw.split(/\r?\n/);
  let count = 0;

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed === "") continue;
    const parsed = parseStrictJson(trimmed);
    if (!parsed.ok) throw new Error(`line ${i + 1}: JSON parse error: ${parsed.error}`);
    const row = requireObj(`line ${i + 1}`, parsed.value);
    const id = requireStr(`line ${i + 1}`, "id", row);
    const kind = requireStr(id, "kind", row);
    const keysNode = row.get("keys");
    if (!keysNode) throw new Error(`${id}: missing keys`);
    const keysRes = decodeKeyTable(keysNode);
    if (!keysRes.ok) throw new Error(`${id}: decodeKeyTable: ${keysRes.error}`);

    if (kind === "grant") {
      assertGrantVector(keysRes.value.lookup, row);
    } else if (kind === "entitlement") {
      const floor = requireStrList(id, "floor", row);
      assertEntitlementVector(floor, keysRes.value.lookup, row);
    } else {
      throw new Error(`${id}: unknown envelope differential kind '${kind}'`);
    }
    count++;
  }

  console.log(`ts: certified ${count} capability-envelope differential vector(s) bit-for-bit`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args[0] === "--corpus") {
  runCorpusAndUnitTests();
} else if (args[0] === "--batch" && args.length === 2) {
  runBatchDifferential(args[1]);
} else if (args[0] === "--envelopes-batch" && args.length === 2) {
  runEnvelopesBatchDifferential(args[1]);
} else {
  console.error(
    "usage: node --experimental-strip-types ./test/runner.ts [--corpus | --batch <file.jsonl> | --envelopes-batch <file.jsonl>]",
  );
  process.exit(2);
}
