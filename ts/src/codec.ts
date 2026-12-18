// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

import { hasLoneSurrogate, trySha256Hex } from "./sha256.ts";
import type {
  ActionPolicy,
  ApprovalGrantPresentation,
  DestinationPattern,
  EffectCeiling,
  EgressPolicy,
  EgressRule,
  EntityRef,
  JVal,
  PolicyClause,
  PolicyDocument,
  PolicyRequest,
  PolicyVerdict,
  PrincipalCeiling,
  RequestDestination,
  Result,
  WindowCounter,
} from "./types.ts";
import {
  err,
  MAX_INT32,
  MAX_SAFE_JSON_INT,
  MIN_INT32,
  MIN_SAFE_JSON_INT,
  normalizeHost,
  ok,
  POLICY_DOMAIN_SEPARATOR,
  POLICY_HASH_PREFIX,
  PREVIEW_DOMAIN_SEPARATOR,
} from "./types.ts";

export function compareOrdinal(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sortUniqueOrdinal(items: readonly string[]): string[] {
  const unique = Array.from(new Set(items));
  unique.sort(compareOrdinal);
  return unique;
}

export function parseCanonicalInteger(value: string): bigint | undefined {
  if (value.length === 0) return undefined;
  const negative = value.startsWith("-");
  const digits = negative ? value.slice(1) : value;
  if (digits.length === 0 || digits.length > 18) return undefined;
  if (digits.length > 1 && digits[0] === "0") return undefined;
  if (negative && digits === "0") return undefined;
  for (let i = 0; i < digits.length; i++) {
    const c = digits.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return undefined;
  }
  const mag = BigInt(digits);
  return negative ? -mag : mag;
}

// ============================================================================
//  Strict RFC 8259 JSON Reader & CrossHost Canonical Writer
// ============================================================================

export function parseStrictJson(text: string): Result<JVal> {
  if (hasLoneSurrogate(text)) return err("input JSON contains unpaired UTF-16 surrogate");
  let pos = 0;
  const n = text.length;

  function skipWs(): void {
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0d || c === 0x0a) pos++;
      else break;
    }
  }

  function readHex4(): number | undefined {
    if (pos + 4 > n) return undefined;
    let v = 0;
    for (let i = 0; i < 4; i++) {
      const c = text.charCodeAt(pos + i);
      let d: number;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else return undefined;
      v = (v << 4) | d;
    }
    pos += 4;
    return v;
  }

  function parseString(): Result<string> {
    if (text[pos] !== '"') return err("expected '\"'");
    pos++;
    let out = "";
    while (pos < n) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        pos++;
        return ok(out);
      }
      if (code < 0x20) return err("unescaped control character in JSON string");
      if (code === 0x5c) {
        pos++;
        if (pos >= n) return err("unterminated escape in JSON string");
        const esc = text[pos++];
        switch (esc) {
          case '"':
            out += '"';
            break;
          case "\\":
            out += "\\";
            break;
          case "/":
            out += "/";
            break;
          case "b":
            out += "\b";
            break;
          case "f":
            out += "\f";
            break;
          case "n":
            out += "\n";
            break;
          case "r":
            out += "\r";
            break;
          case "t":
            out += "\t";
            break;
          case "u": {
            const u = readHex4();
            if (u === undefined) return err("invalid \\uXXXX escape");
            if (u >= 0xd800 && u <= 0xdbff) {
              if (pos + 2 > n || text[pos] !== "\\" || text[pos + 1] !== "u") {
                return err("unpaired high UTF-16 surrogate escape");
              }
              pos += 2;
              const lo = readHex4();
              if (lo === undefined || lo < 0xdc00 || lo > 0xdfff) {
                return err("high surrogate not followed by valid low surrogate");
              }
              out += String.fromCharCode(u, lo);
            } else if (u >= 0xdc00 && u <= 0xdfff) {
              return err("unpaired low UTF-16 surrogate escape");
            } else {
              out += String.fromCharCode(u);
            }
            break;
          }
          default:
            return err(`unknown escape '\\${esc}'`);
        }
      } else {
        out += text[pos++];
      }
    }
    return err("unterminated JSON string");
  }

  function parseNumber(): Result<JVal> {
    const start = pos;
    if (text[pos] === "-") pos++;
    if (pos >= n) return err("lone '-' in number");
    if (text[pos] === "0") {
      pos++;
      if (pos < n && text[pos] >= "0" && text[pos] <= "9") {
        return err("leading zero in JSON number");
      }
    } else if (text[pos] >= "1" && text[pos] <= "9") {
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    } else {
      return err("expected digit in JSON number");
    }

    let isFloat = false;
    if (pos < n && text[pos] === ".") {
      isFloat = true;
      pos++;
      if (pos >= n || text[pos] < "0" || text[pos] > "9") {
        return err("expected fraction digit after '.'");
      }
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    }
    if (pos < n && (text[pos] === "e" || text[pos] === "E")) {
      isFloat = true;
      pos++;
      if (pos < n && (text[pos] === "+" || text[pos] === "-")) pos++;
      if (pos >= n || text[pos] < "0" || text[pos] > "9") {
        return err("expected exponent digit");
      }
      while (pos < n && text[pos] >= "0" && text[pos] <= "9") pos++;
    }

    const token = text.slice(start, pos);
    if (!isFloat) {
      if (token === "-0") return ok({ kind: "int", value: 0n });
      const bi = BigInt(token);
      if (bi >= MIN_SAFE_JSON_INT && bi <= MAX_SAFE_JSON_INT) {
        return ok({ kind: "int", value: bi });
      }
      const f = Number(token);
      if (!Number.isFinite(f)) return err("non-finite JSON number");
      return ok({ kind: "float", value: f });
    }

    const f = Number(token);
    if (!Number.isFinite(f)) return err("non-finite JSON number");
    return ok({ kind: "float", value: f });
  }

  function parseValue(depth: number): Result<JVal> {
    if (depth > 64) return err("JSON nesting depth exceeded");
    skipWs();
    if (pos >= n) return err("unexpected end of JSON");
    const ch = text[pos];
    if (ch === '"') {
      const s = parseString();
      return s.ok ? ok({ kind: "str", value: s.value }) : s;
    }
    if (ch === "t") {
      if (text.slice(pos, pos + 4) === "true") {
        pos += 4;
        return ok({ kind: "bool", value: true });
      }
      return err("invalid literal starting with 't'");
    }
    if (ch === "f") {
      if (text.slice(pos, pos + 5) === "false") {
        pos += 5;
        return ok({ kind: "bool", value: false });
      }
      return err("invalid literal starting with 'f'");
    }
    if (ch === "n") {
      return err("null tokens are rejected in Fuaran.Policy wire JSON");
    }
    if (ch === "[") {
      pos++;
      skipWs();
      const items: JVal[] = [];
      if (pos < n && text[pos] === "]") {
        pos++;
        return ok({ kind: "arr", items });
      }
      while (true) {
        const elem = parseValue(depth + 1);
        if (!elem.ok) return elem;
        items.push(elem.value);
        skipWs();
        if (pos < n && text[pos] === ",") {
          pos++;
        } else if (pos < n && text[pos] === "]") {
          pos++;
          return ok({ kind: "arr", items });
        } else {
          return err("expected ',' or ']' in JSON array");
        }
      }
    }
    if (ch === "{") {
      pos++;
      skipWs();
      const fields: [string, JVal][] = [];
      const seen = new Set<string>();
      if (pos < n && text[pos] === "}") {
        pos++;
        return ok({ kind: "obj", fields });
      }
      while (true) {
        skipWs();
        const kRes = parseString();
        if (!kRes.ok) return kRes;
        if (seen.has(kRes.value)) return err(`duplicate property '${kRes.value}'`);
        seen.add(kRes.value);
        skipWs();
        if (pos >= n || text[pos] !== ":") return err("expected ':' after object key");
        pos++;
        const vRes = parseValue(depth + 1);
        if (!vRes.ok) return vRes;
        fields.push([kRes.value, vRes.value]);
        skipWs();
        if (pos < n && text[pos] === ",") {
          pos++;
        } else if (pos < n && text[pos] === "}") {
          pos++;
          return ok({ kind: "obj", fields });
        } else {
          return err("expected ',' or '}' in JSON object");
        }
      }
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      return parseNumber();
    }
    return err(`unexpected character '${ch}'`);
  }

  const root = parseValue(0);
  if (!root.ok) return root;
  skipWs();
  if (pos !== n) return err("trailing characters after root JSON value");
  return root;
}

function escapeCanonicalString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code === 0x22) out += '\\"';
    else if (code === 0x5c) out += "\\\\";
    else if (code < 0x20) out += "\\u00" + code.toString(16).padStart(2, "0");
    else out += s[i];
  }
  out += '"';
  return out;
}

function formatCanonicalFiniteDouble(f: number): string {
  if (Object.is(f, -0) || f === 0) return "0";
  const expStr = f.toExponential();
  const neg = expStr.startsWith("-");
  const body = neg ? expStr.slice(1) : expStr;
  const eIdx = body.indexOf("e");
  const mantissa = body.slice(0, eIdx);
  const exp = Number.parseInt(body.slice(eIdx + 1), 10);
  const digits = mantissa.replace(".", "");
  const sign = neg ? "-" : "";
  if (exp >= -4 && exp <= 16) {
    if (exp >= 0) {
      const intLen = exp + 1;
      if (digits.length <= intLen) {
        return sign + digits + "0".repeat(intLen - digits.length);
      }
      return sign + digits.slice(0, intLen) + "." + digits.slice(intLen);
    }
    return sign + "0." + "0".repeat(-exp - 1) + digits;
  }
  const head = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  const expSign = exp >= 0 ? "+" : "-";
  const expDigits = Math.abs(exp).toString(10).padStart(2, "0");
  return `${sign}${head}E${expSign}${expDigits}`;
}

export function writeCanonicalCrossHost(v: JVal): Result<string> {
  switch (v.kind) {
    case "bool":
      return ok(v.value ? "true" : "false");
    case "str":
      if (hasLoneSurrogate(v.value)) return err("ill-formed UTF-16 string");
      return ok(escapeCanonicalString(v.value));
    case "int":
      return ok(v.value.toString(10));
    case "float":
      if (!Number.isFinite(v.value)) return err("non-finite float cannot be canonically rendered");
      return ok(formatCanonicalFiniteDouble(v.value));
    case "arr": {
      const parts: string[] = [];
      for (const item of v.items) {
        const r = writeCanonicalCrossHost(item);
        if (!r.ok) return r;
        parts.push(r.value);
      }
      return ok(`[${parts.join(",")}]`);
    }
    case "obj": {
      const copy = [...v.fields];
      copy.sort((a, b) => compareOrdinal(a[0], b[0]));
      for (let i = 1; i < copy.length; i++) {
        if (copy[i - 1][0] === copy[i][0]) {
          return err(`duplicate object key '${copy[i][0]}'`);
        }
      }
      const parts: string[] = [];
      for (const [k, fv] of copy) {
        if (hasLoneSurrogate(k)) return err("ill-formed UTF-16 object key");
        const r = writeCanonicalCrossHost(fv);
        if (!r.ok) return r;
        parts.push(`${escapeCanonicalString(k)}:${r.value}`);
      }
      return ok(`{${parts.join(",")}}`);
    }
  }
}

// ============================================================================
//  PolicyDocument Normalization, Encoding, Decoding, and Content Hashing
// ============================================================================

function validateNonEmpty(path: string, s: string): Result<string> {
  return s.length === 0 ? err(`${path}: must be a non-empty string`) : ok(s);
}

function validateNonEmptyList(path: string, xs: readonly string[]): Result<string[]> {
  const out: string[] = [];
  for (let i = 0; i < xs.length; i++) {
    if (xs[i].length === 0) return err(`${path}[${i}]: must be non-empty`);
    out.push(xs[i]);
  }
  return ok(out);
}

function normalizeDestinationPattern(
  path: string,
  p: DestinationPattern,
): Result<DestinationPattern> {
  switch (p.$type) {
    case "local":
    case "remote":
      return ok(p);
    case "exactHost": {
      const host = normalizeHost(p.host);
      return host === ""
        ? err(`${path}.host: normalized hostname must be non-empty`)
        : ok({ $type: "exactHost", host });
    }
    case "hostSuffix": {
      const suffix = normalizeHost(p.suffix);
      return suffix === ""
        ? err(`${path}.suffix: normalized host suffix must be non-empty`)
        : ok({ $type: "hostSuffix", suffix });
    }
  }
}

function normalizeCeiling(path: string, c: EffectCeiling): Result<EffectCeiling> {
  if (c.$type === "unbounded") return ok(c);
  const v = validateNonEmptyList(`${path}.classes`, c.classes);
  if (!v.ok) return v;
  return ok({ $type: "bounded", classes: sortUniqueOrdinal(v.value) });
}

export function normalizeDocument(doc: PolicyDocument): Result<PolicyDocument> {
  if (doc.formatVersion !== 1) return err(`formatVersion: expected 1, got ${doc.formatVersion}`);
  if (doc.policyId.length === 0) return err("policyId: must be non-empty");
  const hc = normalizeCeiling("hostCeiling", doc.hostCeiling);
  if (!hc.ok) return hc;
  const reqC = validateNonEmptyList("requireApprovalClasses", doc.requireApprovalClasses);
  if (!reqC.ok) return reqC;

  const pCeilings: PrincipalCeiling[] = [];
  for (let i = 0; i < doc.principalCeilings.length; i++) {
    const pc = doc.principalCeilings[i];
    if (pc.principalType.length === 0) return err(`principalCeilings[${i}].principalType: empty`);
    if (pc.principalId !== undefined && pc.principalId.length === 0) {
      return err(`principalCeilings[${i}].principalId: empty`);
    }
    const ceil = normalizeCeiling(`principalCeilings[${i}].ceiling`, pc.ceiling);
    if (!ceil.ok) return ceil;
    const rc = validateNonEmptyList(
      `principalCeilings[${i}].requireApprovalClasses`,
      pc.requireApprovalClasses,
    );
    if (!rc.ok) return rc;
    pCeilings.push({
      principalType: pc.principalType,
      ...(pc.principalId !== undefined ? { principalId: pc.principalId } : {}),
      ceiling: ceil.value,
      requireApprovalClasses: sortUniqueOrdinal(rc.value),
    });
  }

  const egressRules: EgressRule[] = [];
  for (let i = 0; i < doc.egress.rules.length; i++) {
    const r = doc.egress.rules[i];
    const orig = normalizeDestinationPattern(`egress.rules[${i}].origin`, r.origin);
    if (!orig.ok) return orig;
    const acts = validateNonEmptyList(`egress.rules[${i}].actions`, r.actions);
    if (!acts.ok) return acts;
    egressRules.push({
      origin: orig.value,
      actions: sortUniqueOrdinal(acts.value),
    });
  }

  const actions: ActionPolicy[] = [];
  for (let i = 0; i < doc.actions.length; i++) {
    const ap = doc.actions[i];
    if (ap.actionId.length === 0) return err(`actions[${i}].actionId: empty`);
    const cls = validateNonEmptyList(`actions[${i}].classes`, ap.classes);
    if (!cls.ok) return cls;
    const clauses: PolicyClause[] = [];
    for (let j = 0; j < ap.clauses.length; j++) {
      const c = ap.clauses[j];
      const cPath = `actions[${i}].clauses[${j}]`;
      switch (c.$type) {
        case "allowList":
          if (c.argument.length === 0) return err(`${cPath}.argument: empty`);
          clauses.push({ $type: "allowList", argument: c.argument, permitted: [...c.permitted] });
          break;
        case "denyList":
          if (c.argument.length === 0) return err(`${cPath}.argument: empty`);
          clauses.push({ $type: "denyList", argument: c.argument, refused: [...c.refused] });
          break;
        case "allowPrefix":
          if (c.argument.length === 0) return err(`${cPath}.argument: empty`);
          clauses.push({ $type: "allowPrefix", argument: c.argument, prefixes: [...c.prefixes] });
          break;
        case "byteCeiling":
          if (c.maxBytes < 0) return err(`${cPath}.maxBytes: negative`);
          clauses.push(c);
          break;
        case "atMost":
        case "atLeast":
          if (c.argument.length === 0) return err(`${cPath}.argument: empty`);
          if (c.limit < MIN_SAFE_JSON_INT || c.limit > MAX_SAFE_JSON_INT) {
            return err(`${cPath}.limit: out of safe JSON integer bounds`);
          }
          clauses.push(c);
          break;
        case "required":
          if (c.argument.length === 0) return err(`${cPath}.argument: empty`);
          clauses.push(c);
          break;
        case "destination": {
          const allowed: DestinationPattern[] = [];
          for (let k = 0; k < c.allowed.length; k++) {
            const np = normalizeDestinationPattern(`${cPath}.allowed[${k}]`, c.allowed[k]);
            if (!np.ok) return np;
            allowed.push(np.value);
          }
          clauses.push({ $type: "destination", allowed });
          break;
        }
        case "countPerWindow":
          if (c.clauseId.length === 0 || c.maxCount < 0 || c.windowTicks <= 0) {
            return err(`${cPath}: invalid countPerWindow`);
          }
          clauses.push(c);
          break;
        case "quantityPerWindow":
          if (
            c.clauseId.length === 0 ||
            c.argument.length === 0 ||
            c.maxQuantity < 0n ||
            c.maxQuantity > MAX_SAFE_JSON_INT ||
            c.windowTicks <= 0
          ) {
            return err(`${cPath}: invalid quantityPerWindow`);
          }
          clauses.push(c);
          break;
        case "minDwell":
          if (c.clauseId.length === 0 || c.minTicks <= 0) return err(`${cPath}: invalid minDwell`);
          clauses.push(c);
          break;
        case "label":
          if (c.label.length === 0) return err(`${cPath}.label: empty`);
          clauses.push(c);
          break;
      }
    }
    actions.push({
      actionId: ap.actionId,
      classes: sortUniqueOrdinal(cls.value),
      requireApproval: ap.requireApproval,
      clauses,
    });
  }

  actions.sort((a, b) => compareOrdinal(a.actionId, b.actionId));
  for (let i = 1; i < actions.length; i++) {
    if (actions[i - 1].actionId === actions[i].actionId) {
      return err(`actions: duplicate actionId '${actions[i].actionId}'`);
    }
  }

  return ok({
    formatVersion: 1,
    policyId: doc.policyId,
    permitUndeclared: doc.permitUndeclared,
    hostCeiling: hc.value,
    requireApprovalClasses: sortUniqueOrdinal(reqC.value),
    principalCeilings: pCeilings,
    egress: {
      allowAnyOrigin: doc.egress.allowAnyOrigin,
      allowLocal: doc.egress.allowLocal,
      allowNonNetwork: doc.egress.allowNonNetwork,
      rules: egressRules,
    },
    actions,
  });
}

function jstr(value: string): JVal {
  return { kind: "str", value };
}

function jbool(value: boolean): JVal {
  return { kind: "bool", value };
}

function jint(value: bigint | number): JVal {
  return { kind: "int", value: typeof value === "bigint" ? value : BigInt(value) };
}

function jarr(items: readonly JVal[]): JVal {
  return { kind: "arr", items };
}

function jobj(fields: readonly (readonly [string, JVal])[]): JVal {
  return { kind: "obj", fields };
}

function encodeCeiling(c: EffectCeiling): JVal {
  return c.$type === "unbounded"
    ? jobj([["$type", jstr("unbounded")]])
    : jobj([
        ["$type", jstr("bounded")],
        ["classes", jarr(c.classes.map(jstr))],
      ]);
}

function encodeDestPattern(p: DestinationPattern): JVal {
  switch (p.$type) {
    case "local":
      return jobj([["$type", jstr("local")]]);
    case "remote":
      return jobj([["$type", jstr("remote")]]);
    case "exactHost":
      return jobj([
        ["$type", jstr("exactHost")],
        ["host", jstr(p.host)],
      ]);
    case "hostSuffix":
      return jobj([
        ["$type", jstr("hostSuffix")],
        ["suffix", jstr(p.suffix)],
      ]);
  }
}

export function encodeDocument(doc: PolicyDocument): Result<JVal> {
  const norm = normalizeDocument(doc);
  if (!norm.ok) return norm;
  const d = norm.value;
  return ok(
    jobj([
      [
        "actions",
        jarr(
          d.actions.map((ap) =>
            jobj([
              ["actionId", jstr(ap.actionId)],
              ["classes", jarr(ap.classes.map(jstr))],
              [
                "clauses",
                jarr(
                  ap.clauses.map((c): JVal => {
                    switch (c.$type) {
                      case "allowList":
                        return jobj([
                          ["$type", jstr("allowList")],
                          ["argument", jstr(c.argument)],
                          ["permitted", jarr(c.permitted.map(jstr))],
                        ]);
                      case "denyList":
                        return jobj([
                          ["$type", jstr("denyList")],
                          ["argument", jstr(c.argument)],
                          ["refused", jarr(c.refused.map(jstr))],
                        ]);
                      case "allowPrefix":
                        return jobj([
                          ["$type", jstr("allowPrefix")],
                          ["argument", jstr(c.argument)],
                          ["prefixes", jarr(c.prefixes.map(jstr))],
                        ]);
                      case "byteCeiling":
                        return jobj([
                          ["$type", jstr("byteCeiling")],
                          ["maxBytes", jint(c.maxBytes)],
                        ]);
                      case "atMost":
                        return jobj([
                          ["$type", jstr("atMost")],
                          ["argument", jstr(c.argument)],
                          ["limit", jint(c.limit)],
                        ]);
                      case "atLeast":
                        return jobj([
                          ["$type", jstr("atLeast")],
                          ["argument", jstr(c.argument)],
                          ["limit", jint(c.limit)],
                        ]);
                      case "required":
                        return jobj([
                          ["$type", jstr("required")],
                          ["argument", jstr(c.argument)],
                        ]);
                      case "destination":
                        return jobj([
                          ["$type", jstr("destination")],
                          ["allowed", jarr(c.allowed.map(encodeDestPattern))],
                        ]);
                      case "countPerWindow":
                        return jobj([
                          ["$type", jstr("countPerWindow")],
                          ["clauseId", jstr(c.clauseId)],
                          ["maxCount", jint(c.maxCount)],
                          ["windowTicks", jint(c.windowTicks)],
                        ]);
                      case "quantityPerWindow":
                        return jobj([
                          ["$type", jstr("quantityPerWindow")],
                          ["argument", jstr(c.argument)],
                          ["clauseId", jstr(c.clauseId)],
                          ["maxQuantity", jint(c.maxQuantity)],
                          ["windowTicks", jint(c.windowTicks)],
                        ]);
                      case "minDwell":
                        return jobj([
                          ["$type", jstr("minDwell")],
                          ["clauseId", jstr(c.clauseId)],
                          ["minTicks", jint(c.minTicks)],
                        ]);
                      case "label":
                        return jobj([
                          ["$type", jstr("label")],
                          ["label", jstr(c.label)],
                        ]);
                    }
                  }),
                ),
              ],
              ["requireApproval", jbool(ap.requireApproval)],
            ]),
          ),
        ),
      ],
      [
        "egress",
        jobj([
          ["allowAnyOrigin", jbool(d.egress.allowAnyOrigin)],
          ["allowLocal", jbool(d.egress.allowLocal)],
          ["allowNonNetwork", jbool(d.egress.allowNonNetwork)],
          [
            "rules",
            jarr(
              d.egress.rules.map((r) =>
                jobj([
                  ["actions", jarr(r.actions.map(jstr))],
                  ["origin", encodeDestPattern(r.origin)],
                ]),
              ),
            ),
          ],
        ]),
      ],
      ["formatVersion", jint(d.formatVersion)],
      ["hostCeiling", encodeCeiling(d.hostCeiling)],
      ["permitUndeclared", jbool(d.permitUndeclared)],
      ["policyId", jstr(d.policyId)],
      [
        "principalCeilings",
        jarr(
          d.principalCeilings.map((pc) => {
            const fields: [string, JVal][] = [["ceiling", encodeCeiling(pc.ceiling)]];
            if (pc.principalId !== undefined) fields.push(["principalId", jstr(pc.principalId)]);
            fields.push(["principalType", jstr(pc.principalType)]);
            fields.push(["requireApprovalClasses", jarr(pc.requireApprovalClasses.map(jstr))]);
            return jobj(fields);
          }),
        ),
      ],
      ["requireApprovalClasses", jarr(d.requireApprovalClasses.map(jstr))],
    ]),
  );
}

export function encodeCanonical(doc: PolicyDocument): Result<string> {
  const jv = encodeDocument(doc);
  return jv.ok ? writeCanonicalCrossHost(jv.value) : jv;
}

export function contentHash(doc: PolicyDocument): Result<string> {
  const canon = encodeCanonical(doc);
  if (!canon.ok) return canon;
  const hex = trySha256Hex(POLICY_DOMAIN_SEPARATOR + canon.value);
  return hex !== undefined ? ok(POLICY_HASH_PREFIX + hex) : err("ill-formed UTF-16 in policy JSON");
}

// ============================================================================
//  Closed-schema Decoders
// ============================================================================

function expectClosedObj(
  path: string,
  allowed: readonly string[],
  v: JVal,
): Result<Map<string, JVal>> {
  if (v.kind !== "obj") return err(`${path}: expected object, got ${v.kind}`);
  const allowSet = new Set(allowed);
  const map = new Map<string, JVal>();
  for (const [k, fv] of v.fields) {
    if (map.has(k)) return err(`${path}: duplicate property '${k}'`);
    if (!allowSet.has(k)) return err(`${path}: unknown property '${k}'`);
    map.set(k, fv);
  }
  return ok(map);
}

function reqField(path: string, key: string, m: Map<string, JVal>): Result<JVal> {
  const v = m.get(key);
  return v !== undefined ? ok(v) : err(`${path}: missing required property '${key}'`);
}

function reqStr(path: string, key: string, m: Map<string, JVal>, nonEmpty = false): Result<string> {
  const f = reqField(path, key, m);
  if (!f.ok) return f;
  if (f.value.kind !== "str") return err(`${path}.${key}: expected string`);
  return nonEmpty ? validateNonEmpty(`${path}.${key}`, f.value.value) : ok(f.value.value);
}

function optStr(
  path: string,
  key: string,
  m: Map<string, JVal>,
  nonEmpty = false,
): Result<string | undefined> {
  const v = m.get(key);
  if (v === undefined) return ok(undefined);
  if (v.kind !== "str") return err(`${path}.${key}: expected string`);
  if (nonEmpty && v.value.length === 0) return err(`${path}.${key}: must be non-empty`);
  return ok(v.value);
}

function reqBool(path: string, key: string, m: Map<string, JVal>): Result<boolean> {
  const f = reqField(path, key, m);
  if (!f.ok) return f;
  return f.value.kind === "bool" ? ok(f.value.value) : err(`${path}.${key}: expected bool`);
}

function decodeInt64(path: string, v: JVal): Result<bigint> {
  if (v.kind === "int") {
    if (v.value >= MIN_SAFE_JSON_INT && v.value <= MAX_SAFE_JSON_INT) return ok(v.value);
    return err(`${path}: integer out of safe JSON range`);
  }
  if (
    v.kind === "float" &&
    Number.isFinite(v.value) &&
    v.value >= -9007199254740991 &&
    v.value <= 9007199254740991 &&
    Math.floor(v.value) === v.value
  ) {
    return ok(BigInt(v.value));
  }
  return err(`${path}: expected exact safe JSON integer`);
}

function decodeInt32(path: string, v: JVal): Result<number> {
  const r = decodeInt64(path, v);
  if (!r.ok) return r;
  if (r.value < MIN_INT32 || r.value > MAX_INT32) return err(`${path}: out of int32 range`);
  return ok(Number(r.value));
}

function reqArr(path: string, key: string, m: Map<string, JVal>): Result<readonly JVal[]> {
  const f = reqField(path, key, m);
  if (!f.ok) return f;
  return f.value.kind === "arr" ? ok(f.value.items) : err(`${path}.${key}: expected array`);
}

function decodeStrArr(path: string, items: readonly JVal[]): Result<string[]> {
  const out: string[] = [];
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (it.kind !== "str") return err(`${path}[${i}]: expected string`);
    out.push(it.value);
  }
  return ok(out);
}

function reqTypeTag(path: string, v: JVal): Result<string> {
  if (v.kind !== "obj") return err(`${path}: expected object`);
  const found = v.fields.find(([k]) => k === "$type");
  if (!found) return err(`${path}: missing '$type'`);
  if (found[1].kind !== "str") return err(`${path}.$type: expected string`);
  return ok(found[1].value);
}

export function decodeEntityRef(path: string, v: JVal): Result<EntityRef> {
  const m = expectClosedObj(path, ["entityType", "id"], v);
  if (!m.ok) return m;
  const et = reqStr(path, "entityType", m.value, true);
  if (!et.ok) return et;
  const id = reqStr(path, "id", m.value, true);
  if (!id.ok) return id;
  return ok({ entityType: et.value, id: id.value });
}

function decodeEffectCeiling(path: string, v: JVal): Result<EffectCeiling> {
  const tag = reqTypeTag(path, v);
  if (!tag.ok) return tag;
  if (tag.value === "unbounded") {
    const m = expectClosedObj(path, ["$type"], v);
    return m.ok ? ok({ $type: "unbounded" }) : m;
  }
  if (tag.value === "bounded") {
    const m = expectClosedObj(path, ["$type", "classes"], v);
    if (!m.ok) return m;
    const arr = reqArr(path, "classes", m.value);
    if (!arr.ok) return arr;
    const cls = decodeStrArr(`${path}.classes`, arr.value);
    return cls.ok ? ok({ $type: "bounded", classes: cls.value }) : cls;
  }
  return err(`${path}.$type: unknown ceiling '${tag.value}'`);
}

function decodeDestPattern(path: string, v: JVal): Result<DestinationPattern> {
  const tag = reqTypeTag(path, v);
  if (!tag.ok) return tag;
  switch (tag.value) {
    case "local": {
      const m = expectClosedObj(path, ["$type"], v);
      return m.ok ? ok({ $type: "local" }) : m;
    }
    case "remote": {
      const m = expectClosedObj(path, ["$type"], v);
      return m.ok ? ok({ $type: "remote" }) : m;
    }
    case "exactHost": {
      const m = expectClosedObj(path, ["$type", "host"], v);
      if (!m.ok) return m;
      const h = reqStr(path, "host", m.value, true);
      return h.ok ? ok({ $type: "exactHost", host: h.value }) : h;
    }
    case "hostSuffix": {
      const m = expectClosedObj(path, ["$type", "suffix"], v);
      if (!m.ok) return m;
      const s = reqStr(path, "suffix", m.value, true);
      return s.ok ? ok({ $type: "hostSuffix", suffix: s.value }) : s;
    }
    default:
      return err(`${path}.$type: unknown destinationPattern '${tag.value}'`);
  }
}

function decodeClause(path: string, v: JVal): Result<PolicyClause> {
  const tag = reqTypeTag(path, v);
  if (!tag.ok) return tag;
  switch (tag.value) {
    case "allowList": {
      const m = expectClosedObj(path, ["$type", "argument", "permitted"], v);
      if (!m.ok) return m;
      const arg = reqStr(path, "argument", m.value, true);
      if (!arg.ok) return arg;
      const arr = reqArr(path, "permitted", m.value);
      if (!arr.ok) return arr;
      const p = decodeStrArr(`${path}.permitted`, arr.value);
      return p.ok ? ok({ $type: "allowList", argument: arg.value, permitted: p.value }) : p;
    }
    case "denyList": {
      const m = expectClosedObj(path, ["$type", "argument", "refused"], v);
      if (!m.ok) return m;
      const arg = reqStr(path, "argument", m.value, true);
      if (!arg.ok) return arg;
      const arr = reqArr(path, "refused", m.value);
      if (!arr.ok) return arr;
      const r = decodeStrArr(`${path}.refused`, arr.value);
      return r.ok ? ok({ $type: "denyList", argument: arg.value, refused: r.value }) : r;
    }
    case "allowPrefix": {
      const m = expectClosedObj(path, ["$type", "argument", "prefixes"], v);
      if (!m.ok) return m;
      const arg = reqStr(path, "argument", m.value, true);
      if (!arg.ok) return arg;
      const arr = reqArr(path, "prefixes", m.value);
      if (!arr.ok) return arr;
      const p = decodeStrArr(`${path}.prefixes`, arr.value);
      return p.ok ? ok({ $type: "allowPrefix", argument: arg.value, prefixes: p.value }) : p;
    }
    case "byteCeiling": {
      const m = expectClosedObj(path, ["$type", "maxBytes"], v);
      if (!m.ok) return m;
      const f = reqField(path, "maxBytes", m.value);
      if (!f.ok) return f;
      const maxB = decodeInt32(`${path}.maxBytes`, f.value);
      return maxB.ok ? ok({ $type: "byteCeiling", maxBytes: maxB.value }) : maxB;
    }
    case "atMost":
    case "atLeast": {
      const m = expectClosedObj(path, ["$type", "argument", "limit"], v);
      if (!m.ok) return m;
      const arg = reqStr(path, "argument", m.value, true);
      if (!arg.ok) return arg;
      const f = reqField(path, "limit", m.value);
      if (!f.ok) return f;
      const lim = decodeInt64(`${path}.limit`, f.value);
      return lim.ok ? ok({ $type: tag.value, argument: arg.value, limit: lim.value }) : lim;
    }
    case "required": {
      const m = expectClosedObj(path, ["$type", "argument"], v);
      if (!m.ok) return m;
      const arg = reqStr(path, "argument", m.value, true);
      return arg.ok ? ok({ $type: "required", argument: arg.value }) : arg;
    }
    case "destination": {
      const m = expectClosedObj(path, ["$type", "allowed"], v);
      if (!m.ok) return m;
      const arr = reqArr(path, "allowed", m.value);
      if (!arr.ok) return arr;
      const allowed: DestinationPattern[] = [];
      for (let i = 0; i < arr.value.length; i++) {
        const dp = decodeDestPattern(`${path}.allowed[${i}]`, arr.value[i]);
        if (!dp.ok) return dp;
        allowed.push(dp.value);
      }
      return ok({ $type: "destination", allowed });
    }
    case "countPerWindow": {
      const m = expectClosedObj(path, ["$type", "clauseId", "maxCount", "windowTicks"], v);
      if (!m.ok) return m;
      const cid = reqStr(path, "clauseId", m.value, true);
      if (!cid.ok) return cid;
      const mf = reqField(path, "maxCount", m.value);
      if (!mf.ok) return mf;
      const mc = decodeInt32(`${path}.maxCount`, mf.value);
      if (!mc.ok) return mc;
      const wf = reqField(path, "windowTicks", m.value);
      if (!wf.ok) return wf;
      const wt = decodeInt32(`${path}.windowTicks`, wf.value);
      if (!wt.ok) return wt;
      return ok({
        $type: "countPerWindow",
        clauseId: cid.value,
        maxCount: mc.value,
        windowTicks: wt.value,
      });
    }
    case "quantityPerWindow": {
      const m = expectClosedObj(
        path,
        ["$type", "argument", "clauseId", "maxQuantity", "windowTicks"],
        v,
      );
      if (!m.ok) return m;
      const cid = reqStr(path, "clauseId", m.value, true);
      if (!cid.ok) return cid;
      const arg = reqStr(path, "argument", m.value, true);
      if (!arg.ok) return arg;
      const qf = reqField(path, "maxQuantity", m.value);
      if (!qf.ok) return qf;
      const mq = decodeInt64(`${path}.maxQuantity`, qf.value);
      if (!mq.ok) return mq;
      const wf = reqField(path, "windowTicks", m.value);
      if (!wf.ok) return wf;
      const wt = decodeInt32(`${path}.windowTicks`, wf.value);
      if (!wt.ok) return wt;
      return ok({
        $type: "quantityPerWindow",
        clauseId: cid.value,
        argument: arg.value,
        maxQuantity: mq.value,
        windowTicks: wt.value,
      });
    }
    case "minDwell": {
      const m = expectClosedObj(path, ["$type", "clauseId", "minTicks"], v);
      if (!m.ok) return m;
      const cid = reqStr(path, "clauseId", m.value, true);
      if (!cid.ok) return cid;
      const tf = reqField(path, "minTicks", m.value);
      if (!tf.ok) return tf;
      const mt = decodeInt32(`${path}.minTicks`, tf.value);
      if (!mt.ok) return mt;
      return ok({ $type: "minDwell", clauseId: cid.value, minTicks: mt.value });
    }
    case "label": {
      const m = expectClosedObj(path, ["$type", "label"], v);
      if (!m.ok) return m;
      const lbl = reqStr(path, "label", m.value, true);
      return lbl.ok ? ok({ $type: "label", label: lbl.value }) : lbl;
    }
    default:
      return err(`${path}.$type: unknown policyClause '${tag.value}'`);
  }
}

export function decodeDocument(v: JVal): Result<PolicyDocument> {
  const m = expectClosedObj(
    "$",
    [
      "actions",
      "egress",
      "formatVersion",
      "hostCeiling",
      "permitUndeclared",
      "policyId",
      "principalCeilings",
      "requireApprovalClasses",
    ],
    v,
  );
  if (!m.ok) return m;
  const fvf = reqField("$", "formatVersion", m.value);
  if (!fvf.ok) return fvf;
  const fv = decodeInt32("$.formatVersion", fvf.value);
  if (!fv.ok) return fv;
  const pid = reqStr("$", "policyId", m.value, true);
  if (!pid.ok) return pid;
  const pu = reqBool("$", "permitUndeclared", m.value);
  if (!pu.ok) return pu;
  const hcf = reqField("$", "hostCeiling", m.value);
  if (!hcf.ok) return hcf;
  const hc = decodeEffectCeiling("$.hostCeiling", hcf.value);
  if (!hc.ok) return hc;
  const rca = reqArr("$", "requireApprovalClasses", m.value);
  if (!rca.ok) return rca;
  const rc = decodeStrArr("$.requireApprovalClasses", rca.value);
  if (!rc.ok) return rc;

  const pca = reqArr("$", "principalCeilings", m.value);
  if (!pca.ok) return pca;
  const pcs: PrincipalCeiling[] = [];
  for (let i = 0; i < pca.value.length; i++) {
    const pm = expectClosedObj(
      `$.principalCeilings[${i}]`,
      ["ceiling", "principalId", "principalType", "requireApprovalClasses"],
      pca.value[i],
    );
    if (!pm.ok) return pm;
    const pt = reqStr(`$.principalCeilings[${i}]`, "principalType", pm.value, true);
    if (!pt.ok) return pt;
    const pId = optStr(`$.principalCeilings[${i}]`, "principalId", pm.value, true);
    if (!pId.ok) return pId;
    const cf = reqField(`$.principalCeilings[${i}]`, "ceiling", pm.value);
    if (!cf.ok) return cf;
    const ceil = decodeEffectCeiling(`$.principalCeilings[${i}].ceiling`, cf.value);
    if (!ceil.ok) return ceil;
    const pra = reqArr(`$.principalCeilings[${i}]`, "requireApprovalClasses", pm.value);
    if (!pra.ok) return pra;
    const prc = decodeStrArr(`$.principalCeilings[${i}].requireApprovalClasses`, pra.value);
    if (!prc.ok) return prc;
    pcs.push({
      principalType: pt.value,
      ...(pId.value !== undefined ? { principalId: pId.value } : {}),
      ceiling: ceil.value,
      requireApprovalClasses: prc.value,
    });
  }

  const egf = reqField("$", "egress", m.value);
  if (!egf.ok) return egf;
  const em = expectClosedObj(
    "$.egress",
    ["allowAnyOrigin", "allowLocal", "allowNonNetwork", "rules"],
    egf.value,
  );
  if (!em.ok) return em;
  const anyOrig = reqBool("$.egress", "allowAnyOrigin", em.value);
  if (!anyOrig.ok) return anyOrig;
  const allowLoc = reqBool("$.egress", "allowLocal", em.value);
  if (!allowLoc.ok) return allowLoc;
  const allowNonNet = reqBool("$.egress", "allowNonNetwork", em.value);
  if (!allowNonNet.ok) return allowNonNet;
  const era = reqArr("$.egress", "rules", em.value);
  if (!era.ok) return era;
  const rules: EgressRule[] = [];
  for (let i = 0; i < era.value.length; i++) {
    const rm = expectClosedObj(`$.egress.rules[${i}]`, ["actions", "origin"], era.value[i]);
    if (!rm.ok) return rm;
    const of = reqField(`$.egress.rules[${i}]`, "origin", rm.value);
    if (!of.ok) return of;
    const orig = decodeDestPattern(`$.egress.rules[${i}].origin`, of.value);
    if (!orig.ok) return orig;
    const aa = reqArr(`$.egress.rules[${i}]`, "actions", rm.value);
    if (!aa.ok) return aa;
    const acts = decodeStrArr(`$.egress.rules[${i}].actions`, aa.value);
    if (!acts.ok) return acts;
    rules.push({ origin: orig.value, actions: acts.value });
  }
  const egress: EgressPolicy = {
    allowAnyOrigin: anyOrig.value,
    allowLocal: allowLoc.value,
    allowNonNetwork: allowNonNet.value,
    rules,
  };

  const aca = reqArr("$", "actions", m.value);
  if (!aca.ok) return aca;
  const actions: ActionPolicy[] = [];
  for (let i = 0; i < aca.value.length; i++) {
    const am = expectClosedObj(
      `$.actions[${i}]`,
      ["actionId", "classes", "clauses", "requireApproval"],
      aca.value[i],
    );
    if (!am.ok) return am;
    const aid = reqStr(`$.actions[${i}]`, "actionId", am.value, true);
    if (!aid.ok) return aid;
    const cla = reqArr(`$.actions[${i}]`, "classes", am.value);
    if (!cla.ok) return cla;
    const cls = decodeStrArr(`$.actions[${i}].classes`, cla.value);
    if (!cls.ok) return cls;
    const reqApp = reqBool(`$.actions[${i}]`, "requireApproval", am.value);
    if (!reqApp.ok) return reqApp;
    const csa = reqArr(`$.actions[${i}]`, "clauses", am.value);
    if (!csa.ok) return csa;
    const clauses: PolicyClause[] = [];
    for (let j = 0; j < csa.value.length; j++) {
      const cl = decodeClause(`$.actions[${i}].clauses[${j}]`, csa.value[j]);
      if (!cl.ok) return cl;
      clauses.push(cl.value);
    }
    actions.push({
      actionId: aid.value,
      classes: cls.value,
      requireApproval: reqApp.value,
      clauses,
    });
  }

  return normalizeDocument({
    formatVersion: fv.value,
    policyId: pid.value,
    permitUndeclared: pu.value,
    hostCeiling: hc.value,
    requireApprovalClasses: rc.value,
    principalCeilings: pcs,
    egress,
    actions,
  });
}

export function parseDocument(jsonText: string): Result<PolicyDocument> {
  const jv = parseStrictJson(jsonText);
  return jv.ok ? decodeDocument(jv.value) : jv;
}

export function contentHashOfCanonicalText(text: string): Result<string> {
  const jv = parseStrictJson(text);
  if (!jv.ok) return jv;
  const rawCanon = writeCanonicalCrossHost(jv.value);
  if (!rawCanon.ok || rawCanon.value !== text) {
    return err("policy JSON text is not canonical under CrossHost rendering");
  }
  const doc = decodeDocument(jv.value);
  if (!doc.ok) return doc;
  const normCanon = encodeCanonical(doc.value);
  if (!normCanon.ok) return normCanon;
  if (normCanon.value !== text) {
    return err("policy JSON text is not in normalized canonical policy form");
  }
  return contentHash(doc.value);
}

// ============================================================================
//  Request, WindowCounter, PreviewDigest, and Verdict Codecs
// ============================================================================

export function encodeRequestDestination(dest: RequestDestination): JVal {
  switch (dest.$type) {
    case "absent":
      return jobj([["$type", jstr("absent")]]);
    case "local":
      return jobj([["$type", jstr("local")]]);
    case "remote":
      return jobj([
        ["$type", jstr("remote")],
        ["host", jstr(dest.host)],
      ]);
    case "nonNetwork":
      return jobj([
        ["$type", jstr("nonNetwork")],
        ["scheme", jstr(dest.scheme)],
      ]);
    case "rejected":
      return jobj([["$type", jstr("rejected")]]);
  }
}

export function decodeRequestDestination(path: string, v: JVal): Result<RequestDestination> {
  const tag = reqTypeTag(path, v);
  if (!tag.ok) return tag;
  switch (tag.value) {
    case "absent": {
      const m = expectClosedObj(path, ["$type"], v);
      return m.ok ? ok({ $type: "absent" }) : m;
    }
    case "local": {
      const m = expectClosedObj(path, ["$type"], v);
      return m.ok ? ok({ $type: "local" }) : m;
    }
    case "remote": {
      const m = expectClosedObj(path, ["$type", "host"], v);
      if (!m.ok) return m;
      const h = reqStr(path, "host", m.value, false);
      return h.ok ? ok({ $type: "remote", host: h.value }) : h;
    }
    case "nonNetwork": {
      const m = expectClosedObj(path, ["$type", "scheme"], v);
      if (!m.ok) return m;
      const s = reqStr(path, "scheme", m.value, false);
      return s.ok ? ok({ $type: "nonNetwork", scheme: s.value }) : s;
    }
    case "rejected": {
      const m = expectClosedObj(path, ["$type"], v);
      return m.ok ? ok({ $type: "rejected" }) : m;
    }
    default:
      return err(`${path}.$type: unknown requestDestination '${tag.value}'`);
  }
}

export function decodeWindowCounter(path: string, v: JVal): Result<WindowCounter> {
  const m = expectClosedObj(path, ["count", "lastAt", "quantity", "quantitySince", "since"], v);
  if (!m.ok) return m;
  const sf = reqField(path, "since", m.value);
  if (!sf.ok) return sf;
  const since = decodeInt64(`${path}.since`, sf.value);
  if (!since.ok) return since;
  const cf = reqField(path, "count", m.value);
  if (!cf.ok) return cf;
  const count = decodeInt32(`${path}.count`, cf.value);
  if (!count.ok) return count;
  const qsf = reqField(path, "quantitySince", m.value);
  if (!qsf.ok) return qsf;
  const qSince = decodeInt64(`${path}.quantitySince`, qsf.value);
  if (!qSince.ok) return qSince;
  const qf = reqField(path, "quantity", m.value);
  if (!qf.ok) return qf;
  const qty = decodeInt64(`${path}.quantity`, qf.value);
  if (!qty.ok) return qty;
  const lf = m.value.get("lastAt");
  let lastAt: bigint | undefined;
  if (lf !== undefined) {
    const lr = decodeInt64(`${path}.lastAt`, lf);
    if (!lr.ok) return lr;
    lastAt = lr.value;
  }
  return ok({
    since: since.value,
    count: count.value,
    quantitySince: qSince.value,
    quantity: qty.value,
    ...(lastAt !== undefined ? { lastAt } : {}),
  });
}

function decodeGrant(path: string, v: JVal): Result<ApprovalGrantPresentation> {
  const m = expectClosedObj(
    path,
    ["approver", "expiresAt", "grantId", "policyHash", "previewDigest"],
    v,
  );
  if (!m.ok) return m;
  const gid = reqStr(path, "grantId", m.value, false);
  if (!gid.ok) return gid;
  const pd = reqStr(path, "previewDigest", m.value, false);
  if (!pd.ok) return pd;
  const ph = optStr(path, "policyHash", m.value, false);
  if (!ph.ok) return ph;
  const af = m.value.get("approver");
  let approver: EntityRef | undefined;
  if (af !== undefined) {
    const ar = decodeEntityRef(`${path}.approver`, af);
    if (!ar.ok) return ar;
    approver = ar.value;
  }
  const ef = m.value.get("expiresAt");
  let expiresAt: bigint | undefined;
  if (ef !== undefined) {
    const er = decodeInt64(`${path}.expiresAt`, ef);
    if (!er.ok) return er;
    expiresAt = er.value;
  }
  return ok({
    grantId: gid.value,
    previewDigest: pd.value,
    ...(ph.value !== undefined ? { policyHash: ph.value } : {}),
    ...(approver !== undefined ? { approver } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  });
}

export function decodeRequest(v: JVal): Result<PolicyRequest> {
  const m = expectClosedObj(
    "$",
    ["action", "consumedGrantIds", "context", "grant", "principal", "resource", "windowCounters"],
    v,
  );
  if (!m.ok) return m;
  const pf = reqField("$", "principal", m.value);
  if (!pf.ok) return pf;
  const principal = decodeEntityRef("$.principal", pf.value);
  if (!principal.ok) return principal;

  const af = reqField("$", "action", m.value);
  if (!af.ok) return af;
  const am = expectClosedObj("$.action", ["classes", "id"], af.value);
  if (!am.ok) return am;
  const aid = reqStr("$.action", "id", am.value, false);
  if (!aid.ok) return aid;
  const aca = reqArr("$.action", "classes", am.value);
  if (!aca.ok) return aca;
  const acls = decodeStrArr("$.action.classes", aca.value);
  if (!acls.ok) return acls;

  const rf = reqField("$", "resource", m.value);
  if (!rf.ok) return rf;
  const resource = decodeEntityRef("$.resource", rf.value);
  if (!resource.ok) return resource;

  const cf = reqField("$", "context", m.value);
  if (!cf.ok) return cf;
  const cm = expectClosedObj(
    "$.context",
    ["arguments", "destination", "now", "payloadBytes", "programAuthor"],
    cf.value,
  );
  if (!cm.ok) return cm;
  const args = reqField("$.context", "arguments", cm.value);
  if (!args.ok) return args;
  const df = reqField("$.context", "destination", cm.value);
  if (!df.ok) return df;
  const dest = decodeRequestDestination("$.context.destination", df.value);
  if (!dest.ok) return dest;
  const pbf = reqField("$.context", "payloadBytes", cm.value);
  if (!pbf.ok) return pbf;
  const payloadBytes = decodeInt32("$.context.payloadBytes", pbf.value);
  if (!payloadBytes.ok) return payloadBytes;

  const nf = cm.value.get("now");
  let now: bigint | undefined;
  if (nf !== undefined) {
    const nr = decodeInt64("$.context.now", nf);
    if (!nr.ok) return nr;
    now = nr.value;
  }

  const paf = cm.value.get("programAuthor");
  let programAuthor: EntityRef | undefined;
  if (paf !== undefined) {
    const par = decodeEntityRef("$.context.programAuthor", paf);
    if (!par.ok) return par;
    programAuthor = par.value;
  }

  const counters = new Map<string, WindowCounter>();
  const wcf = m.value.get("windowCounters");
  if (wcf !== undefined) {
    if (wcf.kind !== "obj") return err("$.windowCounters: expected object");
    for (const [cid, cv] of wcf.fields) {
      if (counters.has(cid)) return err(`$.windowCounters: duplicate '${cid}'`);
      const wc = decodeWindowCounter(`$.windowCounters.${cid}`, cv);
      if (!wc.ok) return wc;
      counters.set(cid, wc.value);
    }
  }

  let grant: ApprovalGrantPresentation | undefined;
  const gf = m.value.get("grant");
  if (gf !== undefined) {
    const gr = decodeGrant("$.grant", gf);
    if (!gr.ok) return gr;
    grant = gr.value;
  }

  let consumed = new Set<string>();
  const cgf = m.value.get("consumedGrantIds");
  if (cgf !== undefined) {
    if (cgf.kind !== "arr") return err("$.consumedGrantIds: expected array");
    const cgs = decodeStrArr("$.consumedGrantIds", cgf.items);
    if (!cgs.ok) return cgs;
    consumed = new Set(cgs.value);
  }

  return ok({
    principal: principal.value,
    action: { id: aid.value, classes: acls.value },
    resource: resource.value,
    context: {
      arguments: args.value,
      destination: dest.value,
      payloadBytes: payloadBytes.value,
      ...(now !== undefined ? { now } : {}),
      ...(programAuthor !== undefined ? { programAuthor } : {}),
    },
    windowCounters: counters,
    ...(grant !== undefined ? { grant } : {}),
    consumedGrantIds: consumed,
  });
}

export function previewDigest(
  policyHash: string,
  effectiveClasses: readonly string[],
  request: PolicyRequest,
): Result<string> {
  const encodeEntity = (e: EntityRef): JVal =>
    jobj([
      ["entityType", jstr(e.entityType)],
      ["id", jstr(e.id)],
    ]);

  const fields: [string, JVal][] = [
    [
      "action",
      jobj([
        ["classes", jarr(sortUniqueOrdinal(effectiveClasses).map(jstr))],
        ["id", jstr(request.action.id)],
      ]),
    ],
    ["arguments", request.context.arguments],
    ["destination", encodeRequestDestination(request.context.destination)],
    ["payloadBytes", jint(request.context.payloadBytes)],
    ["policyHash", jstr(policyHash)],
    ["principal", encodeEntity(request.principal)],
  ];
  if (request.context.programAuthor !== undefined) {
    fields.push(["programAuthor", encodeEntity(request.context.programAuthor)]);
  }
  fields.push(["resource", encodeEntity(request.resource)]);

  const canon = writeCanonicalCrossHost(jobj(fields));
  if (!canon.ok) return canon;
  const hex = trySha256Hex(PREVIEW_DOMAIN_SEPARATOR + canon.value);
  return hex !== undefined ? ok(`sha256:${hex}`) : err("ill-formed UTF-16 in preview preimage");
}

export function encodeVerdict(v: PolicyVerdict): JVal {
  switch (v.$type) {
    case "allow":
      return jobj([["$type", jstr("allow")]]);
    case "needsApproval":
      return jobj([
        ["$type", jstr("needsApproval")],
        ["previewDigest", jstr(v.previewDigest)],
      ]);
    case "deny":
      return jobj([
        ["$type", jstr("deny")],
        ["alternatives", jarr(v.guidance.alternatives.map(jstr))],
        ["code", jstr(v.guidance.code)],
        ["message", jstr(v.guidance.message)],
      ]);
  }
}
