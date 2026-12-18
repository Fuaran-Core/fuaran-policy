// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

export const POLICY_HASH_SCHEME = "fuaran-policy-sha256-v1";
export const POLICY_HASH_PREFIX = "fuaran-policy-sha256-v1:";
export const POLICY_DOMAIN_SEPARATOR = "fuaran-policy-sha256-v1\u0000";
export const PREVIEW_DOMAIN_SEPARATOR = "fuaran-policy-preview-v1\u0000";
export const EGRESS_ANY_ACTION = "*";

export const MIN_SAFE_JSON_INT = -9007199254740991n;
export const MAX_SAFE_JSON_INT = 9007199254740991n;
export const MIN_INT32 = -2147483648n;
export const MAX_INT32 = 2147483647n;
export const MAX_INT64 = 9223372036854775807n;

export type Result<T, E = string> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };

export function ok<T>(value: T): Result<T, never> {
  return { ok: true, value };
}

export function err<E>(error: E): Result<never, E> {
  return { ok: false, error };
}

export interface EntityRef {
  readonly entityType: string;
  readonly id: string;
}

export interface ActionRef {
  readonly id: string;
  readonly classes: readonly string[];
}

export type EffectCeiling =
  | { readonly $type: "unbounded" }
  | { readonly $type: "bounded"; readonly classes: readonly string[] };

export interface PrincipalCeiling {
  readonly principalType: string;
  readonly principalId?: string;
  readonly ceiling: EffectCeiling;
  readonly requireApprovalClasses: readonly string[];
}

export type DestinationPattern =
  | { readonly $type: "local" }
  | { readonly $type: "remote" }
  | { readonly $type: "exactHost"; readonly host: string }
  | { readonly $type: "hostSuffix"; readonly suffix: string };

export interface EgressRule {
  readonly origin: DestinationPattern;
  readonly actions: readonly string[];
}

export interface EgressPolicy {
  readonly allowAnyOrigin: boolean;
  readonly allowLocal: boolean;
  readonly allowNonNetwork: boolean;
  readonly rules: readonly EgressRule[];
}

export type PolicyClause =
  | { readonly $type: "allowList"; readonly argument: string; readonly permitted: readonly string[] }
  | { readonly $type: "denyList"; readonly argument: string; readonly refused: readonly string[] }
  | { readonly $type: "allowPrefix"; readonly argument: string; readonly prefixes: readonly string[] }
  | { readonly $type: "byteCeiling"; readonly maxBytes: number }
  | { readonly $type: "atMost"; readonly argument: string; readonly limit: bigint }
  | { readonly $type: "atLeast"; readonly argument: string; readonly limit: bigint }
  | { readonly $type: "required"; readonly argument: string }
  | { readonly $type: "destination"; readonly allowed: readonly DestinationPattern[] }
  | {
      readonly $type: "countPerWindow";
      readonly clauseId: string;
      readonly maxCount: number;
      readonly windowTicks: number;
    }
  | {
      readonly $type: "quantityPerWindow";
      readonly clauseId: string;
      readonly argument: string;
      readonly maxQuantity: bigint;
      readonly windowTicks: number;
    }
  | { readonly $type: "minDwell"; readonly clauseId: string; readonly minTicks: number }
  | { readonly $type: "label"; readonly label: string };

export interface ActionPolicy {
  readonly actionId: string;
  readonly classes: readonly string[];
  readonly requireApproval: boolean;
  readonly clauses: readonly PolicyClause[];
}

export interface PolicyDocument {
  readonly formatVersion: number;
  readonly policyId: string;
  readonly permitUndeclared: boolean;
  readonly hostCeiling: EffectCeiling;
  readonly requireApprovalClasses: readonly string[];
  readonly principalCeilings: readonly PrincipalCeiling[];
  readonly egress: EgressPolicy;
  readonly actions: readonly ActionPolicy[];
}

export type RequestDestination =
  | { readonly $type: "absent" }
  | { readonly $type: "local" }
  | { readonly $type: "remote"; readonly host: string }
  | { readonly $type: "nonNetwork"; readonly scheme: string }
  | { readonly $type: "rejected" };

export interface WindowCounter {
  readonly since: bigint;
  readonly count: number;
  readonly quantitySince: bigint;
  readonly quantity: bigint;
  readonly lastAt?: bigint;
}

export const EMPTY_WINDOW_COUNTER: WindowCounter = {
  since: 0n,
  count: 0,
  quantitySince: 0n,
  quantity: 0n,
};

export interface ApprovalGrantPresentation {
  readonly grantId: string;
  readonly previewDigest: string;
  readonly policyHash?: string;
  readonly approver?: EntityRef;
  readonly expiresAt?: bigint;
}

/** Strict wire JSON AST node (null is forbidden on the Fuaran.Policy wire). */
export type JVal =
  | { readonly kind: "bool"; readonly value: boolean }
  | { readonly kind: "str"; readonly value: string }
  | { readonly kind: "int"; readonly value: bigint }
  | { readonly kind: "float"; readonly value: number }
  | { readonly kind: "arr"; readonly items: readonly JVal[] }
  | { readonly kind: "obj"; readonly fields: readonly (readonly [string, JVal])[] };

export interface RequestContext {
  readonly arguments: JVal;
  readonly destination: RequestDestination;
  readonly payloadBytes: number;
  readonly now?: bigint;
  readonly programAuthor?: EntityRef;
}

export interface PolicyRequest {
  readonly principal: EntityRef;
  readonly action: ActionRef;
  readonly resource: EntityRef;
  readonly context: RequestContext;
  readonly windowCounters: ReadonlyMap<string, WindowCounter>;
  readonly grant?: ApprovalGrantPresentation;
  readonly consumedGrantIds: ReadonlySet<string>;
}

export interface DenialGuidance {
  readonly code: string;
  readonly message: string;
  readonly alternatives: readonly string[];
}

export type PolicyVerdict =
  | { readonly $type: "allow" }
  | { readonly $type: "needsApproval"; readonly previewDigest: string }
  | { readonly $type: "deny"; readonly guidance: DenialGuidance };

export interface PolicyEvaluation {
  readonly verdict: PolicyVerdict;
  readonly updatedCounters: ReadonlyMap<string, WindowCounter>;
  readonly policyHash: string;
}

export function denyVerdict(
  code: string,
  message: string,
  alternatives: readonly string[] = [],
): PolicyVerdict {
  return {
    $type: "deny",
    guidance: { code, message, alternatives },
  };
}

export function verdictRank(v: PolicyVerdict): 0 | 1 | 2 {
  switch (v.$type) {
    case "allow":
      return 0;
    case "needsApproval":
      return 1;
    case "deny":
      return 2;
  }
}

export function joinVerdict(left: PolicyVerdict, right: PolicyVerdict): PolicyVerdict {
  return verdictRank(right) > verdictRank(left) ? right : left;
}

export function normalizeHost(host: string): string {
  const trimmed = host.trim().toLowerCase();
  return trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
}

const NETWORK_SCHEMES = new Set(["http", "https", "ftp", "sftp"]);

function schemeOf(url: string): string | undefined {
  let colon = -1;
  let stop = -1;
  for (let i = 0; i < url.length && colon < 0 && stop < 0; i++) {
    const c = url[i];
    if (c === ":") colon = i;
    else if (c === "/" || c === "?" || c === "#" || c === "\\") stop = i;
  }
  if (colon <= 0 || (stop >= 0 && stop < colon)) return undefined;
  return url.slice(0, colon).trim().toLowerCase();
}

function authorityHost(schemeLen: number, url: string): string | undefined {
  let i = schemeLen + 1;
  let slashes = 0;
  while (i < url.length && (url[i] === "/" || url[i] === "\\")) {
    slashes++;
    i++;
  }
  if (slashes !== 2) return undefined;
  let j = i;
  while (
    j < url.length &&
    url[j] !== "/" &&
    url[j] !== "\\" &&
    url[j] !== "?" &&
    url[j] !== "#"
  ) {
    j++;
  }
  const authority = url.slice(i, j);
  const at = authority.lastIndexOf("@");
  const afterUser = at >= 0 ? authority.slice(at + 1) : authority;
  if (afterUser === "") return undefined;
  if (afterUser.startsWith("[")) {
    const close = afterUser.indexOf("]");
    if (close <= 1) return undefined;
    const rest = afterUser.slice(close + 1);
    if (rest === "" || rest.startsWith(":")) {
      return afterUser.slice(0, close + 1).toLowerCase();
    }
    return undefined;
  }
  const port = afterUser.indexOf(":");
  const rawHost = port >= 0 ? afterUser.slice(0, port) : afterUser;
  const norm = normalizeHost(rawHost);
  return norm === "" ? undefined : norm;
}

export function classifyUrl(
  schemeFloor: (url: string) => string | undefined,
  url: string,
): RequestDestination {
  const safe = schemeFloor(url);
  if (safe === undefined) return { $type: "rejected" };
  if (safe === "") return { $type: "local" };
  if (
    safe.length >= 2 &&
    (safe[0] === "/" || safe[0] === "\\") &&
    (safe[1] === "/" || safe[1] === "\\")
  ) {
    return { $type: "rejected" };
  }
  const scheme = schemeOf(safe);
  if (scheme === undefined) return { $type: "local" };
  if (NETWORK_SCHEMES.has(scheme)) {
    const host = authorityHost(scheme.length, safe);
    return host !== undefined ? { $type: "remote", host } : { $type: "rejected" };
  }
  return { $type: "nonNetwork", scheme };
}
