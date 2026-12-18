// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

import { compareOrdinal, parseStrictJson, sortUniqueOrdinal, writeCanonicalCrossHost } from "./codec.ts";
import { hasLoneSurrogate, sha256Bytes } from "./sha256.ts";
import type { ApprovalGrantPresentation, EntityRef, JVal, Result } from "./types.ts";
import { err, MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT, ok, POLICY_HASH_PREFIX } from "./types.ts";

export const GRANT_DOMAIN_SEPARATOR = "fuaran-grant-v1\u0000";
export const ENTITLEMENT_DOMAIN_SEPARATOR = "fuaran-entitlement-v1\u0000";
export const CONFORMANCE_SIG_DOMAIN_SEPARATOR = "fuaran-conformance-sig-v1\u0000";

export const DEFAULT_SOVEREIGNTY_FLOOR: readonly string[] = Object.freeze([
  "data.delete",
  "data.export",
  "data.read",
  "verify.cold",
]);

export type KeyAlgorithm = "ed25519" | "es256" | "hmac-sha256";
export type KeyRole = "approver" | "issuer" | "worker";

export interface KeyEntry {
  readonly keyId: string;
  readonly algorithm: KeyAlgorithm;
  readonly publicKeyBytes: Uint8Array;
  readonly role: KeyRole;
  readonly revokedAfter?: bigint;
}

export type KeyLookup = (keyId: string) => KeyEntry | undefined;

export type SignatureVerifier = (
  algorithm: KeyAlgorithm,
  publicKeyBytes: Uint8Array,
  preimageBytes: Uint8Array,
  signatureBytes: Uint8Array,
) => boolean;

export interface UntrustedEnvelopeHeader {
  readonly alg?: string;
  readonly kid?: string;
}

export interface ApprovalGrantClaims {
  readonly requestDigest: string;
  readonly policyHash: string;
  readonly scope: string;
  readonly issuedAt: bigint;
  readonly expiresAt: bigint;
  readonly nonce: string;
  readonly approverKeyId: string;
}

export interface ApprovalGrant {
  readonly claims: ApprovalGrantClaims;
  readonly signatureBytes: Uint8Array;
  readonly untrustedHeader?: UntrustedEnvelopeHeader;
}

export interface ApprovalGrantExpectation {
  readonly requestDigest: string;
  readonly policyHash: string;
  readonly scope: string;
  readonly now: bigint;
  readonly maxSkew: bigint;
  readonly nonceObserved: (nonce: string) => boolean;
}

export type GrantRefusalReason =
  | "malformed-envelope"
  | "unknown-key-id"
  | "forbidden-key-role"
  | "key-revoked"
  | "invalid-signature"
  | "invalid-clock-window"
  | "not-yet-valid"
  | "expired"
  | "request-digest-mismatch"
  | "policy-hash-mismatch"
  | "scope-mismatch"
  | "nonce-replayed";

export interface VerifiedApprovalGrant {
  readonly claims: ApprovalGrantClaims;
  readonly approverKeyId: string;
  readonly algorithm: KeyAlgorithm;
}

export type GrantVerificationResult =
  | { readonly $type: "verified"; readonly grant: VerifiedApprovalGrant }
  | { readonly $type: "refused"; readonly reason: GrantRefusalReason };

export interface EntitlementQuota {
  readonly dimension: string;
  readonly limit: bigint;
}

export interface EntitlementClaims {
  readonly productId: string;
  readonly subjectId: string;
  readonly tier: string;
  readonly features: readonly string[];
  readonly quotas: readonly EntitlementQuota[];
  readonly issuedAt: bigint;
  readonly expiresAt: bigint;
  readonly graceUntil: bigint;
  readonly termsVersion: string;
  readonly keyId: string;
}

export interface SignedEntitlement {
  readonly claims: EntitlementClaims;
  readonly signatureBytes: Uint8Array;
  readonly untrustedHeader?: UntrustedEnvelopeHeader;
}

export interface EntitlementExpectation {
  readonly expectedProductId: string;
  readonly now: bigint;
  readonly maxSkew: bigint;
}

export type EntitlementInvalidReason =
  | "missing-envelope"
  | "malformed-envelope"
  | "unknown-key-id"
  | "forbidden-key-role"
  | "key-revoked"
  | "invalid-signature"
  | "product-mismatch"
  | "invalid-lifecycle-window"
  | "not-yet-valid";

export type EntitlementPhase =
  | { readonly $type: "active" }
  | { readonly $type: "grace" }
  | { readonly $type: "lapsed" }
  | { readonly $type: "missingOrInvalid"; readonly reason: EntitlementInvalidReason };

export interface EntitlementEvaluation {
  readonly phase: EntitlementPhase;
  readonly effectiveCapabilities: readonly string[];
  readonly effectiveQuotas: readonly EntitlementQuota[];
  readonly claims?: EntitlementClaims;
  readonly warning?: string;
}

const utf8Encoder = new TextEncoder();

export function constantTimeEquals(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) {
    diff |= left[i] ^ right[i];
  }
  return diff === 0;
}

export function encodeLowerHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function decodeHexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

export function tryDecodeLowerHex(hex: string): Result<Uint8Array> {
  if (hex.length === 0) return err("hex string must be non-empty");
  if (hex.length % 2 !== 0) return err("hex string must have even length");
  const byteLen = hex.length / 2;
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    const hi = decodeHexNibble(hex.charCodeAt(i * 2));
    const lo = decodeHexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      return err("hex string must contain only lowercase hexadecimal digits (0-9, a-f)");
    }
    out[i] = (hi << 4) | lo;
  }
  return ok(out);
}

function uint32Be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  const view = new DataView(out.buffer);
  view.setUint32(0, value >>> 0, false);
  return out;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * Deterministic pure SHA-256 conformance test signature generator (`spec/CAPABILITY_ENVELOPES.md` section 7).
 * Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
 */
export function conformanceTestSign(
  algorithm: KeyAlgorithm,
  publicKeyBytes: Uint8Array,
  preimageBytes: Uint8Array,
): Uint8Array {
  const prefix = utf8Encoder.encode(CONFORMANCE_SIG_DOMAIN_SEPARATOR);
  const algBytes = utf8Encoder.encode(algorithm);
  const frame = concatBytes([
    prefix,
    algBytes,
    new Uint8Array([0]),
    uint32Be(publicKeyBytes.length),
    publicKeyBytes,
    uint32Be(preimageBytes.length),
    preimageBytes,
  ]);
  return sha256Bytes(frame);
}

/**
 * Deterministic pure SHA-256 conformance test `SignatureVerifier` (`spec/CAPABILITY_ENVELOPES.md` section 7).
 * Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
 */
export const conformanceTestVerifier: SignatureVerifier = (
  algorithm,
  publicKeyBytes,
  preimageBytes,
  signatureBytes,
): boolean => {
  if (publicKeyBytes.length === 0 || signatureBytes.length !== 32) return false;
  const expected = conformanceTestSign(algorithm, publicKeyBytes, preimageBytes);
  return constantTimeEquals(expected, signatureBytes);
};

// ============================================================================
//  Closed-schema JSON helpers & KeyTable construction
// ============================================================================

function isLowerHex64(s: string): boolean {
  if (s.length !== 64) return false;
  for (let i = 0; i < 64; i++) {
    if (decodeHexNibble(s.charCodeAt(i)) < 0) return false;
  }
  return true;
}

function validateNonEmptyString(path: string, s: string): Result<string> {
  if (s.length === 0) return err(`${path}: must be a non-empty string`);
  if (hasLoneSurrogate(s)) return err(`${path}: string contains unpaired UTF-16 surrogate`);
  return ok(s);
}

function validateSafeInt(path: string, n: bigint): Result<bigint> {
  if (n < MIN_SAFE_JSON_INT || n > MAX_SAFE_JSON_INT) {
    return err(`${path}: integer exceeds safe JSON integer bounds`);
  }
  return ok(n);
}

function validateSha256Digest(path: string, digest: string): Result<string> {
  if (!digest.startsWith("sha256:") || !isLowerHex64(digest.slice(7))) {
    return err(`${path}: must be 'sha256:' followed by 64 lowercase hex digits`);
  }
  return ok(digest);
}

function validatePolicyHash(path: string, hash: string): Result<string> {
  if (!hash.startsWith(POLICY_HASH_PREFIX) || !isLowerHex64(hash.slice(POLICY_HASH_PREFIX.length))) {
    return err(`${path}: must be '${POLICY_HASH_PREFIX}' followed by 64 lowercase hex digits`);
  }
  return ok(hash);
}

function expectClosedObject(
  path: string,
  allowedKeys: ReadonlySet<string>,
  v: JVal,
): Result<Map<string, JVal>> {
  if (v.kind !== "obj") return err(`${path}: expected object, got ${v.kind}`);
  const map = new Map<string, JVal>();
  for (const [k, fv] of v.fields) {
    if (map.has(k)) return err(`${path}: duplicate property '${k}'`);
    if (!allowedKeys.has(k)) return err(`${path}: unknown property '${k}'`);
    map.set(k, fv);
  }
  return ok(map);
}

function decodeRequiredString(path: string, key: string, m: Map<string, JVal>): Result<string> {
  const v = m.get(key);
  if (v === undefined) return err(`${path}: missing required property '${key}'`);
  if (v.kind !== "str") return err(`${path}.${key}: expected string, got ${v.kind}`);
  return validateNonEmptyString(`${path}.${key}`, v.value);
}

function decodeOptionalAnyString(
  path: string,
  key: string,
  m: Map<string, JVal>,
): Result<string | undefined> {
  const v = m.get(key);
  if (v === undefined) return ok(undefined);
  if (v.kind !== "str") return err(`${path}.${key}: expected string, got ${v.kind}`);
  if (hasLoneSurrogate(v.value)) return err(`${path}.${key}: lone surrogate`);
  return ok(v.value);
}

function decodeSafeIntField(path: string, key: string, m: Map<string, JVal>): Result<bigint> {
  const v = m.get(key);
  if (v === undefined) return err(`${path}: missing required property '${key}'`);
  if (v.kind === "int") return validateSafeInt(`${path}.${key}`, v.value);
  if (
    v.kind === "float" &&
    Number.isFinite(v.value) &&
    Math.floor(v.value) === v.value &&
    v.value >= -9007199254740991 &&
    v.value <= 9007199254740991
  ) {
    return ok(BigInt(v.value));
  }
  return err(`${path}.${key}: expected exact safe integer`);
}

function parseKeyAlgorithm(path: string, raw: string): Result<KeyAlgorithm> {
  if (raw === "ed25519" || raw === "es256" || raw === "hmac-sha256") return ok(raw);
  return err(`${path}: unknown key algorithm '${raw}'`);
}

function parseKeyRole(path: string, raw: string): Result<KeyRole> {
  if (raw === "approver" || raw === "issuer" || raw === "worker") return ok(raw);
  return err(`${path}: unknown key role '${raw}'`);
}

export function tryBuildKeyTable(entries: readonly KeyEntry[]): Result<KeyLookup> {
  const table = new Map<string, KeyEntry>();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const kidRes = validateNonEmptyString(`keys[${i}].keyId`, e.keyId);
    if (!kidRes.ok) return kidRes;
    if (e.publicKeyBytes.length === 0) return err(`keys[${i}].publicKeyBytes: must be non-empty`);
    if (e.revokedAfter !== undefined) {
      const revRes = validateSafeInt(`keys[${i}].revokedAfter`, e.revokedAfter);
      if (!revRes.ok) return revRes;
    }
    if (table.has(e.keyId)) return err(`keys[${i}]: duplicate keyId '${e.keyId}'`);
    table.set(e.keyId, e);
  }
  return ok((kid: string) => table.get(kid));
}

const KEY_ENTRY_ALLOWED = new Set(["algorithm", "keyId", "publicKeyHex", "revokedAfter", "role"]);

export function decodeKeyEntry(path: string, v: JVal): Result<KeyEntry> {
  const objRes = expectClosedObject(path, KEY_ENTRY_ALLOWED, v);
  if (!objRes.ok) return objRes;
  const m = objRes.value;

  const kid = decodeRequiredString(path, "keyId", m);
  if (!kid.ok) return kid;

  const algStr = decodeRequiredString(path, "algorithm", m);
  if (!algStr.ok) return algStr;
  const alg = parseKeyAlgorithm(`${path}.algorithm`, algStr.value);
  if (!alg.ok) return alg;

  const pubHex = decodeRequiredString(path, "publicKeyHex", m);
  if (!pubHex.ok) return pubHex;
  const pubBytes = tryDecodeLowerHex(pubHex.value);
  if (!pubBytes.ok) return err(`${path}.publicKeyHex: ${pubBytes.error}`);

  const roleStr = decodeRequiredString(path, "role", m);
  if (!roleStr.ok) return roleStr;
  const role = parseKeyRole(`${path}.role`, roleStr.value);
  if (!role.ok) return role;

  let revokedAfter: bigint | undefined;
  if (m.has("revokedAfter")) {
    const rev = decodeSafeIntField(path, "revokedAfter", m);
    if (!rev.ok) return rev;
    revokedAfter = rev.value;
  }

  return ok({
    keyId: kid.value,
    algorithm: alg.value,
    publicKeyBytes: pubBytes.value,
    role: role.value,
    ...(revokedAfter !== undefined ? { revokedAfter } : {}),
  });
}

export function decodeKeyTable(
  v: JVal,
): Result<{ readonly entries: readonly KeyEntry[]; readonly lookup: KeyLookup }> {
  if (v.kind !== "arr") return err(`keys: expected array, got ${v.kind}`);
  const entries: KeyEntry[] = [];
  for (let i = 0; i < v.items.length; i++) {
    const dec = decodeKeyEntry(`keys[${i}]`, v.items[i]);
    if (!dec.ok) return dec;
    entries.push(dec.value);
  }
  const built = tryBuildKeyTable(entries);
  if (!built.ok) return built;
  return ok({ entries, lookup: built.value });
}

export function createEntitlementFloor(capabilities: readonly string[]): Result<readonly string[]> {
  for (let i = 0; i < capabilities.length; i++) {
    const check = validateNonEmptyString(`floor[${i}]`, capabilities[i]);
    if (!check.ok) return check;
  }
  return ok(Object.freeze(sortUniqueOrdinal(capabilities)));
}

export function validateGovernedFeatures(
  floor: readonly string[],
  governed: readonly string[],
): Result<readonly string[]> {
  const floorSet = new Set(floor);
  for (let i = 0; i < governed.length; i++) {
    const check = validateNonEmptyString(`governed[${i}]`, governed[i]);
    if (!check.ok) return check;
    if (floorSet.has(governed[i])) {
      return err(
        `capability '${governed[i]}' belongs to EntitlementFloor and cannot be governed or locked out`,
      );
    }
  }
  return ok(Object.freeze(sortUniqueOrdinal(governed)));
}

const HEADER_ALLOWED = new Set(["alg", "kid"]);
const ENVELOPE_ALLOWED = new Set(["claims", "header", "signature"]);

function decodeOptionalHeader(
  path: string,
  m: Map<string, JVal>,
): Result<UntrustedEnvelopeHeader | undefined> {
  const hv = m.get("header");
  if (hv === undefined) return ok(undefined);
  const objRes = expectClosedObject(`${path}.header`, HEADER_ALLOWED, hv);
  if (!objRes.ok) return objRes;
  const alg = decodeOptionalAnyString(`${path}.header`, "alg", objRes.value);
  if (!alg.ok) return alg;
  const kid = decodeOptionalAnyString(`${path}.header`, "kid", objRes.value);
  if (!kid.ok) return kid;
  return ok({
    ...(alg.value !== undefined ? { alg: alg.value } : {}),
    ...(kid.value !== undefined ? { kid: kid.value } : {}),
  });
}

type PinnedKeyError =
  | "unknown-key-id"
  | "forbidden-key-role"
  | "key-revoked"
  | "invalid-signature";

function verifyPinnedSignature(
  keyLookup: KeyLookup,
  verifySignature: SignatureVerifier,
  requiredRole: KeyRole,
  now: bigint,
  keyId: string,
  preimageBytes: Uint8Array,
  signatureBytes: Uint8Array,
): Result<KeyEntry, PinnedKeyError> {
  const entry = keyLookup(keyId);
  if (entry === undefined) return err("unknown-key-id");
  if (entry.role !== requiredRole) return err("forbidden-key-role");
  if (entry.revokedAfter !== undefined && now > entry.revokedAfter) return err("key-revoked");
  if (
    entry.publicKeyBytes.length === 0 ||
    !verifySignature(entry.algorithm, entry.publicKeyBytes, preimageBytes, signatureBytes)
  ) {
    return err("invalid-signature");
  }
  return ok(entry);
}

// ============================================================================
//  ApprovalGrant (`fuaran-grant-v1`)
// ============================================================================

const GRANT_CLAIMS_ALLOWED = new Set([
  "approverKeyId",
  "expiresAt",
  "issuedAt",
  "nonce",
  "policyHash",
  "requestDigest",
  "scope",
]);

export function normalizeGrantClaims(claims: ApprovalGrantClaims): Result<ApprovalGrantClaims> {
  const rd = validateSha256Digest("claims.requestDigest", claims.requestDigest);
  if (!rd.ok) return rd;
  const ph = validatePolicyHash("claims.policyHash", claims.policyHash);
  if (!ph.ok) return ph;
  const sc = validateNonEmptyString("claims.scope", claims.scope);
  if (!sc.ok) return sc;
  const iat = validateSafeInt("claims.issuedAt", claims.issuedAt);
  if (!iat.ok) return iat;
  const exp = validateSafeInt("claims.expiresAt", claims.expiresAt);
  if (!exp.ok) return exp;
  const nc = validateNonEmptyString("claims.nonce", claims.nonce);
  if (!nc.ok) return nc;
  const kid = validateNonEmptyString("claims.approverKeyId", claims.approverKeyId);
  if (!kid.ok) return kid;
  return ok({
    requestDigest: rd.value,
    policyHash: ph.value,
    scope: sc.value,
    issuedAt: iat.value,
    expiresAt: exp.value,
    nonce: nc.value,
    approverKeyId: kid.value,
  });
}

export function encodeGrantClaimsCanonical(claims: ApprovalGrantClaims): Result<string> {
  const norm = normalizeGrantClaims(claims);
  if (!norm.ok) return norm;
  const c = norm.value;
  const jval: JVal = {
    kind: "obj",
    fields: [
      ["approverKeyId", { kind: "str", value: c.approverKeyId }],
      ["expiresAt", { kind: "int", value: c.expiresAt }],
      ["issuedAt", { kind: "int", value: c.issuedAt }],
      ["nonce", { kind: "str", value: c.nonce }],
      ["policyHash", { kind: "str", value: c.policyHash }],
      ["requestDigest", { kind: "str", value: c.requestDigest }],
      ["scope", { kind: "str", value: c.scope }],
    ],
  };
  return writeCanonicalCrossHost(jval);
}

export function grantSigningPreimage(claims: ApprovalGrantClaims): Result<Uint8Array> {
  const canon = encodeGrantClaimsCanonical(claims);
  if (!canon.ok) return canon;
  return ok(utf8Encoder.encode(GRANT_DOMAIN_SEPARATOR + canon.value));
}

export function decodeGrantEnvelope(v: JVal): Result<ApprovalGrant> {
  const envObj = expectClosedObject("grant", ENVELOPE_ALLOWED, v);
  if (!envObj.ok) return envObj;
  const m = envObj.value;

  const cv = m.get("claims");
  if (cv === undefined) return err("grant: missing required property 'claims'");
  const claimsObj = expectClosedObject("grant.claims", GRANT_CLAIMS_ALLOWED, cv);
  if (!claimsObj.ok) return claimsObj;
  const cm = claimsObj.value;

  const rd = decodeRequiredString("grant.claims", "requestDigest", cm);
  if (!rd.ok) return rd;
  const ph = decodeRequiredString("grant.claims", "policyHash", cm);
  if (!ph.ok) return ph;
  const sc = decodeRequiredString("grant.claims", "scope", cm);
  if (!sc.ok) return sc;
  const iat = decodeSafeIntField("grant.claims", "issuedAt", cm);
  if (!iat.ok) return iat;
  const exp = decodeSafeIntField("grant.claims", "expiresAt", cm);
  if (!exp.ok) return exp;
  const nc = decodeRequiredString("grant.claims", "nonce", cm);
  if (!nc.ok) return nc;
  const kid = decodeRequiredString("grant.claims", "approverKeyId", cm);
  if (!kid.ok) return kid;

  const normClaims = normalizeGrantClaims({
    requestDigest: rd.value,
    policyHash: ph.value,
    scope: sc.value,
    issuedAt: iat.value,
    expiresAt: exp.value,
    nonce: nc.value,
    approverKeyId: kid.value,
  });
  if (!normClaims.ok) return normClaims;

  const header = decodeOptionalHeader("grant", m);
  if (!header.ok) return header;

  const sigHex = decodeRequiredString("grant", "signature", m);
  if (!sigHex.ok) return sigHex;
  const sigBytes = tryDecodeLowerHex(sigHex.value);
  if (!sigBytes.ok) return err(`grant.signature: ${sigBytes.error}`);

  return ok({
    claims: normClaims.value,
    signatureBytes: sigBytes.value,
    ...(header.value !== undefined ? { untrustedHeader: header.value } : {}),
  });
}

export function parseGrantEnvelope(jsonText: string): Result<ApprovalGrant> {
  const parsed = parseStrictJson(jsonText);
  if (!parsed.ok) return parsed;
  return decodeGrantEnvelope(parsed.value);
}

export function verifyGrant(
  keyLookup: KeyLookup,
  verifySignature: SignatureVerifier,
  expected: ApprovalGrantExpectation,
  grant: ApprovalGrant,
): GrantVerificationResult {
  if (grant.signatureBytes.length === 0) {
    return { $type: "refused", reason: "malformed-envelope" };
  }
  const norm = normalizeGrantClaims(grant.claims);
  if (!norm.ok) return { $type: "refused", reason: "malformed-envelope" };
  const c = norm.value;

  const preimage = grantSigningPreimage(c);
  if (!preimage.ok) return { $type: "refused", reason: "malformed-envelope" };

  const pinned = verifyPinnedSignature(
    keyLookup,
    verifySignature,
    "approver",
    expected.now,
    c.approverKeyId,
    preimage.value,
    grant.signatureBytes,
  );
  if (!pinned.ok) {
    return { $type: "refused", reason: pinned.error };
  }

  if (expected.maxSkew < 0n || c.issuedAt > c.expiresAt) {
    return { $type: "refused", reason: "invalid-clock-window" };
  }
  if (expected.now < c.issuedAt - expected.maxSkew) {
    return { $type: "refused", reason: "not-yet-valid" };
  }
  if (expected.now > c.expiresAt + expected.maxSkew) {
    return { $type: "refused", reason: "expired" };
  }
  if (c.requestDigest !== expected.requestDigest) {
    return { $type: "refused", reason: "request-digest-mismatch" };
  }
  if (c.policyHash !== expected.policyHash) {
    return { $type: "refused", reason: "policy-hash-mismatch" };
  }
  if (c.scope !== expected.scope) {
    return { $type: "refused", reason: "scope-mismatch" };
  }
  if (expected.nonceObserved(c.nonce)) {
    return { $type: "refused", reason: "nonce-replayed" };
  }

  return {
    $type: "verified",
    grant: {
      claims: c,
      approverKeyId: c.approverKeyId,
      algorithm: pinned.value.algorithm,
    },
  };
}

export function verifyGrantJson(
  keyLookup: KeyLookup,
  verifySignature: SignatureVerifier,
  expected: ApprovalGrantExpectation,
  jsonText: string,
): GrantVerificationResult {
  const parsed = parseGrantEnvelope(jsonText);
  if (!parsed.ok) return { $type: "refused", reason: "malformed-envelope" };
  return verifyGrant(keyLookup, verifySignature, expected, parsed.value);
}

export function toGrantPresentation(
  verified: VerifiedApprovalGrant,
  approver?: EntityRef,
): ApprovalGrantPresentation {
  return {
    grantId: verified.claims.nonce,
    previewDigest: verified.claims.requestDigest,
    policyHash: verified.claims.policyHash,
    ...(approver !== undefined ? { approver } : {}),
    expiresAt: verified.claims.expiresAt,
  };
}

// ============================================================================
//  SignedEntitlement & EntitlementFloor (`fuaran-entitlement-v1`)
// ============================================================================

const QUOTA_ALLOWED = new Set(["dimension", "limit"]);
const ENTITLEMENT_CLAIMS_ALLOWED = new Set([
  "expiresAt",
  "features",
  "graceUntil",
  "issuedAt",
  "keyId",
  "productId",
  "quotas",
  "subjectId",
  "termsVersion",
  "tier",
]);

export function normalizeEntitlementClaims(claims: EntitlementClaims): Result<EntitlementClaims> {
  const pid = validateNonEmptyString("claims.productId", claims.productId);
  if (!pid.ok) return pid;
  const sid = validateNonEmptyString("claims.subjectId", claims.subjectId);
  if (!sid.ok) return sid;
  const tier = validateNonEmptyString("claims.tier", claims.tier);
  if (!tier.ok) return tier;

  for (let i = 0; i < claims.features.length; i++) {
    const fc = validateNonEmptyString(`claims.features[${i}]`, claims.features[i]);
    if (!fc.ok) return fc;
  }
  const features = sortUniqueOrdinal(claims.features);

  const seenDims = new Set<string>();
  const quotas: EntitlementQuota[] = [];
  for (let i = 0; i < claims.quotas.length; i++) {
    const q = claims.quotas[i];
    const dim = validateNonEmptyString(`claims.quotas[${i}].dimension`, q.dimension);
    if (!dim.ok) return dim;
    if (seenDims.has(dim.value)) {
      return err(`claims.quotas[${i}].dimension: duplicate quota dimension '${dim.value}'`);
    }
    if (q.limit < 0n) {
      return err(`claims.quotas[${i}].limit: quota limit must be non-negative`);
    }
    const lim = validateSafeInt(`claims.quotas[${i}].limit`, q.limit);
    if (!lim.ok) return lim;
    seenDims.add(dim.value);
    quotas.push({ dimension: dim.value, limit: lim.value });
  }
  quotas.sort((a, b) => compareOrdinal(a.dimension, b.dimension));

  const iat = validateSafeInt("claims.issuedAt", claims.issuedAt);
  if (!iat.ok) return iat;
  const exp = validateSafeInt("claims.expiresAt", claims.expiresAt);
  if (!exp.ok) return exp;
  const grc = validateSafeInt("claims.graceUntil", claims.graceUntil);
  if (!grc.ok) return grc;
  const tv = validateNonEmptyString("claims.termsVersion", claims.termsVersion);
  if (!tv.ok) return tv;
  const kid = validateNonEmptyString("claims.keyId", claims.keyId);
  if (!kid.ok) return kid;

  return ok({
    productId: pid.value,
    subjectId: sid.value,
    tier: tier.value,
    features,
    quotas,
    issuedAt: iat.value,
    expiresAt: exp.value,
    graceUntil: grc.value,
    termsVersion: tv.value,
    keyId: kid.value,
  });
}

export function encodeEntitlementClaimsCanonical(claims: EntitlementClaims): Result<string> {
  const norm = normalizeEntitlementClaims(claims);
  if (!norm.ok) return norm;
  const c = norm.value;
  const jval: JVal = {
    kind: "obj",
    fields: [
      ["expiresAt", { kind: "int", value: c.expiresAt }],
      [
        "features",
        {
          kind: "arr",
          items: c.features.map((f): JVal => ({ kind: "str", value: f })),
        },
      ],
      ["graceUntil", { kind: "int", value: c.graceUntil }],
      ["issuedAt", { kind: "int", value: c.issuedAt }],
      ["keyId", { kind: "str", value: c.keyId }],
      ["productId", { kind: "str", value: c.productId }],
      [
        "quotas",
        {
          kind: "arr",
          items: c.quotas.map(
            (q): JVal => ({
              kind: "obj",
              fields: [
                ["dimension", { kind: "str", value: q.dimension }],
                ["limit", { kind: "int", value: q.limit }],
              ],
            }),
          ),
        },
      ],
      ["subjectId", { kind: "str", value: c.subjectId }],
      ["termsVersion", { kind: "str", value: c.termsVersion }],
      ["tier", { kind: "str", value: c.tier }],
    ],
  };
  return writeCanonicalCrossHost(jval);
}

export function entitlementSigningPreimage(claims: EntitlementClaims): Result<Uint8Array> {
  const canon = encodeEntitlementClaimsCanonical(claims);
  if (!canon.ok) return canon;
  return ok(utf8Encoder.encode(ENTITLEMENT_DOMAIN_SEPARATOR + canon.value));
}

export function decodeEntitlementEnvelope(v: JVal): Result<SignedEntitlement> {
  const envObj = expectClosedObject("entitlement", ENVELOPE_ALLOWED, v);
  if (!envObj.ok) return envObj;
  const m = envObj.value;

  const cv = m.get("claims");
  if (cv === undefined) return err("entitlement: missing required property 'claims'");
  const claimsObj = expectClosedObject("entitlement.claims", ENTITLEMENT_CLAIMS_ALLOWED, cv);
  if (!claimsObj.ok) return claimsObj;
  const cm = claimsObj.value;

  const pid = decodeRequiredString("entitlement.claims", "productId", cm);
  if (!pid.ok) return pid;
  const sid = decodeRequiredString("entitlement.claims", "subjectId", cm);
  if (!sid.ok) return sid;
  const tier = decodeRequiredString("entitlement.claims", "tier", cm);
  if (!tier.ok) return tier;

  const fv = cm.get("features");
  if (fv === undefined) return err("entitlement.claims: missing required property 'features'");
  if (fv.kind !== "arr") return err(`entitlement.claims.features: expected array, got ${fv.kind}`);
  const features: string[] = [];
  for (let i = 0; i < fv.items.length; i++) {
    const it = fv.items[i];
    if (it.kind !== "str") return err(`entitlement.claims.features[${i}]: expected string`);
    features.push(it.value);
  }

  const qv = cm.get("quotas");
  if (qv === undefined) return err("entitlement.claims: missing required property 'quotas'");
  if (qv.kind !== "arr") return err(`entitlement.claims.quotas: expected array, got ${qv.kind}`);
  const quotas: EntitlementQuota[] = [];
  for (let i = 0; i < qv.items.length; i++) {
    const qObj = expectClosedObject(`entitlement.claims.quotas[${i}]`, QUOTA_ALLOWED, qv.items[i]);
    if (!qObj.ok) return qObj;
    const dim = decodeRequiredString(`entitlement.claims.quotas[${i}]`, "dimension", qObj.value);
    if (!dim.ok) return dim;
    const lim = decodeSafeIntField(`entitlement.claims.quotas[${i}]`, "limit", qObj.value);
    if (!lim.ok) return lim;
    quotas.push({ dimension: dim.value, limit: lim.value });
  }

  const iat = decodeSafeIntField("entitlement.claims", "issuedAt", cm);
  if (!iat.ok) return iat;
  const exp = decodeSafeIntField("entitlement.claims", "expiresAt", cm);
  if (!exp.ok) return exp;
  const grc = decodeSafeIntField("entitlement.claims", "graceUntil", cm);
  if (!grc.ok) return grc;
  const tv = decodeRequiredString("entitlement.claims", "termsVersion", cm);
  if (!tv.ok) return tv;
  const kid = decodeRequiredString("entitlement.claims", "keyId", cm);
  if (!kid.ok) return kid;

  const normClaims = normalizeEntitlementClaims({
    productId: pid.value,
    subjectId: sid.value,
    tier: tier.value,
    features,
    quotas,
    issuedAt: iat.value,
    expiresAt: exp.value,
    graceUntil: grc.value,
    termsVersion: tv.value,
    keyId: kid.value,
  });
  if (!normClaims.ok) return normClaims;

  const header = decodeOptionalHeader("entitlement", m);
  if (!header.ok) return header;

  const sigHex = decodeRequiredString("entitlement", "signature", m);
  if (!sigHex.ok) return sigHex;
  const sigBytes = tryDecodeLowerHex(sigHex.value);
  if (!sigBytes.ok) return err(`entitlement.signature: ${sigBytes.error}`);

  return ok({
    claims: normClaims.value,
    signatureBytes: sigBytes.value,
    ...(header.value !== undefined ? { untrustedHeader: header.value } : {}),
  });
}

export function parseEntitlementEnvelope(jsonText: string): Result<SignedEntitlement> {
  const parsed = parseStrictJson(jsonText);
  if (!parsed.ok) return parsed;
  return decodeEntitlementEnvelope(parsed.value);
}

function fallbackEntitlement(
  normalizedFloor: readonly string[],
  reason: EntitlementInvalidReason,
): EntitlementEvaluation {
  return {
    phase: { $type: "missingOrInvalid", reason },
    effectiveCapabilities: normalizedFloor,
    effectiveQuotas: [],
    warning: reason,
  };
}

export function evaluateEntitlement(
  floor: readonly string[],
  keyLookup: KeyLookup,
  verifySignature: SignatureVerifier,
  expected: EntitlementExpectation,
  entitlement?: SignedEntitlement,
): EntitlementEvaluation {
  const normalizedFloor = sortUniqueOrdinal(floor);
  if (entitlement === undefined) {
    return fallbackEntitlement(normalizedFloor, "missing-envelope");
  }
  if (
    expected.expectedProductId.length === 0 ||
    hasLoneSurrogate(expected.expectedProductId) ||
    entitlement.signatureBytes.length === 0
  ) {
    return fallbackEntitlement(normalizedFloor, "malformed-envelope");
  }

  const norm = normalizeEntitlementClaims(entitlement.claims);
  if (!norm.ok) return fallbackEntitlement(normalizedFloor, "malformed-envelope");
  const c = norm.value;

  const preimage = entitlementSigningPreimage(c);
  if (!preimage.ok) return fallbackEntitlement(normalizedFloor, "malformed-envelope");

  const pinned = verifyPinnedSignature(
    keyLookup,
    verifySignature,
    "issuer",
    expected.now,
    c.keyId,
    preimage.value,
    entitlement.signatureBytes,
  );
  if (!pinned.ok) {
    return fallbackEntitlement(normalizedFloor, pinned.error);
  }

  if (c.productId !== expected.expectedProductId) {
    return fallbackEntitlement(normalizedFloor, "product-mismatch");
  }
  if (expected.maxSkew < 0n || c.issuedAt > c.expiresAt || c.expiresAt > c.graceUntil) {
    return fallbackEntitlement(normalizedFloor, "invalid-lifecycle-window");
  }
  if (expected.now < c.issuedAt - expected.maxSkew) {
    return fallbackEntitlement(normalizedFloor, "not-yet-valid");
  }

  if (expected.now <= c.expiresAt) {
    return {
      phase: { $type: "active" },
      effectiveCapabilities: sortUniqueOrdinal([...normalizedFloor, ...c.features]),
      effectiveQuotas: c.quotas,
      claims: c,
    };
  }
  if (expected.now <= c.graceUntil) {
    return {
      phase: { $type: "grace" },
      effectiveCapabilities: sortUniqueOrdinal([...normalizedFloor, ...c.features]),
      effectiveQuotas: c.quotas,
      claims: c,
      warning: "entitlement-in-grace-period",
    };
  }
  return {
    phase: { $type: "lapsed" },
    effectiveCapabilities: normalizedFloor,
    effectiveQuotas: [],
    claims: c,
    warning: "entitlement-lapsed-floor-only",
  };
}

export function evaluateEntitlementJson(
  floor: readonly string[],
  keyLookup: KeyLookup,
  verifySignature: SignatureVerifier,
  expected: EntitlementExpectation,
  jsonText?: string,
): EntitlementEvaluation {
  const normalizedFloor = sortUniqueOrdinal(floor);
  if (jsonText === undefined) {
    return fallbackEntitlement(normalizedFloor, "missing-envelope");
  }
  if (expected.expectedProductId.length === 0 || hasLoneSurrogate(expected.expectedProductId)) {
    return fallbackEntitlement(normalizedFloor, "malformed-envelope");
  }
  const parsed = parseEntitlementEnvelope(jsonText);
  if (!parsed.ok) return fallbackEntitlement(normalizedFloor, "malformed-envelope");
  return evaluateEntitlement(normalizedFloor, keyLookup, verifySignature, expected, parsed.value);
}

export function hasCapability(capability: string, evaluation: EntitlementEvaluation): boolean {
  return evaluation.effectiveCapabilities.includes(capability);
}

export function effectiveQuotaLimit(dimension: string, evaluation: EntitlementEvaluation): bigint {
  const found = evaluation.effectiveQuotas.find((q) => q.dimension === dimension);
  return found !== undefined ? found.limit : 0n;
}
