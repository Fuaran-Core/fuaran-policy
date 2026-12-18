// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Offline `kid`-pinned capability envelopes (`ApprovalGrant` under `fuaran-grant-v1\0`
//! and `SignedEntitlement` under `fuaran-entitlement-v1\0`) with `EntitlementFloor`
//! non-lockout guarantees in `#![no_std]` zero-allocator Rust.

use core::cmp::Ordering;

use crate::json::{Arena, JNode, parse_json_bytes, write_canonical_string};
use crate::sha256::{ByteSink, Sha256, SliceSink, write_i64_decimal};
use crate::types::{
    ApprovalGrantPresentation, EntityRef, MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT, POLICY_HASH_PREFIX,
    cmp_utf16_ordinal,
};

pub const GRANT_DOMAIN_SEPARATOR: &[u8; 16] = b"fuaran-grant-v1\0";
pub const ENTITLEMENT_DOMAIN_SEPARATOR: &[u8; 22] = b"fuaran-entitlement-v1\0";
pub const CONFORMANCE_SIG_DOMAIN_SEPARATOR: &[u8; 26] = b"fuaran-conformance-sig-v1\0";

pub const DEFAULT_SOVEREIGNTY_FLOOR: [&str; 4] =
    ["data.delete", "data.export", "data.read", "verify.cold"];

pub const MAX_KEY_BYTES: usize = 128;
pub const MAX_SIG_BYTES: usize = 128;
pub const MAX_PREIMAGE_BYTES: usize = 8192;
pub const MAX_ENTITLEMENT_FEATURES: usize = 64;
pub const MAX_ENTITLEMENT_QUOTAS: usize = 32;
pub const MAX_FLOOR_CAPS: usize = 64;
pub const MAX_EFFECTIVE_CAPS: usize = MAX_FLOOR_CAPS + MAX_ENTITLEMENT_FEATURES;

/// Cryptographic signature algorithm pinned by a trusted `KeyEntry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Ed25519,
    Es256,
    HmacSha256,
}

impl KeyAlgorithm {
    pub const fn wire_name(self) -> &'static str {
        match self {
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::Es256 => "es256",
            KeyAlgorithm::HmacSha256 => "hmac-sha256",
        }
    }

    pub fn try_parse(raw: &str) -> Option<Self> {
        match raw {
            "ed25519" => Some(KeyAlgorithm::Ed25519),
            "es256" => Some(KeyAlgorithm::Es256),
            "hmac-sha256" => Some(KeyAlgorithm::HmacSha256),
            _ => None,
        }
    }
}

/// Authority role pinned to a `KeyEntry` in `KeyTable`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Approver,
    Issuer,
    Worker,
}

impl KeyRole {
    pub const fn wire_name(self) -> &'static str {
        match self {
            KeyRole::Approver => "approver",
            KeyRole::Issuer => "issuer",
            KeyRole::Worker => "worker",
        }
    }

    pub fn try_parse(raw: &str) -> Option<Self> {
        match raw {
            "approver" => Some(KeyRole::Approver),
            "issuer" => Some(KeyRole::Issuer),
            "worker" => Some(KeyRole::Worker),
            _ => None,
        }
    }
}

/// Trusted `kid`-pinned key entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEntry<'a> {
    pub key_id: &'a str,
    pub algorithm: KeyAlgorithm,
    pub public_key_bytes: &'a [u8],
    pub role: KeyRole,
    /// Inclusive last-valid tick (`Some(cutoff)` => valid while `now <= cutoff`, revoked when `now > cutoff`).
    pub revoked_after: Option<i64>,
}

/// Fixed-buffer key entry decoded from JSON without heap allocation.
#[derive(Debug, Clone, Copy)]
pub struct OwnedKeyEntry<'a> {
    pub key_id: &'a str,
    pub algorithm: KeyAlgorithm,
    pub public_key_buf: [u8; MAX_KEY_BYTES],
    pub public_key_len: usize,
    pub role: KeyRole,
    pub revoked_after: Option<i64>,
}

impl<'a> OwnedKeyEntry<'a> {
    pub const fn empty() -> Self {
        Self {
            key_id: "",
            algorithm: KeyAlgorithm::Ed25519,
            public_key_buf: [0u8; MAX_KEY_BYTES],
            public_key_len: 0,
            role: KeyRole::Worker,
            revoked_after: None,
        }
    }

    pub fn as_entry(&'a self) -> KeyEntry<'a> {
        KeyEntry {
            key_id: self.key_id,
            algorithm: self.algorithm,
            public_key_bytes: &self.public_key_buf[..self.public_key_len],
            role: self.role,
            revoked_after: self.revoked_after,
        }
    }
}

/// Caller-supplied pure signature verification witness.
pub type SignatureVerifier = fn(KeyAlgorithm, &[u8], &[u8], &[u8]) -> bool;

/// Optional untrusted envelope header metadata; validated for closed JSON shape and ignored during key resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UntrustedEnvelopeHeader<'a> {
    pub alg: Option<&'a str>,
    pub kid: Option<&'a str>,
}

/// Constant-time byte-slice comparison.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < left.len() {
        diff |= left[i] ^ right[i];
        i += 1;
    }
    diff == 0
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Decode a non-empty, even-length lowercase hexadecimal string into `out`, returning the byte count.
pub fn decode_lower_hex_into(hex: &str, out: &mut [u8]) -> Result<usize, &'static str> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() {
        return Err("hex string must be non-empty");
    }
    if bytes.len() % 2 != 0 {
        return Err("hex string must have even length");
    }
    let byte_len = bytes.len() / 2;
    if byte_len > out.len() {
        return Err("hex payload exceeds fixed buffer capacity");
    }
    let mut i = 0;
    while i < byte_len {
        let hi = decode_hex_nibble(bytes[i * 2])
            .ok_or("hex string must contain only lowercase hexadecimal digits")?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])
            .ok_or("hex string must contain only lowercase hexadecimal digits")?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(byte_len)
}

/// Encode `bytes` into lowercase hex inside `out`.
pub fn encode_lower_hex_into<'a>(bytes: &[u8], out: &'a mut [u8]) -> Result<&'a str, &'static str> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let needed = bytes.len().checked_mul(2).ok_or("hex length overflow")?;
    if needed > out.len() {
        return Err("hex output buffer capacity exceeded");
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        i += 1;
    }
    core::str::from_utf8(&out[..needed]).map_err(|_| "invalid UTF-8 hex")
}

/// Deterministic pure SHA-256 conformance test signature generator (`spec/CAPABILITY_ENVELOPES.md` section 7).
/// Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
pub fn conformance_test_sign(
    algorithm: KeyAlgorithm,
    public_key_bytes: &[u8],
    preimage_bytes: &[u8],
) -> [u8; 32] {
    let mut sha = Sha256::new();
    sha.update(CONFORMANCE_SIG_DOMAIN_SEPARATOR);
    sha.update(algorithm.wire_name().as_bytes());
    sha.update(&[0u8]);
    sha.update(&(public_key_bytes.len() as u32).to_be_bytes());
    sha.update(public_key_bytes);
    sha.update(&(preimage_bytes.len() as u32).to_be_bytes());
    sha.update(preimage_bytes);
    sha.finalize()
}

/// Deterministic pure SHA-256 conformance test `SignatureVerifier` (`spec/CAPABILITY_ENVELOPES.md` section 7).
/// Non-cryptographic: intended solely for zero-dependency cross-host corpus and differential testing.
pub fn conformance_test_verifier(
    algorithm: KeyAlgorithm,
    public_key_bytes: &[u8],
    preimage_bytes: &[u8],
    signature_bytes: &[u8],
) -> bool {
    if public_key_bytes.is_empty() || signature_bytes.len() != 32 {
        return false;
    }
    let expected = conformance_test_sign(algorithm, public_key_bytes, preimage_bytes);
    constant_time_eq(&expected, signature_bytes)
}

fn is_lower_hex_64(bytes: &[u8]) -> bool {
    if bytes.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < 64 {
        if decode_hex_nibble(bytes[i]).is_none() {
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_sha256_digest(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 71 && &b[..7] == b"sha256:" && is_lower_hex_64(&b[7..])
}

fn is_valid_policy_hash(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 88 && &b[..24] == POLICY_HASH_PREFIX && is_lower_hex_64(&b[24..])
}

fn is_safe_json_int(n: i64) -> bool {
    (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n)
}

/// Look up `key_id` in a slice of `KeyEntry` records (validating no duplicate `key_id`s when built via `validate_key_table`).
pub fn lookup_key<'a>(entries: &'a [KeyEntry<'a>], key_id: &str) -> Option<KeyEntry<'a>> {
    let mut i = 0;
    while i < entries.len() {
        if entries[i].key_id == key_id {
            return Some(entries[i]);
        }
        i += 1;
    }
    None
}

/// Validate a slice of `KeyEntry` records for non-empty `key_id`, non-empty `public_key_bytes`, safe `revoked_after`, and unique `key_id`s.
pub fn validate_key_table(entries: &[KeyEntry<'_>]) -> Result<(), &'static str> {
    let mut i = 0;
    while i < entries.len() {
        let e = &entries[i];
        if e.key_id.is_empty() {
            return Err("keyId must be non-empty");
        }
        if e.public_key_bytes.is_empty() {
            return Err("publicKeyBytes must be non-empty");
        }
        if let Some(cutoff) = e.revoked_after
            && !is_safe_json_int(cutoff)
        {
            return Err("revokedAfter exceeds safe JSON integer bounds");
        }
        let mut j = 0;
        while j < i {
            if entries[j].key_id == e.key_id {
                return Err("duplicate keyId in KeyTable");
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

fn sort_unique_strs<'a>(items: &mut [&'a str], len: usize) -> usize {
    let mut i = 1;
    while i < len {
        let cur = items[i];
        let mut j = i;
        while j > 0 && cmp_utf16_ordinal(items[j - 1], cur) == Ordering::Greater {
            items[j] = items[j - 1];
            j -= 1;
        }
        items[j] = cur;
        i += 1;
    }
    if len == 0 {
        return 0;
    }
    let mut out = 1;
    let mut k = 1;
    while k < len {
        if items[k] != items[out - 1] {
            items[out] = items[k];
            out += 1;
        }
        k += 1;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinnedKeyError {
    UnknownKeyId,
    ForbiddenKeyRole,
    KeyRevoked,
    InvalidSignature,
}

fn verify_pinned_signature<'a, F>(
    key_lookup: &F,
    verify_signature: SignatureVerifier,
    required_role: KeyRole,
    now: i64,
    key_id: &str,
    preimage_bytes: &[u8],
    signature_bytes: &[u8],
) -> Result<KeyEntry<'a>, PinnedKeyError>
where
    F: Fn(&str) -> Option<KeyEntry<'a>>,
{
    let Some(entry) = key_lookup(key_id) else {
        return Err(PinnedKeyError::UnknownKeyId);
    };
    if entry.role != required_role {
        return Err(PinnedKeyError::ForbiddenKeyRole);
    }
    if let Some(cutoff) = entry.revoked_after
        && now > cutoff
    {
        return Err(PinnedKeyError::KeyRevoked);
    }
    if entry.public_key_bytes.is_empty()
        || !verify_signature(
            entry.algorithm,
            entry.public_key_bytes,
            preimage_bytes,
            signature_bytes,
        )
    {
        return Err(PinnedKeyError::InvalidSignature);
    }
    Ok(entry)
}

// ============================================================================
//  Closed-schema Arena JSON helpers
// ============================================================================

fn expect_closed_obj(
    arena: &Arena<'_>,
    node_idx: u32,
    allowed: &[&str],
) -> Result<(u32, u32), &'static str> {
    let JNode::Obj { start, len } = arena.node(node_idx) else {
        return Err("expected JSON object");
    };
    for m in arena.obj_slice(start, len) {
        let k = arena.str_of(m.key);
        let mut ok_key = false;
        let mut i = 0;
        while i < allowed.len() {
            if allowed[i] == k {
                ok_key = true;
                break;
            }
            i += 1;
        }
        if !ok_key {
            return Err("unknown property in closed JSON object");
        }
    }
    Ok((start, len))
}

fn find_member(arena: &Arena<'_>, start: u32, len: u32, key: &str) -> Option<u32> {
    for m in arena.obj_slice(start, len) {
        if arena.str_of(m.key) == key {
            return Some(m.value);
        }
    }
    None
}

fn req_non_empty_str<'a>(
    arena: &'a Arena<'_>,
    start: u32,
    len: u32,
    key: &str,
) -> Result<&'a str, &'static str> {
    let v = find_member(arena, start, len, key).ok_or("missing required string field")?;
    let JNode::Str(span) = arena.node(v) else {
        return Err("expected JSON string");
    };
    let s = arena.str_of(span);
    if s.is_empty() {
        return Err("string field must be non-empty");
    }
    Ok(s)
}

fn opt_any_str<'a>(
    arena: &'a Arena<'_>,
    start: u32,
    len: u32,
    key: &str,
) -> Result<Option<&'a str>, &'static str> {
    let Some(v) = find_member(arena, start, len, key) else {
        return Ok(None);
    };
    let JNode::Str(span) = arena.node(v) else {
        return Err("expected JSON string");
    };
    Ok(Some(arena.str_of(span)))
}

fn req_safe_i64(
    arena: &Arena<'_>,
    start: u32,
    len: u32,
    key: &str,
) -> Result<i64, &'static str> {
    let v = find_member(arena, start, len, key).ok_or("missing required integer field")?;
    let JNode::Num {
        safe_int: Some(n), ..
    } = arena.node(v)
    else {
        return Err("expected safe integer JSON number");
    };
    if !is_safe_json_int(n) {
        return Err("integer outside safe JSON range");
    }
    Ok(n)
}

fn decode_optional_header<'a>(
    arena: &'a Arena<'_>,
    env_start: u32,
    env_len: u32,
) -> Result<Option<UntrustedEnvelopeHeader<'a>>, &'static str> {
    let Some(hv) = find_member(arena, env_start, env_len, "header") else {
        return Ok(None);
    };
    let (hs, hl) = expect_closed_obj(arena, hv, &["alg", "kid"])?;
    let alg = opt_any_str(arena, hs, hl, "alg")?;
    let kid = opt_any_str(arena, hs, hl, "kid")?;
    Ok(Some(UntrustedEnvelopeHeader { alg, kid }))
}

/// Decode a `KeyEntry` JSON node into `out`.
pub fn decode_key_entry_node<'a>(
    arena: &'a Arena<'_>,
    node_idx: u32,
    out: &mut OwnedKeyEntry<'a>,
) -> Result<(), &'static str> {
    let (s, l) = expect_closed_obj(
        arena,
        node_idx,
        &["algorithm", "keyId", "publicKeyHex", "revokedAfter", "role"],
    )?;
    let key_id = req_non_empty_str(arena, s, l, "keyId")?;
    let alg_str = req_non_empty_str(arena, s, l, "algorithm")?;
    let algorithm = KeyAlgorithm::try_parse(alg_str).ok_or("unknown key algorithm")?;
    let pub_hex = req_non_empty_str(arena, s, l, "publicKeyHex")?;
    let pub_len = decode_lower_hex_into(pub_hex, &mut out.public_key_buf)?;
    let role_str = req_non_empty_str(arena, s, l, "role")?;
    let role = KeyRole::try_parse(role_str).ok_or("unknown key role")?;
    let revoked_after = if find_member(arena, s, l, "revokedAfter").is_some() {
        Some(req_safe_i64(arena, s, l, "revokedAfter")?)
    } else {
        None
    };

    out.key_id = key_id;
    out.algorithm = algorithm;
    out.public_key_len = pub_len;
    out.role = role;
    out.revoked_after = revoked_after;
    Ok(())
}

// ============================================================================
//  ApprovalGrant (`fuaran-grant-v1`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalGrantClaims<'a> {
    pub request_digest: &'a str,
    pub policy_hash: &'a str,
    pub scope: &'a str,
    pub issued_at: i64,
    pub expires_at: i64,
    pub nonce: &'a str,
    pub approver_key_id: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalGrant<'a, 's> {
    pub claims: ApprovalGrantClaims<'a>,
    pub signature_bytes: &'s [u8],
    pub untrusted_header: Option<UntrustedEnvelopeHeader<'a>>,
}

#[derive(Debug, Clone, Copy)]
pub struct DecodedApprovalGrant<'a> {
    pub claims: ApprovalGrantClaims<'a>,
    pub signature_buf: [u8; MAX_SIG_BYTES],
    pub signature_len: usize,
    pub untrusted_header: Option<UntrustedEnvelopeHeader<'a>>,
}

impl<'a> DecodedApprovalGrant<'a> {
    pub fn as_grant(&self) -> ApprovalGrant<'a, '_> {
        ApprovalGrant {
            claims: self.claims,
            signature_bytes: &self.signature_buf[..self.signature_len],
            untrusted_header: self.untrusted_header,
        }
    }
}

pub struct ApprovalGrantExpectation<'a, N>
where
    N: Fn(&str) -> bool,
{
    pub request_digest: &'a str,
    pub policy_hash: &'a str,
    pub scope: &'a str,
    pub now: i64,
    pub max_skew: i64,
    pub nonce_observed: N,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRefusalReason {
    MalformedEnvelope,
    UnknownKeyId,
    ForbiddenKeyRole,
    KeyRevoked,
    InvalidSignature,
    InvalidClockWindow,
    NotYetValid,
    Expired,
    RequestDigestMismatch,
    PolicyHashMismatch,
    ScopeMismatch,
    NonceReplayed,
}

impl GrantRefusalReason {
    pub const fn code(self) -> &'static str {
        match self {
            GrantRefusalReason::MalformedEnvelope => "malformed-envelope",
            GrantRefusalReason::UnknownKeyId => "unknown-key-id",
            GrantRefusalReason::ForbiddenKeyRole => "forbidden-key-role",
            GrantRefusalReason::KeyRevoked => "key-revoked",
            GrantRefusalReason::InvalidSignature => "invalid-signature",
            GrantRefusalReason::InvalidClockWindow => "invalid-clock-window",
            GrantRefusalReason::NotYetValid => "not-yet-valid",
            GrantRefusalReason::Expired => "expired",
            GrantRefusalReason::RequestDigestMismatch => "request-digest-mismatch",
            GrantRefusalReason::PolicyHashMismatch => "policy-hash-mismatch",
            GrantRefusalReason::ScopeMismatch => "scope-mismatch",
            GrantRefusalReason::NonceReplayed => "nonce-replayed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedApprovalGrant<'a> {
    pub claims: ApprovalGrantClaims<'a>,
    pub approver_key_id: &'a str,
    pub algorithm: KeyAlgorithm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantVerificationResult<'a> {
    Verified(VerifiedApprovalGrant<'a>),
    Refused(GrantRefusalReason),
}

pub fn validate_grant_claims(claims: &ApprovalGrantClaims<'_>) -> Result<(), &'static str> {
    if !is_valid_sha256_digest(claims.request_digest) {
        return Err("invalid requestDigest");
    }
    if !is_valid_policy_hash(claims.policy_hash) {
        return Err("invalid policyHash");
    }
    if claims.scope.is_empty() {
        return Err("empty scope");
    }
    if !is_safe_json_int(claims.issued_at) || !is_safe_json_int(claims.expires_at) {
        return Err("timestamp out of safe JSON integer range");
    }
    if claims.nonce.is_empty() {
        return Err("empty nonce");
    }
    if claims.approver_key_id.is_empty() {
        return Err("empty approverKeyId");
    }
    Ok(())
}

/// Stream canonical `CrossHost` JSON for `ApprovalGrantClaims` into `sink`.
pub fn write_canonical_grant_claims<S: ByteSink>(
    claims: &ApprovalGrantClaims<'_>,
    sink: &mut S,
) -> Result<(), ()> {
    validate_grant_claims(claims).map_err(|_| ())?;
    sink.write_str("{\"approverKeyId\":")?;
    write_canonical_string(claims.approver_key_id, sink)?;
    sink.write_str(",\"expiresAt\":")?;
    write_i64_decimal(claims.expires_at, sink)?;
    sink.write_str(",\"issuedAt\":")?;
    write_i64_decimal(claims.issued_at, sink)?;
    sink.write_str(",\"nonce\":")?;
    write_canonical_string(claims.nonce, sink)?;
    sink.write_str(",\"policyHash\":")?;
    write_canonical_string(claims.policy_hash, sink)?;
    sink.write_str(",\"requestDigest\":")?;
    write_canonical_string(claims.request_digest, sink)?;
    sink.write_str(",\"scope\":")?;
    write_canonical_string(claims.scope, sink)?;
    sink.write_byte(b'}')
}

/// Write the `fuaran-grant-v1\0` signing pre-image into `out`, returning the written slice.
pub fn write_grant_signing_preimage<'a>(
    claims: &ApprovalGrantClaims<'_>,
    out: &'a mut [u8],
) -> Result<&'a [u8], &'static str> {
    let mut sink = SliceSink::new(out);
    sink.write_bytes(GRANT_DOMAIN_SEPARATOR)
        .map_err(|_| "grant preimage buffer overflow")?;
    write_canonical_grant_claims(claims, &mut sink).map_err(|_| "invalid grant claims")?;
    let len = sink.len();
    Ok(&out[..len])
}

/// Decode an `ApprovalGrant` from a parsed `Arena` JSON object node.
pub fn decode_grant_envelope_node<'a>(
    arena: &'a Arena<'_>,
    node_idx: u32,
) -> Result<DecodedApprovalGrant<'a>, &'static str> {
    let (es, el) = expect_closed_obj(arena, node_idx, &["claims", "header", "signature"])?;
    let claims_idx = find_member(arena, es, el, "claims").ok_or("missing claims")?;
    let (cs, cl) = expect_closed_obj(
        arena,
        claims_idx,
        &[
            "approverKeyId",
            "expiresAt",
            "issuedAt",
            "nonce",
            "policyHash",
            "requestDigest",
            "scope",
        ],
    )?;

    let claims = ApprovalGrantClaims {
        request_digest: req_non_empty_str(arena, cs, cl, "requestDigest")?,
        policy_hash: req_non_empty_str(arena, cs, cl, "policyHash")?,
        scope: req_non_empty_str(arena, cs, cl, "scope")?,
        issued_at: req_safe_i64(arena, cs, cl, "issuedAt")?,
        expires_at: req_safe_i64(arena, cs, cl, "expiresAt")?,
        nonce: req_non_empty_str(arena, cs, cl, "nonce")?,
        approver_key_id: req_non_empty_str(arena, cs, cl, "approverKeyId")?,
    };
    validate_grant_claims(&claims)?;

    let untrusted_header = decode_optional_header(arena, es, el)?;
    let sig_hex = req_non_empty_str(arena, es, el, "signature")?;
    let mut signature_buf = [0u8; MAX_SIG_BYTES];
    let signature_len = decode_lower_hex_into(sig_hex, &mut signature_buf)?;

    Ok(DecodedApprovalGrant {
        claims,
        signature_buf,
        signature_len,
        untrusted_header,
    })
}

/// Verify a decoded `ApprovalGrant` in `#![no_std]` against a `kid`-pinned key lookup, `SignatureVerifier`, and invocation expectation.
pub fn verify_grant<'a, 'k, F, N>(
    key_lookup: &F,
    verify_signature: SignatureVerifier,
    expected: &ApprovalGrantExpectation<'_, N>,
    grant: &ApprovalGrant<'a, '_>,
) -> GrantVerificationResult<'a>
where
    F: Fn(&str) -> Option<KeyEntry<'k>>,
    N: Fn(&str) -> bool,
{
    if grant.signature_bytes.is_empty() || validate_grant_claims(&grant.claims).is_err() {
        return GrantVerificationResult::Refused(GrantRefusalReason::MalformedEnvelope);
    }

    let mut preimage_buf = [0u8; MAX_PREIMAGE_BYTES];
    let Ok(preimage) = write_grant_signing_preimage(&grant.claims, &mut preimage_buf) else {
        return GrantVerificationResult::Refused(GrantRefusalReason::MalformedEnvelope);
    };

    let entry = match verify_pinned_signature(
        key_lookup,
        verify_signature,
        KeyRole::Approver,
        expected.now,
        grant.claims.approver_key_id,
        preimage,
        grant.signature_bytes,
    ) {
        Ok(e) => e,
        Err(PinnedKeyError::UnknownKeyId) => {
            return GrantVerificationResult::Refused(GrantRefusalReason::UnknownKeyId);
        }
        Err(PinnedKeyError::ForbiddenKeyRole) => {
            return GrantVerificationResult::Refused(GrantRefusalReason::ForbiddenKeyRole);
        }
        Err(PinnedKeyError::KeyRevoked) => {
            return GrantVerificationResult::Refused(GrantRefusalReason::KeyRevoked);
        }
        Err(PinnedKeyError::InvalidSignature) => {
            return GrantVerificationResult::Refused(GrantRefusalReason::InvalidSignature);
        }
    };

    let c = &grant.claims;
    if expected.max_skew < 0 || c.issued_at > c.expires_at {
        return GrantVerificationResult::Refused(GrantRefusalReason::InvalidClockWindow);
    }
    let now_w = expected.now as i128;
    let skew_w = expected.max_skew as i128;
    if now_w < (c.issued_at as i128) - skew_w {
        return GrantVerificationResult::Refused(GrantRefusalReason::NotYetValid);
    }
    if now_w > (c.expires_at as i128) + skew_w {
        return GrantVerificationResult::Refused(GrantRefusalReason::Expired);
    }
    if c.request_digest != expected.request_digest {
        return GrantVerificationResult::Refused(GrantRefusalReason::RequestDigestMismatch);
    }
    if c.policy_hash != expected.policy_hash {
        return GrantVerificationResult::Refused(GrantRefusalReason::PolicyHashMismatch);
    }
    if c.scope != expected.scope {
        return GrantVerificationResult::Refused(GrantRefusalReason::ScopeMismatch);
    }
    if (expected.nonce_observed)(c.nonce) {
        return GrantVerificationResult::Refused(GrantRefusalReason::NonceReplayed);
    }

    GrantVerificationResult::Verified(VerifiedApprovalGrant {
        claims: *c,
        approver_key_id: c.approver_key_id,
        algorithm: entry.algorithm,
    })
}

/// Parse and verify a UTF-8 JSON `ApprovalGrant` envelope using a caller-supplied `Arena`.
pub fn verify_grant_json<'a, 'k, F, N>(
    arena: &'a mut Arena<'_>,
    key_lookup: &F,
    verify_signature: SignatureVerifier,
    expected: &ApprovalGrantExpectation<'_, N>,
    json_bytes: &[u8],
) -> GrantVerificationResult<'a>
where
    F: Fn(&str) -> Option<KeyEntry<'k>>,
    N: Fn(&str) -> bool,
{
    let Ok(root) = parse_json_bytes(json_bytes, arena) else {
        return GrantVerificationResult::Refused(GrantRefusalReason::MalformedEnvelope);
    };
    let arena_ref: &'a Arena<'_> = arena;
    let Ok(decoded) = decode_grant_envelope_node(arena_ref, root) else {
        return GrantVerificationResult::Refused(GrantRefusalReason::MalformedEnvelope);
    };
    let view = decoded.as_grant();
    verify_grant(key_lookup, verify_signature, expected, &view)
}

/// Project a `VerifiedApprovalGrant` into an `ApprovalGrantPresentation` for `PolicyRequest`.
pub fn to_grant_presentation<'a>(
    verified: &VerifiedApprovalGrant<'a>,
    approver: Option<EntityRef<'a>>,
) -> ApprovalGrantPresentation<'a> {
    ApprovalGrantPresentation {
        grant_id: verified.claims.nonce,
        preview_digest: verified.claims.request_digest,
        policy_hash: Some(verified.claims.policy_hash),
        approver,
        expires_at: Some(verified.claims.expires_at),
    }
}

// ============================================================================
//  SignedEntitlement & EntitlementFloor (`fuaran-entitlement-v1`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntitlementQuota<'a> {
    pub dimension: &'a str,
    pub limit: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct NormalizedEntitlementClaims<'a> {
    pub product_id: &'a str,
    pub subject_id: &'a str,
    pub tier: &'a str,
    pub features_buf: [&'a str; MAX_ENTITLEMENT_FEATURES],
    pub features_len: usize,
    pub quotas_buf: [EntitlementQuota<'a>; MAX_ENTITLEMENT_QUOTAS],
    pub quotas_len: usize,
    pub issued_at: i64,
    pub expires_at: i64,
    pub grace_until: i64,
    pub terms_version: &'a str,
    pub key_id: &'a str,
}

impl<'a> NormalizedEntitlementClaims<'a> {
    pub fn features(&self) -> &[&'a str] {
        &self.features_buf[..self.features_len]
    }

    pub fn quotas(&self) -> &[EntitlementQuota<'a>] {
        &self.quotas_buf[..self.quotas_len]
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DecodedSignedEntitlement<'a> {
    pub claims: NormalizedEntitlementClaims<'a>,
    pub signature_buf: [u8; MAX_SIG_BYTES],
    pub signature_len: usize,
    pub untrusted_header: Option<UntrustedEnvelopeHeader<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntitlementExpectation<'a> {
    pub expected_product_id: &'a str,
    pub now: i64,
    pub max_skew: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementInvalidReason {
    MissingEnvelope,
    MalformedEnvelope,
    UnknownKeyId,
    ForbiddenKeyRole,
    KeyRevoked,
    InvalidSignature,
    ProductMismatch,
    InvalidLifecycleWindow,
    NotYetValid,
}

impl EntitlementInvalidReason {
    pub const fn code(self) -> &'static str {
        match self {
            EntitlementInvalidReason::MissingEnvelope => "missing-envelope",
            EntitlementInvalidReason::MalformedEnvelope => "malformed-envelope",
            EntitlementInvalidReason::UnknownKeyId => "unknown-key-id",
            EntitlementInvalidReason::ForbiddenKeyRole => "forbidden-key-role",
            EntitlementInvalidReason::KeyRevoked => "key-revoked",
            EntitlementInvalidReason::InvalidSignature => "invalid-signature",
            EntitlementInvalidReason::ProductMismatch => "product-mismatch",
            EntitlementInvalidReason::InvalidLifecycleWindow => "invalid-lifecycle-window",
            EntitlementInvalidReason::NotYetValid => "not-yet-valid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntitlementPhase {
    Active,
    Grace,
    Lapsed,
    MissingOrInvalid(EntitlementInvalidReason),
}

#[derive(Debug, Clone, Copy)]
pub struct EntitlementEvaluation<'a> {
    pub phase: EntitlementPhase,
    pub effective_capabilities_buf: [&'a str; MAX_EFFECTIVE_CAPS],
    pub effective_capabilities_len: usize,
    pub effective_quotas_buf: [EntitlementQuota<'a>; MAX_ENTITLEMENT_QUOTAS],
    pub effective_quotas_len: usize,
    pub claims: Option<NormalizedEntitlementClaims<'a>>,
    pub warning: Option<&'static str>,
}

impl<'a> EntitlementEvaluation<'a> {
    pub fn effective_capabilities(&self) -> &[&'a str] {
        &self.effective_capabilities_buf[..self.effective_capabilities_len]
    }

    pub fn effective_quotas(&self) -> &[EntitlementQuota<'a>] {
        &self.effective_quotas_buf[..self.effective_quotas_len]
    }

    pub fn has_capability(&self, capability: &str) -> bool {
        let caps = self.effective_capabilities();
        let mut i = 0;
        while i < caps.len() {
            if caps[i] == capability {
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn effective_quota_limit(&self, dimension: &str) -> i64 {
        let qs = self.effective_quotas();
        let mut i = 0;
        while i < qs.len() {
            if qs[i].dimension == dimension {
                return qs[i].limit;
            }
            i += 1;
        }
        0
    }
}

/// Normalize and validate raw `EntitlementClaims` inputs into a `NormalizedEntitlementClaims`.
#[allow(clippy::too_many_arguments)]
pub fn normalize_entitlement_claims<'a>(
    product_id: &'a str,
    subject_id: &'a str,
    tier: &'a str,
    raw_features: &[&'a str],
    raw_quotas: &[EntitlementQuota<'a>],
    issued_at: i64,
    expires_at: i64,
    grace_until: i64,
    terms_version: &'a str,
    key_id: &'a str,
) -> Result<NormalizedEntitlementClaims<'a>, &'static str> {
    if product_id.is_empty()
        || subject_id.is_empty()
        || tier.is_empty()
        || terms_version.is_empty()
        || key_id.is_empty()
    {
        return Err("required entitlement string field is empty");
    }
    if !is_safe_json_int(issued_at)
        || !is_safe_json_int(expires_at)
        || !is_safe_json_int(grace_until)
    {
        return Err("entitlement timestamp out of safe JSON range");
    }
    if raw_features.len() > MAX_ENTITLEMENT_FEATURES {
        return Err("entitlement features exceed fixed capacity");
    }
    let mut features_buf = [""; MAX_ENTITLEMENT_FEATURES];
    let mut i = 0;
    while i < raw_features.len() {
        if raw_features[i].is_empty() {
            return Err("feature identifier must be non-empty");
        }
        features_buf[i] = raw_features[i];
        i += 1;
    }
    let features_len = sort_unique_strs(&mut features_buf, raw_features.len());

    if raw_quotas.len() > MAX_ENTITLEMENT_QUOTAS {
        return Err("entitlement quotas exceed fixed capacity");
    }
    let mut quotas_buf = [EntitlementQuota::default(); MAX_ENTITLEMENT_QUOTAS];
    let mut q = 0;
    while q < raw_quotas.len() {
        let item = raw_quotas[q];
        if item.dimension.is_empty() {
            return Err("quota dimension must be non-empty");
        }
        if item.limit < 0 || !is_safe_json_int(item.limit) {
            return Err("quota limit must be non-negative safe JSON integer");
        }
        let mut prev = 0;
        while prev < q {
            if quotas_buf[prev].dimension == item.dimension {
                return Err("duplicate quota dimension");
            }
            prev += 1;
        }
        quotas_buf[q] = item;
        q += 1;
    }
    let mut s = 1;
    while s < raw_quotas.len() {
        let cur = quotas_buf[s];
        let mut j = s;
        while j > 0 && cmp_utf16_ordinal(quotas_buf[j - 1].dimension, cur.dimension) == Ordering::Greater {
            quotas_buf[j] = quotas_buf[j - 1];
            j -= 1;
        }
        quotas_buf[j] = cur;
        s += 1;
    }

    Ok(NormalizedEntitlementClaims {
        product_id,
        subject_id,
        tier,
        features_buf,
        features_len,
        quotas_buf,
        quotas_len: raw_quotas.len(),
        issued_at,
        expires_at,
        grace_until,
        terms_version,
        key_id,
    })
}

/// Stream canonical `CrossHost` JSON for `NormalizedEntitlementClaims` into `sink`.
pub fn write_canonical_entitlement_claims<S: ByteSink>(
    claims: &NormalizedEntitlementClaims<'_>,
    sink: &mut S,
) -> Result<(), ()> {
    sink.write_str("{\"expiresAt\":")?;
    write_i64_decimal(claims.expires_at, sink)?;
    sink.write_str(",\"features\":[")?;
    let mut i = 0;
    while i < claims.features_len {
        if i > 0 {
            sink.write_byte(b',')?;
        }
        write_canonical_string(claims.features_buf[i], sink)?;
        i += 1;
    }
    sink.write_str("],\"graceUntil\":")?;
    write_i64_decimal(claims.grace_until, sink)?;
    sink.write_str(",\"issuedAt\":")?;
    write_i64_decimal(claims.issued_at, sink)?;
    sink.write_str(",\"keyId\":")?;
    write_canonical_string(claims.key_id, sink)?;
    sink.write_str(",\"productId\":")?;
    write_canonical_string(claims.product_id, sink)?;
    sink.write_str(",\"quotas\":[")?;
    let mut q = 0;
    while q < claims.quotas_len {
        if q > 0 {
            sink.write_byte(b',')?;
        }
        let item = claims.quotas_buf[q];
        sink.write_str("{\"dimension\":")?;
        write_canonical_string(item.dimension, sink)?;
        sink.write_str(",\"limit\":")?;
        write_i64_decimal(item.limit, sink)?;
        sink.write_byte(b'}')?;
        q += 1;
    }
    sink.write_str("],\"subjectId\":")?;
    write_canonical_string(claims.subject_id, sink)?;
    sink.write_str(",\"termsVersion\":")?;
    write_canonical_string(claims.terms_version, sink)?;
    sink.write_str(",\"tier\":")?;
    write_canonical_string(claims.tier, sink)?;
    sink.write_byte(b'}')
}

/// Write the `fuaran-entitlement-v1\0` signing pre-image into `out`, returning the written slice.
pub fn write_entitlement_signing_preimage<'a>(
    claims: &NormalizedEntitlementClaims<'_>,
    out: &'a mut [u8],
) -> Result<&'a [u8], &'static str> {
    let mut sink = SliceSink::new(out);
    sink.write_bytes(ENTITLEMENT_DOMAIN_SEPARATOR)
        .map_err(|_| "entitlement preimage buffer overflow")?;
    write_canonical_entitlement_claims(claims, &mut sink)
        .map_err(|_| "entitlement claims canonicalization overflow")?;
    let len = sink.len();
    Ok(&out[..len])
}

/// Decode a `SignedEntitlement` from a parsed `Arena` JSON object node.
pub fn decode_entitlement_envelope_node<'a>(
    arena: &'a Arena<'_>,
    node_idx: u32,
) -> Result<DecodedSignedEntitlement<'a>, &'static str> {
    let (es, el) = expect_closed_obj(arena, node_idx, &["claims", "header", "signature"])?;
    let claims_idx = find_member(arena, es, el, "claims").ok_or("missing claims")?;
    let (cs, cl) = expect_closed_obj(
        arena,
        claims_idx,
        &[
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
        ],
    )?;

    let product_id = req_non_empty_str(arena, cs, cl, "productId")?;
    let subject_id = req_non_empty_str(arena, cs, cl, "subjectId")?;
    let tier = req_non_empty_str(arena, cs, cl, "tier")?;

    let feat_idx = find_member(arena, cs, cl, "features").ok_or("missing features")?;
    let JNode::Arr {
        start: fs,
        len: fl,
    } = arena.node(feat_idx)
    else {
        return Err("features must be array");
    };
    if (fl as usize) > MAX_ENTITLEMENT_FEATURES {
        return Err("features exceed fixed capacity");
    }
    let mut raw_features = [""; MAX_ENTITLEMENT_FEATURES];
    let feat_items = arena.arr_slice(fs, fl);
    let mut fi = 0;
    while fi < feat_items.len() {
        let JNode::Str(span) = arena.node(feat_items[fi]) else {
            return Err("feature item must be string");
        };
        raw_features[fi] = arena.str_of(span);
        fi += 1;
    }

    let quota_idx = find_member(arena, cs, cl, "quotas").ok_or("missing quotas")?;
    let JNode::Arr {
        start: qs,
        len: ql,
    } = arena.node(quota_idx)
    else {
        return Err("quotas must be array");
    };
    if (ql as usize) > MAX_ENTITLEMENT_QUOTAS {
        return Err("quotas exceed fixed capacity");
    }
    let mut raw_quotas = [EntitlementQuota::default(); MAX_ENTITLEMENT_QUOTAS];
    let quota_items = arena.arr_slice(qs, ql);
    let mut qi = 0;
    while qi < quota_items.len() {
        let (qos, qol) = expect_closed_obj(arena, quota_items[qi], &["dimension", "limit"])?;
        let dimension = req_non_empty_str(arena, qos, qol, "dimension")?;
        let limit = req_safe_i64(arena, qos, qol, "limit")?;
        raw_quotas[qi] = EntitlementQuota { dimension, limit };
        qi += 1;
    }

    let issued_at = req_safe_i64(arena, cs, cl, "issuedAt")?;
    let expires_at = req_safe_i64(arena, cs, cl, "expiresAt")?;
    let grace_until = req_safe_i64(arena, cs, cl, "graceUntil")?;
    let terms_version = req_non_empty_str(arena, cs, cl, "termsVersion")?;
    let key_id = req_non_empty_str(arena, cs, cl, "keyId")?;

    let claims = normalize_entitlement_claims(
        product_id,
        subject_id,
        tier,
        &raw_features[..feat_items.len()],
        &raw_quotas[..quota_items.len()],
        issued_at,
        expires_at,
        grace_until,
        terms_version,
        key_id,
    )?;

    let untrusted_header = decode_optional_header(arena, es, el)?;
    let sig_hex = req_non_empty_str(arena, es, el, "signature")?;
    let mut signature_buf = [0u8; MAX_SIG_BYTES];
    let signature_len = decode_lower_hex_into(sig_hex, &mut signature_buf)?;

    Ok(DecodedSignedEntitlement {
        claims,
        signature_buf,
        signature_len,
        untrusted_header,
    })
}

fn copy_normalized_floor<'a>(floor: &[&'a str], out: &mut [&'a str; MAX_EFFECTIVE_CAPS]) -> usize {
    let take = if floor.len() > MAX_FLOOR_CAPS {
        MAX_FLOOR_CAPS
    } else {
        floor.len()
    };
    let mut i = 0;
    while i < take {
        out[i] = floor[i];
        i += 1;
    }
    sort_unique_strs(out, take)
}

fn fallback_entitlement<'a>(
    floor: &[&'a str],
    reason: EntitlementInvalidReason,
) -> EntitlementEvaluation<'a> {
    let mut effective_capabilities_buf = [""; MAX_EFFECTIVE_CAPS];
    let effective_capabilities_len = copy_normalized_floor(floor, &mut effective_capabilities_buf);
    EntitlementEvaluation {
        phase: EntitlementPhase::MissingOrInvalid(reason),
        effective_capabilities_buf,
        effective_capabilities_len,
        effective_quotas_buf: [EntitlementQuota::default(); MAX_ENTITLEMENT_QUOTAS],
        effective_quotas_len: 0,
        claims: None,
        warning: Some(reason.code()),
    }
}

/// Evaluate an optional decoded `SignedEntitlement` in `#![no_std]`, preserving `floor` across
/// `Active`, `Grace`, `Lapsed`, and `MissingOrInvalid`.
pub fn evaluate_entitlement<'a, 'k, F>(
    floor: &[&'a str],
    key_lookup: &F,
    verify_signature: SignatureVerifier,
    expected: &EntitlementExpectation<'_>,
    entitlement: Option<&DecodedSignedEntitlement<'a>>,
) -> EntitlementEvaluation<'a>
where
    F: Fn(&str) -> Option<KeyEntry<'k>>,
{
    if floor.len() > MAX_FLOOR_CAPS {
        return fallback_entitlement(&floor[..MAX_FLOOR_CAPS], EntitlementInvalidReason::MalformedEnvelope);
    }
    let Some(ent) = entitlement else {
        return fallback_entitlement(floor, EntitlementInvalidReason::MissingEnvelope);
    };
    if expected.expected_product_id.is_empty() || ent.signature_len == 0 {
        return fallback_entitlement(floor, EntitlementInvalidReason::MalformedEnvelope);
    }

    let mut preimage_buf = [0u8; MAX_PREIMAGE_BYTES];
    let Ok(preimage) = write_entitlement_signing_preimage(&ent.claims, &mut preimage_buf) else {
        return fallback_entitlement(floor, EntitlementInvalidReason::MalformedEnvelope);
    };

    if let Err(err) = verify_pinned_signature(
        key_lookup,
        verify_signature,
        KeyRole::Issuer,
        expected.now,
        ent.claims.key_id,
        preimage,
        &ent.signature_buf[..ent.signature_len],
    ) {
        let reason = match err {
            PinnedKeyError::UnknownKeyId => EntitlementInvalidReason::UnknownKeyId,
            PinnedKeyError::ForbiddenKeyRole => EntitlementInvalidReason::ForbiddenKeyRole,
            PinnedKeyError::KeyRevoked => EntitlementInvalidReason::KeyRevoked,
            PinnedKeyError::InvalidSignature => EntitlementInvalidReason::InvalidSignature,
        };
        return fallback_entitlement(floor, reason);
    }

    let c = &ent.claims;
    if c.product_id != expected.expected_product_id {
        return fallback_entitlement(floor, EntitlementInvalidReason::ProductMismatch);
    }
    if expected.max_skew < 0 || c.issued_at > c.expires_at || c.expires_at > c.grace_until {
        return fallback_entitlement(floor, EntitlementInvalidReason::InvalidLifecycleWindow);
    }
    if (expected.now as i128) < (c.issued_at as i128) - (expected.max_skew as i128) {
        return fallback_entitlement(floor, EntitlementInvalidReason::NotYetValid);
    }

    let mut effective_capabilities_buf = [""; MAX_EFFECTIVE_CAPS];
    let floor_len = copy_normalized_floor(floor, &mut effective_capabilities_buf);

    if expected.now <= c.expires_at {
        let mut idx = 0;
        while idx < c.features_len {
            effective_capabilities_buf[floor_len + idx] = c.features_buf[idx];
            idx += 1;
        }
        let effective_capabilities_len =
            sort_unique_strs(&mut effective_capabilities_buf, floor_len + c.features_len);
        return EntitlementEvaluation {
            phase: EntitlementPhase::Active,
            effective_capabilities_buf,
            effective_capabilities_len,
            effective_quotas_buf: c.quotas_buf,
            effective_quotas_len: c.quotas_len,
            claims: Some(*c),
            warning: None,
        };
    }

    if expected.now <= c.grace_until {
        let mut idx = 0;
        while idx < c.features_len {
            effective_capabilities_buf[floor_len + idx] = c.features_buf[idx];
            idx += 1;
        }
        let effective_capabilities_len =
            sort_unique_strs(&mut effective_capabilities_buf, floor_len + c.features_len);
        return EntitlementEvaluation {
            phase: EntitlementPhase::Grace,
            effective_capabilities_buf,
            effective_capabilities_len,
            effective_quotas_buf: c.quotas_buf,
            effective_quotas_len: c.quotas_len,
            claims: Some(*c),
            warning: Some("entitlement-in-grace-period"),
        };
    }

    EntitlementEvaluation {
        phase: EntitlementPhase::Lapsed,
        effective_capabilities_buf,
        effective_capabilities_len: floor_len,
        effective_quotas_buf: [EntitlementQuota::default(); MAX_ENTITLEMENT_QUOTAS],
        effective_quotas_len: 0,
        claims: Some(*c),
        warning: Some("entitlement-lapsed-floor-only"),
    }
}

/// Parse and evaluate an optional UTF-8 JSON `SignedEntitlement` envelope (`None` => `MissingEnvelope`).
pub fn evaluate_entitlement_json<'a, 'k, F>(
    arena: &'a mut Arena<'_>,
    floor: &[&'a str],
    key_lookup: &F,
    verify_signature: SignatureVerifier,
    expected: &EntitlementExpectation<'_>,
    json_bytes: Option<&[u8]>,
) -> EntitlementEvaluation<'a>
where
    F: Fn(&str) -> Option<KeyEntry<'k>>,
{
    let Some(bytes) = json_bytes else {
        return fallback_entitlement(floor, EntitlementInvalidReason::MissingEnvelope);
    };
    if expected.expected_product_id.is_empty() {
        return fallback_entitlement(floor, EntitlementInvalidReason::MalformedEnvelope);
    }
    let Ok(root) = parse_json_bytes(bytes, arena) else {
        return fallback_entitlement(floor, EntitlementInvalidReason::MalformedEnvelope);
    };
    let arena_ref: &'a Arena<'_> = arena;
    let Ok(decoded) = decode_entitlement_envelope_node(arena_ref, root) else {
        return fallback_entitlement(floor, EntitlementInvalidReason::MalformedEnvelope);
    };
    evaluate_entitlement(floor, key_lookup, verify_signature, expected, Some(&decoded))
}

/// Reject any governance declaration attempting to subject a floor capability to entitlement lockout.
pub fn validate_governed_features<'a>(
    floor: &[&str],
    governed: &[&'a str],
    out: &mut [&'a str],
) -> Result<usize, &'static str> {
    if governed.len() > out.len() {
        return Err("governed features exceed output buffer");
    }
    let mut i = 0;
    while i < governed.len() {
        let g = governed[i];
        if g.is_empty() {
            return Err("governed feature identifier must be non-empty");
        }
        let mut f = 0;
        while f < floor.len() {
            if floor[f] == g {
                return Err("capability belongs to EntitlementFloor and cannot be governed");
            }
            f += 1;
        }
        out[i] = g;
        i += 1;
    }
    Ok(sort_unique_strs(out, governed.len()))
}
