// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Zero-allocation `#![no_std]` data structures and constants for `Fuaran.Policy`.

use core::cmp::Ordering;

/// Minimum exact IEEE-754 / RFC 8259 safe integer (`-(2^53 - 1)`).
pub const MIN_SAFE_JSON_INT: i64 = -9_007_199_254_740_991;

/// Maximum exact IEEE-754 / RFC 8259 safe integer (`2^53 - 1`).
pub const MAX_SAFE_JSON_INT: i64 = 9_007_199_254_740_991;

/// Canonical content-address scheme identifier.
pub const POLICY_HASH_SCHEME: &str = "fuaran-policy-sha256-v1";

/// Prefix prepended to the 64 lowercase hexadecimal digest characters.
pub const POLICY_HASH_PREFIX: &[u8; 24] = b"fuaran-policy-sha256-v1:";

/// Domain-separation prefix (ending in NUL `0x00`) prepended to canonical policy JSON before SHA-256.
pub const POLICY_DOMAIN_SEPARATOR: &[u8; 24] = b"fuaran-policy-sha256-v1\0";

/// Domain-separation prefix (ending in NUL `0x00`) prepended to canonical preview JSON before SHA-256.
pub const PREVIEW_DOMAIN_SEPARATOR: &[u8; 25] = b"fuaran-policy-preview-v1\0";

/// Action wildcard in `EgressRule`.
pub const EGRESS_ANY_ACTION: &str = "*";

/// Compare two UTF-8 strings by exact UTF-16 code-unit ordinal order (`String.CompareOrdinal`).
pub fn cmp_utf16_ordinal(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Fixed-size stack representation of `fuaran-policy-sha256-v1:<64 lowercase hex>` (88 ASCII bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PolicyHash {
    bytes: [u8; 88],
}

impl PolicyHash {
    pub fn from_hex(hex: &[u8; 64]) -> Self {
        let mut bytes = [0u8; 88];
        bytes[..24].copy_from_slice(POLICY_HASH_PREFIX);
        bytes[24..88].copy_from_slice(hex);
        Self { bytes }
    }

    pub const fn zero_fallback() -> Self {
        let mut bytes = [b'0'; 88];
        let mut i = 0;
        while i < 24 {
            bytes[i] = POLICY_HASH_PREFIX[i];
            i += 1;
        }
        Self { bytes }
    }

    pub fn try_parse(text: &str) -> Result<Self, &'static str> {
        let b = text.as_bytes();
        if b.len() != 88 || &b[..24] != POLICY_HASH_PREFIX {
            return Err("invalid policy hash prefix or length");
        }
        let mut i = 24;
        while i < 88 {
            let c = b[i];
            if !((c >= b'0' && c <= b'9') || (c >= b'a' && c <= b'f')) {
                return Err("policy hash digest must be 64 lowercase hex characters");
            }
            i += 1;
        }
        let mut bytes = [0u8; 88];
        bytes.copy_from_slice(b);
        Ok(Self { bytes })
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes).unwrap_or("")
    }

    pub fn hex_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[24..88]).unwrap_or("")
    }
}

impl core::fmt::Debug for PolicyHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fixed-size stack representation of `sha256:<64 lowercase hex>` (71 ASCII bytes).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PreviewDigest {
    bytes: [u8; 71],
}

impl PreviewDigest {
    pub fn from_hex(hex: &[u8; 64]) -> Self {
        let mut bytes = [0u8; 71];
        bytes[..7].copy_from_slice(b"sha256:");
        bytes[7..71].copy_from_slice(hex);
        Self { bytes }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl core::fmt::Debug for PreviewDigest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Cedar-shaped entity reference (`EntityType::"Id"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityRef<'a> {
    pub entity_type: &'a str,
    pub id: &'a str,
}

/// Action identifier and invocation-declared effect classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionRef<'a> {
    pub id: &'a str,
    pub classes: &'a [&'a str],
}

/// Effect-class ceiling for a host or a restricted principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectCeiling<'a> {
    Unbounded,
    Bounded(&'a [&'a str]),
}

/// Tightening ceiling for a principal type (and optional principal identifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalCeiling<'a> {
    pub principal_type: &'a str,
    pub principal_id: Option<&'a str>,
    pub ceiling: EffectCeiling<'a>,
    pub require_approval_classes: &'a [&'a str],
}

/// Closed destination-matching vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationPattern<'a> {
    Local,
    Remote,
    ExactHost(&'a str),
    HostSuffix(&'a str),
}

/// Document-level positive egress rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressRule<'a> {
    pub origin: DestinationPattern<'a>,
    pub actions: &'a [&'a str],
}

/// Document-level egress baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicy<'a> {
    pub allow_any_origin: bool,
    pub allow_local: bool,
    pub allow_non_network: bool,
    pub rules: &'a [EgressRule<'a>],
}

/// Closed 12-case policy clause vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyClause<'a> {
    AllowList {
        argument: &'a str,
        permitted: &'a [&'a str],
    },
    DenyList {
        argument: &'a str,
        refused: &'a [&'a str],
    },
    AllowPrefix {
        argument: &'a str,
        prefixes: &'a [&'a str],
    },
    ByteCeiling {
        max_bytes: i32,
    },
    AtMost {
        argument: &'a str,
        limit: i64,
    },
    AtLeast {
        argument: &'a str,
        limit: i64,
    },
    Required {
        argument: &'a str,
    },
    Destination {
        allowed: &'a [DestinationPattern<'a>],
    },
    CountPerWindow {
        clause_id: &'a str,
        max_count: i32,
        window_ticks: i32,
    },
    QuantityPerWindow {
        clause_id: &'a str,
        argument: &'a str,
        max_quantity: i64,
        window_ticks: i32,
    },
    MinDwell {
        clause_id: &'a str,
        min_ticks: i32,
    },
    Label {
        label: &'a str,
    },
}

/// Per-action declaration inside a `PolicyDocument`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionPolicy<'a> {
    pub action_id: &'a str,
    pub classes: &'a [&'a str],
    pub require_approval: bool,
    pub clauses: &'a [PolicyClause<'a>],
}

/// Top-level canonical policy document (`formatVersion = 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyDocument<'a> {
    pub format_version: i32,
    pub policy_id: &'a str,
    pub permit_undeclared: bool,
    pub host_ceiling: EffectCeiling<'a>,
    pub require_approval_classes: &'a [&'a str],
    pub principal_ceilings: &'a [PrincipalCeiling<'a>],
    pub egress: EgressPolicy<'a>,
    pub actions: &'a [ActionPolicy<'a>],
}

/// Classified destination of an effect or outbound request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestDestination<'a> {
    Absent,
    Local,
    Remote(&'a str),
    NonNetwork(&'a str),
    Rejected,
}

/// Constant-space counter state for a single windowed `clauseId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WindowCounter {
    pub since: i64,
    pub count: i32,
    pub quantity_since: i64,
    pub quantity: i64,
    pub last_at: Option<i64>,
}

impl WindowCounter {
    pub const EMPTY: Self = Self {
        since: 0,
        count: 0,
        quantity_since: 0,
        quantity: 0,
        last_at: None,
    };
}

/// Keyed window counter entry in a zero-allocation slice map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowCounterEntry<'a> {
    pub clause_id: &'a str,
    pub counter: WindowCounter,
}

/// Single-use digest-bound approval grant presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalGrantPresentation<'a> {
    pub grant_id: &'a str,
    pub preview_digest: &'a str,
    pub policy_hash: Option<&'a str>,
    pub approver: Option<EntityRef<'a>>,
    pub expires_at: Option<i64>,
}

/// Three-way policy verdict lattice (`Allow < NeedsApproval < Deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVerdict<'a> {
    Allow,
    NeedsApproval(PreviewDigest),
    Deny {
        code: &'static str,
        alternatives: &'a [&'a str],
    },
}

impl<'a> PolicyVerdict<'a> {
    pub const fn rank(&self) -> u8 {
        match self {
            PolicyVerdict::Allow => 0,
            PolicyVerdict::NeedsApproval(_) => 1,
            PolicyVerdict::Deny { .. } => 2,
        }
    }

    pub fn join(left: Self, right: Self) -> Self {
        if right.rank() > left.rank() {
            right
        } else {
            left
        }
    }

    pub const fn deny(code: &'static str) -> Self {
        PolicyVerdict::Deny {
            code,
            alternatives: &[],
        }
    }

    pub const fn deny_with(code: &'static str, alternatives: &'a [&'a str]) -> Self {
        PolicyVerdict::Deny { code, alternatives }
    }
}

/// Parse a canonical base-10 integer string (`optional '-'` + 1..=18 ASCII digits, no leading zero, no `-0`).
pub fn parse_canonical_integer(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let (negative, digits) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    if digits.is_empty() || digits.len() > 18 {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    if negative && digits.len() == 1 && digits[0] == b'0' {
        return None;
    }
    let mut mag: i64 = 0;
    let mut i = 0;
    while i < digits.len() {
        let d = digits[i];
        if d < b'0' || d > b'9' {
            return None;
        }
        mag = mag * 10 + (d - b'0') as i64;
        i += 1;
    }
    Some(if negative { -mag } else { mag })
}

/// Ordinal path-prefix match refusing traversal (`..`), empty segments (`//`, `\\`, `/\`, `\/`), and NUL (`\0`).
pub fn under_prefix(prefix: &str, value: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    let vb = value.as_bytes();
    let pb = prefix.as_bytes();

    // Check NUL and adjacent separators
    let is_sep = |b: u8| b == b'/' || b == b'\\';
    let mut i = 0;
    while i < vb.len() {
        if vb[i] == 0 {
            return false;
        }
        if i + 1 < vb.len() && is_sep(vb[i]) && is_sep(vb[i + 1]) {
            return false;
        }
        i += 1;
    }

    // Check any segment equal to ".." when split on '/' or '\\'
    let mut seg_start = 0;
    let mut j = 0;
    while j <= vb.len() {
        if j == vb.len() || is_sep(vb[j]) {
            if &vb[seg_start..j] == b".." {
                return false;
            }
            seg_start = j + 1;
        }
        j += 1;
    }

    if vb.len() < pb.len() || &vb[..pb.len()] != pb {
        return false;
    }

    pb[pb.len() - 1] == b'/' || vb.len() == pb.len() || vb[pb.len()] == b'/'
}

/// Normalize a hostname into `out` buffer: trim whitespace, lowercase ASCII, strip a single trailing `.`.
pub fn normalize_host_into<'a>(raw: &str, out: &'a mut [u8]) -> Result<&'a str, ()> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let mut pos: usize = 0;
    for ch in stripped.chars() {
        for lower in ch.to_lowercase() {
            let mut tmp = [0u8; 4];
            let enc = lower.encode_utf8(&mut tmp);
            let end = pos.checked_add(enc.len()).ok_or(())?;
            if end > out.len() {
                return Err(());
            }
            out[pos..end].copy_from_slice(enc.as_bytes());
            pos = end;
        }
    }
    core::str::from_utf8(&out[..pos]).map_err(|_| ())
}

/// Overflow-free fixed-window membership test (`window_ticks > 0`): `true` when `now < since` or `now - since < window_ticks`.
pub const fn within_window(since: i64, window_ticks: i32, now: i64) -> bool {
    let w = window_ticks as i64;
    if now < since {
        true
    } else if since <= i64::MAX - w {
        now < since + w
    } else {
        true
    }
}

/// Saturating addition for non-negative `i64` quantities.
pub const fn saturating_add_non_negative(a: i64, b: i64) -> i64 {
    if a > i64::MAX - b {
        i64::MAX
    } else {
        a + b
    }
}
