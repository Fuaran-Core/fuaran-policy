// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! `fuaran-policy` — Effect policy as data, canonical `fuaran-policy-sha256-v1` wire codec,
//! and pure three-way evaluator (`Allow`, `NeedsApproval`, `Deny`) in `#![no_std]` integer-only
//! Rust with zero heap allocator required on the device profile.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

pub mod eval;
pub mod json;
pub mod sha256;
pub mod types;

pub use eval::{
    NormalizedPolicy, WireEvaluationResult, canonicalize_and_hash_policy, compute_policy_hash,
    content_hash_of_canonical_bytes, decode_and_normalize_policy, evaluate_parsed_request,
    write_canonical_policy,
};
pub use json::{Arena, FixedArenaStorage, parse_json_bytes};
pub use sha256::{ByteSink, Sha256, SliceSink};
pub use types::{
    ActionPolicy, ActionRef, ApprovalGrantPresentation, DestinationPattern, EffectCeiling,
    EgressPolicy, EgressRule, EntityRef, MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT, POLICY_HASH_SCHEME,
    PolicyClause, PolicyDocument, PolicyHash, PolicyVerdict, PreviewDigest, PrincipalCeiling,
    RequestDestination, WindowCounter, WindowCounterEntry, parse_canonical_integer, under_prefix,
    within_window,
};
