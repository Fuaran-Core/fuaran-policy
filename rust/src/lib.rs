// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! `fuaran-policy` — Effect policy as data, canonical `fuaran-policy-sha256-v1` wire codec,
//! and pure three-way evaluator (`Allow`, `NeedsApproval`, `Deny`) in `#![no_std]` integer-only
//! Rust with zero heap allocator required on the device profile.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

pub mod envelopes;
pub mod eval;
pub mod json;
pub mod sha256;
pub mod types;

pub use envelopes::{
    ApprovalGrant, ApprovalGrantClaims, ApprovalGrantExpectation, CONFORMANCE_SIG_DOMAIN_SEPARATOR,
    DEFAULT_SOVEREIGNTY_FLOOR, DecodedApprovalGrant, DecodedSignedEntitlement,
    ENTITLEMENT_DOMAIN_SEPARATOR, EntitlementEvaluation, EntitlementExpectation,
    EntitlementInvalidReason, EntitlementPhase, EntitlementQuota, GRANT_DOMAIN_SEPARATOR,
    GrantRefusalReason, GrantVerificationResult, KeyAlgorithm, KeyEntry, KeyRole,
    NormalizedEntitlementClaims, OwnedKeyEntry, SignatureVerifier, UntrustedEnvelopeHeader,
    VerifiedApprovalGrant, conformance_test_sign, conformance_test_verifier, constant_time_eq,
    evaluate_entitlement, evaluate_entitlement_json, lookup_key, to_grant_presentation,
    validate_governed_features, validate_key_table, verify_grant, verify_grant_json,
    write_canonical_entitlement_claims, write_canonical_grant_claims,
    write_entitlement_signing_preimage, write_grant_signing_preimage,
};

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
