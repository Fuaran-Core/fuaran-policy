(*
   SPDX-License-Identifier: Apache-2.0
   Copyright 2026 Diametrical Ltd

   EntitlementFloor — Mechanised model and soundness theorems for Fuaran.Policy
   offline `kid`-pinned capability envelopes (`ApprovalGrant` under
   `fuaran-grant-v1` and `SignedEntitlement` under `fuaran-entitlement-v1`),
   role separation (`Approver | Issuer | Worker`), and the ungovernable
   `EntitlementFloor` non-lockout invariant across `Active`, `Grace`, `Lapsed`,
   and `MissingOrInvalid`.
*)
module EntitlementFloor

(* ============================================================================
   1. Self-contained total list & set-membership helpers
   ============================================================================ *)

let rec mem (#a: eqtype) (x: a) (xs: list a) : Tot bool (decreases xs) =
  match xs with
  | [] -> false
  | y :: rest -> x = y || mem x rest

let rec is_subset (#a: eqtype) (xs ys: list a) : Tot bool (decreases xs) =
  match xs with
  | [] -> true
  | x :: rest -> mem x ys && is_subset rest ys

let rec dedup_union (xs ys: list string) : Tot (list string) (decreases xs) =
  match xs with
  | [] -> ys
  | x :: rest ->
    if mem x ys then dedup_union rest ys
    else x :: dedup_union rest ys

let rec non_empty_strings (xs: list string) : Tot bool (decreases xs) =
  match xs with
  | [] -> true
  | s :: rest -> s <> "" && non_empty_strings rest

let rec lemma_mem_dedup_union_right (c: string) (xs ys: list string)
  : Lemma
    (requires mem c ys)
    (ensures mem c (dedup_union xs ys))
    (decreases xs) =
  match xs with
  | [] -> ()
  | x :: rest ->
    if mem x ys then lemma_mem_dedup_union_right c rest ys
    else lemma_mem_dedup_union_right c rest ys

let rec lemma_mem_dedup_union_left (c: string) (xs ys: list string)
  : Lemma
    (requires mem c xs)
    (ensures mem c (dedup_union xs ys))
    (decreases xs) =
  match xs with
  | x :: rest ->
    if c = x then (
      if mem x ys then lemma_mem_dedup_union_right c rest ys
      else ()
    ) else (
      lemma_mem_dedup_union_left c rest ys
    )

let rec lemma_subset_cons (x: string) (sub sup: list string)
  : Lemma
    (requires is_subset sub sup)
    (ensures is_subset sub (x :: sup))
    (decreases sub) =
  match sub with
  | [] -> ()
  | _ :: rest -> lemma_subset_cons x rest sup

let rec lemma_subset_refl (xs: list string)
  : Lemma
    (ensures is_subset xs xs)
    (decreases xs) =
  match xs with
  | [] -> ()
  | x :: rest ->
    lemma_subset_refl rest;
    lemma_subset_cons x rest rest

let rec lemma_subset_dedup_union_left (sub xs ys: list string)
  : Lemma
    (requires is_subset sub xs)
    (ensures is_subset sub (dedup_union xs ys))
    (decreases sub) =
  match sub with
  | [] -> ()
  | c :: rest ->
    lemma_mem_dedup_union_left c xs ys;
    lemma_subset_dedup_union_left rest xs ys

let rec lemma_forall_mem_from_subset (sub sup: list string)
  : Lemma
    (requires is_subset sub sup)
    (ensures (forall (c: string). mem c sub ==> mem c sup))
    (decreases sub) =
  match sub with
  | [] -> ()
  | _ :: rest -> lemma_forall_mem_from_subset rest sup

(* ============================================================================
   2. `kid`-pinned `KeyTable`, untrusted header metadata, and domain separation
   ============================================================================ *)

type key_algorithm =
  | AlgEd25519 : key_algorithm
  | AlgEs256 : key_algorithm
  | AlgHmacSha256 : key_algorithm

type untrusted_header_alg =
  | HdrAlgNone : untrusted_header_alg
  | HdrAlgDeclared : alg: key_algorithm -> untrusted_header_alg
  | HdrAlgUnknown : raw: string -> untrusted_header_alg

type untrusted_header = {
  hdr_alg: option untrusted_header_alg;
  hdr_kid: option string;
}

type key_role =
  | RoleApprover : key_role
  | RoleIssuer : key_role
  | RoleWorker : key_role

type key_entry = {
  ke_key_id: string;
  ke_algorithm: key_algorithm;
  ke_public_key: string;
  ke_role: key_role;
  ke_revoked_after: option int;
}

type key_table = list key_entry

let rec lookup_key (kid: string) (kt: key_table) : Tot (option key_entry) (decreases kt) =
  match kt with
  | [] -> None
  | entry :: rest ->
    if entry.ke_key_id = kid then Some entry
    else lookup_key kid rest

let is_revoked (entry: key_entry) (now: int) : Tot bool =
  match entry.ke_revoked_after with
  | None -> false
  | Some cutoff -> now > cutoff

type domain_tag =
  | DomainGrantV1 : domain_tag
  | DomainEntitlementV1 : domain_tag

type signing_preimage = {
  sp_domain: domain_tag;
  sp_canonical_json: string;
}

type signature_verifier =
  key_algorithm -> string -> signing_preimage -> string -> Tot bool

type pinned_key_error =
  | PkUnknownKeyId : pinned_key_error
  | PkForbiddenKeyRole : pinned_key_error
  | PkKeyRevoked : pinned_key_error
  | PkInvalidSignature : pinned_key_error

type pinned_key_result =
  | PkErr : err: pinned_key_error -> pinned_key_result
  | PkOk : entry: key_entry -> pinned_key_result

let verify_pinned_signature
  (kt: key_table)
  (verifier: signature_verifier)
  (required_role: key_role)
  (now: int)
  (kid: string)
  (preimage: signing_preimage)
  (signature_bytes: string)
  : Tot pinned_key_result =
  match lookup_key kid kt with
  | None -> PkErr PkUnknownKeyId
  | Some entry ->
    if entry.ke_role <> required_role then PkErr PkForbiddenKeyRole
    else if is_revoked entry now then PkErr PkKeyRevoked
    else if entry.ke_public_key = "" ||
            not (verifier entry.ke_algorithm entry.ke_public_key preimage signature_bytes)
    then PkErr PkInvalidSignature
    else PkOk entry

(* ============================================================================
   3. `ApprovalGrant` (`fuaran-grant-v1`) model and pure verifier
   ============================================================================ *)

type approval_grant_claims = {
  agc_request_digest: string;
  agc_policy_hash: string;
  agc_scope: string;
  agc_issued_at: int;
  agc_expires_at: int;
  agc_nonce: string;
  agc_approver_key_id: string;
  agc_canonical_json: string;
}

type approval_grant = {
  ag_claims: approval_grant_claims;
  ag_signature: string;
  ag_untrusted_header: option untrusted_header;
}

type grant_expectation = {
  ge_request_digest: string;
  ge_policy_hash: string;
  ge_scope: string;
  ge_now: int;
  ge_max_skew: int;
  ge_observed_nonces: list string;
}

type grant_refusal_reason =
  | GrMalformedEnvelope : grant_refusal_reason
  | GrUnknownKeyId : grant_refusal_reason
  | GrForbiddenKeyRole : grant_refusal_reason
  | GrKeyRevoked : grant_refusal_reason
  | GrInvalidSignature : grant_refusal_reason
  | GrInvalidClockWindow : grant_refusal_reason
  | GrNotYetValid : grant_refusal_reason
  | GrExpired : grant_refusal_reason
  | GrRequestDigestMismatch : grant_refusal_reason
  | GrPolicyHashMismatch : grant_refusal_reason
  | GrScopeMismatch : grant_refusal_reason
  | GrNonceReplayed : grant_refusal_reason

type verified_approval_grant = {
  vg_claims: approval_grant_claims;
  vg_approver_key_id: string;
  vg_algorithm: key_algorithm;
}

type grant_result =
  | GVerified : verified_approval_grant -> grant_result
  | GRefused : grant_refusal_reason -> grant_result

let grant_claims_well_formed (c: approval_grant_claims) : Tot bool =
  c.agc_request_digest <> "" &&
  c.agc_policy_hash <> "" &&
  c.agc_scope <> "" &&
  c.agc_nonce <> "" &&
  c.agc_approver_key_id <> "" &&
  c.agc_canonical_json <> ""

let grant_structurally_valid (g: approval_grant) : Tot bool =
  g.ag_signature <> "" &&
  grant_claims_well_formed g.ag_claims

let grant_preimage (c: approval_grant_claims) : Tot signing_preimage =
  { sp_domain = DomainGrantV1; sp_canonical_json = c.agc_canonical_json }

let verify_grant
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: grant_expectation)
  (grant: approval_grant)
  : Tot grant_result =
  if not (grant_structurally_valid grant) then
    GRefused GrMalformedEnvelope
  else
    let c = grant.ag_claims in
    match
      verify_pinned_signature
        kt
        verifier
        RoleApprover
        exp.ge_now
        c.agc_approver_key_id
        (grant_preimage c)
        grant.ag_signature
    with
    | PkErr PkUnknownKeyId -> GRefused GrUnknownKeyId
    | PkErr PkForbiddenKeyRole -> GRefused GrForbiddenKeyRole
    | PkErr PkKeyRevoked -> GRefused GrKeyRevoked
    | PkErr PkInvalidSignature -> GRefused GrInvalidSignature
    | PkOk entry ->
      if exp.ge_max_skew < 0 || c.agc_issued_at > c.agc_expires_at then
        GRefused GrInvalidClockWindow
      else if exp.ge_now < c.agc_issued_at - exp.ge_max_skew then
        GRefused GrNotYetValid
      else if exp.ge_now > c.agc_expires_at + exp.ge_max_skew then
        GRefused GrExpired
      else if c.agc_request_digest <> exp.ge_request_digest then
        GRefused GrRequestDigestMismatch
      else if c.agc_policy_hash <> exp.ge_policy_hash then
        GRefused GrPolicyHashMismatch
      else if c.agc_scope <> exp.ge_scope then
        GRefused GrScopeMismatch
      else if mem c.agc_nonce exp.ge_observed_nonces then
        GRefused GrNonceReplayed
      else
        GVerified {
          vg_claims = c;
          vg_approver_key_id = c.agc_approver_key_id;
          vg_algorithm = entry.ke_algorithm;
        }

(* ============================================================================
   4. `SignedEntitlement` (`fuaran-entitlement-v1`) and `EntitlementFloor`
   ============================================================================ *)

type entitlement_quota = {
  eq_dimension: string;
  eq_limit: int;
}

let rec valid_quotas (seen: list string) (qs: list entitlement_quota) : Tot bool (decreases qs) =
  match qs with
  | [] -> true
  | q :: rest ->
    q.eq_dimension <> "" &&
    q.eq_limit >= 0 &&
    not (mem q.eq_dimension seen) &&
    valid_quotas (q.eq_dimension :: seen) rest

type entitlement_claims = {
  ec_product_id: string;
  ec_subject_id: string;
  ec_tier: string;
  ec_features: list string;
  ec_quotas: list entitlement_quota;
  ec_issued_at: int;
  ec_expires_at: int;
  ec_grace_until: int;
  ec_terms_version: string;
  ec_key_id: string;
  ec_canonical_json: string;
}

type signed_entitlement = {
  se_claims: entitlement_claims;
  se_signature: string;
  se_untrusted_header: option untrusted_header;
}

type entitlement_expectation = {
  ee_expected_product_id: string;
  ee_now: int;
  ee_max_skew: int;
}

type entitlement_invalid_reason =
  | EiMissingEnvelope : entitlement_invalid_reason
  | EiMalformedEnvelope : entitlement_invalid_reason
  | EiUnknownKeyId : entitlement_invalid_reason
  | EiForbiddenKeyRole : entitlement_invalid_reason
  | EiKeyRevoked : entitlement_invalid_reason
  | EiInvalidSignature : entitlement_invalid_reason
  | EiProductMismatch : entitlement_invalid_reason
  | EiInvalidLifecycleWindow : entitlement_invalid_reason
  | EiNotYetValid : entitlement_invalid_reason

type entitlement_lifecycle =
  | PhaseActive : entitlement_lifecycle
  | PhaseGrace : entitlement_lifecycle
  | PhaseLapsed : entitlement_lifecycle
  | PhaseMissingOrInvalid : reason: entitlement_invalid_reason -> entitlement_lifecycle

type entitlement_evaluation = {
  eval_lifecycle: entitlement_lifecycle;
  eval_effective_capabilities: list string;
  eval_effective_quotas: list entitlement_quota;
  eval_claims: option entitlement_claims;
  eval_has_warning: bool;
}

let entitlement_claims_well_formed (c: entitlement_claims) : Tot bool =
  c.ec_product_id <> "" &&
  c.ec_subject_id <> "" &&
  c.ec_tier <> "" &&
  non_empty_strings c.ec_features &&
  valid_quotas [] c.ec_quotas &&
  c.ec_terms_version <> "" &&
  c.ec_key_id <> "" &&
  c.ec_canonical_json <> ""

let entitlement_structurally_valid (e: signed_entitlement) : Tot bool =
  e.se_signature <> "" &&
  entitlement_claims_well_formed e.se_claims

let entitlement_preimage (c: entitlement_claims) : Tot signing_preimage =
  { sp_domain = DomainEntitlementV1; sp_canonical_json = c.ec_canonical_json }

let fallback_entitlement
  (floor: list string)
  (reason: entitlement_invalid_reason)
  : Tot entitlement_evaluation = {
  eval_lifecycle = PhaseMissingOrInvalid reason;
  eval_effective_capabilities = floor;
  eval_effective_quotas = [];
  eval_claims = None;
  eval_has_warning = true;
}

let evaluate_entitlement
  (floor: list string)
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: entitlement_expectation)
  (ent_opt: option signed_entitlement)
  : Tot entitlement_evaluation =
  match ent_opt with
  | None -> fallback_entitlement floor EiMissingEnvelope
  | Some ent ->
    if exp.ee_expected_product_id = "" || not (entitlement_structurally_valid ent) then
      fallback_entitlement floor EiMalformedEnvelope
    else
      let c = ent.se_claims in
      match
        verify_pinned_signature
          kt
          verifier
          RoleIssuer
          exp.ee_now
          c.ec_key_id
          (entitlement_preimage c)
          ent.se_signature
      with
      | PkErr PkUnknownKeyId -> fallback_entitlement floor EiUnknownKeyId
      | PkErr PkForbiddenKeyRole -> fallback_entitlement floor EiForbiddenKeyRole
      | PkErr PkKeyRevoked -> fallback_entitlement floor EiKeyRevoked
      | PkErr PkInvalidSignature -> fallback_entitlement floor EiInvalidSignature
      | PkOk _ ->
        if c.ec_product_id <> exp.ee_expected_product_id then
          fallback_entitlement floor EiProductMismatch
        else if exp.ee_max_skew < 0 ||
                c.ec_issued_at > c.ec_expires_at ||
                c.ec_expires_at > c.ec_grace_until
        then
          fallback_entitlement floor EiInvalidLifecycleWindow
        else if exp.ee_now < c.ec_issued_at - exp.ee_max_skew then
          fallback_entitlement floor EiNotYetValid
        else if exp.ee_now <= c.ec_expires_at then {
          eval_lifecycle = PhaseActive;
          eval_effective_capabilities = dedup_union floor c.ec_features;
          eval_effective_quotas = c.ec_quotas;
          eval_claims = Some c;
          eval_has_warning = false;
        }
        else if exp.ee_now <= c.ec_grace_until then {
          eval_lifecycle = PhaseGrace;
          eval_effective_capabilities = dedup_union floor c.ec_features;
          eval_effective_quotas = c.ec_quotas;
          eval_claims = Some c;
          eval_has_warning = true;
        }
        else {
          eval_lifecycle = PhaseLapsed;
          eval_effective_capabilities = floor;
          eval_effective_quotas = [];
          eval_claims = Some c;
          eval_has_warning = true;
        }

let rec any_overlap (floor governed: list string) : Tot bool (decreases governed) =
  match governed with
  | [] -> false
  | g :: rest -> mem g floor || any_overlap floor rest

let validate_governed_features
  (floor: list string)
  (governed: list string)
  : Tot (option (list string)) =
  if not (non_empty_strings governed) || any_overlap floor governed then
    None
  else
    Some governed

(* ============================================================================
   Theorem 1: `pin_ignores_untrusted_header_alg`
   Algorithm and public key derive solely from `KeyTable[kid]`; untrusted
   envelope headers (`alg=none`, asymmetric/HMAC substitution, or spoofed
   header `kid`) never alter grant or entitlement verification.
   ============================================================================ *)

let pin_ignores_untrusted_header_alg
  (floor: list string)
  (kt: key_table)
  (verifier: signature_verifier)
  (gexp: grant_expectation)
  (eexp: entitlement_expectation)
  (gc: approval_grant_claims)
  (ec: entitlement_claims)
  (sig_bytes: string)
  (h1 h2: option untrusted_header)
  : Lemma
    (ensures (
      let g1 = { ag_claims = gc; ag_signature = sig_bytes; ag_untrusted_header = h1 } in
      let g2 = { ag_claims = gc; ag_signature = sig_bytes; ag_untrusted_header = h2 } in
      let e1 = { se_claims = ec; se_signature = sig_bytes; se_untrusted_header = h1 } in
      let e2 = { se_claims = ec; se_signature = sig_bytes; se_untrusted_header = h2 } in
      verify_grant kt verifier gexp g1 == verify_grant kt verifier gexp g2 /\
      evaluate_entitlement floor kt verifier eexp (Some e1) ==
        evaluate_entitlement floor kt verifier eexp (Some e2) /\
      (match verify_grant kt verifier gexp g1 with
       | GVerified vg ->
         (match lookup_key gc.agc_approver_key_id kt with
          | Some entry ->
            vg.vg_algorithm == entry.ke_algorithm /\
            verifier entry.ke_algorithm entry.ke_public_key (grant_preimage gc) sig_bytes == true
          | None -> false)
       | GRefused _ -> true))) =
  ()

let domain_preimages_disjoint
  (gc: approval_grant_claims)
  (ec: entitlement_claims)
  : Lemma
    (ensures grant_preimage gc =!= entitlement_preimage ec) =
  ()

(* ============================================================================
   Theorem 2: `grant_refuses_worker_and_mismatched_digest`
   An `ApprovalGrant` admits if and only if structural validity, `Approver`
   role in `KeyTable[approverKeyId]` (never `Worker` or `Issuer`), non-revocation,
   signature verification over the `fuaran-grant-v1` pre-image, clock window
   `[issuedAt - maxSkew, expiresAt + maxSkew]` with `issuedAt <= expiresAt`,
   exact `(requestDigest, policyHash, scope)` match, and unobserved `nonce`
   all hold simultaneously.
   ============================================================================ *)

let grant_admission_predicate
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: grant_expectation)
  (grant: approval_grant)
  : Tot bool =
  grant_structurally_valid grant &&
  (let c = grant.ag_claims in
   match lookup_key c.agc_approver_key_id kt with
   | None -> false
   | Some entry ->
     entry.ke_role = RoleApprover &&
     not (is_revoked entry exp.ge_now) &&
     entry.ke_public_key <> "" &&
     verifier entry.ke_algorithm entry.ke_public_key (grant_preimage c) grant.ag_signature &&
     exp.ge_max_skew >= 0 &&
     c.agc_issued_at <= c.agc_expires_at &&
     exp.ge_now >= c.agc_issued_at - exp.ge_max_skew &&
     exp.ge_now <= c.agc_expires_at + exp.ge_max_skew &&
     c.agc_request_digest = exp.ge_request_digest &&
     c.agc_policy_hash = exp.ge_policy_hash &&
     c.agc_scope = exp.ge_scope &&
     not (mem c.agc_nonce exp.ge_observed_nonces))

let grant_refuses_worker_and_mismatched_digest
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: grant_expectation)
  (grant: approval_grant)
  : Lemma
    (ensures (
      let res = verify_grant kt verifier exp grant in
      let c = grant.ag_claims in
      (GVerified? res <==> grant_admission_predicate kt verifier exp grant) /\
      ((match lookup_key c.agc_approver_key_id kt with
        | Some entry -> entry.ke_role = RoleWorker || entry.ke_role = RoleIssuer
        | None -> false) ==> GRefused? res) /\
      (c.agc_request_digest <> exp.ge_request_digest ==> GRefused? res) /\
      (c.agc_policy_hash <> exp.ge_policy_hash ==> GRefused? res) /\
      (c.agc_scope <> exp.ge_scope ==> GRefused? res) /\
      (mem c.agc_nonce exp.ge_observed_nonces ==> GRefused? res))) =
  ()

(* ============================================================================
   Theorem 3: `entitlement_floor_preserved_in_all_phases`
   For every entitlement (or absent entitlement), untrusted header, `KeyTable`,
   `SignatureVerifier`, product expectation, clock reading `now`, and floor
   capability set `floor`, the effective capability set across `Active`,
   `Grace`, `Lapsed`, and `MissingOrInvalid` is always a superset of `floor`.
   ============================================================================ *)

let lemma_floor_subset_of_evaluation
  (floor: list string)
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: entitlement_expectation)
  (ent_opt: option signed_entitlement)
  : Lemma
    (ensures
      is_subset floor (evaluate_entitlement floor kt verifier exp ent_opt).eval_effective_capabilities) =
  lemma_subset_refl floor;
  match ent_opt with
  | None -> ()
  | Some ent ->
    if exp.ee_expected_product_id = "" || not (entitlement_structurally_valid ent) then ()
    else
      let c = ent.se_claims in
      match
        verify_pinned_signature
          kt
          verifier
          RoleIssuer
          exp.ee_now
          c.ec_key_id
          (entitlement_preimage c)
          ent.se_signature
      with
      | PkErr _ -> ()
      | PkOk _ ->
        if c.ec_product_id <> exp.ee_expected_product_id then ()
        else if exp.ee_max_skew < 0 ||
                c.ec_issued_at > c.ec_expires_at ||
                c.ec_expires_at > c.ec_grace_until
        then ()
        else if exp.ee_now < c.ec_issued_at - exp.ee_max_skew then ()
        else if exp.ee_now <= c.ec_expires_at then
          lemma_subset_dedup_union_left floor floor c.ec_features
        else if exp.ee_now <= c.ec_grace_until then
          lemma_subset_dedup_union_left floor floor c.ec_features
        else ()

let entitlement_floor_preserved_in_all_phases
  (floor: list string)
  (kt: key_table)
  (verifier: signature_verifier)
  (exp: entitlement_expectation)
  (ent_opt: option signed_entitlement)
  : Lemma
    (ensures (
      let eval = evaluate_entitlement floor kt verifier exp ent_opt in
      is_subset floor eval.eval_effective_capabilities /\
      (forall (c: string). mem c floor ==> mem c eval.eval_effective_capabilities) /\
      ((PhaseLapsed? eval.eval_lifecycle || PhaseMissingOrInvalid? eval.eval_lifecycle) ==>
        eval.eval_effective_quotas == []))) =
  let eval = evaluate_entitlement floor kt verifier exp ent_opt in
  lemma_floor_subset_of_evaluation floor kt verifier exp ent_opt;
  lemma_forall_mem_from_subset floor eval.eval_effective_capabilities

let rec lemma_no_overlap_excludes_floor (floor governed: list string) (c: string)
  : Lemma
    (requires any_overlap floor governed == false /\ mem c floor)
    (ensures not (mem c governed))
    (decreases governed) =
  match governed with
  | [] -> ()
  | _ :: rest -> lemma_no_overlap_excludes_floor floor rest c

let governed_features_cannot_lock_out_floor
  (floor: list string)
  (governed: list string)
  (accepted: list string)
  (c: string)
  : Lemma
    (requires
      validate_governed_features floor governed == Some accepted /\
      mem c floor)
    (ensures not (mem c accepted)) =
  lemma_no_overlap_excludes_floor floor governed c
