(*
   SPDX-License-Identifier: Apache-2.0
   Copyright 2026 Diametrical Ltd

   PolicyGate — Mechanised model and soundness theorems for the Fuaran.Policy
   three-way effect gate (`Allow < NeedsApproval < Deny`), monotone ceiling and
   secondary-gate join, default-deny action registration, single-use digest-bound
   approval grants, and lowered program-author ceiling enforcement.
*)
module PolicyGate

(* ============================================================================
   1. Self-contained total list helpers
   ============================================================================ *)

let rec mem (#a: eqtype) (x: a) (xs: list a) : Tot bool (decreases xs) =
  match xs with
  | [] -> false
  | y :: rest -> x = y || mem x rest

let rec existsb (#a: Type) (p: a -> Tot bool) (xs: list a) : Tot bool (decreases xs) =
  match xs with
  | [] -> false
  | y :: rest -> p y || existsb p rest

let rec forallb (#a: Type) (p: a -> Tot bool) (xs: list a) : Tot bool (decreases xs) =
  match xs with
  | [] -> true
  | y :: rest -> p y && forallb p rest

let rec append (#a: Type) (xs ys: list a) : Tot (list a) (decreases xs) =
  match xs with
  | [] -> ys
  | x :: rest -> x :: append rest ys

let rec fold_left (#a #b: Type) (f: b -> a -> Tot b) (acc: b) (xs: list a) : Tot b (decreases xs) =
  match xs with
  | [] -> acc
  | x :: rest -> fold_left f (f acc x) rest

(* ============================================================================
   2. Three-way verdict lattice (`PolicyVerdict`) and secondary-gate join
   ============================================================================ *)

type policy_verdict =
  | VAllow : policy_verdict
  | VNeedsApproval : preview_digest: string -> policy_verdict
  | VDeny : code: string -> policy_verdict

let verdict_rank (v: policy_verdict) : Tot (r: nat{r <= 2}) =
  match v with
  | VAllow -> 0
  | VNeedsApproval _ -> 1
  | VDeny _ -> 2

let verdict_join (left right: policy_verdict) : Tot policy_verdict =
  if verdict_rank right > verdict_rank left then right else left

let compose_secondary
  (#req_t: Type)
  (primary: req_t -> Tot policy_verdict)
  (secondary: req_t -> Tot policy_verdict)
  (req: req_t)
  : Tot policy_verdict =
  verdict_join (primary req) (secondary req)

(* ============================================================================
   3. Policy document, request, ceilings, and single-use digest-bound grants
   ============================================================================ *)

type entity_ref = {
  entity_type: string;
  entity_id: string;
}

type action_ref = {
  action_id: string;
  action_classes: list string;
}

type effect_ceiling =
  | CUnbounded : effect_ceiling
  | CBounded : permitted_classes: list string -> effect_ceiling

type principal_ceiling = {
  pc_principal_type: string;
  pc_principal_id: option string;
  pc_ceiling: effect_ceiling;
  pc_require_approval_classes: list string;
}

type action_policy = {
  ap_action_id: string;
  ap_classes: list string;
  ap_require_approval: bool;
}

noeq type policy_document = {
  policy_id: string;
  policy_hash: string;
  permit_undeclared: bool;
  host_ceiling: effect_ceiling;
  require_approval_classes: list string;
  principal_ceilings: list principal_ceiling;
  egress_ok: string -> Tot bool;
  clauses_ok: string -> Tot bool;
  actions: list action_policy;
}

type approval_grant = {
  grant_id: string;
  grant_preview_digest: string;
  grant_policy_hash: option string;
  grant_approver: option entity_ref;
  grant_expires_at: option int;
}

type policy_request = {
  req_principal: entity_ref;
  req_action: action_ref;
  req_resource: entity_ref;
  req_payload_bytes: int;
  req_now: option int;
  req_program_author: option entity_ref;
  req_arguments_valid: bool;
  req_counters_valid: bool;
  req_grant: option approval_grant;
}

type digest_fn = string -> list string -> policy_request -> Tot string

(* ============================================================================
   4. Ceiling algebra (`CeilingDecision`) and evaluation pipeline
   ============================================================================ *)

type ceiling_decision =
  | CDAllow : ceiling_decision
  | CDNeedsApproval : ceiling_decision
  | CDDeny : code: string -> ceiling_decision

let ceiling_rank (c: ceiling_decision) : Tot (r: nat{r <= 2}) =
  match c with
  | CDAllow -> 0
  | CDNeedsApproval -> 1
  | CDDeny _ -> 2

let join_ceiling (left right: ceiling_decision) : Tot ceiling_decision =
  match left, right with
  | CDDeny c, _ -> CDDeny c
  | _, CDDeny c -> CDDeny c
  | CDNeedsApproval, _ -> CDNeedsApproval
  | _, CDNeedsApproval -> CDNeedsApproval
  | CDAllow, CDAllow -> CDAllow

let class_within_ceiling (ceiling: effect_ceiling) (cls: string) : Tot bool =
  match ceiling with
  | CUnbounded -> true
  | CBounded permitted -> mem cls permitted

let all_classes_within (ceiling: effect_ceiling) (classes: list string) : Tot bool =
  forallb (class_within_ceiling ceiling) classes

let any_class_requires_approval (approval_classes: list string) (classes: list string) : Tot bool =
  existsb (fun c -> mem c approval_classes) classes

let evaluate_ceiling
  (ceiling: effect_ceiling)
  (require_approval_classes: list string)
  (effective_classes: list string)
  : Tot ceiling_decision =
  if not (all_classes_within ceiling effective_classes) then
    CDDeny "class-outside-ceiling"
  else if any_class_requires_approval require_approval_classes effective_classes then
    CDNeedsApproval
  else
    CDAllow

let matches_principal (entity: entity_ref) (pc: principal_ceiling) : Tot bool =
  pc.pc_principal_type = entity.entity_type &&
  (match pc.pc_principal_id with
   | None -> true
   | Some pid -> pid = entity.entity_id)

let rec eval_matching_ceilings
  (entity: entity_ref)
  (effective_classes: list string)
  (pcs: list principal_ceiling)
  : Tot ceiling_decision (decreases pcs) =
  match pcs with
  | [] -> CDAllow
  | pc :: rest ->
    let here =
      if matches_principal entity pc then
        evaluate_ceiling pc.pc_ceiling pc.pc_require_approval_classes effective_classes
      else
        CDAllow
    in
    join_ceiling here (eval_matching_ceilings entity effective_classes rest)

let rec lookup_action (aid: string) (actions: list action_policy) : Tot (option action_policy) (decreases actions) =
  match actions with
  | [] -> None
  | ap :: rest -> if ap.ap_action_id = aid then Some ap else lookup_action aid rest

let effective_classes_of (req: policy_request) (declared: option action_policy) : Tot (list string) =
  match declared with
  | Some ap -> append req.req_action.action_classes ap.ap_classes
  | None -> req.req_action.action_classes

let valid_entity (e: entity_ref) : Tot bool =
  not (e.entity_type = "") && not (e.entity_id = "")

let valid_request_fields (req: policy_request) : Tot bool =
  valid_entity req.req_principal &&
  not (req.req_action.action_id = "") &&
  valid_entity req.req_resource &&
  req.req_payload_bytes >= 0 &&
  req.req_counters_valid &&
  req.req_arguments_valid

let combined_ceiling_decision
  (policy: policy_document)
  (req: policy_request)
  (declared: option action_policy)
  (eff_classes: list string)
  : Tot ceiling_decision =
  let host_d = evaluate_ceiling policy.host_ceiling policy.require_approval_classes eff_classes in
  let principal_d = eval_matching_ceilings req.req_principal eff_classes policy.principal_ceilings in
  let author_d =
    match req.req_program_author with
    | None -> CDAllow
    | Some author -> eval_matching_ceilings author eff_classes policy.principal_ceilings
  in
  let action_d =
    match declared with
    | Some ap -> if ap.ap_require_approval then CDNeedsApproval else CDAllow
    | None -> CDAllow
  in
  join_ceiling (join_ceiling (join_ceiling host_d principal_d) author_d) action_d

(* Ungranted three-way policy decision (steps 1-6, prior to grant presentation). *)
let evaluate_ungranted
  (compute_digest: digest_fn)
  (policy: policy_document)
  (req: policy_request)
  : Tot policy_verdict =
  if not (valid_request_fields req) then
    VDeny "request-invalid"
  else
    let declared = lookup_action req.req_action.action_id policy.actions in
    match declared with
    | None ->
      if not policy.permit_undeclared then
        VDeny "undeclared-action"
      else
        let eff = effective_classes_of req None in
        let cd = combined_ceiling_decision policy req None eff in
        (match cd with
         | CDDeny code -> VDeny code
         | CDAllow ->
           if not (policy.egress_ok req.req_action.action_id) then VDeny "egress-refused"
           else VAllow
         | CDNeedsApproval ->
           if not (policy.egress_ok req.req_action.action_id) then VDeny "egress-refused"
           else VNeedsApproval (compute_digest policy.policy_hash eff req))
    | Some ap ->
      let eff = effective_classes_of req (Some ap) in
      let cd = combined_ceiling_decision policy req (Some ap) eff in
      (match cd with
       | CDDeny code -> VDeny code
       | CDAllow ->
         if not (policy.egress_ok req.req_action.action_id) then VDeny "egress-refused"
         else if not (policy.clauses_ok ap.ap_action_id) then VDeny "clause-refused"
         else VAllow
       | CDNeedsApproval ->
         if not (policy.egress_ok req.req_action.action_id) then VDeny "egress-refused"
         else if not (policy.clauses_ok ap.ap_action_id) then VDeny "clause-refused"
         else VNeedsApproval (compute_digest policy.policy_hash eff req))

(* Single-use digest-bound grant validation (step 7). *)
let validate_grant
  (policy_hash: string)
  (expected_digest: string)
  (consumed_ids: list string)
  (req: policy_request)
  (grant: approval_grant)
  : Tot (option string) =
  if grant.grant_id = "" then
    Some "grant-id-empty"
  else if mem grant.grant_id consumed_ids then
    Some "grant-replayed"
  else if not (grant.grant_preview_digest = expected_digest) then
    Some "grant-digest-mismatch"
  else
    let hash_mismatch =
      match grant.grant_policy_hash with
      | None -> false
      | Some ph -> not (ph = policy_hash)
    in
    if hash_mismatch then
      Some "grant-policy-mismatch"
    else
      let self_approved =
        match grant.grant_approver with
        | None -> false
        | Some approver ->
          approver = req.req_principal ||
          (match req.req_program_author with
           | None -> false
           | Some author -> approver = author)
      in
      if self_approved then
        Some "grant-self-approval"
      else
        match grant.grant_expires_at, req.req_now with
        | None, _ -> None
        | Some _, None -> Some "grant-expired"
        | Some exp, Some now -> if now > exp then Some "grant-expired" else None

let valid_grant_for
  (policy_hash: string)
  (expected_digest: string)
  (consumed_ids: list string)
  (req: policy_request)
  (grant: approval_grant)
  : Tot bool =
  None? (validate_grant policy_hash expected_digest consumed_ids req grant)

let expected_request_digest
  (compute_digest: digest_fn)
  (policy: policy_document)
  (req: policy_request)
  : Tot string =
  let declared = lookup_action req.req_action.action_id policy.actions in
  let eff = effective_classes_of req declared in
  compute_digest policy.policy_hash eff req

(* Full three-way evaluation resolving optional single-use approval grants. *)
let evaluate
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  : Tot policy_verdict =
  let base_verdict = evaluate_ungranted compute_digest policy req in
  match base_verdict with
  | VDeny code -> VDeny code
  | VAllow ->
    (match req.req_grant with
     | None -> VAllow
     | Some g ->
       let digest = expected_request_digest compute_digest policy req in
       (match validate_grant policy.policy_hash digest consumed_ids req g with
        | None -> VAllow
        | Some err_code -> VDeny err_code))
  | VNeedsApproval digest ->
    (match req.req_grant with
     | None -> VNeedsApproval digest
     | Some g ->
       (match validate_grant policy.policy_hash digest consumed_ids req g with
        | None -> VAllow
        | Some err_code -> VDeny err_code))

(* Gate execution monitor: performs an effect iff `evaluate` returns `VAllow`,
   and atomically consumes any presented single-use grant identifier. *)
type performed_record = {
  performed_request: policy_request;
  performed_digest: string;
  spent_grant_id: option string;
}

let perform_step
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  : Tot (option (performed_record & list string)) =
  match evaluate compute_digest policy consumed_ids req with
  | VAllow ->
    let digest = expected_request_digest compute_digest policy req in
    (match req.req_grant with
     | None ->
       Some ({ performed_request = req; performed_digest = digest; spent_grant_id = None }, consumed_ids)
     | Some g ->
       Some ({ performed_request = req; performed_digest = digest; spent_grant_id = Some g.grant_id }, g.grant_id :: consumed_ids))
  | VNeedsApproval _ -> None
  | VDeny _ -> None

let rec run_trace
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (reqs: list policy_request)
  : Tot (list performed_record & list string) (decreases reqs) =
  match reqs with
  | [] -> ([], consumed_ids)
  | req :: rest ->
    (match perform_step compute_digest policy consumed_ids req with
     | None -> run_trace compute_digest policy consumed_ids rest
     | Some (rec_here, consumed_next) ->
       let (recs_tail, consumed_final) = run_trace compute_digest policy consumed_next rest in
       (rec_here :: recs_tail, consumed_final))

(* ============================================================================
   5. Foundational lattice & ceiling lemmas
   ============================================================================ *)

let lemma_join_ceiling_rank (a b: ceiling_decision)
  : Lemma (ensures
      ceiling_rank (join_ceiling a b) >= ceiling_rank a /\
      ceiling_rank (join_ceiling a b) >= ceiling_rank b /\
      (ceiling_rank a >= ceiling_rank b ==> ceiling_rank (join_ceiling a b) == ceiling_rank a) /\
      (ceiling_rank b > ceiling_rank a ==> ceiling_rank (join_ceiling a b) == ceiling_rank b)) =
  ()

let lemma_join_ceiling_monotone (a1 a2 b1 b2: ceiling_decision)
  : Lemma
    (requires ceiling_rank a1 <= ceiling_rank a2 /\ ceiling_rank b1 <= ceiling_rank b2)
    (ensures ceiling_rank (join_ceiling a1 b1) <= ceiling_rank (join_ceiling a2 b2)) =
  ()

let rec lemma_eval_matching_ceilings_append
  (entity: entity_ref)
  (eff: list string)
  (pcs1 pcs2: list principal_ceiling)
  : Lemma
    (ensures
      ceiling_rank (eval_matching_ceilings entity eff pcs1) <=
      ceiling_rank (eval_matching_ceilings entity eff (append pcs1 pcs2)))
    (decreases pcs1) =
  match pcs1 with
  | [] -> ()
  | pc :: rest ->
    lemma_eval_matching_ceilings_append entity eff rest pcs2

let rec lemma_eval_matching_ceilings_member
  (entity: entity_ref)
  (eff: list string)
  (pc: principal_ceiling)
  (pcs: list principal_ceiling)
  : Lemma
    (requires mem pc pcs /\ matches_principal entity pc)
    (ensures
      ceiling_rank (evaluate_ceiling pc.pc_ceiling pc.pc_require_approval_classes eff) <=
      ceiling_rank (eval_matching_ceilings entity eff pcs))
    (decreases pcs) =
  match pcs with
  | [] -> ()
  | hd :: tl ->
    if hd = pc then ()
    else lemma_eval_matching_ceilings_member entity eff pc tl

(* ============================================================================
   Theorem 1: `performed_effect_authorized` (and `single_use_grant_no_replay`)
   Every performed effect was either decided `Allow` directly by the ungranted
   policy, or was `NeedsApproval` carrying a valid, unconsumed, unexpired,
   non-self-approved single-use grant bound to the exact request preview digest.
   ============================================================================ *)

let authorized_dispatch
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  : Tot bool =
  let base_v = evaluate_ungranted compute_digest policy req in
  let digest = expected_request_digest compute_digest policy req in
  match base_v with
  | VAllow ->
    (match req.req_grant with
     | None -> true
     | Some g -> valid_grant_for policy.policy_hash digest consumed_ids req g)
  | VNeedsApproval d ->
    d = digest &&
    (match req.req_grant with
     | None -> false
     | Some g -> valid_grant_for policy.policy_hash digest consumed_ids req g)
  | VDeny _ -> false

let performed_effect_authorized
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  : Lemma
    (requires Some? (perform_step compute_digest policy consumed_ids req))
    (ensures (
      let Some (rec_out, next_consumed) = perform_step compute_digest policy consumed_ids req in
      authorized_dispatch compute_digest policy consumed_ids req /\
      not (VDeny? (evaluate_ungranted compute_digest policy req)) /\
      (VNeedsApproval? (evaluate_ungranted compute_digest policy req) ==> (
        Some? req.req_grant /\
        (let Some g = req.req_grant in
         let VNeedsApproval expected_d = evaluate_ungranted compute_digest policy req in
         g.grant_preview_digest = expected_d /\
         expected_d = rec_out.performed_digest /\
         not (mem g.grant_id consumed_ids) /\
         mem g.grant_id next_consumed /\
         valid_grant_for policy.policy_hash expected_d consumed_ids req g))))) =
  ()

let rec grant_absent (gid: string) (recs: list performed_record) : Tot bool (decreases recs) =
  match recs with
  | [] -> true
  | r :: rest -> not (r.spent_grant_id = Some gid) && grant_absent gid rest

let rec lemma_consumed_monotonic
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (reqs: list policy_request)
  (gid: string)
  : Lemma
    (requires mem gid consumed_ids)
    (ensures (
      let (recs, final_consumed) = run_trace compute_digest policy consumed_ids reqs in
      mem gid final_consumed /\
      grant_absent gid recs))
    (decreases reqs) =
  match reqs with
  | [] -> ()
  | req :: rest ->
    (match perform_step compute_digest policy consumed_ids req with
     | None -> lemma_consumed_monotonic compute_digest policy consumed_ids rest gid
     | Some (rec_here, consumed_next) ->
       lemma_consumed_monotonic compute_digest policy consumed_next rest gid)

let rec no_duplicate_spent_grants (recs: list performed_record) : Tot bool (decreases recs) =
  match recs with
  | [] -> true
  | r :: rest ->
    let ok_here =
      match r.spent_grant_id with
      | None -> true
      | Some gid -> grant_absent gid rest
    in
    ok_here && no_duplicate_spent_grants rest

let rec single_use_grant_no_replay
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (reqs: list policy_request)
  : Lemma
    (ensures (
      let (recs, _) = run_trace compute_digest policy consumed_ids reqs in
      no_duplicate_spent_grants recs))
    (decreases reqs) =
  match reqs with
  | [] -> ()
  | req :: rest ->
    (match perform_step compute_digest policy consumed_ids req with
     | None -> single_use_grant_no_replay compute_digest policy consumed_ids rest
     | Some (rec_here, consumed_next) ->
       (match rec_here.spent_grant_id with
        | None -> ()
        | Some gid -> lemma_consumed_monotonic compute_digest policy consumed_next rest gid);
       single_use_grant_no_replay compute_digest policy consumed_next rest)

(* ============================================================================
   Theorem 2: `policy_join_monotone` & `restricted_principal_monotone`
   Joining a secondary gate or restricted principal ceilings is monotone in
   `Allow < NeedsApproval < Deny` and never loosens the host's decision.
   ============================================================================ *)

let policy_join_monotone (a1 a2 b1 b2: policy_verdict)
  : Lemma
    (requires verdict_rank a1 <= verdict_rank a2 /\ verdict_rank b1 <= verdict_rank b2)
    (ensures
      verdict_rank (verdict_join a1 b1) <= verdict_rank (verdict_join a2 b2) /\
      verdict_rank a1 <= verdict_rank (verdict_join a1 b1) /\
      verdict_rank b1 <= verdict_rank (verdict_join a1 b1)) =
  ()

let secondary_gate_tightens_only
  (#req_t: Type)
  (primary: req_t -> Tot policy_verdict)
  (secondary: req_t -> Tot policy_verdict)
  (req: req_t)
  : Lemma
    (ensures
      verdict_rank (primary req) <= verdict_rank (compose_secondary primary secondary req) /\
      verdict_rank (secondary req) <= verdict_rank (compose_secondary primary secondary req) /\
      (VDeny? (primary req) ==> VDeny? (compose_secondary primary secondary req)) /\
      (VAllow? (compose_secondary primary secondary req) ==> (VAllow? (primary req) /\ VAllow? (secondary req)))) =
  ()

let without_principal_ceilings (policy: policy_document) : Tot policy_document =
  { policy with principal_ceilings = [] }

let with_extra_principal_ceilings
  (policy: policy_document)
  (extra: list principal_ceiling)
  : Tot policy_document =
  { policy with principal_ceilings = append policy.principal_ceilings extra }

let restricted_principal_monotone
  (compute_digest: digest_fn)
  (policy: policy_document)
  (extra: list principal_ceiling)
  (consumed_ids: list string)
  (req: policy_request)
  : Lemma
    (ensures (
      let host_only = without_principal_ceilings policy in
      let tightened = with_extra_principal_ceilings policy extra in
      verdict_rank (evaluate_ungranted compute_digest host_only req) <=
        verdict_rank (evaluate_ungranted compute_digest policy req) /\
      verdict_rank (evaluate_ungranted compute_digest policy req) <=
        verdict_rank (evaluate_ungranted compute_digest tightened req) /\
      verdict_rank (evaluate compute_digest host_only consumed_ids req) <=
        verdict_rank (evaluate compute_digest policy consumed_ids req) /\
      verdict_rank (evaluate compute_digest policy consumed_ids req) <=
        verdict_rank (evaluate compute_digest tightened consumed_ids req))) =
  let declared = lookup_action req.req_action.action_id policy.actions in
  let eff = effective_classes_of req declared in
  lemma_eval_matching_ceilings_append req.req_principal eff policy.principal_ceilings extra;
  (match req.req_program_author with
   | None -> ()
   | Some author ->
     lemma_eval_matching_ceilings_append author eff policy.principal_ceilings extra)

(* ============================================================================
   Theorem 3: `unregistered_action_refused`
   When `permit_undeclared = false`, any request whose `action_id` is absent
   from `policy.actions` is decided `Deny` (and never performed), regardless
   of ceilings, arguments, or presented grants.
   ============================================================================ *)

let unregistered_action_refused
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  : Lemma
    (requires
      policy.permit_undeclared = false /\
      None? (lookup_action req.req_action.action_id policy.actions))
    (ensures
      VDeny? (evaluate_ungranted compute_digest policy req) /\
      VDeny? (evaluate compute_digest policy consumed_ids req) /\
      verdict_rank (evaluate compute_digest policy consumed_ids req) == 2 /\
      (valid_request_fields req ==>
        evaluate compute_digest policy consumed_ids req == VDeny "undeclared-action") /\
      None? (perform_step compute_digest policy consumed_ids req)) =
  ()

(* ============================================================================
   Theorem 4: `lowered_program_respects_author_ceiling`
   An effect lowered from a program under `req_program_author = Some author`
   is never decided more loosely than `author`'s ceiling permits — even if the
   triggering `req_principal` has an unbounded ceiling and even if a grant is
   presented when `author`'s ceiling forbids an effective class.
   ============================================================================ *)

let author_ceiling_decision
  (policy: policy_document)
  (author: entity_ref)
  (eff_classes: list string)
  : Tot ceiling_decision =
  eval_matching_ceilings author eff_classes policy.principal_ceilings

let lowered_program_respects_author_ceiling
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  (author: entity_ref)
  : Lemma
    (requires req.req_program_author == Some author)
    (ensures (
      let declared = lookup_action req.req_action.action_id policy.actions in
      let eff = effective_classes_of req declared in
      let author_cd = author_ceiling_decision policy author eff in
      ceiling_rank author_cd <= verdict_rank (evaluate_ungranted compute_digest policy req) /\
      (CDDeny? author_cd ==> (
        VDeny? (evaluate_ungranted compute_digest policy req) /\
        VDeny? (evaluate compute_digest policy consumed_ids req) /\
        None? (perform_step compute_digest policy consumed_ids req))) /\
      (CDNeedsApproval? author_cd ==> (
        verdict_rank (evaluate_ungranted compute_digest policy req) >= 1)))) =
  ()

let lowered_program_respects_matching_author_rule
  (compute_digest: digest_fn)
  (policy: policy_document)
  (consumed_ids: list string)
  (req: policy_request)
  (author: entity_ref)
  (pc: principal_ceiling)
  : Lemma
    (requires
      req.req_program_author == Some author /\
      mem pc policy.principal_ceilings /\
      matches_principal author pc)
    (ensures (
      let declared = lookup_action req.req_action.action_id policy.actions in
      let eff = effective_classes_of req declared in
      let rule_cd = evaluate_ceiling pc.pc_ceiling pc.pc_require_approval_classes eff in
      ceiling_rank rule_cd <= verdict_rank (evaluate_ungranted compute_digest policy req) /\
      (not (all_classes_within pc.pc_ceiling eff) ==> (
        VDeny? (evaluate compute_digest policy consumed_ids req) /\
        None? (perform_step compute_digest policy consumed_ids req))))) =
  let declared = lookup_action req.req_action.action_id policy.actions in
  let eff = effective_classes_of req declared in
  lemma_eval_matching_ceilings_member author eff pc policy.principal_ceilings
