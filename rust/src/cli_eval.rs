// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Batch JSONL differential runner exercising the `#![no_std]` `fuaran_policy` evaluator.
//!
//! Input JSONL line format:
//! `{"expected":{"policyHash":"...","updatedCounters":{...},"verdict":{...}},"id":"...","policy":{...},"request":{...}}`

use fuaran_policy::envelopes::{
    ApprovalGrantExpectation, EntitlementExpectation, EntitlementPhase, GrantVerificationResult,
    KeyEntry, OwnedKeyEntry, conformance_test_verifier, decode_key_entry_node,
    evaluate_entitlement_json, lookup_key, validate_key_table, verify_grant_json,
};
use fuaran_policy::eval::{
    NormalizedPolicy, compute_policy_hash, decode_and_normalize_policy, evaluate_parsed_request,
};
use fuaran_policy::json::{Arena, FixedArenaStorage, JNode, ObjMember, parse_json_bytes};
use fuaran_policy::types::{PolicyVerdict, WindowCounter, WindowCounterEntry};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::process::ExitCode;

struct BatchArena {
    text: Vec<u8>,
    nodes: Vec<JNode>,
    items: Vec<u32>,
    members: Vec<ObjMember>,
}

impl BatchArena {
    fn new() -> Self {
        Self {
            text: vec![0u8; 128 * 1024],
            nodes: vec![JNode::Bool(false); 4096],
            items: vec![0u32; 4096],
            members: vec![ObjMember::default(); 4096],
        }
    }

    fn arena(&mut self) -> Arena<'_> {
        Arena {
            text: &mut self.text,
            text_len: 0,
            nodes: &mut self.nodes,
            nodes_len: 0,
            items: &mut self.items,
            items_len: 0,
            members: &mut self.members,
            members_len: 0,
        }
    }
}

fn find_field(arena: &Arena<'_>, obj_idx: u32, key: &str) -> Option<u32> {
    let JNode::Obj { start, len } = arena.node(obj_idx) else {
        return None;
    };
    for m in arena.obj_slice(start, len) {
        if arena.str_of(m.key) == key {
            return Some(m.value);
        }
    }
    None
}

fn req_str<'a>(arena: &'a Arena<'_>, obj_idx: u32, key: &str) -> Result<&'a str, String> {
    let v = find_field(arena, obj_idx, key).ok_or_else(|| format!("missing '{key}'"))?;
    let JNode::Str(span) = arena.node(v) else {
        return Err(format!("expected string at '{key}'"));
    };
    Ok(arena.str_of(span))
}

fn req_i64(arena: &Arena<'_>, obj_idx: u32, key: &str) -> Result<i64, String> {
    let v = find_field(arena, obj_idx, key).ok_or_else(|| format!("missing '{key}'"))?;
    let JNode::Num {
        safe_int: Some(n), ..
    } = arena.node(v)
    else {
        return Err(format!("expected integer at '{key}'"));
    };
    Ok(n)
}

fn req_str_vec(arena: &Arena<'_>, obj_idx: u32, key: &str) -> Result<Vec<String>, String> {
    let v = find_field(arena, obj_idx, key).ok_or_else(|| format!("missing '{key}'"))?;
    let JNode::Arr { start, len } = arena.node(v) else {
        return Err(format!("expected array at '{key}'"));
    };
    let mut out = Vec::with_capacity(len as usize);
    for &item in arena.arr_slice(start, len) {
        let JNode::Str(s) = arena.node(item) else {
            return Err(format!("expected string element in '{key}'"));
        };
        out.push(arena.str_of(s).to_owned());
    }
    Ok(out)
}

fn run_envelopes_batch(path: &str) -> ExitCode {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("failed to open '{path}': {e}");
            return ExitCode::from(2);
        }
    };
    let reader = BufReader::new(file);
    let mut store = BatchArena::new();
    let mut count = 0usize;

    for (line_no, line_res) in reader.lines().enumerate() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("line {}: read error: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut arena = store.arena();
        let root = match parse_json_bytes(trimmed.as_bytes(), &mut arena) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("line {}: JSON parse failure: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };
        let id = match req_str(&arena, root, "id") {
            Ok(s) => s.to_owned(),
            Err(e) => {
                eprintln!("line {}: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };
        let kind = match req_str(&arena, root, "kind") {
            Ok(s) => s.to_owned(),
            Err(e) => {
                eprintln!("{id}: {e}");
                return ExitCode::from(1);
            }
        };
        let Some(keys_idx) = find_field(&arena, root, "keys") else {
            eprintln!("{id}: missing keys");
            return ExitCode::from(1);
        };
        let JNode::Arr {
            start: ks,
            len: kl,
        } = arena.node(keys_idx)
        else {
            eprintln!("{id}: keys must be array");
            return ExitCode::from(1);
        };
        let key_nodes = arena.arr_slice(ks, kl);
        if key_nodes.len() > 32 {
            eprintln!("{id}: too many keys");
            return ExitCode::from(1);
        }
        let mut owned_keys = [OwnedKeyEntry::empty(); 32];
        for (i, &kn) in key_nodes.iter().enumerate() {
            if let Err(e) = decode_key_entry_node(&arena, kn, &mut owned_keys[i]) {
                eprintln!("{id}: decode key[{i}]: {e}");
                return ExitCode::from(1);
            }
        }
        let entries: Vec<KeyEntry<'_>> = (0..key_nodes.len())
            .map(|i| owned_keys[i].as_entry())
            .collect();
        if let Err(e) = validate_key_table(&entries) {
            eprintln!("{id}: validate_key_table: {e}");
            return ExitCode::from(1);
        }
        let key_lookup = |kid: &str| lookup_key(&entries, kid);

        let Some(exp_ctx) = find_field(&arena, root, "expectation") else {
            eprintln!("{id}: missing expectation");
            return ExitCode::from(1);
        };
        let Some(exp_node) = find_field(&arena, root, "expected") else {
            eprintln!("{id}: missing expected");
            return ExitCode::from(1);
        };

        if kind == "grant" {
            let env_bytes = match req_str(&arena, root, "envelopeJson") {
                Ok(s) => s.as_bytes().to_vec(),
                Err(e) => {
                    eprintln!("{id}: {e}");
                    return ExitCode::from(1);
                }
            };
            let req_digest = req_str(&arena, exp_ctx, "requestDigest")
                .unwrap_or("")
                .to_owned();
            let pol_hash = req_str(&arena, exp_ctx, "policyHash")
                .unwrap_or("")
                .to_owned();
            let scope = req_str(&arena, exp_ctx, "scope").unwrap_or("").to_owned();
            let now = req_i64(&arena, exp_ctx, "now").unwrap_or(0);
            let max_skew = req_i64(&arena, exp_ctx, "maxSkew").unwrap_or(0);
            let observed = req_str_vec(&arena, exp_ctx, "observedNonces").unwrap_or_default();

            let mut stack_storage = FixedArenaStorage::<8192, 256, 256, 256>::new();
            let mut stack_arena = stack_storage.arena();
            let expectation = ApprovalGrantExpectation {
                request_digest: &req_digest,
                policy_hash: &pol_hash,
                scope: &scope,
                now,
                max_skew,
                nonce_observed: |n: &str| observed.iter().any(|o| o == n),
            };
            let res = verify_grant_json(
                &mut stack_arena,
                &key_lookup,
                conformance_test_verifier,
                &expectation,
                &env_bytes,
            );

            let exp_tag = req_str(&arena, exp_node, "$type").unwrap_or("");
            match (exp_tag, res) {
                ("verified", GrantVerificationResult::Verified(vg)) => {
                    let exp_kid = req_str(&arena, exp_node, "approverKeyId").unwrap_or("");
                    let exp_alg = req_str(&arena, exp_node, "algorithm").unwrap_or("");
                    if vg.approver_key_id != exp_kid || vg.algorithm.wire_name() != exp_alg {
                        eprintln!(
                            "{id}: verified grant mismatch: rust=({}, {}) expected=({exp_kid}, {exp_alg})",
                            vg.approver_key_id,
                            vg.algorithm.wire_name()
                        );
                        return ExitCode::from(1);
                    }
                }
                ("refused", GrantVerificationResult::Refused(r)) => {
                    let exp_reason = req_str(&arena, exp_node, "reason").unwrap_or("");
                    if r.code() != exp_reason {
                        eprintln!(
                            "{id}: grant refusal mismatch: rust={} expected={exp_reason}",
                            r.code()
                        );
                        return ExitCode::from(1);
                    }
                }
                (_, actual) => {
                    eprintln!("{id}: grant outcome mismatch: rust={actual:?} expected={exp_tag}");
                    return ExitCode::from(1);
                }
            }
        } else if kind == "entitlement" {
            let floor_owned = match req_str_vec(&arena, root, "floor") {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{id}: {e}");
                    return ExitCode::from(1);
                }
            };
            let env_opt: Option<Vec<u8>> = if find_field(&arena, root, "envelopeJson").is_some() {
                match req_str(&arena, root, "envelopeJson") {
                    Ok(s) => Some(s.as_bytes().to_vec()),
                    Err(e) => {
                        eprintln!("{id}: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                None
            };
            let expected_product_id = req_str(&arena, exp_ctx, "expectedProductId")
                .unwrap_or("")
                .to_owned();
            let now = req_i64(&arena, exp_ctx, "now").unwrap_or(0);
            let max_skew = req_i64(&arena, exp_ctx, "maxSkew").unwrap_or(0);

            let mut stack_storage = FixedArenaStorage::<8192, 256, 256, 256>::new();
            let mut stack_arena = stack_storage.arena();
            let floor_refs: Vec<&str> = floor_owned.iter().map(String::as_str).collect();
            let eval = evaluate_entitlement_json(
                &mut stack_arena,
                &floor_refs,
                &key_lookup,
                conformance_test_verifier,
                &EntitlementExpectation {
                    expected_product_id: &expected_product_id,
                    now,
                    max_skew,
                },
                env_opt.as_deref(),
            );

            for fc in &floor_refs {
                if !eval.has_capability(fc) {
                    eprintln!("{id}: floor capability '{fc}' missing in rust evaluation");
                    return ExitCode::from(1);
                }
            }

            let Some(phase_node) = find_field(&arena, exp_node, "phase") else {
                eprintln!("{id}: missing expected.phase");
                return ExitCode::from(1);
            };
            let exp_phase_tag = req_str(&arena, phase_node, "$type").unwrap_or("");
            match (exp_phase_tag, eval.phase) {
                ("active", EntitlementPhase::Active)
                | ("grace", EntitlementPhase::Grace)
                | ("lapsed", EntitlementPhase::Lapsed) => {}
                ("missingOrInvalid", EntitlementPhase::MissingOrInvalid(r)) => {
                    let exp_reason = req_str(&arena, phase_node, "reason").unwrap_or("");
                    if r.code() != exp_reason {
                        eprintln!(
                            "{id}: entitlement invalid reason mismatch: rust={} expected={exp_reason}",
                            r.code()
                        );
                        return ExitCode::from(1);
                    }
                }
                (_, actual) => {
                    eprintln!(
                        "{id}: entitlement phase mismatch: rust={actual:?} expected={exp_phase_tag}"
                    );
                    return ExitCode::from(1);
                }
            }

            let exp_caps = req_str_vec(&arena, exp_node, "effectiveCapabilities").unwrap_or_default();
            let exp_cap_refs: Vec<&str> = exp_caps.iter().map(String::as_str).collect();
            if eval.effective_capabilities() != exp_cap_refs.as_slice() {
                eprintln!(
                    "{id}: effectiveCapabilities mismatch: rust={:?} expected={:?}",
                    eval.effective_capabilities(),
                    exp_cap_refs
                );
                return ExitCode::from(1);
            }

            let Some(q_node) = find_field(&arena, exp_node, "effectiveQuotas") else {
                eprintln!("{id}: missing expected.effectiveQuotas");
                return ExitCode::from(1);
            };
            let JNode::Arr {
                start: qs,
                len: ql,
            } = arena.node(q_node)
            else {
                eprintln!("{id}: effectiveQuotas must be array");
                return ExitCode::from(1);
            };
            let q_items = arena.arr_slice(qs, ql);
            if eval.effective_quotas().len() != q_items.len() {
                eprintln!(
                    "{id}: quota count mismatch: rust={} expected={}",
                    eval.effective_quotas().len(),
                    q_items.len()
                );
                return ExitCode::from(1);
            }
            for (qi, &qn) in q_items.iter().enumerate() {
                let edim = req_str(&arena, qn, "dimension").unwrap_or("");
                let elim = req_i64(&arena, qn, "limit").unwrap_or(-1);
                let act = eval.effective_quotas()[qi];
                if act.dimension != edim || act.limit != elim {
                    eprintln!(
                        "{id}: quota[{qi}] mismatch: rust=({}, {}) expected=({edim}, {elim})",
                        act.dimension, act.limit
                    );
                    return ExitCode::from(1);
                }
            }

            let exp_warn = find_field(&arena, exp_node, "warning")
                .and_then(|_| req_str(&arena, exp_node, "warning").ok());
            if eval.warning != exp_warn {
                eprintln!(
                    "{id}: warning mismatch: rust={:?} expected={:?}",
                    eval.warning, exp_warn
                );
                return ExitCode::from(1);
            }
        } else {
            eprintln!("{id}: unknown envelope differential kind '{kind}'");
            return ExitCode::from(1);
        }

        count += 1;
    }

    println!("rust: certified {count} capability-envelope differential vector(s) bit-for-bit");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() == 3 && args[1] == "--envelopes" {
        return run_envelopes_batch(&args[2]);
    }
    if args.len() != 2 {
        eprintln!("usage: fuaran-policy-eval [--envelopes] <vectors.jsonl>");
        return ExitCode::from(2);
    }

    let file = match File::open(&args[1]) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("failed to open '{}': {e}", args[1]);
            return ExitCode::from(2);
        }
    };

    let reader = BufReader::new(file);
    let mut store = BatchArena::new();
    let mut norm: NormalizedPolicy;
    let mut count = 0usize;

    for (line_no, line_res) in reader.lines().enumerate() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("line {}: read error: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let mut arena = store.arena();
        let root = match parse_json_bytes(trimmed.as_bytes(), &mut arena) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("line {}: JSON parse failure: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };

        let id = match req_str(&arena, root, "id") {
            Ok(s) => s.to_owned(),
            Err(e) => {
                eprintln!("line {}: {e}", line_no + 1);
                return ExitCode::from(1);
            }
        };

        let Some(policy_node) = find_field(&arena, root, "policy") else {
            eprintln!("{id}: missing policy");
            return ExitCode::from(1);
        };
        let Some(req_node) = find_field(&arena, root, "request") else {
            eprintln!("{id}: missing request");
            return ExitCode::from(1);
        };
        let Some(exp_node) = find_field(&arena, root, "expected") else {
            eprintln!("{id}: missing expected");
            return ExitCode::from(1);
        };

        norm = NormalizedPolicy::new();
        if let Err(e) = decode_and_normalize_policy(&mut arena, policy_node, &mut norm) {
            eprintln!("{id}: policy decode failure: {e}");
            return ExitCode::from(1);
        }
        let Ok(policy_hash) = compute_policy_hash(&arena, &norm) else {
            eprintln!("{id}: policy hash failure");
            return ExitCode::from(1);
        };

        let mut out_counters = [WindowCounterEntry {
            clause_id: "",
            counter: WindowCounter::EMPTY,
        }; 64];
        let mut alts_scratch = [""; 128];

        let eval_res = match evaluate_parsed_request(
            &arena,
            &norm,
            policy_hash,
            req_node,
            &mut out_counters,
            &mut alts_scratch,
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{id}: request evaluation error: {e}");
                return ExitCode::from(1);
            }
        };

        let exp_hash = match req_str(&arena, exp_node, "policyHash") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{id}: {e}");
                return ExitCode::from(1);
            }
        };
        if eval_res.policy_hash.as_str() != exp_hash {
            eprintln!(
                "{id}: policyHash mismatch: rust={} expected={}",
                eval_res.policy_hash.as_str(),
                exp_hash
            );
            return ExitCode::from(1);
        }

        let Some(exp_v_node) = find_field(&arena, exp_node, "verdict") else {
            eprintln!("{id}: missing expected.verdict");
            return ExitCode::from(1);
        };
        let exp_v_tag = match req_str(&arena, exp_v_node, "$type") {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{id}: {e}");
                return ExitCode::from(1);
            }
        };

        match (exp_v_tag, eval_res.verdict) {
            ("allow", PolicyVerdict::Allow) => {}
            ("needsApproval", PolicyVerdict::NeedsApproval(d)) => {
                let exp_d = req_str(&arena, exp_v_node, "previewDigest").unwrap_or("");
                if d.as_str() != exp_d {
                    eprintln!(
                        "{id}: previewDigest mismatch: rust={} expected={}",
                        d.as_str(),
                        exp_d
                    );
                    return ExitCode::from(1);
                }
            }
            ("deny", PolicyVerdict::Deny { code, alternatives }) => {
                let exp_code = req_str(&arena, exp_v_node, "code").unwrap_or("");
                if code != exp_code {
                    eprintln!("{id}: denial code mismatch: rust={code} expected={exp_code}");
                    return ExitCode::from(1);
                }
                if let Some(alts_node) = find_field(&arena, exp_v_node, "alternatives")
                    && let JNode::Arr { start, len } = arena.node(alts_node)
                {
                    let arr = arena.arr_slice(start, len);
                    if arr.len() != alternatives.len() {
                        eprintln!(
                            "{id}: alternatives length mismatch: rust={} expected={}",
                            alternatives.len(),
                            arr.len()
                        );
                        return ExitCode::from(1);
                    }
                    for (idx, &item) in arr.iter().enumerate() {
                        if let JNode::Str(s) = arena.node(item)
                            && arena.str_of(s) != alternatives[idx]
                        {
                            eprintln!(
                                "{id}: alternative[{idx}] mismatch: rust={} expected={}",
                                alternatives[idx],
                                arena.str_of(s)
                            );
                            return ExitCode::from(1);
                        }
                    }
                }
            }
            (_, actual) => {
                eprintln!("{id}: verdict mismatch: rust={actual:?} expected_tag={exp_v_tag}");
                return ExitCode::from(1);
            }
        }

        if let Some(exp_c_node) = find_field(&arena, exp_node, "updatedCounters")
            && let JNode::Obj { start, len } = arena.node(exp_c_node)
        {
            let exp_members = arena.obj_slice(start, len);
            if eval_res.updated_counters_len != exp_members.len() {
                eprintln!(
                    "{id}: updatedCounters count mismatch: rust={} expected={}",
                    eval_res.updated_counters_len,
                    exp_members.len()
                );
                return ExitCode::from(1);
            }
            for em in exp_members {
                let cid = arena.str_of(em.key);
                let exp_wc = WindowCounter {
                    since: req_i64(&arena, em.value, "since").unwrap_or(0),
                    count: req_i64(&arena, em.value, "count").unwrap_or(0) as i32,
                    quantity_since: req_i64(&arena, em.value, "quantitySince").unwrap_or(0),
                    quantity: req_i64(&arena, em.value, "quantity").unwrap_or(0),
                    last_at: find_field(&arena, em.value, "lastAt")
                        .and_then(|_| req_i64(&arena, em.value, "lastAt").ok()),
                };
                let Some(found) = out_counters[..eval_res.updated_counters_len]
                    .iter()
                    .find(|e| e.clause_id == cid)
                else {
                    eprintln!("{id}: rust missing updatedCounter '{cid}'");
                    return ExitCode::from(1);
                };
                if found.counter != exp_wc {
                    eprintln!(
                        "{id}: updatedCounter '{cid}' mismatch: rust={:?} expected={:?}",
                        found.counter, exp_wc
                    );
                    return ExitCode::from(1);
                }
            }
        }

        count += 1;
    }

    println!("rust: certified {count} differential vector(s) bit-for-bit");
    ExitCode::SUCCESS
}
