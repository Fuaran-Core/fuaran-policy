// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Batch JSONL differential runner exercising the `#![no_std]` `fuaran_policy` evaluator.
//!
//! Input JSONL line format:
//! `{"expected":{"policyHash":"...","updatedCounters":{...},"verdict":{...}},"id":"...","policy":{...},"request":{...}}`

use fuaran_policy::eval::{
    NormalizedPolicy, compute_policy_hash, decode_and_normalize_policy, evaluate_parsed_request,
};
use fuaran_policy::json::{Arena, JNode, ObjMember, parse_json_bytes};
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: fuaran-policy-eval <vectors.jsonl>");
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
