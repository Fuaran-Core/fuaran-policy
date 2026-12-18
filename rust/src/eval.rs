// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Closed-schema wire decoding, canonical `fuaran-policy-sha256-v1` hashing, and pure `#![no_std]` three-way evaluator.

use crate::json::{
    Arena, JNode, ObjMember, StrSpan, parse_json_bytes, write_canonical_node,
    write_canonical_string,
};
use crate::sha256::{ByteSink, ExactMatchSink, Sha256, SliceSink, write_i64_decimal};
use crate::types::{
    ApprovalGrantPresentation, EGRESS_ANY_ACTION, EntityRef, MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT,
    POLICY_DOMAIN_SEPARATOR, PREVIEW_DOMAIN_SEPARATOR, PolicyHash, PolicyVerdict, PreviewDigest,
    RequestDestination, WindowCounter, WindowCounterEntry, cmp_utf16_ordinal, normalize_host_into,
    parse_canonical_integer, saturating_add_non_negative, under_prefix, within_window,
};

// ============================================================================
//  Internal normalized arena-indexed policy & request structures (zero alloc)
// ============================================================================

#[derive(Clone, Copy)]
enum NormCeiling {
    Unbounded,
    Bounded { start: usize, len: usize },
}

#[derive(Clone, Copy)]
struct NormPrincipalCeiling {
    principal_type: StrSpan,
    principal_id: Option<StrSpan>,
    ceiling: NormCeiling,
    req_approval_start: usize,
    req_approval_len: usize,
}

impl Default for NormPrincipalCeiling {
    fn default() -> Self {
        Self {
            principal_type: StrSpan::default(),
            principal_id: None,
            ceiling: NormCeiling::Unbounded,
            req_approval_start: 0,
            req_approval_len: 0,
        }
    }
}

#[derive(Clone, Copy)]
enum NormDestPattern {
    Local,
    Remote,
    ExactHost(StrSpan),
    HostSuffix(StrSpan),
}

impl Default for NormDestPattern {
    fn default() -> Self {
        NormDestPattern::Local
    }
}

#[derive(Clone, Copy, Default)]
struct NormEgressRule {
    origin: NormDestPattern,
    actions_start: usize,
    actions_len: usize,
}

#[derive(Clone, Copy)]
enum NormClause {
    AllowList {
        arg: StrSpan,
        start: usize,
        len: usize,
    },
    DenyList {
        arg: StrSpan,
        start: usize,
        len: usize,
    },
    AllowPrefix {
        arg: StrSpan,
        start: usize,
        len: usize,
    },
    ByteCeiling {
        max_bytes: i32,
    },
    AtMost {
        arg: StrSpan,
        limit: i64,
    },
    AtLeast {
        arg: StrSpan,
        limit: i64,
    },
    Required {
        arg: StrSpan,
    },
    Destination {
        start: usize,
        len: usize,
    },
    CountPerWindow {
        clause_id: StrSpan,
        max_count: i32,
        window_ticks: i32,
    },
    QuantityPerWindow {
        clause_id: StrSpan,
        arg: StrSpan,
        max_quantity: i64,
        window_ticks: i32,
    },
    MinDwell {
        clause_id: StrSpan,
        min_ticks: i32,
    },
    Label {
        label: StrSpan,
    },
}

impl Default for NormClause {
    fn default() -> Self {
        NormClause::ByteCeiling { max_bytes: 0 }
    }
}

#[derive(Clone, Copy, Default)]
struct NormAction {
    action_id: StrSpan,
    classes_start: usize,
    classes_len: usize,
    require_approval: bool,
    clauses_start: usize,
    clauses_len: usize,
}

/// Stack-allocated normalized `PolicyDocument` table for `#![no_std]` zero-allocation evaluation and canonical emission.
pub struct NormalizedPolicy {
    policy_id: StrSpan,
    permit_undeclared: bool,
    host_ceiling: NormCeiling,
    req_approval_start: usize,
    req_approval_len: usize,
    principal_ceilings: [NormPrincipalCeiling; 64],
    principal_ceilings_len: usize,
    allow_any_origin: bool,
    allow_local: bool,
    allow_non_network: bool,
    egress_rules: [NormEgressRule; 64],
    egress_rules_len: usize,
    actions: [NormAction; 128],
    actions_len: usize,
    str_lists: [StrSpan; 1024],
    str_lists_len: usize,
    dest_patterns: [NormDestPattern; 128],
    dest_patterns_len: usize,
    clauses: [NormClause; 256],
    clauses_len: usize,
}

impl Default for NormalizedPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl NormalizedPolicy {
    pub const fn new() -> Self {
        Self {
            policy_id: StrSpan { start: 0, len: 0 },
            permit_undeclared: false,
            host_ceiling: NormCeiling::Unbounded,
            req_approval_start: 0,
            req_approval_len: 0,
            principal_ceilings: [NormPrincipalCeiling {
                principal_type: StrSpan { start: 0, len: 0 },
                principal_id: None,
                ceiling: NormCeiling::Unbounded,
                req_approval_start: 0,
                req_approval_len: 0,
            }; 64],
            principal_ceilings_len: 0,
            allow_any_origin: false,
            allow_local: false,
            allow_non_network: false,
            egress_rules: [NormEgressRule {
                origin: NormDestPattern::Local,
                actions_start: 0,
                actions_len: 0,
            }; 64],
            egress_rules_len: 0,
            actions: [NormAction {
                action_id: StrSpan { start: 0, len: 0 },
                classes_start: 0,
                classes_len: 0,
                require_approval: false,
                clauses_start: 0,
                clauses_len: 0,
            }; 128],
            actions_len: 0,
            str_lists: [StrSpan { start: 0, len: 0 }; 1024],
            str_lists_len: 0,
            dest_patterns: [NormDestPattern::Local; 128],
            dest_patterns_len: 0,
            clauses: [NormClause::ByteCeiling { max_bytes: 0 }; 256],
            clauses_len: 0,
        }
    }

    fn push_str_list(
        &mut self,
        arena: &Arena<'_>,
        items: &[StrSpan],
        sort_unique: bool,
    ) -> Result<(usize, usize), &'static str> {
        let start = self.str_lists_len;
        if start + items.len() > self.str_lists.len() {
            return Err("policy string list capacity exceeded");
        }
        self.str_lists[start..start + items.len()].copy_from_slice(items);
        let mut len = items.len();
        if sort_unique && len > 1 {
            let slice = &mut self.str_lists[start..start + len];
            let mut i = 1;
            while i < len {
                let cur = slice[i];
                let cur_s = arena.str_of(cur);
                let mut j = i;
                while j > 0 && cmp_utf16_ordinal(arena.str_of(slice[j - 1]), cur_s).is_gt() {
                    slice[j] = slice[j - 1];
                    j -= 1;
                }
                slice[j] = cur;
                i += 1;
            }
            let mut write_idx = 1;
            let mut read_idx = 1;
            while read_idx < len {
                if arena.str_of(slice[read_idx]) != arena.str_of(slice[write_idx - 1]) {
                    slice[write_idx] = slice[read_idx];
                    write_idx += 1;
                }
                read_idx += 1;
            }
            len = write_idx;
        }
        self.str_lists_len = start + len;
        Ok((start, len))
    }

    fn str_slice(&self, start: usize, len: usize) -> &[StrSpan] {
        &self.str_lists[start..start + len]
    }
}

// ============================================================================
//  Closed-schema JSON helpers
// ============================================================================

fn expect_closed_obj<'a>(
    arena: &'a Arena<'_>,
    node_idx: u32,
    allowed_keys: &[&str],
) -> Result<&'a [ObjMember], &'static str> {
    match arena.node(node_idx) {
        JNode::Obj { start, len } => {
            let members = arena.obj_slice(start, len);
            for m in members {
                let k = arena.str_of(m.key);
                let mut ok = false;
                for &ak in allowed_keys {
                    if k == ak {
                        ok = true;
                        break;
                    }
                }
                if !ok {
                    return Err("unknown property in closed policy object");
                }
            }
            Ok(members)
        }
        _ => Err("expected JSON object"),
    }
}

fn find_member(arena: &Arena<'_>, members: &[ObjMember], key: &str) -> Option<u32> {
    for m in members {
        if arena.str_of(m.key) == key {
            return Some(m.value);
        }
    }
    None
}

fn req_member(arena: &Arena<'_>, members: &[ObjMember], key: &str) -> Result<u32, &'static str> {
    find_member(arena, members, key).ok_or("missing required object property")
}

fn req_str_span(
    arena: &Arena<'_>,
    members: &[ObjMember],
    key: &str,
    non_empty: bool,
) -> Result<StrSpan, &'static str> {
    let idx = req_member(arena, members, key)?;
    match arena.node(idx) {
        JNode::Str(span) => {
            if non_empty && span.len == 0 {
                Err("expected non-empty string")
            } else {
                Ok(span)
            }
        }
        _ => Err("expected string property"),
    }
}

fn opt_str_span(
    arena: &Arena<'_>,
    members: &[ObjMember],
    key: &str,
    non_empty: bool,
) -> Result<Option<StrSpan>, &'static str> {
    let Some(idx) = find_member(arena, members, key) else {
        return Ok(None);
    };
    match arena.node(idx) {
        JNode::Str(span) => {
            if non_empty && span.len == 0 {
                Err("expected non-empty optional string")
            } else {
                Ok(Some(span))
            }
        }
        _ => Err("expected string property"),
    }
}

fn req_bool(arena: &Arena<'_>, members: &[ObjMember], key: &str) -> Result<bool, &'static str> {
    let idx = req_member(arena, members, key)?;
    match arena.node(idx) {
        JNode::Bool(b) => Ok(b),
        _ => Err("expected boolean property"),
    }
}

fn decode_int64_node(arena: &Arena<'_>, idx: u32) -> Result<i64, &'static str> {
    match arena.node(idx) {
        JNode::Num {
            safe_int: Some(n), ..
        } if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&n) => Ok(n),
        _ => Err("expected exact safe JSON integer"),
    }
}

fn decode_int32_node(arena: &Arena<'_>, idx: u32) -> Result<i32, &'static str> {
    let n = decode_int64_node(arena, idx)?;
    if n >= i32::MIN as i64 && n <= i32::MAX as i64 {
        Ok(n as i32)
    } else {
        Err("integer out of 32-bit range")
    }
}

fn req_arr<'a>(
    arena: &'a Arena<'_>,
    members: &[ObjMember],
    key: &str,
) -> Result<&'a [u32], &'static str> {
    let idx = req_member(arena, members, key)?;
    match arena.node(idx) {
        JNode::Arr { start, len } => Ok(arena.arr_slice(start, len)),
        _ => Err("expected JSON array"),
    }
}

fn decode_str_array(
    arena: &Arena<'_>,
    items: &[u32],
    non_empty_elems: bool,
    out: &mut [StrSpan; 128],
) -> Result<usize, &'static str> {
    if items.len() > out.len() {
        return Err("string array exceeds device profile limit");
    }
    let mut i = 0;
    while i < items.len() {
        match arena.node(items[i]) {
            JNode::Str(span) => {
                if non_empty_elems && span.len == 0 {
                    return Err("string array element must be non-empty");
                }
                out[i] = span;
            }
            _ => return Err("expected string element in array"),
        }
        i += 1;
    }
    Ok(items.len())
}

fn req_type_tag<'a>(arena: &'a Arena<'_>, idx: u32) -> Result<&'a str, &'static str> {
    match arena.node(idx) {
        JNode::Obj { start, len } => {
            let members = arena.obj_slice(start, len);
            let t_idx = req_member(arena, members, "$type")?;
            match arena.node(t_idx) {
                JNode::Str(span) => Ok(arena.str_of(span)),
                _ => Err("$type must be a string"),
            }
        }
        _ => Err("expected $type-tagged object"),
    }
}

fn decode_dest_pattern(
    arena: &mut Arena<'_>,
    idx: u32,
) -> Result<NormDestPattern, &'static str> {
    let tag_span = match arena.node(idx) {
        JNode::Obj { start, len } => {
            let members = arena.obj_slice(start, len);
            req_str_span(arena, members, "$type", true)?
        }
        _ => return Err("expected destination pattern object"),
    };
    let mut tag_buf = [0u8; 32];
    let tag_str = arena.str_of(tag_span);
    if tag_str.len() > tag_buf.len() {
        return Err("unknown destinationPattern $type");
    }
    tag_buf[..tag_str.len()].copy_from_slice(tag_str.as_bytes());
    let tag = core::str::from_utf8(&tag_buf[..tag_str.len()]).unwrap_or("");

    match tag {
        "local" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(NormDestPattern::Local)
        }
        "remote" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(NormDestPattern::Remote)
        }
        "exactHost" => {
            let host_raw = {
                let m = expect_closed_obj(arena, idx, &["$type", "host"])?;
                req_str_span(arena, m, "host", true)?
            };
            let mut norm_buf = [0u8; 256];
            let norm_len = {
                let raw_s = arena.str_of(host_raw);
                let norm = normalize_host_into(raw_s, &mut norm_buf)
                    .map_err(|_| "hostname exceeds buffer")?;
                if norm.is_empty() {
                    return Err("normalized exactHost must be non-empty");
                }
                norm.len()
            };
            let norm_span = arena.push_utf8(&norm_buf[..norm_len])?;
            Ok(NormDestPattern::ExactHost(norm_span))
        }
        "hostSuffix" => {
            let suffix_raw = {
                let m = expect_closed_obj(arena, idx, &["$type", "suffix"])?;
                req_str_span(arena, m, "suffix", true)?
            };
            let mut norm_buf = [0u8; 256];
            let norm_len = {
                let raw_s = arena.str_of(suffix_raw);
                let norm = normalize_host_into(raw_s, &mut norm_buf)
                    .map_err(|_| "hostSuffix exceeds buffer")?;
                if norm.is_empty() {
                    return Err("normalized hostSuffix must be non-empty");
                }
                norm.len()
            };
            let norm_span = arena.push_utf8(&norm_buf[..norm_len])?;
            Ok(NormDestPattern::HostSuffix(norm_span))
        }
        _ => Err("unknown destinationPattern $type"),
    }
}

fn decode_effect_ceiling(
    arena: &Arena<'_>,
    idx: u32,
    out: &mut NormalizedPolicy,
) -> Result<NormCeiling, &'static str> {
    let tag = req_type_tag(arena, idx)?;
    match tag {
        "unbounded" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(NormCeiling::Unbounded)
        }
        "bounded" => {
            let m = expect_closed_obj(arena, idx, &["$type", "classes"])?;
            let arr = req_arr(arena, m, "classes")?;
            let mut tmp = [StrSpan::default(); 128];
            let n = decode_str_array(arena, arr, true, &mut tmp)?;
            let (start, len) = out.push_str_list(arena, &tmp[..n], true)?;
            Ok(NormCeiling::Bounded { start, len })
        }
        _ => Err("unknown effectCeiling $type"),
    }
}

/// Decode, validate, and normalize a `PolicyDocument` JSON AST root into `out`.
pub fn decode_and_normalize_policy(
    arena: &mut Arena<'_>,
    root_idx: u32,
    out: &mut NormalizedPolicy,
) -> Result<(), &'static str> {
    let (
        fmt_ver,
        policy_id,
        permit_undeclared,
        host_ceil_idx,
        req_classes_node,
        p_ceilings_node,
        egress_idx,
        actions_node,
    ) = {
        let m = expect_closed_obj(
            arena,
            root_idx,
            &[
                "actions",
                "egress",
                "formatVersion",
                "hostCeiling",
                "permitUndeclared",
                "policyId",
                "principalCeilings",
                "requireApprovalClasses",
            ],
        )?;
        let fv = decode_int32_node(arena, req_member(arena, m, "formatVersion")?)?;
        let pid = req_str_span(arena, m, "policyId", true)?;
        let pu = req_bool(arena, m, "permitUndeclared")?;
        let hc = req_member(arena, m, "hostCeiling")?;
        let rc = req_member(arena, m, "requireApprovalClasses")?;
        let pc = req_member(arena, m, "principalCeilings")?;
        let eg = req_member(arena, m, "egress")?;
        let ac = req_member(arena, m, "actions")?;
        (fv, pid, pu, hc, rc, pc, eg, ac)
    };

    if fmt_ver != 1 {
        return Err("unsupported formatVersion");
    }
    out.policy_id = policy_id;
    out.permit_undeclared = permit_undeclared;
    out.host_ceiling = decode_effect_ceiling(arena, host_ceil_idx, out)?;

    {
        let JNode::Arr { start, len } = arena.node(req_classes_node) else {
            return Err("requireApprovalClasses must be an array");
        };
        let mut tmp = [StrSpan::default(); 128];
        let n = decode_str_array(arena, arena.arr_slice(start, len), true, &mut tmp)?;
        let (s, l) = out.push_str_list(arena, &tmp[..n], true)?;
        out.req_approval_start = s;
        out.req_approval_len = l;
    }

    // principalCeilings
    {
        let JNode::Arr { start, len } = arena.node(p_ceilings_node) else {
            return Err("principalCeilings must be an array");
        };
        let mut pc_indices = [0u32; 64];
        if (len as usize) > pc_indices.len() {
            return Err("principalCeilings limit exceeded");
        }
        pc_indices[..len as usize].copy_from_slice(arena.arr_slice(start, len));
        let mut i = 0;
        while i < len as usize {
            let pm = expect_closed_obj(
                arena,
                pc_indices[i],
                &[
                    "ceiling",
                    "principalId",
                    "principalType",
                    "requireApprovalClasses",
                ],
            )?;
            let p_type = req_str_span(arena, pm, "principalType", true)?;
            let p_id = opt_str_span(arena, pm, "principalId", true)?;
            let ceil_idx = req_member(arena, pm, "ceiling")?;
            let req_arr_slice = req_arr(arena, pm, "requireApprovalClasses")?;
            let mut tmp = [StrSpan::default(); 128];
            let n = decode_str_array(arena, req_arr_slice, true, &mut tmp)?;
            let ceil = decode_effect_ceiling(arena, ceil_idx, out)?;
            let (rs, rl) = out.push_str_list(arena, &tmp[..n], true)?;
            out.principal_ceilings[i] = NormPrincipalCeiling {
                principal_type: p_type,
                principal_id: p_id,
                ceiling: ceil,
                req_approval_start: rs,
                req_approval_len: rl,
            };
            i += 1;
        }
        out.principal_ceilings_len = len as usize;
    }

    // egress
    {
        let (any_origin, allow_local, allow_non_net, rules_node) = {
            let em = expect_closed_obj(
                arena,
                egress_idx,
                &["allowAnyOrigin", "allowLocal", "allowNonNetwork", "rules"],
            )?;
            (
                req_bool(arena, em, "allowAnyOrigin")?,
                req_bool(arena, em, "allowLocal")?,
                req_bool(arena, em, "allowNonNetwork")?,
                req_member(arena, em, "rules")?,
            )
        };
        out.allow_any_origin = any_origin;
        out.allow_local = allow_local;
        out.allow_non_network = allow_non_net;

        let JNode::Arr { start, len } = arena.node(rules_node) else {
            return Err("egress.rules must be an array");
        };
        let mut rule_indices = [0u32; 64];
        if (len as usize) > rule_indices.len() {
            return Err("egress.rules limit exceeded");
        }
        rule_indices[..len as usize].copy_from_slice(arena.arr_slice(start, len));
        let mut i = 0;
        while i < len as usize {
            let (origin_idx, actions_arr) = {
                let rm = expect_closed_obj(arena, rule_indices[i], &["actions", "origin"])?;
                let o_idx = req_member(arena, rm, "origin")?;
                let a_slice = req_arr(arena, rm, "actions")?;
                let mut tmp = [StrSpan::default(); 128];
                let n = decode_str_array(arena, a_slice, true, &mut tmp)?;
                let (as_start, as_len) = out.push_str_list(arena, &tmp[..n], true)?;
                (o_idx, (as_start, as_len))
            };
            let origin = decode_dest_pattern(arena, origin_idx)?;
            out.egress_rules[i] = NormEgressRule {
                origin,
                actions_start: actions_arr.0,
                actions_len: actions_arr.1,
            };
            i += 1;
        }
        out.egress_rules_len = len as usize;
    }

    // actions
    {
        let JNode::Arr { start, len } = arena.node(actions_node) else {
            return Err("actions must be an array");
        };
        let mut act_indices = [0u32; 128];
        if (len as usize) > act_indices.len() {
            return Err("actions limit exceeded");
        }
        act_indices[..len as usize].copy_from_slice(arena.arr_slice(start, len));
        let mut i = 0;
        while i < len as usize {
            let (action_id, classes_pair, req_approval, clauses_node) = {
                let am = expect_closed_obj(
                    arena,
                    act_indices[i],
                    &["actionId", "classes", "clauses", "requireApproval"],
                )?;
                let aid = req_str_span(arena, am, "actionId", true)?;
                let c_slice = req_arr(arena, am, "classes")?;
                let mut tmp = [StrSpan::default(); 128];
                let n = decode_str_array(arena, c_slice, true, &mut tmp)?;
                let cp = out.push_str_list(arena, &tmp[..n], true)?;
                let ra = req_bool(arena, am, "requireApproval")?;
                let cl_node = req_member(arena, am, "clauses")?;
                (aid, cp, ra, cl_node)
            };

            let JNode::Arr {
                start: c_start,
                len: c_len,
            } = arena.node(clauses_node)
            else {
                return Err("action.clauses must be an array");
            };
            let mut clause_indices = [0u32; 128];
            if (c_len as usize) > clause_indices.len() {
                return Err("action.clauses limit exceeded");
            }
            clause_indices[..c_len as usize].copy_from_slice(arena.arr_slice(c_start, c_len));

            let clauses_start = out.clauses_len;
            let mut ci = 0;
            while ci < c_len as usize {
                let c_idx = clause_indices[ci];
                let decoded_clause = decode_clause(arena, c_idx, out)?;
                if out.clauses_len >= out.clauses.len() {
                    return Err("total clauses limit exceeded");
                }
                out.clauses[out.clauses_len] = decoded_clause;
                out.clauses_len += 1;
                ci += 1;
            }

            out.actions[i] = NormAction {
                action_id,
                classes_start: classes_pair.0,
                classes_len: classes_pair.1,
                require_approval: req_approval,
                clauses_start,
                clauses_len: c_len as usize,
            };
            i += 1;
        }
        out.actions_len = len as usize;

        // Sort actions strictly by UTF-16 ordinal actionId and reject duplicate actionIds
        let mut a = 1;
        while a < out.actions_len {
            let cur = out.actions[a];
            let cur_id = arena.str_of(cur.action_id);
            let mut b = a;
            while b > 0
                && cmp_utf16_ordinal(arena.str_of(out.actions[b - 1].action_id), cur_id).is_gt()
            {
                out.actions[b] = out.actions[b - 1];
                b -= 1;
            }
            out.actions[b] = cur;
            a += 1;
        }
        let mut d = 1;
        while d < out.actions_len {
            if arena.str_of(out.actions[d - 1].action_id) == arena.str_of(out.actions[d].action_id)
            {
                return Err("duplicate actionId in policy actions");
            }
            d += 1;
        }
    }

    Ok(())
}

fn decode_clause(
    arena: &mut Arena<'_>,
    c_idx: u32,
    out: &mut NormalizedPolicy,
) -> Result<NormClause, &'static str> {
    let tag_span = match arena.node(c_idx) {
        JNode::Obj { start, len } => {
            let m = arena.obj_slice(start, len);
            req_str_span(arena, m, "$type", true)?
        }
        _ => return Err("clause must be a JSON object"),
    };
    let mut tag_buf = [0u8; 32];
    let tag_s = arena.str_of(tag_span);
    if tag_s.len() > tag_buf.len() {
        return Err("unknown policyClause $type");
    }
    tag_buf[..tag_s.len()].copy_from_slice(tag_s.as_bytes());
    let tag = core::str::from_utf8(&tag_buf[..tag_s.len()]).unwrap_or("");

    match tag {
        "allowList" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument", "permitted"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let arr = req_arr(arena, m, "permitted")?;
            let mut tmp = [StrSpan::default(); 128];
            let n = decode_str_array(arena, arr, false, &mut tmp)?;
            let (s, l) = out.push_str_list(arena, &tmp[..n], false)?;
            Ok(NormClause::AllowList {
                arg,
                start: s,
                len: l,
            })
        }
        "denyList" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument", "refused"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let arr = req_arr(arena, m, "refused")?;
            let mut tmp = [StrSpan::default(); 128];
            let n = decode_str_array(arena, arr, false, &mut tmp)?;
            let (s, l) = out.push_str_list(arena, &tmp[..n], false)?;
            Ok(NormClause::DenyList {
                arg,
                start: s,
                len: l,
            })
        }
        "allowPrefix" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument", "prefixes"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let arr = req_arr(arena, m, "prefixes")?;
            let mut tmp = [StrSpan::default(); 128];
            let n = decode_str_array(arena, arr, false, &mut tmp)?;
            let (s, l) = out.push_str_list(arena, &tmp[..n], false)?;
            Ok(NormClause::AllowPrefix {
                arg,
                start: s,
                len: l,
            })
        }
        "byteCeiling" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "maxBytes"])?;
            let max_b = decode_int32_node(arena, req_member(arena, m, "maxBytes")?)?;
            if max_b < 0 {
                return Err("byteCeiling.maxBytes must be non-negative");
            }
            Ok(NormClause::ByteCeiling { max_bytes: max_b })
        }
        "atMost" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument", "limit"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let lim = decode_int64_node(arena, req_member(arena, m, "limit")?)?;
            Ok(NormClause::AtMost { arg, limit: lim })
        }
        "atLeast" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument", "limit"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let lim = decode_int64_node(arena, req_member(arena, m, "limit")?)?;
            Ok(NormClause::AtLeast { arg, limit: lim })
        }
        "required" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "argument"])?;
            let arg = req_str_span(arena, m, "argument", true)?;
            Ok(NormClause::Required { arg })
        }
        "destination" => {
            let mut pat_indices = [0u32; 64];
            let p_count = {
                let m = expect_closed_obj(arena, c_idx, &["$type", "allowed"])?;
                let arr = req_arr(arena, m, "allowed")?;
                if arr.len() > pat_indices.len() {
                    return Err("destination.allowed limit exceeded");
                }
                pat_indices[..arr.len()].copy_from_slice(arr);
                arr.len()
            };
            let start = out.dest_patterns_len;
            let mut pi = 0;
            while pi < p_count {
                let pat = decode_dest_pattern(arena, pat_indices[pi])?;
                if out.dest_patterns_len >= out.dest_patterns.len() {
                    return Err("destination patterns capacity exceeded");
                }
                out.dest_patterns[out.dest_patterns_len] = pat;
                out.dest_patterns_len += 1;
                pi += 1;
            }
            Ok(NormClause::Destination {
                start,
                len: p_count,
            })
        }
        "countPerWindow" => {
            let m =
                expect_closed_obj(arena, c_idx, &["$type", "clauseId", "maxCount", "windowTicks"])?;
            let cid = req_str_span(arena, m, "clauseId", true)?;
            let max_c = decode_int32_node(arena, req_member(arena, m, "maxCount")?)?;
            let win = decode_int32_node(arena, req_member(arena, m, "windowTicks")?)?;
            if max_c < 0 || win <= 0 {
                return Err("invalid countPerWindow bounds");
            }
            Ok(NormClause::CountPerWindow {
                clause_id: cid,
                max_count: max_c,
                window_ticks: win,
            })
        }
        "quantityPerWindow" => {
            let m = expect_closed_obj(
                arena,
                c_idx,
                &["$type", "argument", "clauseId", "maxQuantity", "windowTicks"],
            )?;
            let cid = req_str_span(arena, m, "clauseId", true)?;
            let arg = req_str_span(arena, m, "argument", true)?;
            let max_q = decode_int64_node(arena, req_member(arena, m, "maxQuantity")?)?;
            let win = decode_int32_node(arena, req_member(arena, m, "windowTicks")?)?;
            if !(0..=MAX_SAFE_JSON_INT).contains(&max_q) || win <= 0 {
                return Err("invalid quantityPerWindow bounds");
            }
            Ok(NormClause::QuantityPerWindow {
                clause_id: cid,
                arg,
                max_quantity: max_q,
                window_ticks: win,
            })
        }
        "minDwell" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "clauseId", "minTicks"])?;
            let cid = req_str_span(arena, m, "clauseId", true)?;
            let ticks = decode_int32_node(arena, req_member(arena, m, "minTicks")?)?;
            if ticks <= 0 {
                return Err("minDwell.minTicks must be positive");
            }
            Ok(NormClause::MinDwell {
                clause_id: cid,
                min_ticks: ticks,
            })
        }
        "label" => {
            let m = expect_closed_obj(arena, c_idx, &["$type", "label"])?;
            let lbl = req_str_span(arena, m, "label", true)?;
            Ok(NormClause::Label { label: lbl })
        }
        _ => Err("unknown policyClause $type"),
    }
}

// ============================================================================
//  Canonical `CrossHost` serialization & `fuaran-policy-sha256-v1` hashing
// ============================================================================

fn write_str_span_array<S: ByteSink>(
    arena: &Arena<'_>,
    spans: &[StrSpan],
    sink: &mut S,
) -> Result<(), ()> {
    sink.write_byte(b'[')?;
    let mut i = 0;
    while i < spans.len() {
        if i > 0 {
            sink.write_byte(b',')?;
        }
        write_canonical_string(arena.str_of(spans[i]), sink)?;
        i += 1;
    }
    sink.write_byte(b']')
}

fn write_norm_ceiling<S: ByteSink>(
    arena: &Arena<'_>,
    policy: &NormalizedPolicy,
    ceil: NormCeiling,
    sink: &mut S,
) -> Result<(), ()> {
    match ceil {
        NormCeiling::Unbounded => sink.write_str("{\"$type\":\"unbounded\"}"),
        NormCeiling::Bounded { start, len } => {
            sink.write_str("{\"$type\":\"bounded\",\"classes\":")?;
            write_str_span_array(arena, policy.str_slice(start, len), sink)?;
            sink.write_byte(b'}')
        }
    }
}

fn write_norm_dest_pattern<S: ByteSink>(
    arena: &Arena<'_>,
    pat: NormDestPattern,
    sink: &mut S,
) -> Result<(), ()> {
    match pat {
        NormDestPattern::Local => sink.write_str("{\"$type\":\"local\"}"),
        NormDestPattern::Remote => sink.write_str("{\"$type\":\"remote\"}"),
        NormDestPattern::ExactHost(h) => {
            sink.write_str("{\"$type\":\"exactHost\",\"host\":")?;
            write_canonical_string(arena.str_of(h), sink)?;
            sink.write_byte(b'}')
        }
        NormDestPattern::HostSuffix(s) => {
            sink.write_str("{\"$type\":\"hostSuffix\",\"suffix\":")?;
            write_canonical_string(arena.str_of(s), sink)?;
            sink.write_byte(b'}')
        }
    }
}

/// Emit canonical `Rendering.CrossHost` UTF-8 JSON for a [`NormalizedPolicy`] into any [`ByteSink`].
pub fn write_canonical_policy<S: ByteSink>(
    arena: &Arena<'_>,
    policy: &NormalizedPolicy,
    sink: &mut S,
) -> Result<(), ()> {
    // Keys of PolicyDocument in strict ordinal order:
    // actions, egress, formatVersion, hostCeiling, permitUndeclared, policyId, principalCeilings, requireApprovalClasses
    sink.write_str("{\"actions\":[")?;
    let mut ai = 0;
    while ai < policy.actions_len {
        if ai > 0 {
            sink.write_byte(b',')?;
        }
        let ap = &policy.actions[ai];
        // actionId, classes, clauses, requireApproval
        sink.write_str("{\"actionId\":")?;
        write_canonical_string(arena.str_of(ap.action_id), sink)?;
        sink.write_str(",\"classes\":")?;
        write_str_span_array(arena, policy.str_slice(ap.classes_start, ap.classes_len), sink)?;
        sink.write_str(",\"clauses\":[")?;
        let mut ci = 0;
        while ci < ap.clauses_len {
            if ci > 0 {
                sink.write_byte(b',')?;
            }
            match policy.clauses[ap.clauses_start + ci] {
                NormClause::AllowList { arg, start, len } => {
                    sink.write_str("{\"$type\":\"allowList\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"permitted\":")?;
                    write_str_span_array(arena, policy.str_slice(start, len), sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::DenyList { arg, start, len } => {
                    sink.write_str("{\"$type\":\"denyList\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"refused\":")?;
                    write_str_span_array(arena, policy.str_slice(start, len), sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::AllowPrefix { arg, start, len } => {
                    sink.write_str("{\"$type\":\"allowPrefix\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"prefixes\":")?;
                    write_str_span_array(arena, policy.str_slice(start, len), sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::ByteCeiling { max_bytes } => {
                    sink.write_str("{\"$type\":\"byteCeiling\",\"maxBytes\":")?;
                    write_i64_decimal(max_bytes as i64, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::AtMost { arg, limit } => {
                    sink.write_str("{\"$type\":\"atMost\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"limit\":")?;
                    write_i64_decimal(limit, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::AtLeast { arg, limit } => {
                    sink.write_str("{\"$type\":\"atLeast\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"limit\":")?;
                    write_i64_decimal(limit, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::Required { arg } => {
                    sink.write_str("{\"$type\":\"required\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::Destination { start, len } => {
                    sink.write_str("{\"$type\":\"destination\",\"allowed\":[")?;
                    let mut pi = 0;
                    while pi < len {
                        if pi > 0 {
                            sink.write_byte(b',')?;
                        }
                        write_norm_dest_pattern(arena, policy.dest_patterns[start + pi], sink)?;
                        pi += 1;
                    }
                    sink.write_str("]}")?;
                }
                NormClause::CountPerWindow {
                    clause_id,
                    max_count,
                    window_ticks,
                } => {
                    sink.write_str("{\"$type\":\"countPerWindow\",\"clauseId\":")?;
                    write_canonical_string(arena.str_of(clause_id), sink)?;
                    sink.write_str(",\"maxCount\":")?;
                    write_i64_decimal(max_count as i64, sink)?;
                    sink.write_str(",\"windowTicks\":")?;
                    write_i64_decimal(window_ticks as i64, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::QuantityPerWindow {
                    clause_id,
                    arg,
                    max_quantity,
                    window_ticks,
                } => {
                    sink.write_str("{\"$type\":\"quantityPerWindow\",\"argument\":")?;
                    write_canonical_string(arena.str_of(arg), sink)?;
                    sink.write_str(",\"clauseId\":")?;
                    write_canonical_string(arena.str_of(clause_id), sink)?;
                    sink.write_str(",\"maxQuantity\":")?;
                    write_i64_decimal(max_quantity, sink)?;
                    sink.write_str(",\"windowTicks\":")?;
                    write_i64_decimal(window_ticks as i64, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::MinDwell {
                    clause_id,
                    min_ticks,
                } => {
                    sink.write_str("{\"$type\":\"minDwell\",\"clauseId\":")?;
                    write_canonical_string(arena.str_of(clause_id), sink)?;
                    sink.write_str(",\"minTicks\":")?;
                    write_i64_decimal(min_ticks as i64, sink)?;
                    sink.write_byte(b'}')?;
                }
                NormClause::Label { label } => {
                    sink.write_str("{\"$type\":\"label\",\"label\":")?;
                    write_canonical_string(arena.str_of(label), sink)?;
                    sink.write_byte(b'}')?;
                }
            }
            ci += 1;
        }
        sink.write_str("],\"requireApproval\":")?;
        sink.write_str(if ap.require_approval { "true" } else { "false" })?;
        sink.write_byte(b'}')?;
        ai += 1;
    }

    // egress: allowAnyOrigin, allowLocal, allowNonNetwork, rules
    sink.write_str("],\"egress\":{\"allowAnyOrigin\":")?;
    sink.write_str(if policy.allow_any_origin { "true" } else { "false" })?;
    sink.write_str(",\"allowLocal\":")?;
    sink.write_str(if policy.allow_local { "true" } else { "false" })?;
    sink.write_str(",\"allowNonNetwork\":")?;
    sink.write_str(if policy.allow_non_network { "true" } else { "false" })?;
    sink.write_str(",\"rules\":[")?;
    let mut ri = 0;
    while ri < policy.egress_rules_len {
        if ri > 0 {
            sink.write_byte(b',')?;
        }
        let rule = &policy.egress_rules[ri];
        sink.write_str("{\"actions\":")?;
        write_str_span_array(
            arena,
            policy.str_slice(rule.actions_start, rule.actions_len),
            sink,
        )?;
        sink.write_str(",\"origin\":")?;
        write_norm_dest_pattern(arena, rule.origin, sink)?;
        sink.write_byte(b'}')?;
        ri += 1;
    }

    sink.write_str("]},\"formatVersion\":1,\"hostCeiling\":")?;
    write_norm_ceiling(arena, policy, policy.host_ceiling, sink)?;
    sink.write_str(",\"permitUndeclared\":")?;
    sink.write_str(if policy.permit_undeclared { "true" } else { "false" })?;
    sink.write_str(",\"policyId\":")?;
    write_canonical_string(arena.str_of(policy.policy_id), sink)?;
    sink.write_str(",\"principalCeilings\":[")?;
    let mut pci = 0;
    while pci < policy.principal_ceilings_len {
        if pci > 0 {
            sink.write_byte(b',')?;
        }
        let pc = &policy.principal_ceilings[pci];
        // ceiling, optional principalId, principalType, requireApprovalClasses
        sink.write_str("{\"ceiling\":")?;
        write_norm_ceiling(arena, policy, pc.ceiling, sink)?;
        if let Some(pid) = pc.principal_id {
            sink.write_str(",\"principalId\":")?;
            write_canonical_string(arena.str_of(pid), sink)?;
        }
        sink.write_str(",\"principalType\":")?;
        write_canonical_string(arena.str_of(pc.principal_type), sink)?;
        sink.write_str(",\"requireApprovalClasses\":")?;
        write_str_span_array(
            arena,
            policy.str_slice(pc.req_approval_start, pc.req_approval_len),
            sink,
        )?;
        sink.write_byte(b'}')?;
        pci += 1;
    }
    sink.write_str("],\"requireApprovalClasses\":")?;
    write_str_span_array(
        arena,
        policy.str_slice(policy.req_approval_start, policy.req_approval_len),
        sink,
    )?;
    sink.write_byte(b'}')
}

/// Compute the `fuaran-policy-sha256-v1` content address of a [`NormalizedPolicy`] in constant stack space.
pub fn compute_policy_hash(arena: &Arena<'_>, policy: &NormalizedPolicy) -> Result<PolicyHash, ()> {
    let mut hasher = Sha256::new();
    hasher.update(POLICY_DOMAIN_SEPARATOR);
    write_canonical_policy(arena, policy, &mut hasher)?;
    Ok(PolicyHash::from_hex(&hasher.finalize_hex()))
}

/// Parse policy JSON bytes, emit canonical JSON into `canonical_out`, and return `(canonical_len, PolicyHash)`.
pub fn canonicalize_and_hash_policy(
    input_json: &[u8],
    arena: &mut Arena<'_>,
    norm: &mut NormalizedPolicy,
    canonical_out: &mut [u8],
) -> Result<(usize, PolicyHash), &'static str> {
    let root = parse_json_bytes(input_json, arena)?;
    *norm = NormalizedPolicy::new();
    decode_and_normalize_policy(arena, root, norm)?;
    let mut slice_sink = SliceSink::new(canonical_out);
    write_canonical_policy(arena, norm, &mut slice_sink).map_err(|_| "canonical output overflow")?;
    let written = slice_sink.len();
    let hash = compute_policy_hash(arena, norm).map_err(|_| "policy hash failure")?;
    Ok((written, hash))
}

/// Verify that `canonical_text` is already normalized canonical `CrossHost` policy JSON and compute its [`PolicyHash`].
pub fn content_hash_of_canonical_bytes(
    canonical_text: &[u8],
    arena: &mut Arena<'_>,
    norm: &mut NormalizedPolicy,
) -> Result<PolicyHash, &'static str> {
    let root = parse_json_bytes(canonical_text, arena)?;
    *norm = NormalizedPolicy::new();
    decode_and_normalize_policy(arena, root, norm)?;
    let mut matcher = ExactMatchSink::new(canonical_text);
    write_canonical_policy(arena, norm, &mut matcher).map_err(|_| "canonical check failed")?;
    if !matcher.finish() {
        return Err("policy JSON text is not in normalized canonical CrossHost form");
    }
    compute_policy_hash(arena, norm).map_err(|_| "policy hash failure")
}

// ============================================================================
//  Request wire decoding and pure three-way evaluation
// ============================================================================

/// Stack-allocated evaluation outcome from `#![no_std]` JSON evaluation.
pub struct WireEvaluationResult<'a> {
    pub verdict: PolicyVerdict<'a>,
    pub policy_hash: PolicyHash,
    pub updated_counters_len: usize,
}

fn decode_entity_ref<'a>(
    arena: &'a Arena<'_>,
    idx: u32,
) -> Result<EntityRef<'a>, &'static str> {
    let m = expect_closed_obj(arena, idx, &["entityType", "id"])?;
    let et = req_str_span(arena, m, "entityType", true)?;
    let id = req_str_span(arena, m, "id", true)?;
    Ok(EntityRef {
        entity_type: arena.str_of(et),
        id: arena.str_of(id),
    })
}

fn decode_request_destination<'a>(
    arena: &'a Arena<'_>,
    idx: u32,
) -> Result<RequestDestination<'a>, &'static str> {
    let tag = req_type_tag(arena, idx)?;
    match tag {
        "absent" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(RequestDestination::Absent)
        }
        "local" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(RequestDestination::Local)
        }
        "remote" => {
            let m = expect_closed_obj(arena, idx, &["$type", "host"])?;
            let h = req_str_span(arena, m, "host", false)?;
            Ok(RequestDestination::Remote(arena.str_of(h)))
        }
        "nonNetwork" => {
            let m = expect_closed_obj(arena, idx, &["$type", "scheme"])?;
            let s = req_str_span(arena, m, "scheme", false)?;
            Ok(RequestDestination::NonNetwork(arena.str_of(s)))
        }
        "rejected" => {
            expect_closed_obj(arena, idx, &["$type"])?;
            Ok(RequestDestination::Rejected)
        }
        _ => Err("unknown requestDestination $type"),
    }
}

fn decode_window_counter(arena: &Arena<'_>, idx: u32) -> Result<WindowCounter, &'static str> {
    let m = expect_closed_obj(
        arena,
        idx,
        &["count", "lastAt", "quantity", "quantitySince", "since"],
    )?;
    let since = decode_int64_node(arena, req_member(arena, m, "since")?)?;
    let count = decode_int32_node(arena, req_member(arena, m, "count")?)?;
    let q_since = decode_int64_node(arena, req_member(arena, m, "quantitySince")?)?;
    let qty = decode_int64_node(arena, req_member(arena, m, "quantity")?)?;
    let last_at = match find_member(arena, m, "lastAt") {
        None => None,
        Some(l_idx) => Some(decode_int64_node(arena, l_idx)?),
    };
    Ok(WindowCounter {
        since,
        count,
        quantity_since: q_since,
        quantity: qty,
        last_at,
    })
}

fn decode_grant<'a>(
    arena: &'a Arena<'_>,
    idx: u32,
) -> Result<ApprovalGrantPresentation<'a>, &'static str> {
    let m = expect_closed_obj(
        arena,
        idx,
        &[
            "approver",
            "expiresAt",
            "grantId",
            "policyHash",
            "previewDigest",
        ],
    )?;
    let gid = req_str_span(arena, m, "grantId", false)?;
    let pd = req_str_span(arena, m, "previewDigest", false)?;
    let ph = opt_str_span(arena, m, "policyHash", false)?.map(|s| arena.str_of(s));
    let approver = match find_member(arena, m, "approver") {
        None => None,
        Some(a_idx) => Some(decode_entity_ref(arena, a_idx)?),
    };
    let expires_at = match find_member(arena, m, "expiresAt") {
        None => None,
        Some(e_idx) => Some(decode_int64_node(arena, e_idx)?),
    };
    Ok(ApprovalGrantPresentation {
        grant_id: arena.str_of(gid),
        preview_digest: arena.str_of(pd),
        policy_hash: ph,
        approver,
        expires_at,
    })
}

#[derive(Clone, Copy)]
enum CeilingEval {
    Allow,
    NeedsApproval,
    Deny { start: usize, len: usize },
}

fn join_ceiling_eval(left: CeilingEval, right: CeilingEval) -> CeilingEval {
    match (left, right) {
        (CeilingEval::Deny { start, len }, _) => CeilingEval::Deny { start, len },
        (_, CeilingEval::Deny { start, len }) => CeilingEval::Deny { start, len },
        (CeilingEval::NeedsApproval, _) | (_, CeilingEval::NeedsApproval) => {
            CeilingEval::NeedsApproval
        }
        (CeilingEval::Allow, CeilingEval::Allow) => CeilingEval::Allow,
    }
}

fn eval_single_ceiling(
    arena: &Arena<'_>,
    policy: &NormalizedPolicy,
    ceil: NormCeiling,
    req_approval: &[StrSpan],
    effective_classes: &[&str],
) -> CeilingEval {
    if let NormCeiling::Bounded { start, len } = ceil {
        let permitted = policy.str_slice(start, len);
        for &ec in effective_classes {
            let mut found = false;
            for &p in permitted {
                if arena.str_of(p) == ec {
                    found = true;
                    break;
                }
            }
            if !found {
                return CeilingEval::Deny { start, len };
            }
        }
    }
    for &ec in effective_classes {
        for &rc in req_approval {
            if arena.str_of(rc) == ec {
                return CeilingEval::NeedsApproval;
            }
        }
    }
    CeilingEval::Allow
}

fn dest_matches_pattern(
    arena: &Arena<'_>,
    pat: NormDestPattern,
    dest: RequestDestination<'_>,
) -> bool {
    match (pat, dest) {
        (NormDestPattern::Local, RequestDestination::Local) => true,
        (NormDestPattern::Remote, RequestDestination::Remote(h)) => {
            let mut buf = [0u8; 256];
            matches!(normalize_host_into(h, &mut buf), Ok(nh) if !nh.is_empty())
        }
        (NormDestPattern::ExactHost(exp), RequestDestination::Remote(h)) => {
            let mut buf = [0u8; 256];
            let Ok(nh) = normalize_host_into(h, &mut buf) else {
                return false;
            };
            let ne = arena.str_of(exp);
            !ne.is_empty() && nh == ne
        }
        (NormDestPattern::HostSuffix(suf), RequestDestination::Remote(h)) => {
            let mut buf = [0u8; 256];
            let Ok(nh) = normalize_host_into(h, &mut buf) else {
                return false;
            };
            let ns = arena.str_of(suf);
            if ns.is_empty() {
                return false;
            }
            if nh == ns {
                return true;
            }
            if nh.len() > ns.len() && nh.ends_with(ns) {
                nh.as_bytes()[nh.len() - ns.len() - 1] == b'.'
            } else {
                false
            }
        }
        _ => false,
    }
}

fn write_entity_canonical<S: ByteSink>(e: EntityRef<'_>, sink: &mut S) -> Result<(), ()> {
    sink.write_str("{\"entityType\":")?;
    write_canonical_string(e.entity_type, sink)?;
    sink.write_str(",\"id\":")?;
    write_canonical_string(e.id, sink)?;
    sink.write_byte(b'}')
}

fn write_request_dest_canonical<S: ByteSink>(
    dest: RequestDestination<'_>,
    sink: &mut S,
) -> Result<(), ()> {
    match dest {
        RequestDestination::Absent => sink.write_str("{\"$type\":\"absent\"}"),
        RequestDestination::Local => sink.write_str("{\"$type\":\"local\"}"),
        RequestDestination::Remote(h) => {
            sink.write_str("{\"$type\":\"remote\",\"host\":")?;
            write_canonical_string(h, sink)?;
            sink.write_byte(b'}')
        }
        RequestDestination::NonNetwork(s) => {
            sink.write_str("{\"$type\":\"nonNetwork\",\"scheme\":")?;
            write_canonical_string(s, sink)?;
            sink.write_byte(b'}')
        }
        RequestDestination::Rejected => sink.write_str("{\"$type\":\"rejected\"}"),
    }
}

fn compute_preview_digest(
    arena: &Arena<'_>,
    policy_hash: &PolicyHash,
    action_id: &str,
    effective_classes: &[&str],
    args_node_idx: u32,
    dest: RequestDestination<'_>,
    payload_bytes: i32,
    principal: EntityRef<'_>,
    program_author: Option<EntityRef<'_>>,
    resource: EntityRef<'_>,
) -> Result<PreviewDigest, ()> {
    // Keys in strict ordinal order:
    // action, arguments, destination, payloadBytes, policyHash, principal, [programAuthor], resource
    let mut hasher = Sha256::new();
    hasher.update(PREVIEW_DOMAIN_SEPARATOR);
    hasher.write_str("{\"action\":{\"classes\":[")?;
    let mut i = 0;
    while i < effective_classes.len() {
        if i > 0 {
            hasher.write_byte(b',')?;
        }
        write_canonical_string(effective_classes[i], &mut hasher)?;
        i += 1;
    }
    hasher.write_str("],\"id\":")?;
    write_canonical_string(action_id, &mut hasher)?;
    hasher.write_str("},\"arguments\":")?;
    write_canonical_node(arena, args_node_idx, &mut hasher)?;
    hasher.write_str(",\"destination\":")?;
    write_request_dest_canonical(dest, &mut hasher)?;
    hasher.write_str(",\"payloadBytes\":")?;
    write_i64_decimal(payload_bytes as i64, &mut hasher)?;
    hasher.write_str(",\"policyHash\":")?;
    write_canonical_string(policy_hash.as_str(), &mut hasher)?;
    hasher.write_str(",\"principal\":")?;
    write_entity_canonical(principal, &mut hasher)?;
    if let Some(author) = program_author {
        hasher.write_str(",\"programAuthor\":")?;
        write_entity_canonical(author, &mut hasher)?;
    }
    hasher.write_str(",\"resource\":")?;
    write_entity_canonical(resource, &mut hasher)?;
    hasher.write_byte(b'}')?;
    Ok(PreviewDigest::from_hex(&hasher.finalize_hex()))
}

fn find_counter(entries: &[WindowCounterEntry<'_>], len: usize, cid: &str) -> WindowCounter {
    let mut i = 0;
    while i < len {
        if entries[i].clause_id == cid {
            return entries[i].counter;
        }
        i += 1;
    }
    WindowCounter::EMPTY
}

fn upsert_counter<'a>(
    entries: &mut [WindowCounterEntry<'a>],
    len: &mut usize,
    cid: &'a str,
    counter: WindowCounter,
) -> Result<(), &'static str> {
    let mut i = 0;
    while i < *len {
        if entries[i].clause_id == cid {
            entries[i].counter = counter;
            return Ok(());
        }
        i += 1;
    }
    if *len >= entries.len() {
        return Err("window counter table capacity exceeded");
    }
    entries[*len] = WindowCounterEntry {
        clause_id: cid,
        counter,
    };
    *len += 1;
    Ok(())
}

/// Evaluate a parsed `PolicyRequest` node against an already-normalized `PolicyDocument` in `#![no_std]` with zero heap allocation.
pub fn evaluate_parsed_request<'a>(
    arena: &'a Arena<'_>,
    policy: &NormalizedPolicy,
    policy_hash: PolicyHash,
    req_root_idx: u32,
    out_counters: &mut [WindowCounterEntry<'a>; 64],
    alts_scratch: &'a mut [&'a str; 128],
) -> Result<WireEvaluationResult<'a>, &'static str> {
    let rm = expect_closed_obj(
        arena,
        req_root_idx,
        &[
            "action",
            "consumedGrantIds",
            "context",
            "grant",
            "principal",
            "resource",
            "windowCounters",
        ],
    )?;

    let principal = decode_entity_ref(arena, req_member(arena, rm, "principal")?)?;
    let act_m = expect_closed_obj(arena, req_member(arena, rm, "action")?, &["classes", "id"])?;
    let action_id_span = req_str_span(arena, act_m, "id", false)?;
    let action_id = arena.str_of(action_id_span);
    let act_classes_arr = req_arr(arena, act_m, "classes")?;
    let mut req_act_classes = [StrSpan::default(); 128];
    let req_act_classes_len = decode_str_array(arena, act_classes_arr, false, &mut req_act_classes)?;

    let resource = decode_entity_ref(arena, req_member(arena, rm, "resource")?)?;

    let ctx_m = expect_closed_obj(
        arena,
        req_member(arena, rm, "context")?,
        &[
            "arguments",
            "destination",
            "now",
            "payloadBytes",
            "programAuthor",
        ],
    )?;
    let args_node_idx = req_member(arena, ctx_m, "arguments")?;
    let dest = decode_request_destination(arena, req_member(arena, ctx_m, "destination")?)?;
    let payload_bytes = decode_int32_node(arena, req_member(arena, ctx_m, "payloadBytes")?)?;
    let now = match find_member(arena, ctx_m, "now") {
        None => None,
        Some(n_idx) => Some(decode_int64_node(arena, n_idx)?),
    };
    let program_author = match find_member(arena, ctx_m, "programAuthor") {
        None => None,
        Some(pa_idx) => Some(decode_entity_ref(arena, pa_idx)?),
    };

    // Decode initial windowCounters
    let mut base_counters_len = 0usize;
    if let Some(wc_idx) = find_member(arena, rm, "windowCounters") {
        let JNode::Obj { start, len } = arena.node(wc_idx) else {
            return Err("windowCounters must be a JSON object");
        };
        let members = arena.obj_slice(start, len);
        for m in members {
            let cid = arena.str_of(m.key);
            let wc = decode_window_counter(arena, m.value)?;
            upsert_counter(out_counters, &mut base_counters_len, cid, wc)?;
        }
    }
    let initial_snapshot = *out_counters;
    let initial_len = base_counters_len;

    let restore_unchanged =
        |counters: &mut [WindowCounterEntry<'a>; 64], verdict: PolicyVerdict<'a>| {
            *counters = initial_snapshot;
            Ok(WireEvaluationResult {
                verdict,
                policy_hash,
                updated_counters_len: initial_len,
            })
        };

    let grant = match find_member(arena, rm, "grant") {
        None => None,
        Some(g_idx) => Some(decode_grant(arena, g_idx)?),
    };

    let mut consumed_spans = [StrSpan::default(); 128];
    let mut consumed_len = 0usize;
    if let Some(cg_idx) = find_member(arena, rm, "consumedGrantIds") {
        let JNode::Arr { start, len } = arena.node(cg_idx) else {
            return Err("consumedGrantIds must be an array");
        };
        consumed_len = decode_str_array(
            arena,
            arena.arr_slice(start, len),
            false,
            &mut consumed_spans,
        )?;
    }

    // Step 1: Structural & fail-closed request validation
    if principal.entity_type.is_empty() || principal.id.is_empty() {
        return restore_unchanged(out_counters, PolicyVerdict::deny("principal-invalid"));
    }
    if action_id.is_empty() {
        return restore_unchanged(out_counters, PolicyVerdict::deny("action-invalid"));
    }
    if resource.entity_type.is_empty() || resource.id.is_empty() {
        return restore_unchanged(out_counters, PolicyVerdict::deny("resource-invalid"));
    }
    if payload_bytes < 0 {
        return restore_unchanged(out_counters, PolicyVerdict::deny("payload-bytes-invalid"));
    }
    let mut ci = 0;
    while ci < initial_len {
        let c = out_counters[ci].counter;
        if c.count < 0 || c.quantity < 0 {
            return restore_unchanged(out_counters, PolicyVerdict::deny("window-counter-invalid"));
        }
        ci += 1;
    }

    // Parse context.arguments into scalar vs uncheckable entries
    let JNode::Obj {
        start: arg_start,
        len: arg_len,
    } = arena.node(args_node_idx)
    else {
        return restore_unchanged(out_counters, PolicyVerdict::deny("arguments-not-object"));
    };
    let arg_members = arena.obj_slice(arg_start, arg_len);

    // Step 2: Action registration lookup
    let mut declared_idx: Option<usize> = None;
    let mut ai = 0;
    while ai < policy.actions_len {
        if arena.str_of(policy.actions[ai].action_id) == action_id {
            declared_idx = Some(ai);
            break;
        }
        ai += 1;
    }

    if declared_idx.is_none() && !policy.permit_undeclared {
        let n = policy.actions_len.min(alts_scratch.len());
        let mut k = 0;
        while k < n {
            alts_scratch[k] = arena.str_of(policy.actions[k].action_id);
            k += 1;
        }
        return restore_unchanged(
            out_counters,
            PolicyVerdict::deny_with("undeclared-action", &alts_scratch[..n]),
        );
    }

    // Step 3: Effective classes & monotone ceilings
    let mut eff_classes = [""; 256];
    let mut eff_len = 0usize;
    let mut rci = 0;
    while rci < req_act_classes_len {
        eff_classes[eff_len] = arena.str_of(req_act_classes[rci]);
        eff_len += 1;
        rci += 1;
    }
    if let Some(d_idx) = declared_idx {
        let ap = &policy.actions[d_idx];
        let decl_classes = policy.str_slice(ap.classes_start, ap.classes_len);
        for &dc in decl_classes {
            if eff_len < eff_classes.len() {
                eff_classes[eff_len] = arena.str_of(dc);
                eff_len += 1;
            }
        }
    }
    if eff_len > 1 {
        let mut x = 1;
        while x < eff_len {
            let cur = eff_classes[x];
            let mut y = x;
            while y > 0 && cmp_utf16_ordinal(eff_classes[y - 1], cur).is_gt() {
                eff_classes[y] = eff_classes[y - 1];
                y -= 1;
            }
            eff_classes[y] = cur;
            x += 1;
        }
        let mut w = 1;
        let mut r = 1;
        while r < eff_len {
            if eff_classes[r] != eff_classes[w - 1] {
                eff_classes[w] = eff_classes[r];
                w += 1;
            }
            r += 1;
        }
        eff_len = w;
    }
    let effective_classes = &eff_classes[..eff_len];

    // Evaluate ceilings in exact order: host -> principalCeilings -> authorCeilings -> action.requireApproval
    let mut combined = eval_single_ceiling(
        arena,
        policy,
        policy.host_ceiling,
        policy.str_slice(policy.req_approval_start, policy.req_approval_len),
        effective_classes,
    );

    if !matches!(combined, CeilingEval::Deny { .. }) {
        let mut pci = 0;
        while pci < policy.principal_ceilings_len {
            let pc = &policy.principal_ceilings[pci];
            let matches_p = arena.str_of(pc.principal_type) == principal.entity_type
                && pc
                    .principal_id
                    .map(|pid| arena.str_of(pid) == principal.id)
                    .unwrap_or(true);
            if matches_p {
                let d = eval_single_ceiling(
                    arena,
                    policy,
                    pc.ceiling,
                    policy.str_slice(pc.req_approval_start, pc.req_approval_len),
                    effective_classes,
                );
                combined = join_ceiling_eval(combined, d);
                if matches!(combined, CeilingEval::Deny { .. }) {
                    break;
                }
            }
            pci += 1;
        }
    }

    if !matches!(combined, CeilingEval::Deny { .. })
        && let Some(author) = program_author
    {
        let mut pci = 0;
        while pci < policy.principal_ceilings_len {
            let pc = &policy.principal_ceilings[pci];
            let matches_a = arena.str_of(pc.principal_type) == author.entity_type
                && pc
                    .principal_id
                    .map(|pid| arena.str_of(pid) == author.id)
                    .unwrap_or(true);
            if matches_a {
                let d = eval_single_ceiling(
                    arena,
                    policy,
                    pc.ceiling,
                    policy.str_slice(pc.req_approval_start, pc.req_approval_len),
                    effective_classes,
                );
                combined = join_ceiling_eval(combined, d);
                if matches!(combined, CeilingEval::Deny { .. }) {
                    break;
                }
            }
            pci += 1;
        }
    }

    if !matches!(combined, CeilingEval::Deny { .. })
        && let Some(d_idx) = declared_idx
        && policy.actions[d_idx].require_approval
    {
        combined = join_ceiling_eval(combined, CeilingEval::NeedsApproval);
    }

    let requires_approval = match combined {
        CeilingEval::Deny { start, len } => {
            let permitted = policy.str_slice(start, len);
            let n = permitted.len().min(alts_scratch.len());
            let mut k = 0;
            while k < n {
                alts_scratch[k] = arena.str_of(permitted[k]);
                k += 1;
            }
            return restore_unchanged(
                out_counters,
                PolicyVerdict::deny_with("class-outside-ceiling", &alts_scratch[..n]),
            );
        }
        CeilingEval::NeedsApproval => true,
        CeilingEval::Allow => false,
    };

    // Step 4: Document-level egress
    match dest {
        RequestDestination::Absent => {}
        RequestDestination::Rejected => {
            return restore_unchanged(out_counters, PolicyVerdict::deny("destination-unparseable"));
        }
        RequestDestination::Local => {
            if !policy.allow_local {
                return restore_unchanged(
                    out_counters,
                    PolicyVerdict::deny("destination-local-refused"),
                );
            }
        }
        RequestDestination::NonNetwork(_) => {
            if !policy.allow_non_network {
                return restore_unchanged(
                    out_counters,
                    PolicyVerdict::deny("destination-scheme-refused"),
                );
            }
        }
        RequestDestination::Remote(host) => {
            let mut norm_buf = [0u8; 256];
            let Ok(norm_host) = normalize_host_into(host, &mut norm_buf) else {
                return restore_unchanged(
                    out_counters,
                    PolicyVerdict::deny("destination-unparseable"),
                );
            };
            if norm_host.is_empty() {
                return restore_unchanged(
                    out_counters,
                    PolicyVerdict::deny("destination-unparseable"),
                );
            }
            if !policy.allow_any_origin {
                let mut permitted = false;
                let mut ri = 0;
                while ri < policy.egress_rules_len {
                    let rule = &policy.egress_rules[ri];
                    let rule_actions = policy.str_slice(rule.actions_start, rule.actions_len);
                    let mut act_ok = false;
                    for &ra in rule_actions {
                        let ras = arena.str_of(ra);
                        if ras == action_id || ras == EGRESS_ANY_ACTION {
                            act_ok = true;
                            break;
                        }
                    }
                    if act_ok
                        && dest_matches_pattern(
                            arena,
                            rule.origin,
                            RequestDestination::Remote(norm_host),
                        )
                    {
                        permitted = true;
                        break;
                    }
                    ri += 1;
                }
                if !permitted {
                    return restore_unchanged(
                        out_counters,
                        PolicyVerdict::deny("destination-host-refused"),
                    );
                }
            }
        }
    }

    // Helper reading scalar or uncheckable status for a named argument
    enum ArgRead<'x> {
        Absent,
        Scalar(&'x str),
        Uncheckable,
    }

    let lookup_arg = |target_name: &str| -> ArgRead<'a> {
        for m in arg_members {
            if arena.str_of(m.key) == target_name {
                return match arena.node(m.value) {
                    JNode::Str(s) => ArgRead::Scalar(arena.str_of(s)),
                    JNode::Num {
                        canonical,
                        safe_int: Some(_),
                    } => ArgRead::Scalar(arena.str_of(canonical)),
                    _ => ArgRead::Uncheckable,
                };
            }
        }
        ArgRead::Absent
    };

    // Step 5: Action clauses in declared order
    if let Some(d_idx) = declared_idx {
        let ap = &policy.actions[d_idx];
        let mut idx = 0;
        while idx < ap.clauses_len {
            let clause = policy.clauses[ap.clauses_start + idx];
            match clause {
                NormClause::Label { .. } => {}
                NormClause::ByteCeiling { max_bytes } => {
                    if max_bytes < 0 {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("clause-invalid"),
                        );
                    }
                    if payload_bytes > max_bytes {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("payload-over-ceiling"),
                        );
                    }
                }
                NormClause::Required { arg } => match lookup_arg(arena.str_of(arg)) {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Scalar(_) => {}
                    ArgRead::Absent => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-required"),
                        );
                    }
                },
                NormClause::AllowList { arg, start, len } => match lookup_arg(arena.str_of(arg)) {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Absent => {}
                    ArgRead::Scalar(v) => {
                        let permitted = policy.str_slice(start, len);
                        let mut ok = false;
                        for &p in permitted {
                            if arena.str_of(p) == v {
                                ok = true;
                                break;
                            }
                        }
                        if !ok {
                            let n = permitted.len().min(alts_scratch.len());
                            let mut k = 0;
                            while k < n {
                                alts_scratch[k] = arena.str_of(permitted[k]);
                                k += 1;
                            }
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny_with(
                                    "argument-not-allowed",
                                    &alts_scratch[..n],
                                ),
                            );
                        }
                    }
                },
                NormClause::DenyList { arg, start, len } => match lookup_arg(arena.str_of(arg)) {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Absent => {}
                    ArgRead::Scalar(v) => {
                        let refused = policy.str_slice(start, len);
                        for &r in refused {
                            if arena.str_of(r) == v {
                                return restore_unchanged(
                                    out_counters,
                                    PolicyVerdict::deny("argument-not-allowed"),
                                );
                            }
                        }
                    }
                },
                NormClause::AllowPrefix { arg, start, len } => match lookup_arg(arena.str_of(arg))
                {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Absent => {}
                    ArgRead::Scalar(v) => {
                        let prefixes = policy.str_slice(start, len);
                        let mut ok = false;
                        for &p in prefixes {
                            if under_prefix(arena.str_of(p), v) {
                                ok = true;
                                break;
                            }
                        }
                        if !ok {
                            let n = prefixes.len().min(alts_scratch.len());
                            let mut k = 0;
                            while k < n {
                                alts_scratch[k] = arena.str_of(prefixes[k]);
                                k += 1;
                            }
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny_with(
                                    "argument-not-allowed",
                                    &alts_scratch[..n],
                                ),
                            );
                        }
                    }
                },
                NormClause::AtMost { arg, limit } => match lookup_arg(arena.str_of(arg)) {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Absent => {}
                    ArgRead::Scalar(text) => match parse_canonical_integer(text) {
                        None => {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("argument-not-integer"),
                            );
                        }
                        Some(n) if n <= limit => {}
                        Some(_) => {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("integer-above-maximum"),
                            );
                        }
                    },
                },
                NormClause::AtLeast { arg, limit } => match lookup_arg(arena.str_of(arg)) {
                    ArgRead::Uncheckable => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("argument-type-unexpected"),
                        );
                    }
                    ArgRead::Absent => {}
                    ArgRead::Scalar(text) => match parse_canonical_integer(text) {
                        None => {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("argument-not-integer"),
                            );
                        }
                        Some(n) if n >= limit => {}
                        Some(_) => {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("integer-below-minimum"),
                            );
                        }
                    },
                },
                NormClause::Destination { start, len } => match dest {
                    RequestDestination::Rejected => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("destination-unparseable"),
                        );
                    }
                    RequestDestination::Absent => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("destination-required"),
                        );
                    }
                    RequestDestination::NonNetwork(_) => {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("destination-not-allowed"),
                        );
                    }
                    _ => {
                        let mut ok = false;
                        let mut pi = 0;
                        while pi < len {
                            if dest_matches_pattern(arena, policy.dest_patterns[start + pi], dest) {
                                ok = true;
                                break;
                            }
                            pi += 1;
                        }
                        if !ok {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("destination-not-allowed"),
                            );
                        }
                    }
                },
                NormClause::MinDwell {
                    clause_id,
                    min_ticks,
                } => {
                    if min_ticks <= 0 {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-invalid"),
                        );
                    }
                    let Some(now_t) = now else {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-no-clock"),
                        );
                    };
                    let cid = arena.str_of(clause_id);
                    let current = find_counter(out_counters, base_counters_len, cid);
                    if let Some(last) = current.last_at
                        && within_window(last, min_ticks, now_t)
                    {
                        return restore_unchanged(out_counters, PolicyVerdict::deny("within-dwell"));
                    }
                    let updated = WindowCounter {
                        last_at: Some(now_t),
                        ..current
                    };
                    upsert_counter(out_counters, &mut base_counters_len, cid, updated)?;
                }
                NormClause::CountPerWindow {
                    clause_id,
                    max_count,
                    window_ticks,
                } => {
                    if window_ticks <= 0 || max_count < 0 {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-invalid"),
                        );
                    }
                    let Some(now_t) = now else {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-no-clock"),
                        );
                    };
                    let cid = arena.str_of(clause_id);
                    let current = find_counter(out_counters, base_counters_len, cid);
                    let (since, active_count) =
                        if current.count > 0 && within_window(current.since, window_ticks, now_t) {
                            (current.since, current.count)
                        } else {
                            (now_t, 0)
                        };
                    if (active_count as i64) + 1 > max_count as i64 {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("count-over-window"),
                        );
                    }
                    let next_count = if active_count == i32::MAX {
                        i32::MAX
                    } else {
                        active_count + 1
                    };
                    let updated = WindowCounter {
                        since,
                        count: next_count,
                        last_at: Some(now_t),
                        ..current
                    };
                    upsert_counter(out_counters, &mut base_counters_len, cid, updated)?;
                }
                NormClause::QuantityPerWindow {
                    clause_id,
                    arg,
                    max_quantity,
                    window_ticks,
                } => {
                    if window_ticks <= 0 || max_quantity < 0 {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-invalid"),
                        );
                    }
                    let qty = match lookup_arg(arena.str_of(arg)) {
                        ArgRead::Uncheckable => {
                            return restore_unchanged(
                                out_counters,
                                PolicyVerdict::deny("argument-type-unexpected"),
                            );
                        }
                        ArgRead::Absent => 0i64,
                        ArgRead::Scalar(text) => match parse_canonical_integer(text) {
                            Some(n) if n >= 0 => n,
                            _ => {
                                return restore_unchanged(
                                    out_counters,
                                    PolicyVerdict::deny("quantity-invalid"),
                                );
                            }
                        },
                    };
                    let Some(now_t) = now else {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("window-no-clock"),
                        );
                    };
                    let cid = arena.str_of(clause_id);
                    let current = find_counter(out_counters, base_counters_len, cid);
                    let (q_since, active_sum) = if current.quantity > 0
                        && within_window(current.quantity_since, window_ticks, now_t)
                    {
                        (current.quantity_since, current.quantity)
                    } else {
                        (now_t, 0)
                    };
                    if active_sum > max_quantity || qty > max_quantity - active_sum {
                        return restore_unchanged(
                            out_counters,
                            PolicyVerdict::deny("quantity-over-window"),
                        );
                    }
                    let updated = WindowCounter {
                        quantity_since: q_since,
                        quantity: saturating_add_non_negative(active_sum, qty),
                        last_at: Some(now_t),
                        ..current
                    };
                    upsert_counter(out_counters, &mut base_counters_len, cid, updated)?;
                }
            }
            idx += 1;
        }
    }

    // Step 6: Compute previewDigest
    let Ok(digest) = compute_preview_digest(
        arena,
        &policy_hash,
        action_id,
        effective_classes,
        args_node_idx,
        dest,
        payload_bytes,
        principal,
        program_author,
        resource,
    ) else {
        return restore_unchanged(out_counters, PolicyVerdict::deny("request-unencodable"));
    };

    // Step 7: Grant & verdict resolution
    if let Some(g) = grant {
        if g.grant_id.is_empty() {
            return restore_unchanged(out_counters, PolicyVerdict::deny("grant-id-empty"));
        }
        let mut ci = 0;
        while ci < consumed_len {
            if arena.str_of(consumed_spans[ci]) == g.grant_id {
                return restore_unchanged(out_counters, PolicyVerdict::deny("grant-replayed"));
            }
            ci += 1;
        }
        if g.preview_digest != digest.as_str() {
            return restore_unchanged(out_counters, PolicyVerdict::deny("grant-digest-mismatch"));
        }
        if let Some(ph) = g.policy_hash
            && ph != policy_hash.as_str()
        {
            return restore_unchanged(out_counters, PolicyVerdict::deny("grant-policy-mismatch"));
        }
        if let Some(approver) = g.approver
            && (approver == principal || program_author == Some(approver))
        {
            return restore_unchanged(out_counters, PolicyVerdict::deny("grant-self-approval"));
        }
        if let Some(exp) = g.expires_at {
            let Some(now_t) = now else {
                return restore_unchanged(out_counters, PolicyVerdict::deny("grant-expired"));
            };
            if now_t > exp {
                return restore_unchanged(out_counters, PolicyVerdict::deny("grant-expired"));
            }
        }
        Ok(WireEvaluationResult {
            verdict: PolicyVerdict::Allow,
            policy_hash,
            updated_counters_len: base_counters_len,
        })
    } else if requires_approval {
        restore_unchanged(out_counters, PolicyVerdict::NeedsApproval(digest))
    } else {
        Ok(WireEvaluationResult {
            verdict: PolicyVerdict::Allow,
            policy_hash,
            updated_counters_len: base_counters_len,
        })
    }
}
