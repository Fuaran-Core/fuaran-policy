// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

use fuaran_policy::eval::{
    NormalizedPolicy, canonicalize_and_hash_policy, compute_policy_hash,
    content_hash_of_canonical_bytes, decode_and_normalize_policy, evaluate_parsed_request,
};
use fuaran_policy::json::{Arena, JNode, ObjMember, parse_json_bytes};
use fuaran_policy::sha256::Sha256;
use fuaran_policy::types::{PolicyVerdict, WindowCounter, WindowCounterEntry};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

struct HeapArena {
    text: Vec<u8>,
    nodes: Vec<JNode>,
    items: Vec<u32>,
    members: Vec<ObjMember>,
}

impl HeapArena {
    fn new() -> Self {
        Self {
            text: vec![0u8; 256 * 1024],
            nodes: vec![JNode::Bool(false); 16384],
            items: vec![0u32; 16384],
            members: vec![ObjMember::default(); 16384],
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

fn find_obj_field(arena: &Arena<'_>, obj_idx: u32, key: &str) -> Option<u32> {
    let JNode::Obj { start, len } = arena.node(obj_idx) else {
        panic!("expected JSON object");
    };
    for m in arena.obj_slice(start, len) {
        if arena.str_of(m.key) == key {
            return Some(m.value);
        }
    }
    None
}

fn get_str<'a>(arena: &'a Arena<'_>, obj_idx: u32, key: &str) -> &'a str {
    let v = find_obj_field(arena, obj_idx, key)
        .unwrap_or_else(|| panic!("missing required string field '{key}'"));
    let JNode::Str(span) = arena.node(v) else {
        panic!("expected string for '{key}'");
    };
    arena.str_of(span)
}

fn get_str_vec(arena: &Arena<'_>, obj_idx: u32, key: &str) -> Vec<String> {
    let v = find_obj_field(arena, obj_idx, key)
        .unwrap_or_else(|| panic!("missing required array field '{key}'"));
    let JNode::Arr { start, len } = arena.node(v) else {
        panic!("expected array for '{key}'");
    };
    arena
        .arr_slice(start, len)
        .iter()
        .map(|&idx| {
            let JNode::Str(s) = arena.node(idx) else {
                panic!("expected string element in '{key}'");
            };
            arena.str_of(s).to_owned()
        })
        .collect()
}

fn get_int64(arena: &Arena<'_>, obj_idx: u32, key: &str) -> i64 {
    let v = find_obj_field(arena, obj_idx, key)
        .unwrap_or_else(|| panic!("missing required integer field '{key}'"));
    let JNode::Num {
        safe_int: Some(n), ..
    } = arena.node(v)
    else {
        panic!("expected integer for '{key}'");
    };
    n
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("corpus")
}

#[test]
fn sha256_matches_nist_vectors() {
    let mut h0 = Sha256::new();
    h0.update(b"");
    assert_eq!(
        core::str::from_utf8(&h0.finalize_hex()).unwrap(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let mut h1 = Sha256::new();
    h1.update(b"abc");
    assert_eq!(
        core::str::from_utf8(&h1.finalize_hex()).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn certifies_every_corpus_suite_bit_for_bit() {
    let dir = corpus_dir();
    let manifest_raw = fs::read(dir.join("manifest.json")).expect("read corpus/manifest.json");
    let mut manifest_store = HeapArena::new();
    let mut m_arena = manifest_store.arena();
    let m_root = parse_json_bytes(&manifest_raw, &mut m_arena).expect("parse manifest");
    let suites = get_str_vec(&m_arena, m_root, "suites");
    assert!(!suites.is_empty(), "manifest must list suites");

    let mut total_vectors = 0usize;

    for suite_file in suites {
        let suite_raw =
            fs::read(dir.join(&suite_file)).unwrap_or_else(|e| panic!("read {suite_file}: {e}"));
        let mut suite_store = HeapArena::new();
        let mut s_arena = suite_store.arena();
        let s_root = parse_json_bytes(&suite_raw, &mut s_arena)
            .unwrap_or_else(|e| panic!("parse {suite_file}: {e}"));

        // Decode suite-level policies map
        let mut policies: BTreeMap<String, (NormalizedPolicy, fuaran_policy::PolicyHash)> =
            BTreeMap::new();
        if let Some(p_obj) = find_obj_field(&s_arena, s_root, "policies") {
            let JNode::Obj { start, len } = s_arena.node(p_obj) else {
                panic!("{suite_file}.policies must be object");
            };
            let pairs: Vec<(String, u32)> = s_arena
                .obj_slice(start, len)
                .iter()
                .map(|m| (s_arena.str_of(m.key).to_owned(), m.value))
                .collect();
            for (pid, p_node) in pairs {
                let mut norm = NormalizedPolicy::new();
                decode_and_normalize_policy(&mut s_arena, p_node, &mut norm)
                    .unwrap_or_else(|e| panic!("{suite_file} policy '{pid}': {e}"));
                let hash = compute_policy_hash(&s_arena, &norm).expect("compute policy hash");
                policies.insert(pid, (norm, hash));
            }
        }

        let v_arr_idx = find_obj_field(&s_arena, s_root, "vectors").expect("vectors field");
        let JNode::Arr { start, len } = s_arena.node(v_arr_idx) else {
            panic!("{suite_file}.vectors must be array");
        };
        let vec_indices: Vec<u32> = s_arena.arr_slice(start, len).to_vec();

        for vec_idx in vec_indices {
            total_vectors += 1;
            let vid = get_str(&s_arena, vec_idx, "id").to_owned();
            let vtype = get_str(&s_arena, vec_idx, "$type").to_owned();

            match vtype.as_str() {
                "canonicalHash" => {
                    let input_json = get_str(&s_arena, vec_idx, "inputJson").to_owned();
                    let expected_canonical = get_str(&s_arena, vec_idx, "canonicalJson").to_owned();
                    let expected_hash = get_str(&s_arena, vec_idx, "expectedHash").to_owned();

                    let mut sub_store = HeapArena::new();
                    let mut sub_arena = sub_store.arena();
                    let mut norm = NormalizedPolicy::new();
                    let mut canonical_out = vec![0u8; 32768];
                    let (written, hash) = canonicalize_and_hash_policy(
                        input_json.as_bytes(),
                        &mut sub_arena,
                        &mut norm,
                        &mut canonical_out,
                    )
                    .unwrap_or_else(|e| panic!("{vid} canonicalize failed: {e}"));

                    let actual_canonical =
                        core::str::from_utf8(&canonical_out[..written]).unwrap();
                    assert_eq!(actual_canonical, expected_canonical, "{vid} canonicalJson");
                    assert_eq!(hash.as_str(), expected_hash, "{vid} expectedHash");

                    let mut chk_store = HeapArena::new();
                    let mut chk_arena = chk_store.arena();
                    let mut chk_norm = NormalizedPolicy::new();
                    let checked_hash = content_hash_of_canonical_bytes(
                        actual_canonical.as_bytes(),
                        &mut chk_arena,
                        &mut chk_norm,
                    )
                    .unwrap_or_else(|e| panic!("{vid} content_hash_of_canonical_bytes: {e}"));
                    assert_eq!(checked_hash.as_str(), expected_hash);

                    if input_json != expected_canonical {
                        let mut non_canon_store = HeapArena::new();
                        let mut non_canon_arena = non_canon_store.arena();
                        let mut non_canon_norm = NormalizedPolicy::new();
                        assert!(
                            content_hash_of_canonical_bytes(
                                input_json.as_bytes(),
                                &mut non_canon_arena,
                                &mut non_canon_norm
                            )
                            .is_err(),
                            "{vid} non-canonical input must be refused by content_hash_of_canonical_bytes"
                        );
                    }
                }
                "decodeReject" => {
                    let input_json = get_str(&s_arena, vec_idx, "inputJson").to_owned();
                    let mut sub_store = HeapArena::new();
                    let mut sub_arena = sub_store.arena();
                    let mut norm = NormalizedPolicy::new();
                    let mut canonical_out = vec![0u8; 32768];
                    assert!(
                        canonicalize_and_hash_policy(
                            input_json.as_bytes(),
                            &mut sub_arena,
                            &mut norm,
                            &mut canonical_out
                        )
                        .is_err(),
                        "{vid} must reject malformed policy JSON"
                    );
                }
                "verdict" => {
                    let policy_ref = get_str(&s_arena, vec_idx, "policyRef").to_owned();
                    let (norm_policy, policy_hash) = policies
                        .get(&policy_ref)
                        .unwrap_or_else(|| panic!("{vid}: missing policyRef '{policy_ref}'"));
                    let req_node =
                        find_obj_field(&s_arena, vec_idx, "request").expect("request node");

                    let mut out_counters = [WindowCounterEntry {
                        clause_id: "",
                        counter: WindowCounter::EMPTY,
                    }; 64];
                    let mut alts_scratch = [""; 128];

                    let eval_res = evaluate_parsed_request(
                        &s_arena,
                        norm_policy,
                        *policy_hash,
                        req_node,
                        &mut out_counters,
                        &mut alts_scratch,
                    )
                    .unwrap_or_else(|e| panic!("{vid} evaluate_parsed_request failed: {e}"));

                    let exp_v_node = find_obj_field(&s_arena, vec_idx, "expectedVerdict")
                        .expect("expectedVerdict");
                    let exp_tag = get_str(&s_arena, exp_v_node, "$type");

                    match (exp_tag, eval_res.verdict) {
                        ("allow", PolicyVerdict::Allow) => {}
                        ("needsApproval", PolicyVerdict::NeedsApproval(digest)) => {
                            let exp_digest = get_str(&s_arena, exp_v_node, "previewDigest");
                            assert_eq!(digest.as_str(), exp_digest, "{vid} previewDigest");
                        }
                        ("deny", PolicyVerdict::Deny { code, alternatives }) => {
                            let exp_code = get_str(&s_arena, exp_v_node, "code");
                            assert_eq!(code, exp_code, "{vid} denial code");
                            if find_obj_field(&s_arena, exp_v_node, "alternatives").is_some() {
                                let exp_alts = get_str_vec(&s_arena, exp_v_node, "alternatives");
                                let actual_alts: Vec<String> =
                                    alternatives.iter().map(|s| (*s).to_owned()).collect();
                                assert_eq!(actual_alts, exp_alts, "{vid} denial alternatives");
                            }
                        }
                        (_, actual) => {
                            panic!("{vid}: expected verdict '{exp_tag}', got {actual:?}");
                        }
                    }

                    if let Some(exp_c_node) = find_obj_field(&s_arena, vec_idx, "expectedCounters")
                    {
                        let JNode::Obj { start, len } = s_arena.node(exp_c_node) else {
                            panic!("{vid}.expectedCounters must be object");
                        };
                        let exp_members = s_arena.obj_slice(start, len);
                        assert_eq!(
                            eval_res.updated_counters_len,
                            exp_members.len(),
                            "{vid} counter entry count"
                        );
                        for em in exp_members {
                            let cid = s_arena.str_of(em.key);
                            let exp_since = get_int64(&s_arena, em.value, "since");
                            let exp_count = get_int64(&s_arena, em.value, "count") as i32;
                            let exp_qsince = get_int64(&s_arena, em.value, "quantitySince");
                            let exp_qty = get_int64(&s_arena, em.value, "quantity");
                            let exp_last = find_obj_field(&s_arena, em.value, "lastAt")
                                .map(|_| get_int64(&s_arena, em.value, "lastAt"));

                            let found = out_counters[..eval_res.updated_counters_len]
                                .iter()
                                .find(|e| e.clause_id == cid)
                                .unwrap_or_else(|| panic!("{vid}: missing counter '{cid}'"));
                            assert_eq!(
                                found.counter,
                                WindowCounter {
                                    since: exp_since,
                                    count: exp_count,
                                    quantity_since: exp_qsince,
                                    quantity: exp_qty,
                                    last_at: exp_last,
                                },
                                "{vid} counter '{cid}'"
                            );
                        }
                    }
                }
                other => panic!("{vid}: unknown vector $type '{other}'"),
            }
        }
    }

    assert!(total_vectors >= 50, "expected >= 50 corpus vectors");
}

#[test]
fn device_profile_fixed_stack_arena_evaluates_without_heap() {
    use fuaran_policy::json::FixedArenaStorage;

    let policy_json = br#"{"actions":[{"actionId":"actuator.set","classes":["actuator.write"],"clauses":[{"$type":"required","argument":"milliC"},{"$type":"atLeast","argument":"milliC","limit":-30000},{"$type":"atMost","argument":"milliC","limit":8000},{"$type":"byteCeiling","maxBytes":256},{"$type":"minDwell","clauseId":"dwell","minTicks":100},{"$type":"quantityPerWindow","argument":"milliC","clauseId":"qty","maxQuantity":9007199254740991,"windowTicks":1000}],"requireApproval":false}],"egress":{"allowAnyOrigin":false,"allowLocal":true,"allowNonNetwork":false,"rules":[]},"formatVersion":1,"hostCeiling":{"$type":"bounded","classes":["actuator.write"]},"permitUndeclared":false,"policyId":"device-stack","principalCeilings":[],"requireApprovalClasses":[]}"#;

    let mut fixed = FixedArenaStorage::<8192, 256, 256, 256>::new();
    let mut arena = fixed.arena();
    let mut norm = NormalizedPolicy::new();
    let mut canon_buf = [0u8; 2048];
    let (canon_len, hash) =
        canonicalize_and_hash_policy(policy_json, &mut arena, &mut norm, &mut canon_buf)
            .expect("fixed stack canonicalize");
    assert_eq!(&canon_buf[..canon_len], policy_json);

    // First request within safe JSON integer clock bounds admits on fixed stack arena
    {
        let mut counters = [WindowCounterEntry {
            clause_id: "",
            counter: WindowCounter::EMPTY,
        }; 64];
        let mut alts = [""; 128];
        let req_ok = br#"{"action":{"classes":[],"id":"actuator.set"},"context":{"arguments":{"milliC":"4500"},"destination":{"$type":"local"},"now":9007199254740900,"payloadBytes":64},"principal":{"entityType":"Device","id":"d1"},"resource":{"entityType":"Valve","id":"v1"}}"#;
        let req_root = parse_json_bytes(req_ok, &mut arena).expect("parse req_ok");
        let res = evaluate_parsed_request(&arena, &norm, hash, req_root, &mut counters, &mut alts)
            .expect("evaluate req_ok");
        assert_eq!(res.verdict, PolicyVerdict::Allow);
        assert_eq!(res.updated_counters_len, 2);
    }

    // Second request within dwell window fails closed
    {
        let mut counters2 = [WindowCounterEntry {
            clause_id: "",
            counter: WindowCounter::EMPTY,
        }; 64];
        let mut alts2 = [""; 128];
        let req_dwell = br#"{"action":{"classes":[],"id":"actuator.set"},"context":{"arguments":{"milliC":"8000"},"destination":{"$type":"local"},"now":9007199254740950,"payloadBytes":64},"principal":{"entityType":"Device","id":"d1"},"resource":{"entityType":"Valve","id":"v1"},"windowCounters":{"dwell":{"count":0,"lastAt":9007199254740900,"quantity":0,"quantitySince":0,"since":0}}}"#;
        let req_dwell_root = parse_json_bytes(req_dwell, &mut arena).expect("parse req_dwell");
        let res_dwell = evaluate_parsed_request(
            &arena,
            &norm,
            hash,
            req_dwell_root,
            &mut counters2,
            &mut alts2,
        )
        .expect("evaluate req_dwell");
        assert_eq!(res_dwell.verdict, PolicyVerdict::deny("within-dwell"));
    }

    // Wire JSON number exceeding IEEE-754 safe integer bounds (2^53 - 1) is rejected at wire decode
    {
        let mut counters3 = [WindowCounterEntry {
            clause_id: "",
            counter: WindowCounter::EMPTY,
        }; 64];
        let mut alts3 = [""; 128];
        let req_unsafe_num = br#"{"action":{"classes":[],"id":"actuator.set"},"context":{"arguments":{"milliC":"4500"},"destination":{"$type":"local"},"now":9007199254740992,"payloadBytes":64},"principal":{"entityType":"Device","id":"d1"},"resource":{"entityType":"Valve","id":"v1"}}"#;
        let bad_root = parse_json_bytes(req_unsafe_num, &mut arena).expect("parse JSON");
        assert!(
            evaluate_parsed_request(
                &arena,
                &norm,
                hash,
                bad_root,
                &mut counters3,
                &mut alts3
            )
            .is_err()
        );
    }
}

#[test]
fn capability_envelopes_corpora_and_no_std_stack_conformance() {
    use fuaran_policy::envelopes::{
        ApprovalGrantExpectation, DEFAULT_SOVEREIGNTY_FLOOR, EntitlementExpectation,
        EntitlementPhase, GrantVerificationResult, KeyEntry, OwnedKeyEntry,
        conformance_test_verifier, decode_key_entry_node, evaluate_entitlement_json, lookup_key,
        validate_key_table, verify_grant_json, write_canonical_grant_claims,
    };
    use fuaran_policy::json::FixedArenaStorage;
    use fuaran_policy::sha256::SliceSink;

    let mut heap = HeapArena::new();

    // 1. ApprovalGrant corpus (`corpus/grants/approval-grants.json`)
    let grants_raw = fs::read(corpus_dir().join("grants/approval-grants.json"))
        .expect("read approval-grants.json");
    {
        let mut arena = heap.arena();
        let root = parse_json_bytes(&grants_raw, &mut arena).expect("parse approval-grants.json");
        let keys_idx = find_obj_field(&arena, root, "keys").expect("keys field");
        let JNode::Arr {
            start: ks,
            len: kl,
        } = arena.node(keys_idx)
        else {
            panic!("keys must be array");
        };
        let key_nodes = arena.arr_slice(ks, kl);
        let mut owned_keys = [OwnedKeyEntry::empty(); 16];
        for (i, &kn) in key_nodes.iter().enumerate() {
            decode_key_entry_node(&arena, kn, &mut owned_keys[i]).expect("decode key entry");
        }
        let entries: Vec<KeyEntry<'_>> = (0..key_nodes.len())
            .map(|i| owned_keys[i].as_entry())
            .collect();
        validate_key_table(&entries).expect("validate key table");
        let key_lookup = |kid: &str| lookup_key(&entries, kid);

        let vecs_idx = find_obj_field(&arena, root, "vectors").expect("vectors field");
        let JNode::Arr {
            start: vs,
            len: vl,
        } = arena.node(vecs_idx)
        else {
            panic!("vectors must be array");
        };
        let vec_items: Vec<u32> = arena.arr_slice(vs, vl).to_vec();
        assert_eq!(vec_items.len(), 20, "expected 20 grant corpus vectors");

        for v_idx in vec_items {
            let vid = get_str(&arena, v_idx, "id");
            let env_json = get_str(&arena, v_idx, "envelopeJson").as_bytes().to_vec();
            let exp_ctx = find_obj_field(&arena, v_idx, "expectation").expect("expectation");
            let observed = get_str_vec(&arena, exp_ctx, "observedNonces");
            let req_digest = get_str(&arena, exp_ctx, "requestDigest").to_owned();
            let pol_hash = get_str(&arena, exp_ctx, "policyHash").to_owned();
            let scope = get_str(&arena, exp_ctx, "scope").to_owned();
            let now = get_int64(&arena, exp_ctx, "now");
            let max_skew = get_int64(&arena, exp_ctx, "maxSkew");

            let expected_node = find_obj_field(&arena, v_idx, "expected").expect("expected");
            let exp_tag = get_str(&arena, expected_node, "$type");

            // Evaluate on a purely stack-allocated `FixedArenaStorage` with zero heap allocation!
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
            let result = verify_grant_json(
                &mut stack_arena,
                &key_lookup,
                conformance_test_verifier,
                &expectation,
                &env_json,
            );

            match (exp_tag, result) {
                ("verified", GrantVerificationResult::Verified(vg)) => {
                    assert_eq!(
                        vg.approver_key_id,
                        get_str(&arena, expected_node, "approverKeyId"),
                        "{vid}: approverKeyId"
                    );
                    assert_eq!(
                        vg.algorithm.wire_name(),
                        get_str(&arena, expected_node, "algorithm"),
                        "{vid}: algorithm"
                    );
                    if find_obj_field(&arena, expected_node, "canonicalClaimsJson").is_some() {
                        let mut cbuf = [0u8; 2048];
                        let mut sink = SliceSink::new(&mut cbuf);
                        write_canonical_grant_claims(&vg.claims, &mut sink)
                            .expect("canonical claims");
                        assert_eq!(
                            sink.as_str().expect("utf8"),
                            get_str(&arena, expected_node, "canonicalClaimsJson"),
                            "{vid}: canonicalClaimsJson"
                        );
                    }
                }
                ("refused", GrantVerificationResult::Refused(reason)) => {
                    assert_eq!(
                        reason.code(),
                        get_str(&arena, expected_node, "reason"),
                        "{vid}: refusal reason"
                    );
                }
                (_, other) => panic!("{vid}: unexpected grant result {other:?} vs {exp_tag}"),
            }
        }
    }

    // 2. SignedEntitlement corpus (`corpus/entitlements/signed-entitlements.json`)
    let ents_raw = fs::read(corpus_dir().join("entitlements/signed-entitlements.json"))
        .expect("read signed-entitlements.json");
    {
        let mut arena = heap.arena();
        let root =
            parse_json_bytes(&ents_raw, &mut arena).expect("parse signed-entitlements.json");
        let keys_idx = find_obj_field(&arena, root, "keys").expect("keys field");
        let JNode::Arr {
            start: ks,
            len: kl,
        } = arena.node(keys_idx)
        else {
            panic!("keys must be array");
        };
        let key_nodes = arena.arr_slice(ks, kl);
        let mut owned_keys = [OwnedKeyEntry::empty(); 16];
        for (i, &kn) in key_nodes.iter().enumerate() {
            decode_key_entry_node(&arena, kn, &mut owned_keys[i]).expect("decode key entry");
        }
        let entries: Vec<KeyEntry<'_>> = (0..key_nodes.len())
            .map(|i| owned_keys[i].as_entry())
            .collect();
        validate_key_table(&entries).expect("validate key table");
        let key_lookup = |kid: &str| lookup_key(&entries, kid);

        let floor_vec = get_str_vec(&arena, root, "floor");
        assert_eq!(floor_vec, DEFAULT_SOVEREIGNTY_FLOOR);

        let vecs_idx = find_obj_field(&arena, root, "vectors").expect("vectors field");
        let JNode::Arr {
            start: vs,
            len: vl,
        } = arena.node(vecs_idx)
        else {
            panic!("vectors must be array");
        };
        let vec_items: Vec<u32> = arena.arr_slice(vs, vl).to_vec();
        assert_eq!(vec_items.len(), 18, "expected 18 entitlement corpus vectors");

        for v_idx in vec_items {
            let vid = get_str(&arena, v_idx, "id");
            let env_opt: Option<Vec<u8>> = find_obj_field(&arena, v_idx, "envelopeJson").map(|_| {
                get_str(&arena, v_idx, "envelopeJson").as_bytes().to_vec()
            });
            let exp_ctx = find_obj_field(&arena, v_idx, "expectation").expect("expectation");
            let expected_product_id = get_str(&arena, exp_ctx, "expectedProductId").to_owned();
            let now = get_int64(&arena, exp_ctx, "now");
            let max_skew = get_int64(&arena, exp_ctx, "maxSkew");

            let expected_node = find_obj_field(&arena, v_idx, "expected").expect("expected");
            let phase_node = find_obj_field(&arena, expected_node, "phase").expect("phase");
            let exp_phase_tag = get_str(&arena, phase_node, "$type");
            let exp_caps = get_str_vec(&arena, expected_node, "effectiveCapabilities");

            // Evaluate on purely stack-allocated `FixedArenaStorage`!
            let mut stack_storage = FixedArenaStorage::<8192, 256, 256, 256>::new();
            let mut stack_arena = stack_storage.arena();
            let floor_refs: Vec<&str> = floor_vec.iter().map(String::as_str).collect();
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
                assert!(eval.has_capability(fc), "{vid}: floor preserved '{fc}'");
            }

            match (exp_phase_tag, eval.phase) {
                ("active", EntitlementPhase::Active) => {}
                ("grace", EntitlementPhase::Grace) => {}
                ("lapsed", EntitlementPhase::Lapsed) => {}
                ("missingOrInvalid", EntitlementPhase::MissingOrInvalid(r)) => {
                    assert_eq!(
                        r.code(),
                        get_str(&arena, phase_node, "reason"),
                        "{vid}: invalid reason"
                    );
                }
                (_, other) => panic!("{vid}: unexpected phase {other:?} vs {exp_phase_tag}"),
            }

            assert_eq!(
                eval.effective_capabilities(),
                exp_caps.as_slice(),
                "{vid}: effectiveCapabilities"
            );

            let q_idx =
                find_obj_field(&arena, expected_node, "effectiveQuotas").expect("effectiveQuotas");
            let JNode::Arr {
                start: qs,
                len: ql,
            } = arena.node(q_idx)
            else {
                panic!("effectiveQuotas must be array");
            };
            let q_nodes = arena.arr_slice(qs, ql);
            assert_eq!(
                eval.effective_quotas().len(),
                q_nodes.len(),
                "{vid}: quota count"
            );
            for (qi, &qn) in q_nodes.iter().enumerate() {
                assert_eq!(
                    eval.effective_quotas()[qi].dimension,
                    get_str(&arena, qn, "dimension"),
                    "{vid}: quota[{qi}].dimension"
                );
                assert_eq!(
                    eval.effective_quotas()[qi].limit,
                    get_int64(&arena, qn, "limit"),
                    "{vid}: quota[{qi}].limit"
                );
            }

            let exp_warn = find_obj_field(&arena, expected_node, "warning")
                .map(|_| get_str(&arena, expected_node, "warning"));
            assert_eq!(eval.warning, exp_warn, "{vid}: warning");
        }
    }
}

