// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

//! Strict integer-only `#![no_std]` JSON reader and `CrossHost` canonical writer with zero heap allocation.

use crate::sha256::{ByteSink, SliceSink, write_i64_decimal};
use crate::types::{MAX_SAFE_JSON_INT, MIN_SAFE_JSON_INT, cmp_utf16_ordinal};

/// Byte-range handle inside an [`Arena`]'s UTF-8 text buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StrSpan {
    pub start: u32,
    pub len: u32,
}

/// Object key-value member inside an [`Arena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObjMember {
    pub key: StrSpan,
    pub value: u32,
}

/// Zero-allocation JSON AST node (`null` is intentionally unrepresentable and rejected at parse time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JNode {
    Bool(bool),
    Str(StrSpan),
    Num {
        canonical: StrSpan,
        safe_int: Option<i64>,
    },
    Arr {
        start: u32,
        len: u32,
    },
    Obj {
        start: u32,
        len: u32,
    },
}

impl Default for JNode {
    fn default() -> Self {
        JNode::Bool(false)
    }
}

/// Caller-supplied fixed-capacity arena backing `#![no_std]` JSON parsing and canonicalization.
pub struct Arena<'a> {
    pub text: &'a mut [u8],
    pub text_len: usize,
    pub nodes: &'a mut [JNode],
    pub nodes_len: usize,
    pub items: &'a mut [u32],
    pub items_len: usize,
    pub members: &'a mut [ObjMember],
    pub members_len: usize,
}

/// Stack- or static-allocatable backing storage for [`Arena`].
pub struct FixedArenaStorage<
    const TEXT: usize = 32768,
    const NODES: usize = 1024,
    const ITEMS: usize = 1024,
    const MEMBERS: usize = 1024,
> {
    pub text: [u8; TEXT],
    pub nodes: [JNode; NODES],
    pub items: [u32; ITEMS],
    pub members: [ObjMember; MEMBERS],
}

impl<const TEXT: usize, const NODES: usize, const ITEMS: usize, const MEMBERS: usize>
    FixedArenaStorage<TEXT, NODES, ITEMS, MEMBERS>
{
    pub const fn new() -> Self {
        Self {
            text: [0u8; TEXT],
            nodes: [JNode::Bool(false); NODES],
            items: [0u32; ITEMS],
            members: [ObjMember {
                key: StrSpan { start: 0, len: 0 },
                value: 0,
            }; MEMBERS],
        }
    }

    pub fn arena(&mut self) -> Arena<'_> {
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

impl<'a> Arena<'a> {
    pub fn str_of(&self, span: StrSpan) -> &str {
        let s = span.start as usize;
        let e = s + span.len as usize;
        core::str::from_utf8(&self.text[s..e]).unwrap_or("")
    }

    pub fn push_str(&mut self, s: &str) -> Result<StrSpan, &'static str> {
        self.push_utf8(s.as_bytes())
    }

    pub fn push_utf8(&mut self, bytes: &[u8]) -> Result<StrSpan, &'static str> {
        if core::str::from_utf8(bytes).is_err() {
            return Err("invalid UTF-8 sequence");
        }
        let start = self.text_len;
        let end = start.checked_add(bytes.len()).ok_or("arena text overflow")?;
        if end > self.text.len() {
            return Err("arena text capacity exceeded");
        }
        self.text[start..end].copy_from_slice(bytes);
        self.text_len = end;
        Ok(StrSpan {
            start: start as u32,
            len: bytes.len() as u32,
        })
    }

    pub fn push_node(&mut self, node: JNode) -> Result<u32, &'static str> {
        if self.nodes_len >= self.nodes.len() {
            return Err("arena node capacity exceeded");
        }
        let idx = self.nodes_len as u32;
        self.nodes[self.nodes_len] = node;
        self.nodes_len += 1;
        Ok(idx)
    }

    pub fn node(&self, idx: u32) -> JNode {
        self.nodes[idx as usize]
    }

    pub fn arr_slice(&self, start: u32, len: u32) -> &[u32] {
        let s = start as usize;
        &self.items[s..s + len as usize]
    }

    pub fn obj_slice(&self, start: u32, len: u32) -> &[ObjMember] {
        let s = start as usize;
        &self.members[s..s + len as usize]
    }
}

/// Write a UTF-8 string in `Rendering.CrossHost` canonical form (`"` and `\` escaped, `0x00..=0x1F` as `\u00xx`).
pub fn write_canonical_string<S: ByteSink>(value: &str, sink: &mut S) -> Result<(), ()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    sink.write_byte(b'"')?;
    let bytes = value.as_bytes();
    let mut run_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\\' || b < 0x20 {
            if run_start < i {
                sink.write_bytes(&bytes[run_start..i])?;
            }
            if b == b'"' {
                sink.write_bytes(b"\\\"")?;
            } else if b == b'\\' {
                sink.write_bytes(b"\\\\")?;
            } else {
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                sink.write_bytes(&esc)?;
            }
            run_start = i + 1;
        }
        i += 1;
    }
    if run_start < bytes.len() {
        sink.write_bytes(&bytes[run_start..])?;
    }
    sink.write_byte(b'"')
}

/// Write any parsed [`JNode`] in `Rendering.CrossHost` canonical JSON, rejecting duplicate object member names.
pub fn write_canonical_node<S: ByteSink>(
    arena: &Arena<'_>,
    node_idx: u32,
    sink: &mut S,
) -> Result<(), ()> {
    match arena.node(node_idx) {
        JNode::Bool(true) => sink.write_bytes(b"true"),
        JNode::Bool(false) => sink.write_bytes(b"false"),
        JNode::Str(span) => write_canonical_string(arena.str_of(span), sink),
        JNode::Num { canonical, .. } => sink.write_bytes(arena.str_of(canonical).as_bytes()),
        JNode::Arr { start, len } => {
            sink.write_byte(b'[')?;
            let mut items_copy = [0u32; 256];
            if (len as usize) <= items_copy.len() {
                items_copy[..len as usize].copy_from_slice(arena.arr_slice(start, len));
                let mut i = 0;
                while i < len as usize {
                    if i > 0 {
                        sink.write_byte(b',')?;
                    }
                    write_canonical_node(arena, items_copy[i], sink)?;
                    i += 1;
                }
            } else {
                let mut i = 0;
                while i < len as usize {
                    if i > 0 {
                        sink.write_byte(b',')?;
                    }
                    let child = arena.items[start as usize + i];
                    write_canonical_node(arena, child, sink)?;
                    i += 1;
                }
            }
            sink.write_byte(b']')
        }
        JNode::Obj { start, len } => {
            let count = len as usize;
            if count > 256 {
                return Err(());
            }
            let mut sorted = [ObjMember::default(); 256];
            sorted[..count].copy_from_slice(arena.obj_slice(start, len));

            // Insertion sort by UTF-16 ordinal key order
            let mut i = 1;
            while i < count {
                let cur = sorted[i];
                let cur_key = arena.str_of(cur.key);
                let mut j = i;
                while j > 0 && cmp_utf16_ordinal(arena.str_of(sorted[j - 1].key), cur_key).is_gt() {
                    sorted[j] = sorted[j - 1];
                    j -= 1;
                }
                sorted[j] = cur;
                i += 1;
            }

            // Reject duplicate member names
            let mut k = 1;
            while k < count {
                if arena.str_of(sorted[k - 1].key) == arena.str_of(sorted[k].key) {
                    return Err(());
                }
                k += 1;
            }

            sink.write_byte(b'{')?;
            let mut m = 0;
            while m < count {
                if m > 0 {
                    sink.write_byte(b',')?;
                }
                write_canonical_string(arena.str_of(sorted[m].key), sink)?;
                sink.write_byte(b':')?;
                write_canonical_node(arena, sorted[m].value, sink)?;
                m += 1;
            }
            sink.write_byte(b'}')
        }
    }
}

struct Parser<'i, 'b, 'a> {
    input: &'i [u8],
    pos: usize,
    arena: &'b mut Arena<'a>,
}

fn parse_hex4(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 4 {
        return None;
    }
    let mut val: u16 = 0;
    let mut i = 0;
    while i < 4 {
        let d = match bytes[i] {
            b'0'..=b'9' => bytes[i] - b'0',
            b'a'..=b'f' => bytes[i] - b'a' + 10,
            b'A'..=b'F' => bytes[i] - b'A' + 10,
            _ => return None,
        };
        val = (val << 4) | (d as u16);
        i += 1;
    }
    Some(val)
}

/// Pure-integer canonical decimal number analyzer: zero floating-point operations.
fn classify_and_canonicalize_number(
    raw: &[u8],
    out_buf: &mut [u8; 128],
) -> Result<(usize, Option<i64>), &'static str> {
    if raw.is_empty() {
        return Err("empty number");
    }
    let mut i = 0;
    let neg = if raw[0] == b'-' {
        i += 1;
        true
    } else {
        false
    };
    if i >= raw.len() {
        return Err("lone minus sign");
    }

    let int_start = i;
    if raw[i] == b'0' {
        i += 1;
        if i < raw.len() && raw[i].is_ascii_digit() {
            return Err("leading zero in JSON number");
        }
    } else if raw[i] >= b'1' && raw[i] <= b'9' {
        while i < raw.len() && raw[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return Err("expected digit in JSON number");
    }
    let int_part = &raw[int_start..i];

    let mut has_dot_or_exp = false;
    let mut frac_part: &[u8] = &[];
    if i < raw.len() && raw[i] == b'.' {
        has_dot_or_exp = true;
        i += 1;
        let frac_start = i;
        if i >= raw.len() || !raw[i].is_ascii_digit() {
            return Err("expected digit after decimal point");
        }
        while i < raw.len() && raw[i].is_ascii_digit() {
            i += 1;
        }
        frac_part = &raw[frac_start..i];
    }

    let mut exp_val: i32 = 0;
    if i < raw.len() && (raw[i] == b'e' || raw[i] == b'E') {
        has_dot_or_exp = true;
        i += 1;
        let mut exp_neg = false;
        if i < raw.len() && (raw[i] == b'+' || raw[i] == b'-') {
            exp_neg = raw[i] == b'-';
            i += 1;
        }
        if i >= raw.len() || !raw[i].is_ascii_digit() {
            return Err("expected exponent digit");
        }
        while i < raw.len() && raw[i].is_ascii_digit() {
            let d = (raw[i] - b'0') as i32;
            exp_val = exp_val.saturating_mul(10).saturating_add(d);
            i += 1;
        }
        if exp_neg {
            exp_val = -exp_val;
        }
    }

    if i != raw.len() {
        return Err("trailing characters in number");
    }

    // Fast exact path for pure integer tokens (no '.' and no 'e'/'E')
    if !has_dot_or_exp {
        if int_part == b"0" {
            out_buf[0] = b'0';
            return Ok((1, Some(0)));
        }
        let mut mag: i128 = 0;
        let mut overflow = false;
        for &d in int_part {
            mag = mag * 10 + (d - b'0') as i128;
            if mag > MAX_SAFE_JSON_INT as i128 {
                overflow = true;
                break;
            }
        }
        if !overflow {
            let signed = if neg { -(mag as i64) } else { mag as i64 };
            if (MIN_SAFE_JSON_INT..=MAX_SAFE_JSON_INT).contains(&signed) {
                let mut sink = SliceSink::new(out_buf);
                write_i64_decimal(signed, &mut sink).map_err(|_| "number buffer overflow")?;
                let written = sink.len();
                return Ok((written, Some(signed)));
            }
        }
        if raw.len() > out_buf.len() {
            return Err("number literal too long");
        }
        out_buf[..raw.len()].copy_from_slice(raw);
        return Ok((raw.len(), None));
    }

    // Pure-integer decimal normalization for numbers containing '.' or 'e'/'E'.
    // Note: in `PolicyDocument` and `PolicyRequest` integer slots, tokens with '.' or 'e'/'E'
    // are rejected on the integer-only device profile (`safe_int = None`), while canonical
    // decimal layout is preserved for unconstrained `context.arguments` members in `previewDigest`.
    let mut sig = [0u8; 96];
    let mut sig_len = 0;
    let mut first_nonzero_offset: Option<i32> = None;
    let mut pos_index: i32 = 0;

    for &b in int_part {
        if first_nonzero_offset.is_none() {
            if b != b'0' {
                first_nonzero_offset = Some(pos_index);
                if sig_len < sig.len() {
                    sig[sig_len] = b;
                    sig_len += 1;
                }
            }
        } else if sig_len < sig.len() {
            sig[sig_len] = b;
            sig_len += 1;
        }
        pos_index += 1;
    }
    let int_digits_count = pos_index;

    for &b in frac_part {
        if first_nonzero_offset.is_none() {
            if b != b'0' {
                first_nonzero_offset = Some(pos_index);
                if sig_len < sig.len() {
                    sig[sig_len] = b;
                    sig_len += 1;
                }
            }
        } else if sig_len < sig.len() {
            sig[sig_len] = b;
            sig_len += 1;
        }
        pos_index += 1;
    }

    let Some(first_nz) = first_nonzero_offset else {
        out_buf[0] = b'0';
        return Ok((1, None));
    };

    while sig_len > 1 && sig[sig_len - 1] == b'0' {
        sig_len -= 1;
    }

    let leading_exp = (int_digits_count - 1 - first_nz).saturating_add(exp_val);
    let mut sink = SliceSink::new(out_buf);
    if neg {
        sink.write_byte(b'-').map_err(|_| "number buffer overflow")?;
    }
    if (-4..=16).contains(&leading_exp) {
        if leading_exp >= 0 {
            let int_len = (leading_exp + 1) as usize;
            if sig_len <= int_len {
                sink.write_bytes(&sig[..sig_len])
                    .map_err(|_| "number buffer overflow")?;
                let mut z = 0;
                while z < int_len - sig_len {
                    sink.write_byte(b'0').map_err(|_| "number buffer overflow")?;
                    z += 1;
                }
            } else {
                sink.write_bytes(&sig[..int_len])
                    .map_err(|_| "number buffer overflow")?;
                sink.write_byte(b'.').map_err(|_| "number buffer overflow")?;
                sink.write_bytes(&sig[int_len..sig_len])
                    .map_err(|_| "number buffer overflow")?;
            }
        } else {
            sink.write_bytes(b"0.").map_err(|_| "number buffer overflow")?;
            let zeros = (-leading_exp - 1) as usize;
            let mut z = 0;
            while z < zeros {
                sink.write_byte(b'0').map_err(|_| "number buffer overflow")?;
                z += 1;
            }
            sink.write_bytes(&sig[..sig_len])
                .map_err(|_| "number buffer overflow")?;
        }
    } else {
        sink.write_byte(sig[0]).map_err(|_| "number buffer overflow")?;
        if sig_len > 1 {
            sink.write_byte(b'.').map_err(|_| "number buffer overflow")?;
            sink.write_bytes(&sig[1..sig_len])
                .map_err(|_| "number buffer overflow")?;
        }
        sink.write_byte(b'E').map_err(|_| "number buffer overflow")?;
        if leading_exp >= 0 {
            sink.write_byte(b'+').map_err(|_| "number buffer overflow")?;
        } else {
            sink.write_byte(b'-').map_err(|_| "number buffer overflow")?;
        }
        let abs_exp = leading_exp.unsigned_abs();
        if abs_exp < 10 {
            sink.write_byte(b'0').map_err(|_| "number buffer overflow")?;
        }
        write_i64_decimal(abs_exp as i64, &mut sink).map_err(|_| "number buffer overflow")?;
    }
    let written = sink.len();
    Ok((written, None))
}

impl<'i> Parser<'i, '_, '_> {
    fn skip_ws(&mut self) {
        while self.pos < self.input.len() {
            match self.input[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn parse_string_span(&mut self) -> Result<StrSpan, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'");
        }
        self.pos += 1;
        let start_text = self.arena.text_len;

        while self.pos < self.input.len() {
            let b = self.input[self.pos];
            if b == b'"' {
                self.pos += 1;
                let bytes = &self.arena.text[start_text..self.arena.text_len];
                if core::str::from_utf8(bytes).is_err() {
                    return Err("malformed UTF-8 in JSON string");
                }
                return Ok(StrSpan {
                    start: start_text as u32,
                    len: (self.arena.text_len - start_text) as u32,
                });
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string");
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.input.len() {
                    return Err("unterminated escape sequence");
                }
                let esc = self.input[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => self.push_raw_byte(b'"')?,
                    b'\\' => self.push_raw_byte(b'\\')?,
                    b'/' => self.push_raw_byte(b'/')?,
                    b'b' => self.push_raw_byte(0x08)?,
                    b'f' => self.push_raw_byte(0x0c)?,
                    b'n' => self.push_raw_byte(b'\n')?,
                    b'r' => self.push_raw_byte(b'\r')?,
                    b't' => self.push_raw_byte(b'\t')?,
                    b'u' => {
                        if self.pos + 4 > self.input.len() {
                            return Err("truncated \\uXXXX escape");
                        }
                        let u = parse_hex4(&self.input[self.pos..self.pos + 4])
                            .ok_or("invalid hex in \\uXXXX escape")?;
                        self.pos += 4;
                        let codepoint: u32 = if (0xD800..=0xDBFF).contains(&u) {
                            if self.pos + 6 > self.input.len()
                                || self.input[self.pos] != b'\\'
                                || self.input[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high UTF-16 surrogate");
                            }
                            let lo = parse_hex4(&self.input[self.pos + 2..self.pos + 6])
                                .ok_or("invalid hex in low surrogate")?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err("high surrogate not followed by low surrogate");
                            }
                            self.pos += 6;
                            0x10000 + (((u - 0xD800) as u32) << 10) + ((lo - 0xDC00) as u32)
                        } else if (0xDC00..=0xDFFF).contains(&u) {
                            return Err("unpaired low UTF-16 surrogate");
                        } else {
                            u as u32
                        };
                        let ch = char::from_u32(codepoint).ok_or("invalid Unicode scalar")?;
                        let mut tmp = [0u8; 4];
                        let utf8 = ch.encode_utf8(&mut tmp);
                        for &ub in utf8.as_bytes() {
                            self.push_raw_byte(ub)?;
                        }
                    }
                    _ => return Err("unknown escape character in JSON string"),
                }
            } else {
                self.push_raw_byte(b)?;
                self.pos += 1;
            }
        }
        Err("unterminated JSON string")
    }

    fn push_raw_byte(&mut self, b: u8) -> Result<(), &'static str> {
        if self.arena.text_len >= self.arena.text.len() {
            return Err("arena text buffer exhausted");
        }
        self.arena.text[self.arena.text_len] = b;
        self.arena.text_len += 1;
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<u32, &'static str> {
        if depth > 64 {
            return Err("JSON nesting depth limit exceeded");
        }
        self.skip_ws();
        let b = self.peek().ok_or("unexpected end of JSON input")?;
        match b {
            b'"' => {
                let span = self.parse_string_span()?;
                self.arena.push_node(JNode::Str(span))
            }
            b't' => {
                if self.input.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    self.arena.push_node(JNode::Bool(true))
                } else {
                    Err("invalid token starting with 't'")
                }
            }
            b'f' => {
                if self.input.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    self.arena.push_node(JNode::Bool(false))
                } else {
                    Err("invalid token starting with 'f'")
                }
            }
            b'n' => Err("null tokens are forbidden in Fuaran.Policy wire JSON"),
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let mut local_items = [0u32; 256];
                let mut count = 0usize;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return self.arena.push_node(JNode::Arr { start: 0, len: 0 });
                }
                loop {
                    let elem = self.parse_value(depth + 1)?;
                    if count >= local_items.len() {
                        return Err("JSON array element limit exceeded");
                    }
                    local_items[count] = elem;
                    count += 1;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("expected ',' or ']' in JSON array"),
                    }
                }
                let start = self.arena.items_len;
                if start + count > self.arena.items.len() {
                    return Err("arena items buffer exhausted");
                }
                self.arena.items[start..start + count].copy_from_slice(&local_items[..count]);
                self.arena.items_len += count;
                self.arena.push_node(JNode::Arr {
                    start: start as u32,
                    len: count as u32,
                })
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let mut local_members = [ObjMember::default(); 256];
                let mut count = 0usize;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return self.arena.push_node(JNode::Obj { start: 0, len: 0 });
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string_span()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err("expected ':' after object key");
                    }
                    self.pos += 1;
                    let val = self.parse_value(depth + 1)?;
                    let mut dup = 0;
                    while dup < count {
                        if self.arena.str_of(local_members[dup].key) == self.arena.str_of(key) {
                            return Err("duplicate property name in JSON object");
                        }
                        dup += 1;
                    }
                    if count >= local_members.len() {
                        return Err("JSON object member limit exceeded");
                    }
                    local_members[count] = ObjMember { key, value: val };
                    count += 1;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        _ => return Err("expected ',' or '}' in JSON object"),
                    }
                }
                let start = self.arena.members_len;
                if start + count > self.arena.members.len() {
                    return Err("arena members buffer exhausted");
                }
                self.arena.members[start..start + count].copy_from_slice(&local_members[..count]);
                self.arena.members_len += count;
                self.arena.push_node(JNode::Obj {
                    start: start as u32,
                    len: count as u32,
                })
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < self.input.len() {
                    match self.input[self.pos] {
                        b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' => self.pos += 1,
                        _ => break,
                    }
                }
                let raw = &self.input[start..self.pos];
                let mut num_buf = [0u8; 128];
                let (written, safe_int) = classify_and_canonicalize_number(raw, &mut num_buf)?;
                let span = self.arena.push_utf8(&num_buf[..written])?;
                self.arena.push_node(JNode::Num {
                    canonical: span,
                    safe_int,
                })
            }
            _ => Err("unexpected byte in JSON value"),
        }
    }
}

/// Strictly parse UTF-8 JSON bytes into `arena`, rejecting trailing tokens, `null`, duplicate keys, and lone surrogates.
pub fn parse_json_bytes(input: &[u8], arena: &mut Arena<'_>) -> Result<u32, &'static str> {
    if core::str::from_utf8(input).is_err() {
        return Err("input JSON is not valid UTF-8");
    }
    let mut parser = Parser {
        input,
        pos: 0,
        arena,
    };
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != input.len() {
        return Err("trailing characters after root JSON value");
    }
    Ok(root)
}
