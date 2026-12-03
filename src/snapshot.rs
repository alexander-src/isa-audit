use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;

use crate::analyzer::{AuditOptions, AuditReport, SectionSummary, SymbolSummary};
use crate::isa::{infer_min_profile_for_arch, IsaFeature, TargetArch};

const MAX_JSON_DEPTH: usize = 64;

/// Parsed `isa-audit` JSON baseline snapshot (single binary or multi-binary batch).
#[derive(Debug, Clone)]
pub enum JsonSnapshot {
    /// Snapshot captured from a single-binary `scan`/`check --format json` run.
    Single(Box<AuditReport>),
    /// Snapshot captured from a multi-binary, directory, or Universal/Fat `--format json` run.
    Batch { reports: Vec<AuditReport> },
}

impl JsonSnapshot {
    /// Returns true if this snapshot represents a batch/multi-binary report.
    pub fn is_batch(&self) -> bool {
        matches!(self, JsonSnapshot::Batch { .. })
    }

    /// Consumes the snapshot and returns the underlying list of audit reports,
    /// optionally filtering by `arch_filter`.
    pub fn into_reports(self, arch_filter: Option<TargetArch>) -> Result<Vec<AuditReport>, String> {
        match self {
            JsonSnapshot::Single(report) => {
                if let Some(req) = arch_filter {
                    if report.arch != req {
                        return Err(format!(
                            "architecture mismatch in JSON snapshot '{}': snapshot is {}, but --arch requires {req}",
                            report.path, report.arch
                        ));
                    }
                }
                Ok(vec![*report])
            }
            JsonSnapshot::Batch { reports } => {
                if let Some(req) = arch_filter {
                    let filtered: Vec<AuditReport> =
                        reports.into_iter().filter(|r| r.arch == req).collect();
                    if filtered.is_empty() {
                        return Err(format!(
                            "JSON batch snapshot contains no reports matching --arch {req}"
                        ));
                    }
                    Ok(filtered)
                } else {
                    Ok(reports)
                }
            }
        }
    }
}

/// Returns true if raw file bytes look like a JSON object (optional UTF-8 BOM + ASCII whitespace + `{`).
///
/// None of ELF64 (`\x7fELF`), Mach-O (`0xFEEDFACF`/`0xFEEDFACE`), Universal/Fat (`0xCAFEBABE`),
/// or Unix `ar` archives (`!<arch>\n` / `!<thin>\n`) begin with ASCII whitespace or `{`, so this
/// distinguishes JSON snapshots from binary inputs unambiguously without relying on file extensions.
pub fn looks_like_json_bytes(bytes: &[u8]) -> bool {
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    for &b in slice {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'{' => return true,
            _ => return false,
        }
    }
    false
}

/// Returns true if `path` has a `.json` extension (case-insensitive) or its file header looks like JSON.
pub fn is_json_snapshot_path(path: &Path) -> bool {
    let has_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    if has_json_ext {
        return true;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut probe = [0u8; 64];
    use std::io::Read;
    let Ok(n) = file.read(&mut probe) else {
        return false;
    };
    looks_like_json_bytes(&probe[..n])
}

/// Loads and parses an `isa-audit` JSON baseline snapshot from disk.
pub fn load_json_snapshot(path: &Path) -> Result<JsonSnapshot, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("failed to read JSON snapshot '{}': {e}", path.display()))?;
    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("JSON snapshot '{}' is not valid UTF-8: {e}", path.display()))?;
    parse_json_snapshot(text)
        .map_err(|e| format!("invalid JSON snapshot '{}': {e}", path.display()))
}

/// Parses an `isa-audit` JSON baseline snapshot (`scan --format json` or `check --format json`,
/// single-binary or batch mode).
pub fn parse_json_snapshot(input: &str) -> Result<JsonSnapshot, String> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let value = parse_json(trimmed)?;
    let obj = match value {
        JsonValue::Object(map) => map,
        _ => return Err("top-level JSON value must be an object".to_string()),
    };

    if let Some(tool_val) = obj.get("tool") {
        let tool = tool_val
            .as_str()
            .ok_or_else(|| "field 'tool' must be a string".to_string())?;
        if tool != "isa-audit" {
            return Err(format!(
                "unsupported snapshot tool '{tool}' (expected \"isa-audit\")"
            ));
        }
    }

    if let Some(mode_val) = obj.get("mode") {
        let mode = mode_val
            .as_str()
            .ok_or_else(|| "field 'mode' must be a string".to_string())?;
        match mode {
            "batch" => return parse_batch_snapshot(&obj),
            other => {
                return Err(format!(
                    "JSON report has mode '{other}', expected an isa-audit scan/check baseline snapshot"
                ));
            }
        }
    }

    if obj.contains_key("reports") {
        return parse_batch_snapshot(&obj);
    }

    let report = parse_single_report(&obj)?;
    Ok(JsonSnapshot::Single(Box::new(report)))
}

fn parse_batch_snapshot(obj: &BTreeMap<String, JsonValue>) -> Result<JsonSnapshot, String> {
    let reports_val = obj
        .get("reports")
        .ok_or_else(|| "batch JSON snapshot missing required 'reports' array".to_string())?;
    let arr = reports_val
        .as_array()
        .ok_or_else(|| "field 'reports' must be a JSON array".to_string())?;
    if arr.is_empty() {
        return Err("batch JSON snapshot contains an empty 'reports' array".to_string());
    }

    let mut reports = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let item_obj = item
            .as_object()
            .ok_or_else(|| format!("reports[{idx}] must be a JSON object"))?;
        let report = parse_single_report(item_obj).map_err(|e| format!("reports[{idx}]: {e}"))?;
        reports.push(report);
    }

    Ok(JsonSnapshot::Batch { reports })
}

fn parse_single_report(obj: &BTreeMap<String, JsonValue>) -> Result<AuditReport, String> {
    let path = obj
        .get("path")
        .ok_or_else(|| "missing required string field 'path'".to_string())?
        .as_str()
        .ok_or_else(|| "field 'path' must be a string".to_string())?
        .to_string();

    let arch_str = obj
        .get("arch")
        .ok_or_else(|| "missing required string field 'arch'".to_string())?
        .as_str()
        .ok_or_else(|| "field 'arch' must be a string".to_string())?;
    let arch = TargetArch::from_str(arch_str).map_err(|e| format!("invalid 'arch' field: {e}"))?;

    let features_obj = obj
        .get("features")
        .ok_or_else(|| "missing required object field 'features'".to_string())?
        .as_object()
        .ok_or_else(|| "field 'features' must be a JSON object".to_string())?;

    let mut feature_counts: BTreeMap<IsaFeature, u64> = BTreeMap::new();
    for (feat_key, count_val) in features_obj {
        let feat = IsaFeature::from_str(feat_key)
            .map_err(|_| format!("unknown ISA feature '{feat_key}' in 'features'"))?;
        if feat.arch() != arch {
            return Err(format!(
                "feature '{}' belongs to {}, conflicting with snapshot arch {arch}",
                feat.id(),
                feat.arch()
            ));
        }
        let count = count_val.as_u64().ok_or_else(|| {
            format!("feature count for '{feat_key}' must be a non-negative integer")
        })?;
        if count > 0 {
            feature_counts.insert(feat, count);
        }
    }

    let observed: BTreeSet<IsaFeature> = feature_counts.keys().copied().collect();
    let min_profile = infer_min_profile_for_arch(arch, &observed);

    let total_instructions = match obj.get("total_instructions") {
        Some(v) => v.as_u64().ok_or_else(|| {
            "field 'total_instructions' must be a non-negative integer".to_string()
        })?,
        None => feature_counts
            .values()
            .copied()
            .fold(0u64, u64::saturating_add),
    };

    let total_bytes_scanned = match obj.get("total_bytes_scanned") {
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| {
                "field 'total_bytes_scanned' must be a non-negative integer".to_string()
            })?;
            usize::try_from(n).unwrap_or(usize::MAX)
        }
        None => 0,
    };

    let invalid_steps = match obj.get("invalid_steps") {
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "field 'invalid_steps' must be a non-negative integer".to_string())?,
        None => 0,
    };

    let members_scanned = match obj.get("members_scanned") {
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "field 'members_scanned' must be a JSON array".to_string())?;
            let mut members = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("members_scanned[{idx}] must be a string"))?;
                members.push(s.to_string());
            }
            members
        }
        None => Vec::new(),
    };

    let sections_scanned = match obj.get("sections_scanned") {
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "field 'sections_scanned' must be a JSON array".to_string())?;
            let mut secs = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let sec_obj = item
                    .as_object()
                    .ok_or_else(|| format!("sections_scanned[{idx}] must be a JSON object"))?;
                let name = sec_obj
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| format!("sections_scanned[{idx}] missing string 'name'"))?
                    .to_string();
                let vaddr = match sec_obj.get("vaddr") {
                    Some(vv) => parse_u64_or_hex(vv)
                        .ok_or_else(|| format!("sections_scanned[{idx}] invalid 'vaddr'"))?,
                    None => 0,
                };
                let size = match sec_obj.get("size") {
                    Some(sv) => {
                        let n = sv
                            .as_u64()
                            .ok_or_else(|| format!("sections_scanned[{idx}] invalid 'size'"))?;
                        usize::try_from(n).unwrap_or(usize::MAX)
                    }
                    None => 0,
                };
                let instructions = match sec_obj.get("instructions") {
                    Some(iv) => iv
                        .as_u64()
                        .ok_or_else(|| format!("sections_scanned[{idx}] invalid 'instructions'"))?,
                    None => 0,
                };
                let sec_invalid = match sec_obj.get("invalid_steps") {
                    Some(iv) => iv.as_u64().ok_or_else(|| {
                        format!("sections_scanned[{idx}] invalid 'invalid_steps'")
                    })?,
                    None => 0,
                };
                secs.push(SectionSummary {
                    name,
                    vaddr,
                    size,
                    instructions,
                    invalid_steps: sec_invalid,
                });
            }
            secs
        }
        None => Vec::new(),
    };

    let by_symbol = match obj.get("by_symbol") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "field 'by_symbol' must be a JSON array".to_string())?;
            let mut syms = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let sym_obj = item
                    .as_object()
                    .ok_or_else(|| format!("by_symbol[{idx}] must be a JSON object"))?;
                let member = match sym_obj.get("member") {
                    None | Some(JsonValue::Null) => None,
                    Some(mv) => Some(
                        mv.as_str()
                            .ok_or_else(|| {
                                format!("by_symbol[{idx}].member must be string or null")
                            })?
                            .to_string(),
                    ),
                };
                let symbol = sym_obj
                    .get("symbol")
                    .and_then(JsonValue::as_str)
                    .ok_or_else(|| format!("by_symbol[{idx}] missing string 'symbol'"))?
                    .to_string();
                let section = match sym_obj.get("section") {
                    Some(sv) => sv
                        .as_str()
                        .ok_or_else(|| format!("by_symbol[{idx}].section must be a string"))?
                        .to_string(),
                    None => ".text".to_string(),
                };
                let sym_feats_obj = sym_obj
                    .get("features")
                    .ok_or_else(|| format!("by_symbol[{idx}] missing object 'features'"))?
                    .as_object()
                    .ok_or_else(|| format!("by_symbol[{idx}].features must be a JSON object"))?;
                let mut sym_feature_counts: BTreeMap<IsaFeature, u64> = BTreeMap::new();
                for (fk, fv) in sym_feats_obj {
                    let feat = IsaFeature::from_str(fk)
                        .map_err(|_| format!("by_symbol[{idx}]: unknown ISA feature '{fk}'"))?;
                    if feat.arch() != arch {
                        return Err(format!(
                            "by_symbol[{idx}]: feature '{}' belongs to {}, conflicting with snapshot arch {arch}",
                            feat.id(),
                            feat.arch()
                        ));
                    }
                    let cnt = fv.as_u64().ok_or_else(|| {
                        format!("by_symbol[{idx}]: count for '{fk}' must be a non-negative integer")
                    })?;
                    if cnt > 0 {
                        sym_feature_counts.insert(feat, cnt);
                    }
                }
                let sym_observed: BTreeSet<IsaFeature> =
                    sym_feature_counts.keys().copied().collect();
                let sym_min_profile = infer_min_profile_for_arch(arch, &sym_observed);
                let total_non_baseline = match sym_obj.get("total_non_baseline") {
                    Some(tv) => tv.as_u64().ok_or_else(|| {
                        format!(
                            "by_symbol[{idx}].total_non_baseline must be a non-negative integer"
                        )
                    })?,
                    None => sym_feature_counts
                        .values()
                        .copied()
                        .fold(0u64, u64::saturating_add),
                };
                syms.push(SymbolSummary {
                    member,
                    symbol,
                    section,
                    min_profile: sym_min_profile,
                    feature_counts: sym_feature_counts,
                    total_non_baseline,
                });
            }
            Some(syms)
        }
    };

    let truncated_symbols = match obj.get("truncated_symbols") {
        None | Some(JsonValue::Null) => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "field 'truncated_symbols' must be a non-negative integer".to_string())?
            as usize,
    };

    let container = if members_scanned.is_empty() {
        "elf64"
    } else {
        "archive"
    };

    Ok(AuditReport {
        path,
        arch,
        container,
        target_profile: None,
        members_scanned,
        sections_scanned,
        total_bytes_scanned,
        total_instructions,
        invalid_steps,
        feature_counts,
        min_profile,
        forbidden_policy: BTreeSet::new(),
        total_violations: 0,
        suppressed_violations: 0,
        violations_truncated: false,
        findings: Vec::new(),
        by_symbol,
        truncated_symbols,
        feature_samples: None,
        show_bytes: false,
    })
}

fn parse_u64_or_hex(val: &JsonValue) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?;
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency strict RFC 8259 JSON parser (bounded recursion depth)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    NegInt(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Uint(n) => Some(*n),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(src: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        src,
        bytes: src.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded maximum limit".to_string());
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON input".to_string());
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at byte offset {}",
                self.pos
            )),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at byte offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!(
                    "expected string key in object at byte offset {}",
                    self.pos
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after object key at byte offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in object at byte offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in array at byte offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let mut seg_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.src[seg_start..self.pos]);
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                out.push_str(&self.src[seg_start..self.pos]);
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err("unterminated escape sequence in JSON string".to_string());
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed by low surrogate \uDC00..=\uDFFF
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(format!(
                                    "unpaired UTF-16 high surrogate \\u{code:04X}"
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!("invalid UTF-16 low surrogate \\u{low:04X}"));
                            }
                            let combined =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                "invalid Unicode scalar value in surrogate pair".to_string()
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(format!("unpaired UTF-16 low surrogate \\u{code:04X}"));
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| format!("invalid Unicode escape \\u{code:04X}"))?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid escape '\\{}' in JSON string",
                            other as char
                        ));
                    }
                }
                seg_start = self.pos;
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control character 0x{b:02x} in JSON string at byte offset {}",
                    self.pos
                ));
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\uXXXX escape in JSON string".to_string());
        }
        let mut acc: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(format!(
                        "invalid hex digit in \\uXXXX escape at byte offset {}",
                        self.pos
                    ));
                }
            };
            acc = (acc << 4) | digit;
        }
        self.pos += 4;
        Ok(acc)
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!(
                        "leading zero in JSON number at byte offset {start}"
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(format!("invalid JSON number at byte offset {start}"));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "expected digit after '.' in JSON number at byte offset {}",
                    self.pos
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!(
                    "expected exponent digits in JSON number at byte offset {}",
                    self.pos
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let slice = &self.src[start..self.pos];
        if !is_float {
            if negative {
                if let Ok(n) = slice.parse::<i64>() {
                    return Ok(JsonValue::NegInt(n));
                }
            } else if let Ok(n) = slice.parse::<u64>() {
                return Ok(JsonValue::Uint(n));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number '{slice}'"))?;
        if !f.is_finite() {
            return Err(format!("JSON number '{slice}' out of range"));
        }
        Ok(JsonValue::Float(f))
    }
}

/// Indexed baseline snapshot used by `isa-audit check --baseline <FILE>` to suppress
/// pre-existing ISA violations while failing CI on any newly introduced violations.
#[derive(Debug, Clone)]
pub struct BaselineIndex {
    is_single: bool,
    reports: Vec<AuditReport>,
    by_path: BTreeMap<String, usize>,
    by_basename: BTreeMap<String, Option<usize>>,
}

fn normalize_baseline_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s
}

fn baseline_path_basename(raw: &str) -> String {
    let norm = normalize_baseline_path(raw);
    norm.rsplit('/').next().unwrap_or(&norm).to_string()
}

impl BaselineIndex {
    /// Builds a lookup index from a parsed `JsonSnapshot`.
    pub fn from_snapshot(snapshot: JsonSnapshot) -> Self {
        let is_single = !snapshot.is_batch();
        let reports = match snapshot {
            JsonSnapshot::Single(r) => vec![*r],
            JsonSnapshot::Batch { reports } => reports,
        };
        let mut by_path = BTreeMap::new();
        let mut by_basename: BTreeMap<String, Option<usize>> = BTreeMap::new();
        for (idx, rep) in reports.iter().enumerate() {
            let norm = normalize_baseline_path(&rep.path);
            by_path.entry(norm).or_insert(idx);
            let base = baseline_path_basename(&rep.path);
            by_basename
                .entry(base)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(idx));
        }
        Self {
            is_single,
            reports,
            by_path,
            by_basename,
        }
    }

    /// Loads and indexes an `isa-audit` JSON snapshot file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let snap = load_json_snapshot(path)?;
        Ok(Self::from_snapshot(snap))
    }

    /// Resolves the baseline report corresponding to `candidate_path`.
    ///
    /// Single-binary snapshots match a single-binary candidate directly; otherwise
    /// matching checks normalized path first and falls back to an unambiguous basename.
    pub fn lookup(&self, candidate_path: &Path, is_single_candidate: bool) -> Option<&AuditReport> {
        if self.is_single && is_single_candidate {
            return self.reports.first();
        }
        let raw = candidate_path.to_string_lossy();
        let norm = normalize_baseline_path(&raw);
        if let Some(&idx) = self.by_path.get(&norm) {
            return self.reports.get(idx);
        }
        let base = baseline_path_basename(&raw);
        if let Some(Some(idx)) = self.by_basename.get(&base) {
            return self.reports.get(*idx);
        }
        None
    }

    /// Returns a cloned `AuditOptions` populated with baseline exemptions for `candidate_path`.
    ///
    /// - If the matched baseline report includes `by_symbol` attribution (non-empty), exemptions
    ///   are scoped strictly to each baseline `(member, symbol)` and its baseline-observed features,
    ///   so any new function introducing a forbidden extension still fails CI.
    /// - If the matched baseline report has no `by_symbol` table (e.g. a plain `scan --format json`
    ///   baseline or stripped binary with empty `by_symbol`), non-baseline extensions recorded in
    ///   baseline `feature_counts` are exempted at the binary level.
    /// - If `candidate_path` is not present in the baseline (a newly added binary), no baseline
    ///   exemptions are added.
    pub fn apply_to_options(
        &self,
        candidate_path: &Path,
        is_single_candidate: bool,
        base_opts: &AuditOptions,
    ) -> AuditOptions {
        let mut opts = base_opts.clone();
        let Some(base_rep) = self.lookup(candidate_path, is_single_candidate) else {
            return opts;
        };
        if let Some(ref syms) = base_rep.by_symbol {
            if !syms.is_empty() {
                for sym in syms {
                    let entry = opts
                        .baseline_allow_symbols
                        .entry((sym.member.clone(), sym.symbol.clone()))
                        .or_default();
                    for (&feat, &count) in &sym.feature_counts {
                        if count > 0 && !feat.is_baseline() {
                            entry.insert(feat);
                        }
                    }
                }
                return opts;
            }
        }
        for (&feat, &count) in &base_rep.feature_counts {
            if count > 0 && !feat.is_baseline() {
                opts.baseline_allow_features.insert(feat);
            }
        }
        opts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{render_batch_json, render_json};

    fn sample_report(path: &str, arch: TargetArch, with_symbols: bool) -> AuditReport {
        let (feats, min_prof, sym_feats) = match arch {
            TargetArch::X86_64 => (
                BTreeMap::from([
                    (IsaFeature::Baseline, 20),
                    (IsaFeature::Avx2, 4),
                    (IsaFeature::Fma3, 2),
                ]),
                "x86-64-v3",
                BTreeMap::from([(IsaFeature::Avx2, 4), (IsaFeature::Fma3, 2)]),
            ),
            TargetArch::AArch64 => (
                BTreeMap::from([(IsaFeature::Armv8Base, 15), (IsaFeature::ArmSve, 3)]),
                "neoverse-v1",
                BTreeMap::from([(IsaFeature::ArmSve, 3)]),
            ),
            TargetArch::RiscV64 => (
                BTreeMap::from([(IsaFeature::RiscvBase, 12), (IsaFeature::RiscvV, 3)]),
                "rva23u64",
                BTreeMap::from([(IsaFeature::RiscvV, 3)]),
            ),
        };
        let by_symbol = if with_symbols {
            Some(vec![SymbolSummary {
                member: Some("kern.o".to_string()),
                symbol: "hot_loop".to_string(),
                section: ".text".to_string(),
                min_profile: min_prof,
                feature_counts: sym_feats,
                total_non_baseline: if arch == TargetArch::X86_64 { 6 } else { 3 },
            }])
        } else {
            None
        };
        AuditReport {
            path: path.to_string(),
            arch,
            container: "archive",
            target_profile: None,
            members_scanned: vec!["kern.o".to_string()],
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 64,
                instructions: feats.values().sum(),
                invalid_steps: 0,
            }],
            total_bytes_scanned: 64,
            total_instructions: feats.values().sum(),
            invalid_steps: 0,
            feature_counts: feats,
            min_profile: min_prof,
            forbidden_policy: BTreeSet::new(),
            total_violations: 0,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        }
    }

    #[test]
    fn round_trips_single_and_batch_json_snapshots_including_by_symbol() {
        let rep = sample_report("./build/app.elf", TargetArch::X86_64, true);
        let json = render_json(&rep);
        assert!(looks_like_json_bytes(json.as_bytes()));

        let parsed = parse_json_snapshot(&json).expect("parse single snapshot");
        assert!(!parsed.is_batch());
        let reports = parsed.into_reports(None).expect("extract report");
        assert_eq!(reports.len(), 1);
        let got = &reports[0];
        assert_eq!(got.path, rep.path);
        assert_eq!(got.arch, TargetArch::X86_64);
        assert_eq!(got.min_profile, "x86-64-v3");
        assert_eq!(got.total_instructions, 26);
        assert_eq!(got.feature_counts, rep.feature_counts);
        assert_eq!(got.by_symbol, rep.by_symbol);
        assert_eq!(got.sections_scanned.len(), 1);
        assert_eq!(got.sections_scanned[0].vaddr, 0x401000);

        let arm_rep = sample_report("./build/arm.elf", TargetArch::AArch64, true);
        let batch_json = render_batch_json(&[rep.clone(), arm_rep.clone()], 3);
        let parsed_batch = parse_json_snapshot(&batch_json).expect("parse batch snapshot");
        assert!(parsed_batch.is_batch());

        let all_reps = parsed_batch
            .clone()
            .into_reports(None)
            .expect("extract all");
        assert_eq!(all_reps.len(), 2);
        assert_eq!(all_reps[0].arch, TargetArch::X86_64);
        assert_eq!(all_reps[1].arch, TargetArch::AArch64);
        assert_eq!(all_reps[1].min_profile, "neoverse-v1");
        assert_eq!(all_reps[1].by_symbol, arm_rep.by_symbol);

        // --arch filtering on batch snapshot selects matching slice/reports.
        let arm_only = parsed_batch
            .into_reports(Some(TargetArch::AArch64))
            .expect("filter aarch64");
        assert_eq!(arm_only.len(), 1);
        assert_eq!(arm_only[0].path, "./build/arm.elf");
    }

    #[test]
    fn rejects_non_snapshot_modes_cross_arch_features_and_malformed_json() {
        // Non-binary headers are never mistaken for JSON.
        assert!(!looks_like_json_bytes(b"\x7fELF\x02\x01\x01"));
        assert!(!looks_like_json_bytes(&0xFEED_FACFu32.to_le_bytes()));
        assert!(!looks_like_json_bytes(&0xCAFE_BABEu32.to_be_bytes()));
        assert!(!looks_like_json_bytes(b"!<arch>\n"));
        assert!(looks_like_json_bytes(
            b"\xEF\xBB\xBF  \n\t{\"tool\": \"isa-audit\"}"
        ));

        // Wrong tool or non-scan mode rejected cleanly.
        assert!(parse_json_snapshot(
            r#"{"tool":"other","path":"a","arch":"x86-64","features":{}}"#
        )
        .is_err());
        assert!(
            parse_json_snapshot(r#"{"tool":"isa-audit","mode":"diff","arch":"x86-64"}"#).is_err()
        );
        assert!(
            parse_json_snapshot(r#"{"tool":"isa-audit","mode":"batch","reports":[]}"#).is_err()
        );

        // Cross-arch feature mismatch rejected.
        assert!(parse_json_snapshot(
            r#"{"tool":"isa-audit","path":"a","arch":"x86-64","features":{"arm-sve":1}}"#
        )
        .is_err());

        // Deep nesting bounded without stack overflow.
        let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
        assert!(parse_json(&deep).is_err());

        // Surrogate pair decoding works; unpaired surrogates fail.
        let escaped =
            r#"{"tool":"isa-audit","path":"a\uD83D\uDE80b","arch":"x86-64","features":{"avx2":1}}"#;
        let snap = parse_json_snapshot(escaped).expect("surrogate pair");
        let reps = snap.into_reports(None).unwrap();
        assert_eq!(reps[0].path, "a\u{1F680}b");
        assert!(parse_json_snapshot(
            r#"{"tool":"isa-audit","path":"\uD800","arch":"x86-64","features":{}}"#
        )
        .is_err());
    }

    #[test]
    fn baseline_index_matches_single_and_batch_and_scopes_exemptions() {
        let single = BaselineIndex::from_snapshot(JsonSnapshot::Single(Box::new(sample_report(
            "./old/app.elf",
            TargetArch::X86_64,
            true,
        ))));
        let base_opts = AuditOptions::default();

        // Single-to-single matches regardless of directory path and populates symbol-level exemptions only.
        let opts = single.apply_to_options(Path::new("./new/renamed.elf"), true, &base_opts);
        assert!(opts.baseline_allow_features.is_empty());
        assert_eq!(
            opts.baseline_allow_symbols
                .get(&(Some("kern.o".to_string()), "hot_loop".to_string())),
            Some(&BTreeSet::from([IsaFeature::Avx2, IsaFeature::Fma3]))
        );

        // Snapshot without by_symbol falls back to binary-level feature exemptions.
        let no_sym = BaselineIndex::from_snapshot(JsonSnapshot::Single(Box::new(sample_report(
            "./old/stripped.elf",
            TargetArch::X86_64,
            false,
        ))));
        let opts_bin = no_sym.apply_to_options(Path::new("./new/stripped.elf"), true, &base_opts);
        assert!(opts_bin.baseline_allow_symbols.is_empty());
        assert_eq!(
            opts_bin.baseline_allow_features,
            BTreeSet::from([IsaFeature::Avx2, IsaFeature::Fma3])
        );

        // Batch index matches by normalized path first, then unambiguous basename, and refuses ambiguous basenames or new files.
        let batch = BaselineIndex::from_snapshot(JsonSnapshot::Batch {
            reports: vec![
                sample_report("./dist/bin/unique.elf", TargetArch::X86_64, false),
                sample_report("./dist/a/dup.so", TargetArch::X86_64, false),
                sample_report("./dist/b/dup.so", TargetArch::AArch64, false),
            ],
        });
        assert!(batch
            .lookup(Path::new("other/dir/unique.elf"), false)
            .is_some());
        assert!(batch.lookup(Path::new("./dist/a/dup.so"), false).is_some());
        assert!(batch.lookup(Path::new("./dist/c/dup.so"), false).is_none());
        let new_opts = batch.apply_to_options(Path::new("./dist/brand_new.elf"), false, &base_opts);
        assert!(new_opts.baseline_allow_features.is_empty());
        assert!(new_opts.baseline_allow_symbols.is_empty());
    }
}
