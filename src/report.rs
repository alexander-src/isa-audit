use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::analyzer::{AuditReport, FeatureSample, Finding, SymbolSummary};
use crate::config::CustomProfile;
use crate::diff::{DiffReport, DirDiffEntry, DirDiffReport, SymbolFeatureAttribution};
use crate::isa::{infer_min_profile_for_arch, profile_rank, IsaFeature, TargetArch, TargetProfile};
use crate::matrix::csv_escape;

pub use crate::html::{
    render_batch_html, render_batch_html_with_top_symbols, render_diff_html, render_dir_diff_html,
    render_html,
};
pub use crate::junit::{
    render_batch_junit, render_diff_junit, render_dir_diff_junit, render_junit,
};
pub use crate::summary::{
    render_summary_csv, render_summary_json, render_summary_markdown, render_summary_text,
    FeatureFrequencyEntry, FleetSummary, ProfileHistogramEntry,
};

/// Output report format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
    Sarif,
    Markdown,
    Github,
    Html,
    Junit,
    Csv,
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_bytes_compact(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn write_samples_text(
    out: &mut String,
    samples: &BTreeMap<IsaFeature, Vec<FeatureSample>>,
    feature_counts: &BTreeMap<IsaFeature, u64>,
    show_bytes: bool,
) {
    if samples.is_empty() {
        let _ = writeln!(out, "\nISA Extension Sample Sites: (none)");
        return;
    }
    let _ = writeln!(out, "\nISA Extension Sample Sites:");
    let mut first_vaddr: Option<u64> = None;
    for (&feat, list) in samples {
        let total = feature_counts
            .get(&feat)
            .copied()
            .unwrap_or(list.len() as u64);
        let _ = writeln!(
            out,
            "  {} ({}) [showing {} of {}]:",
            feat.label(),
            feat.id(),
            list.len(),
            total
        );
        for s in list {
            if first_vaddr.is_none() {
                first_vaddr = Some(s.vaddr);
            }
            let sec = match &s.member {
                Some(m) => format!("{m}:{}", s.section),
                None => s.section.clone(),
            };
            let sym = match &s.symbol {
                Some(name) => format!("{name}+0x{:x}", s.symbol_offset),
                None => "<unknown>".to_string(),
            };
            if show_bytes {
                let _ = writeln!(
                    out,
                    "    vaddr=0x{:x}  file=0x{:x}  {:<16} {:<28} {:<12} [{}]",
                    s.vaddr,
                    s.file_offset,
                    sec,
                    sym,
                    s.mnemonic,
                    hex_bytes_compact(&s.bytes)
                );
            } else {
                let _ = writeln!(
                    out,
                    "    vaddr=0x{:x}  file=0x{:x}  {:<16} {:<28} {}",
                    s.vaddr, s.file_offset, sec, sym, s.mnemonic
                );
            }
        }
    }
    if let Some(addr) = first_vaddr {
        let _ = writeln!(out, "  tip: objdump -d --start-address=0x{addr:x}");
    }
}

fn write_samples_markdown(
    out: &mut String,
    samples: &[(&str, &FeatureSample)],
    include_file_col: bool,
    show_bytes: bool,
) {
    if samples.is_empty() {
        let _ = writeln!(out, "\n#### ISA Extension Sample Sites\n\n_None._");
        return;
    }
    let _ = writeln!(out, "\n#### ISA Extension Sample Sites\n");
    match (include_file_col, show_bytes) {
        (false, false) => {
            let _ = writeln!(
                out,
                "| Feature | Section | VAddr | File Offset | Symbol | Mnemonic |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
        }
        (false, true) => {
            let _ = writeln!(
                out,
                "| Feature | Section | VAddr | File Offset | Symbol | Mnemonic | Bytes |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- |");
        }
        (true, false) => {
            let _ = writeln!(
                out,
                "| File | Feature | Section | VAddr | File Offset | Symbol | Mnemonic |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- |");
        }
        (true, true) => {
            let _ = writeln!(
                out,
                "| File | Feature | Section | VAddr | File Offset | Symbol | Mnemonic | Bytes |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- | --- |");
        }
    }
    for &(path, s) in samples {
        let sec = match &s.member {
            Some(m) => format!("{m}:{}", s.section),
            None => s.section.clone(),
        };
        let sym = match &s.symbol {
            Some(name) => format!("{name}+0x{:x}", s.symbol_offset),
            None => "<unknown>".to_string(),
        };
        if include_file_col {
            let _ = write!(out, "| {} ", md_code_span(path));
        }
        let _ = write!(
            out,
            "| {} | {} | `0x{:x}` | `0x{:x}` | {} | {} |",
            s.feature.label(),
            md_code_span(&sec),
            s.vaddr,
            s.file_offset,
            md_code_span(&sym),
            md_code_span(s.mnemonic),
        );
        if show_bytes {
            let _ = write!(out, " `{}` |", hex_bytes_compact(&s.bytes));
        }
        out.push('\n');
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            if idx > start {
                out.push_str(&s[start..idx]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                _ => {
                    let _ = write!(out, "\\u{:04x}", b);
                }
            }
            start = idx + 1;
        }
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_json_str(&mut out, s);
    out
}

/// Renders a human-readable terminal report.
pub fn render_text(report: &AuditReport, top_n: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit report: {}", report.path);
    let _ = writeln!(out, "  arch          : {}", report.arch);
    let _ = writeln!(out, "  min-profile   : {}", report.min_profile);
    if !report.members_scanned.is_empty() {
        let _ = writeln!(out, "  members       : {}", report.members_scanned.len());
    }
    let _ = writeln!(
        out,
        "  sections      : {} ({} bytes decoded, {} instructions, {} recovery steps)",
        report.sections_scanned.len(),
        report.total_bytes_scanned,
        report.total_instructions,
        report.invalid_steps
    );

    if !report.forbidden_policy.is_empty() {
        let status = if report.passed() { "PASS" } else { "FAIL" };
        let forbidden_list: Vec<&str> = report.forbidden_policy.iter().map(|f| f.id()).collect();
        if report.suppressed_violations > 0 {
            let _ = writeln!(
                out,
                "  policy-status : {status} (forbid: {}, violations: {}, suppressed: {})",
                forbidden_list.join(", "),
                report.total_violations,
                report.suppressed_violations
            );
        } else {
            let _ = writeln!(
                out,
                "  policy-status : {status} (forbid: {}, violations: {})",
                forbidden_list.join(", "),
                report.total_violations
            );
        }
    }

    let _ = writeln!(out, "\nISA Feature Breakdown:");
    let _ = writeln!(out, "  {:<18} {:>12}   {:>7}", "FEATURE", "COUNT", "STATUS");
    let _ = writeln!(out, "  {}", "-".repeat(42));

    let mut rows: Vec<(IsaFeature, u64)> = report
        .feature_counts
        .iter()
        .map(|(&f, &c)| (f, c))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for (feat, count) in rows {
        let tag = if report.forbidden_policy.contains(&feat) {
            "FORBIDDEN"
        } else {
            "ok"
        };
        let _ = writeln!(out, "  {:<18} {:>12}   {:>7}", feat.label(), count, tag);
    }

    if !report.findings.is_empty() {
        let shown = report.findings.len().min(top_n);
        let _ = writeln!(
            out,
            "\nForbidden Instruction Sites (showing {shown} of {}):",
            report.total_violations
        );
        for f in report.findings.iter().take(shown) {
            let base_loc = match &f.symbol {
                Some(sym) => format!("{sym}+0x{:x}", f.symbol_offset),
                None => format!("{}@0x{:x}", f.section, f.vaddr),
            };
            let loc = match &f.member {
                Some(member) => format!("{member}:{base_loc}"),
                None => base_loc,
            };
            if report.feature_samples.is_some() {
                let _ = writeln!(
                    out,
                    "  0x{:012x}  file=0x{:x}  {:<10} {:<14} {:<36} [{}]",
                    f.vaddr,
                    f.file_offset,
                    f.feature.label(),
                    f.mnemonic,
                    loc,
                    hex_bytes(&f.bytes)
                );
            } else {
                let _ = writeln!(
                    out,
                    "  0x{:012x}  {:<10} {:<14} {:<36} [{}]",
                    f.vaddr,
                    f.feature.label(),
                    f.mnemonic,
                    loc,
                    hex_bytes(&f.bytes)
                );
            }
        }
        if report.violations_truncated || shown < report.findings.len() {
            let _ = writeln!(
                out,
                "  ... ({} additional violation(s) omitted; increase --max-findings to inspect)",
                report.total_violations.saturating_sub(shown as u64)
            );
        }
    }

    if let Some(ref samples) = report.feature_samples {
        write_samples_text(&mut out, samples, &report.feature_counts, report.show_bytes);
    }

    if let Some(ref syms) = report.by_symbol {
        let total_syms = syms.len() + report.truncated_symbols;
        if total_syms == 0 {
            let _ = writeln!(out, "\nNon-Baseline ISA Features by Symbol: (none)");
        } else {
            let shown = syms.len().min(top_n);
            let _ = writeln!(
                out,
                "\nNon-Baseline ISA Features by Symbol (showing {shown} of {total_syms}):",
            );
            let _ = writeln!(
                out,
                "  {:<36} {:<12} {:>7}   FEATURES",
                "SYMBOL", "MIN-PROFILE", "INSNS"
            );
            let _ = writeln!(out, "  {}", "-".repeat(72));
            for sym in syms.iter().take(shown) {
                let display_sym = match &sym.member {
                    Some(m) => format!("{m}:{}", sym.symbol),
                    None => sym.symbol.clone(),
                };
                let mut feats: Vec<(IsaFeature, u64)> =
                    sym.feature_counts.iter().map(|(&f, &c)| (f, c)).collect();
                feats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let feat_summary: Vec<String> = feats
                    .iter()
                    .map(|(f, c)| format!("{} ({c})", f.label()))
                    .collect();
                let _ = writeln!(
                    out,
                    "  {:<36} {:<12} {:>7}   {}",
                    display_sym,
                    sym.min_profile,
                    sym.total_non_baseline,
                    feat_summary.join(", ")
                );
            }
            let omitted = total_syms.saturating_sub(shown);
            if omitted > 0 {
                if report.truncated_symbols > 0 {
                    let _ = writeln!(out, "  ... and {omitted} more symbols");
                } else {
                    let _ = writeln!(
                        out,
                        "  ... ({omitted} additional symbol(s) omitted; increase --top to inspect)",
                    );
                }
            }
        }
    }

    out
}

fn write_report_json(out: &mut String, report: &AuditReport, pad: &str) {
    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{pad}  \"tool\": \"isa-audit\",");
    let _ = writeln!(
        out,
        "{pad}  \"version\": \"{}\",",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "{pad}  \"path\": {},", json_escape(&report.path));
    let _ = writeln!(
        out,
        "{pad}  \"arch\": {},",
        json_escape(report.arch.as_str())
    );
    let _ = writeln!(out, "{pad}  \"passed\": {},", report.passed());
    let _ = writeln!(
        out,
        "{pad}  \"min_profile\": {},",
        json_escape(report.min_profile)
    );
    let _ = writeln!(
        out,
        "{pad}  \"total_bytes_scanned\": {},",
        report.total_bytes_scanned
    );
    let _ = writeln!(
        out,
        "{pad}  \"total_instructions\": {},",
        report.total_instructions
    );
    let _ = writeln!(out, "{pad}  \"invalid_steps\": {},", report.invalid_steps);
    let _ = writeln!(
        out,
        "{pad}  \"total_violations\": {},",
        report.total_violations
    );
    let _ = writeln!(
        out,
        "{pad}  \"suppressed_violations\": {},",
        report.suppressed_violations
    );
    let _ = writeln!(
        out,
        "{pad}  \"violations_truncated\": {},",
        report.violations_truncated
    );

    let _ = write!(out, "{pad}  \"members_scanned\": [");
    for (idx, m) in report.members_scanned.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(m));
    }
    out.push_str("],\n");

    if report.sections_scanned.is_empty() {
        let _ = writeln!(out, "{pad}  \"sections_scanned\": [],");
    } else {
        let _ = writeln!(out, "{pad}  \"sections_scanned\": [");
        for (idx, sec) in report.sections_scanned.iter().enumerate() {
            let comma = if idx + 1 < report.sections_scanned.len() {
                ","
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "{pad}    {{\"name\": {}, \"vaddr\": {}, \"size\": {}, \"instructions\": {}, \"invalid_steps\": {}}}{comma}",
                json_escape(&sec.name),
                json_escape(&format!("0x{:x}", sec.vaddr)),
                sec.size,
                sec.instructions,
                sec.invalid_steps
            );
        }
        let _ = writeln!(out, "{pad}  ],");
    }

    let _ = write!(out, "{pad}  \"forbidden_policy\": [");
    for (idx, f) in report.forbidden_policy.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(f.id()));
    }
    out.push_str("],\n");

    let _ = writeln!(out, "{pad}  \"features\": {{");
    let feat_len = report.feature_counts.len();
    for (idx, (feat, count)) in report.feature_counts.iter().enumerate() {
        let comma = if idx + 1 < feat_len { "," } else { "" };
        let _ = writeln!(out, "{pad}    {}: {}{comma}", json_escape(feat.id()), count);
    }
    let _ = writeln!(out, "{pad}  }},");

    let _ = writeln!(out, "{pad}  \"findings\": [");
    for (idx, f) in report.findings.iter().enumerate() {
        let comma = if idx + 1 < report.findings.len() {
            ","
        } else {
            ""
        };
        let member_json = match &f.member {
            Some(m) => json_escape(m),
            None => "null".to_string(),
        };
        let sym_json = match &f.symbol {
            Some(s) => json_escape(s),
            None => "null".to_string(),
        };
        let _ = writeln!(
            out,
            "{pad}    {{\"member\": {}, \"feature\": {}, \"mnemonic\": {}, \"section\": {}, \"vaddr\": {}, \"file_offset\": {}, \"symbol\": {}, \"symbol_offset\": {}, \"bytes\": {}}}{comma}",
            member_json,
            json_escape(f.feature.id()),
            json_escape(f.mnemonic),
            json_escape(&f.section),
            json_escape(&format!("0x{:x}", f.vaddr)),
            json_escape(&format!("0x{:x}", f.file_offset)),
            sym_json,
            f.symbol_offset,
            json_escape(&hex_bytes(&f.bytes))
        );
    }
    let has_by_symbol = report.by_symbol.is_some();
    let has_samples = report.feature_samples.is_some();
    let findings_comma = if has_by_symbol || has_samples {
        ","
    } else {
        ""
    };
    let _ = writeln!(out, "{pad}  ]{findings_comma}");

    if let Some(ref syms) = report.by_symbol {
        let trunc_comma = if has_samples { "," } else { "" };
        if syms.is_empty() {
            let _ = writeln!(out, "{pad}  \"by_symbol\": [],");
        } else {
            out.reserve(syms.len().saturating_mul(200));
            let _ = writeln!(out, "{pad}  \"by_symbol\": [");
            for (idx, sym) in syms.iter().enumerate() {
                out.push_str(pad);
                out.push_str("    {\"member\": ");
                match &sym.member {
                    Some(m) => write_json_str(out, m),
                    None => out.push_str("null"),
                }
                out.push_str(", \"symbol\": ");
                write_json_str(out, &sym.symbol);
                out.push_str(", \"section\": ");
                write_json_str(out, &sym.section);
                out.push_str(", \"min_profile\": ");
                write_json_str(out, sym.min_profile);
                let _ = write!(
                    out,
                    ", \"total_non_baseline\": {}, \"features\": {{",
                    sym.total_non_baseline
                );
                for (f_idx, (feat, count)) in sym.feature_counts.iter().enumerate() {
                    if f_idx > 0 {
                        out.push_str(", ");
                    }
                    write_json_str(out, feat.id());
                    let _ = write!(out, ": {count}");
                }
                if idx + 1 < syms.len() {
                    out.push_str("}},\n");
                } else {
                    out.push_str("}}\n");
                }
            }
            let _ = writeln!(out, "{pad}  ],");
        }
        let _ = writeln!(
            out,
            "{pad}  \"truncated_symbols\": {}{trunc_comma}",
            report.truncated_symbols
        );
    }

    if let Some(ref samples) = report.feature_samples {
        if samples.is_empty() {
            let _ = writeln!(out, "{pad}  \"samples\": {{}}");
        } else {
            let _ = writeln!(out, "{pad}  \"samples\": {{");
            let total_feats = samples.len();
            for (f_idx, (feat, list)) in samples.iter().enumerate() {
                let f_comma = if f_idx + 1 < total_feats { "," } else { "" };
                if list.is_empty() {
                    let _ = writeln!(out, "{pad}    {}: []{f_comma}", json_escape(feat.id()));
                } else {
                    let _ = writeln!(out, "{pad}    {}: [", json_escape(feat.id()));
                    for (s_idx, s) in list.iter().enumerate() {
                        let s_comma = if s_idx + 1 < list.len() { "," } else { "" };
                        let member_json = match &s.member {
                            Some(m) => json_escape(m),
                            None => "null".to_string(),
                        };
                        let sym_json = match &s.symbol {
                            Some(sym) => json_escape(sym),
                            None => "null".to_string(),
                        };
                        let _ = writeln!(
                            out,
                            "{pad}      {{\"member\": {}, \"section\": {}, \"vaddr\": {}, \"file_offset\": {}, \"symbol\": {}, \"symbol_offset\": {}, \"mnemonic\": {}, \"bytes\": {}}}{s_comma}",
                            member_json,
                            json_escape(&s.section),
                            json_escape(&format!("0x{:x}", s.vaddr)),
                            json_escape(&format!("0x{:x}", s.file_offset)),
                            sym_json,
                            s.symbol_offset,
                            json_escape(s.mnemonic),
                            json_escape(&hex_bytes_compact(&s.bytes))
                        );
                    }
                    let _ = writeln!(out, "{pad}    ]{f_comma}");
                }
            }
            let _ = writeln!(out, "{pad}  }}");
        }
    }
    let _ = write!(out, "{pad}}}");
}

/// Renders a strict RFC 8259 JSON report.
pub fn render_json(report: &AuditReport) -> String {
    let mut out = String::new();
    write_report_json(&mut out, report, "");
    out.push('\n');
    out
}

struct SarifRule {
    id: String,
    name: String,
    short_description: String,
    full_description: String,
    default_level: &'static str,
}

fn sarif_rule_pascal_suffix(feat: IsaFeature) -> String {
    let mut out = String::new();
    let mut capitalize = true;
    for ch in feat.id().chars() {
        if ch.is_ascii_alphanumeric() {
            if capitalize {
                out.push(ch.to_ascii_uppercase());
                capitalize = false;
            } else {
                out.push(ch);
            }
        } else {
            capitalize = true;
        }
    }
    out
}

/// Normalizes a filesystem path into a valid SARIF 2.1.0 `artifactLocation.uri` value.
/// Preserves a Windows drive letter colon at byte index 1 (`[A-Za-z]:/...`) while
/// percent-encoding colons in POSIX paths so they are not parsed as URI schemes.
fn sarif_uri(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut trimmed = normalized.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty() {
        trimmed = ".";
    }
    let bytes = trimmed.as_bytes();
    let has_windows_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    let mut out = String::with_capacity(trimmed.len());
    for (idx, &b) in bytes.iter().enumerate() {
        let is_drive_colon = has_windows_drive && idx == 1;
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
            || is_drive_colon
        {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn write_sarif_driver_header(out: &mut String, rules: &[SarifRule]) {
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n    {\n");
    out.push_str("      \"tool\": {\n        \"driver\": {\n");
    out.push_str("          \"name\": \"isa-audit\",\n");
    let _ = writeln!(
        out,
        "          \"version\": {},",
        json_escape(env!("CARGO_PKG_VERSION"))
    );
    out.push_str("          \"informationUri\": \"https://github.com/alexander-src/isa-audit\",\n");
    if rules.is_empty() {
        out.push_str("          \"rules\": []\n");
    } else {
        out.push_str("          \"rules\": [\n");
        for (idx, rule) in rules.iter().enumerate() {
            let comma = if idx + 1 < rules.len() { "," } else { "" };
            let _ = writeln!(out, "            {{");
            let _ = writeln!(out, "              \"id\": {},", json_escape(&rule.id));
            let _ = writeln!(out, "              \"name\": {},", json_escape(&rule.name));
            let _ = writeln!(
                out,
                "              \"shortDescription\": {{\"text\": {}}},",
                json_escape(&rule.short_description)
            );
            let _ = writeln!(
                out,
                "              \"fullDescription\": {{\"text\": {}}},",
                json_escape(&rule.full_description)
            );
            let _ = writeln!(
                out,
                "              \"defaultConfiguration\": {{\"level\": {}}},",
                json_escape(rule.default_level)
            );
            let _ = writeln!(
                out,
                "              \"helpUri\": \"https://github.com/alexander-src/isa-audit\""
            );
            let _ = writeln!(out, "            }}{comma}");
        }
        out.push_str("          ]\n");
    }
    out.push_str("        }\n      },\n");
    out.push_str("      \"invocations\": [{\"executionSuccessful\": true}],\n");
}

/// Renders a SARIF 2.1.0 report compatible with GitHub Code Scanning.
pub fn render_sarif(report: &AuditReport) -> String {
    let mut rule_indices: BTreeMap<IsaFeature, usize> = BTreeMap::new();
    let mut rules: Vec<SarifRule> = Vec::new();
    let emit_sample_notes = report.findings.is_empty()
        && report.forbidden_policy.is_empty()
        && report.feature_samples.is_some();

    if !report.findings.is_empty() {
        for f in &report.findings {
            rule_indices.entry(f.feature).or_insert_with(|| {
                let idx = rules.len();
                rules.push(SarifRule {
                    id: format!("isa-audit/forbidden-{}", f.feature.id()),
                    name: format!("Forbidden{}", sarif_rule_pascal_suffix(f.feature)),
                    short_description: format!("Forbidden {} instruction", f.feature.label()),
                    full_description: format!(
                        "Detects {} {} instructions disallowed by the configured isa-audit policy.",
                        report.arch,
                        f.feature.label()
                    ),
                    default_level: "error",
                });
                idx
            });
        }
    } else if emit_sample_notes {
        if let Some(ref sample_map) = report.feature_samples {
            for (&feat, list) in sample_map {
                if !list.is_empty() {
                    rule_indices.entry(feat).or_insert_with(|| {
                        let idx = rules.len();
                        rules.push(SarifRule {
                            id: format!("isa-audit/sample-{}", feat.id()),
                            name: format!("Sample{}", sarif_rule_pascal_suffix(feat)),
                            short_description: format!("Sample {} instruction", feat.label()),
                            full_description: format!(
                                "Records sample {} {} instruction sites for binary ISA debugging.",
                                report.arch,
                                feat.label()
                            ),
                            default_level: "note",
                        });
                        idx
                    });
                }
            }
        }
    }

    let mut out = String::new();
    write_sarif_driver_header(&mut out, &rules);

    let uri = sarif_uri(&report.path);
    if !report.findings.is_empty() {
        out.push_str("      \"results\": [\n");
        for (idx, f) in report.findings.iter().enumerate() {
            let comma = if idx + 1 < report.findings.len() {
                ","
            } else {
                ""
            };
            let rule_index = rule_indices[&f.feature];
            let rule_id = &rules[rule_index].id;
            let loc_part = match &f.member {
                Some(m) => format!("{m}:{}", f.section),
                None => f.section.clone(),
            };
            let sym_part = match &f.symbol {
                Some(s) => format!(" in {s}+0x{:x}", f.symbol_offset),
                None => String::new(),
            };
            let msg = if report.feature_samples.is_some() {
                format!(
                    "Forbidden {} instruction ({}) at 0x{:x} (file 0x{:x}, {loc_part}{sym_part}) [{}] (disassemble: objdump -d --start-address=0x{:x})",
                    f.feature.label(),
                    f.mnemonic,
                    f.vaddr,
                    f.file_offset,
                    hex_bytes_compact(&f.bytes),
                    f.vaddr
                )
            } else {
                format!(
                    "Forbidden {} instruction ({}) at 0x{:x} ({loc_part}{sym_part}) [{}]",
                    f.feature.label(),
                    f.mnemonic,
                    f.vaddr,
                    hex_bytes(&f.bytes)
                )
            };
            let _ = writeln!(out, "        {{");
            let _ = writeln!(out, "          \"ruleId\": {},", json_escape(rule_id));
            let _ = writeln!(out, "          \"ruleIndex\": {rule_index},");
            let _ = writeln!(out, "          \"level\": \"error\",");
            let _ = writeln!(
                out,
                "          \"message\": {{\"text\": {}}},",
                json_escape(&msg)
            );
            if !f.bytes.is_empty() {
                let _ = writeln!(
                    out,
                    "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}, \"region\": {{\"byteOffset\": {}, \"byteLength\": {}}}}}}}]",
                    json_escape(&uri),
                    f.file_offset,
                    f.bytes.len()
                );
            } else {
                let _ = writeln!(
                    out,
                    "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]",
                    json_escape(&uri)
                );
            }
            let _ = writeln!(out, "        }}{comma}");
        }
        out.push_str("      ]\n    }\n  ]\n}\n");
        return out;
    }

    if emit_sample_notes {
        let samples: Vec<&FeatureSample> = report
            .feature_samples
            .iter()
            .flat_map(|m| m.values().flat_map(|v| v.iter()))
            .collect();
        if !samples.is_empty() {
            out.push_str("      \"results\": [\n");
            for (idx, s) in samples.iter().enumerate() {
                let comma = if idx + 1 < samples.len() { "," } else { "" };
                let rule_index = rule_indices[&s.feature];
                let rule_id = &rules[rule_index].id;
                let loc_part = match &s.member {
                    Some(m) => format!("{m}:{}", s.section),
                    None => s.section.clone(),
                };
                let sym_part = match &s.symbol {
                    Some(sym) => format!(" in {sym}+0x{:x}", s.symbol_offset),
                    None => String::new(),
                };
                let msg = format!(
                    "Detected {} instruction ({}) at 0x{:x} (file 0x{:x}, {loc_part}{sym_part}) [{}] (disassemble: objdump -d --start-address=0x{:x})",
                    s.feature.label(),
                    s.mnemonic,
                    s.vaddr,
                    s.file_offset,
                    hex_bytes_compact(&s.bytes),
                    s.vaddr
                );
                let _ = writeln!(out, "        {{");
                let _ = writeln!(out, "          \"ruleId\": {},", json_escape(rule_id));
                let _ = writeln!(out, "          \"ruleIndex\": {rule_index},");
                let _ = writeln!(out, "          \"level\": \"note\",");
                let _ = writeln!(
                    out,
                    "          \"message\": {{\"text\": {}}},",
                    json_escape(&msg)
                );
                let _ = writeln!(
                    out,
                    "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}, \"region\": {{\"byteOffset\": {}, \"byteLength\": {}}}}}}}]",
                    json_escape(&uri),
                    s.file_offset,
                    s.bytes.len()
                );
                let _ = writeln!(out, "        }}{comma}");
            }
            out.push_str("      ]\n    }\n  ]\n}\n");
            return out;
        }
    }

    out.push_str("      \"results\": []\n    }\n  ]\n}\n");
    out
}

fn format_symbol_attributions(entries: &[SymbolFeatureAttribution], max_shown: usize) -> String {
    if entries.is_empty() {
        return "<unknown>".to_string();
    }
    let shown = entries.len().min(max_shown);
    let mut parts: Vec<String> = entries
        .iter()
        .take(shown)
        .map(|s| match &s.member {
            Some(m) => format!("{m}:{} ({})", s.symbol, s.count),
            None => format!("{} ({})", s.symbol, s.count),
        })
        .collect();
    if entries.len() > shown {
        parts.push(format!("+{} more", entries.len() - shown));
    }
    parts.join(", ")
}

fn diff_symbol_suffix(diff: &DiffReport, feat: IsaFeature) -> String {
    match diff.added_by_symbol.as_ref().and_then(|m| m.get(&feat)) {
        Some(entries) if !entries.is_empty() => {
            format!("; symbols: {}", format_symbol_attributions(entries, 8))
        }
        _ => String::new(),
    }
}

/// Renders a SARIF 2.1.0 diff report flagging newly introduced non-ignored ISA extensions.
pub fn render_diff_sarif(diff: &DiffReport) -> String {
    let mut rules: Vec<SarifRule> = Vec::with_capacity(diff.added_features.len());
    let mut added_list: Vec<IsaFeature> = Vec::with_capacity(diff.added_features.len());

    for &feat in &diff.added_features {
        added_list.push(feat);
        rules.push(SarifRule {
            id: format!("isa-audit/added-{}", feat.id()),
            name: format!("Added{}", sarif_rule_pascal_suffix(feat)),
            short_description: format!("Newly introduced {} instruction(s)", feat.label()),
            full_description: format!(
                "Reports when a binary diff introduces {} instructions absent from the baseline build.",
                feat.label()
            ),
            default_level: "error",
        });
    }

    let mut out = String::new();
    write_sarif_driver_header(&mut out, &rules);

    if added_list.is_empty() {
        out.push_str("      \"results\": []\n    }\n  ]\n}\n");
        return out;
    }

    let uri = sarif_uri(&diff.after_path);
    out.push_str("      \"results\": [\n");
    for (idx, feat) in added_list.iter().enumerate() {
        let comma = if idx + 1 < added_list.len() { "," } else { "" };
        let after_count = diff
            .deltas
            .iter()
            .find(|d| d.feature == *feat)
            .map(|d| d.after)
            .unwrap_or(0);
        let sym_suffix = diff_symbol_suffix(diff, *feat);
        let msg = format!(
            "ISA regression: {} newly introduced ({after_count} instruction(s)) in {} compared to {} (profile: {} -> {}){sym_suffix}",
            feat.label(),
            diff.after_path,
            diff.before_path,
            diff.before_min_profile,
            diff.after_min_profile
        );
        let _ = writeln!(out, "        {{");
        let _ = writeln!(
            out,
            "          \"ruleId\": {},",
            json_escape(&rules[idx].id)
        );
        let _ = writeln!(out, "          \"ruleIndex\": {idx},");
        let _ = writeln!(out, "          \"level\": \"error\",");
        let _ = writeln!(
            out,
            "          \"message\": {{\"text\": {}}},",
            json_escape(&msg)
        );
        let _ = writeln!(
            out,
            "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]",
            json_escape(&uri)
        );
        let _ = writeln!(out, "        }}{comma}");
    }

    out.push_str("      ]\n    }\n  ]\n}\n");
    out
}

/// Renders a human-readable terminal diff between two audited binaries.
pub fn render_diff_text(diff: &DiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit diff:");
    let _ = writeln!(out, "  arch          : {}", diff.arch);
    let _ = writeln!(
        out,
        "  before        : {} ({}, {} instructions)",
        diff.before_path, diff.before_min_profile, diff.before_instructions
    );
    let _ = writeln!(
        out,
        "  after         : {} ({}, {} instructions)",
        diff.after_path, diff.after_min_profile, diff.after_instructions
    );
    let _ = writeln!(
        out,
        "  min-profile   : {} -> {}",
        diff.before_min_profile, diff.after_min_profile
    );

    if !diff.added_features.is_empty() {
        let added: Vec<&str> = diff.added_features.iter().map(|f| f.label()).collect();
        let _ = writeln!(out, "  added         : {}", added.join(", "));
    }
    if !diff.ignored_added_features.is_empty() {
        let ignored: Vec<&str> = diff
            .ignored_added_features
            .iter()
            .map(|f| f.label())
            .collect();
        let _ = writeln!(out, "  ignored       : {}", ignored.join(", "));
    }
    if !diff.removed_features.is_empty() {
        let removed: Vec<&str> = diff.removed_features.iter().map(|f| f.label()).collect();
        let _ = writeln!(out, "  removed       : {}", removed.join(", "));
    }

    let _ = writeln!(out, "\nISA Feature Deltas:");
    let _ = writeln!(
        out,
        "  {:<18} {:>10} {:>10} {:>11}   STATUS",
        "FEATURE", "BEFORE", "AFTER", "DELTA"
    );
    let _ = writeln!(out, "  {}", "-".repeat(62));

    for row in &diff.deltas {
        let status = if diff.added_features.contains(&row.feature) {
            "ADDED"
        } else if diff.ignored_added_features.contains(&row.feature) {
            "IGNORED"
        } else if diff.removed_features.contains(&row.feature) {
            "REMOVED"
        } else if row.delta != 0 {
            "changed"
        } else {
            "same"
        };
        let _ = writeln!(
            out,
            "  {:<18} {:>10} {:>10} {:>+11}   {}",
            row.feature.label(),
            row.before,
            row.after,
            row.delta,
            status
        );
    }

    if let Some(ref added_map) = diff.added_by_symbol {
        if added_map.is_empty() {
            let _ = writeln!(out, "\nAdded ISA Features by Symbol: (none)");
        } else {
            let _ = writeln!(out, "\nAdded ISA Features by Symbol:");
            for (&feat, syms) in added_map {
                let _ = writeln!(
                    out,
                    "  {:<18} : {}",
                    feat.label(),
                    format_symbol_attributions(syms, 12)
                );
            }
        }
    }

    if let Some(ref removed_map) = diff.removed_by_symbol {
        if !removed_map.is_empty() {
            let _ = writeln!(out, "\nRemoved ISA Features by Symbol:");
            for (&feat, syms) in removed_map {
                let _ = writeln!(
                    out,
                    "  {:<18} : {}",
                    feat.label(),
                    format_symbol_attributions(syms, 12)
                );
            }
        }
    }

    out
}

fn write_symbol_diff_map_json(
    out: &mut String,
    key: &str,
    map: &BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>>,
    pad: &str,
    trailing_comma: bool,
) {
    let end_comma = if trailing_comma { "," } else { "" };
    if map.is_empty() {
        let _ = writeln!(out, "{pad}  \"{key}\": {{}}{end_comma}");
        return;
    }
    let _ = writeln!(out, "{pad}  \"{key}\": {{");
    let total_keys = map.len();
    for (k_idx, (feat, syms)) in map.iter().enumerate() {
        let k_comma = if k_idx + 1 < total_keys { "," } else { "" };
        if syms.is_empty() {
            let _ = writeln!(out, "{pad}    {}: []{k_comma}", json_escape(feat.id()));
        } else {
            let _ = writeln!(out, "{pad}    {}: [", json_escape(feat.id()));
            for (s_idx, s) in syms.iter().enumerate() {
                let s_comma = if s_idx + 1 < syms.len() { "," } else { "" };
                let member_json = match &s.member {
                    Some(m) => json_escape(m),
                    None => "null".to_string(),
                };
                let _ = writeln!(
                    out,
                    "{pad}      {{\"member\": {}, \"symbol\": {}, \"section\": {}, \"count\": {}}}{s_comma}",
                    member_json,
                    json_escape(&s.symbol),
                    json_escape(&s.section),
                    s.count
                );
            }
            let _ = writeln!(out, "{pad}    ]{k_comma}");
        }
    }
    let _ = writeln!(out, "{pad}  }}{end_comma}");
}

fn write_diff_json(out: &mut String, diff: &DiffReport, rel_path: Option<&str>, pad: &str) {
    let _ = writeln!(out, "{pad}{{");
    if let Some(rel) = rel_path {
        let _ = writeln!(out, "{pad}  \"rel_path\": {},", json_escape(rel));
    } else {
        let _ = writeln!(out, "{pad}  \"tool\": \"isa-audit\",");
        let _ = writeln!(
            out,
            "{pad}  \"version\": \"{}\",",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(out, "{pad}  \"mode\": \"diff\",");
    }
    let _ = writeln!(out, "{pad}  \"arch\": {},", json_escape(diff.arch.as_str()));
    let _ = writeln!(
        out,
        "{pad}  \"before_path\": {},",
        json_escape(&diff.before_path)
    );
    let _ = writeln!(
        out,
        "{pad}  \"after_path\": {},",
        json_escape(&diff.after_path)
    );
    let _ = writeln!(
        out,
        "{pad}  \"before_min_profile\": {},",
        json_escape(diff.before_min_profile)
    );
    let _ = writeln!(
        out,
        "{pad}  \"after_min_profile\": {},",
        json_escape(diff.after_min_profile)
    );
    let _ = writeln!(
        out,
        "{pad}  \"before_instructions\": {},",
        diff.before_instructions
    );
    let _ = writeln!(
        out,
        "{pad}  \"after_instructions\": {},",
        diff.after_instructions
    );
    let _ = writeln!(out, "{pad}  \"regressed\": {},", diff.has_regression());

    let _ = write!(out, "{pad}  \"added_features\": [");
    for (idx, feat) in diff.added_features.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("],\n");

    let _ = write!(out, "{pad}  \"ignored_features\": [");
    for (idx, feat) in diff.ignored_added_features.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("],\n");

    let _ = write!(out, "{pad}  \"removed_features\": [");
    for (idx, feat) in diff.removed_features.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("],\n");

    let has_sym_fields = diff.added_by_symbol.is_some() || diff.removed_by_symbol.is_some();
    let deltas_comma = if has_sym_fields { "," } else { "" };
    let _ = writeln!(out, "{pad}  \"deltas\": [");
    for (idx, row) in diff.deltas.iter().enumerate() {
        let comma = if idx + 1 < diff.deltas.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "{pad}    {{\"feature\": {}, \"before\": {}, \"after\": {}, \"delta\": {}}}{comma}",
            json_escape(row.feature.id()),
            row.before,
            row.after,
            row.delta
        );
    }
    let _ = writeln!(out, "{pad}  ]{deltas_comma}");

    if let Some(ref added_map) = diff.added_by_symbol {
        write_symbol_diff_map_json(
            out,
            "added_by_symbol",
            added_map,
            pad,
            diff.removed_by_symbol.is_some(),
        );
    }
    if let Some(ref removed_map) = diff.removed_by_symbol {
        write_symbol_diff_map_json(out, "removed_by_symbol", removed_map, pad, false);
    }
    let _ = write!(out, "{pad}}}");
}

/// Renders a strict RFC 8259 JSON diff report.
pub fn render_diff_json(diff: &DiffReport) -> String {
    let mut out = String::new();
    write_diff_json(&mut out, diff, None, "");
    out.push('\n');
    out
}

pub(crate) fn md_code_span(s: &str) -> String {
    let mut sanitized = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '|' => sanitized.push_str("\\|"),
            '\r' | '\n' => sanitized.push(' '),
            c => sanitized.push(c),
        }
    }
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in sanitized.chars() {
        if ch == '`' {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if sanitized.starts_with('`')
        || sanitized.ends_with('`')
        || sanitized.starts_with(' ')
        || sanitized.ends_with(' ')
    {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

/// Renders a GitHub-flavored Markdown report suitable for PR comments or `$GITHUB_STEP_SUMMARY`.
pub fn render_markdown(report: &AuditReport, top_n: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit: {}\n", md_code_span(&report.path));

    let mut summary = format!(
        "- Architecture: `{}`\n- Minimum profile: `{}`\n- Scanned: {} section(s), {} bytes, {} instructions ({} recovery steps)\n",
        report.arch,
        report.min_profile,
        report.sections_scanned.len(),
        report.total_bytes_scanned,
        report.total_instructions,
        report.invalid_steps
    );
    if !report.members_scanned.is_empty() {
        let _ = writeln!(
            summary,
            "- Archive members: {}",
            report.members_scanned.len()
        );
    }
    if !report.forbidden_policy.is_empty() {
        let status = if report.passed() { "PASS" } else { "FAIL" };
        let forbidden_list: Vec<&str> = report.forbidden_policy.iter().map(|f| f.id()).collect();
        if report.suppressed_violations > 0 {
            let _ = writeln!(
                summary,
                "- Policy status: **{status}** (forbid: `{}`, violations: {}, suppressed: {})",
                forbidden_list.join(", "),
                report.total_violations,
                report.suppressed_violations
            );
        } else {
            let _ = writeln!(
                summary,
                "- Policy status: **{status}** (forbid: `{}`, violations: {})",
                forbidden_list.join(", "),
                report.total_violations
            );
        }
    }
    out.push_str(&summary);
    out.push('\n');

    let _ = writeln!(out, "| Feature | Count | Status |");
    let _ = writeln!(out, "| --- | ---: | --- |");

    let mut rows: Vec<(IsaFeature, u64)> = report
        .feature_counts
        .iter()
        .map(|(&f, &c)| (f, c))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for (feat, count) in rows {
        let tag = if report.forbidden_policy.contains(&feat) {
            "FORBIDDEN"
        } else {
            "ok"
        };
        let _ = writeln!(out, "| {} | {} | {} |", feat.label(), count, tag);
    }

    if !report.findings.is_empty() {
        let shown = report.findings.len().min(top_n);
        let _ = writeln!(
            out,
            "\n#### Forbidden Instruction Sites (showing {shown} of {})\n",
            report.total_violations
        );
        let _ = writeln!(out, "| Address | Feature | Mnemonic | Location | Bytes |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for f in report.findings.iter().take(shown) {
            let base_loc = match &f.symbol {
                Some(sym) => format!("{sym}+0x{:x}", f.symbol_offset),
                None => format!("{}@0x{:x}", f.section, f.vaddr),
            };
            let loc = match &f.member {
                Some(member) => format!("{member}:{base_loc}"),
                None => base_loc,
            };
            let _ = writeln!(
                out,
                "| `0x{:012x}` | {} | {} | {} | `{}` |",
                f.vaddr,
                f.feature.label(),
                md_code_span(f.mnemonic),
                md_code_span(&loc),
                hex_bytes(&f.bytes)
            );
        }
        if report.violations_truncated || shown < report.findings.len() {
            let _ = writeln!(
                out,
                "\n_{} additional violation(s) omitted; increase `--max-findings` to inspect._",
                report.total_violations.saturating_sub(shown as u64)
            );
        }
    }

    if let Some(ref sample_map) = report.feature_samples {
        let samples: Vec<(&str, &FeatureSample)> = sample_map
            .values()
            .flat_map(|v| v.iter().map(|s| (report.path.as_str(), s)))
            .collect();
        write_samples_markdown(&mut out, &samples, false, report.show_bytes);
    }

    if let Some(ref syms) = report.by_symbol {
        let total_syms = syms.len() + report.truncated_symbols;
        if total_syms == 0 {
            let _ = writeln!(out, "\n#### Non-Baseline ISA Features by Symbol\n\n_None._");
        } else {
            let shown = syms.len().min(top_n);
            let _ = writeln!(
                out,
                "\n#### Non-Baseline ISA Features by Symbol (showing {shown} of {total_syms})\n",
            );
            let _ = writeln!(out, "| Symbol | Min Profile | Count | Features |");
            let _ = writeln!(out, "| --- | --- | ---: | --- |");
            for sym in syms.iter().take(shown) {
                let display_sym = match &sym.member {
                    Some(m) => format!("{m}:{}", sym.symbol),
                    None => sym.symbol.clone(),
                };
                let mut feats: Vec<(IsaFeature, u64)> =
                    sym.feature_counts.iter().map(|(&f, &c)| (f, c)).collect();
                feats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let feat_summary: Vec<String> = feats
                    .iter()
                    .map(|(f, c)| format!("{} ({c})", f.label()))
                    .collect();
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} | {} |",
                    md_code_span(&display_sym),
                    sym.min_profile,
                    sym.total_non_baseline,
                    feat_summary.join(", ")
                );
            }
            let omitted = total_syms.saturating_sub(shown);
            if omitted > 0 {
                if report.truncated_symbols > 0 {
                    let _ = writeln!(out, "\n_... and {omitted} more symbols_");
                } else {
                    let _ = writeln!(
                        out,
                        "\n_{omitted} additional symbol(s) omitted; increase `--top` to inspect._",
                    );
                }
            }
        }
    }

    out
}

/// Renders a GitHub-flavored Markdown diff table between two audited binaries.
pub fn render_diff_markdown(diff: &DiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit diff\n");
    let _ = writeln!(out, "- Architecture: `{}`", diff.arch);
    let _ = writeln!(
        out,
        "- Before: {} (`{}`, {} instructions)",
        md_code_span(&diff.before_path),
        diff.before_min_profile,
        diff.before_instructions
    );
    let _ = writeln!(
        out,
        "- After: {} (`{}`, {} instructions)",
        md_code_span(&diff.after_path),
        diff.after_min_profile,
        diff.after_instructions
    );
    let _ = writeln!(
        out,
        "- Minimum profile: `{}` -> `{}`",
        diff.before_min_profile, diff.after_min_profile
    );
    if !diff.added_features.is_empty() {
        let added: Vec<&str> = diff.added_features.iter().map(|f| f.label()).collect();
        let _ = writeln!(out, "- Added features: {}", added.join(", "));
    }
    if !diff.ignored_added_features.is_empty() {
        let ignored: Vec<&str> = diff
            .ignored_added_features
            .iter()
            .map(|f| f.label())
            .collect();
        let _ = writeln!(out, "- Ignored features: {}", ignored.join(", "));
    }
    if !diff.removed_features.is_empty() {
        let removed: Vec<&str> = diff.removed_features.iter().map(|f| f.label()).collect();
        let _ = writeln!(out, "- Removed features: {}", removed.join(", "));
    }

    let _ = writeln!(out, "\n| Feature | Before | After | Delta | Status |");
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | --- |");
    for row in &diff.deltas {
        let status = if diff.added_features.contains(&row.feature) {
            "ADDED"
        } else if diff.ignored_added_features.contains(&row.feature) {
            "IGNORED"
        } else if diff.removed_features.contains(&row.feature) {
            "REMOVED"
        } else if row.delta != 0 {
            "changed"
        } else {
            "same"
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {:+} | {} |",
            row.feature.label(),
            row.before,
            row.after,
            row.delta,
            status
        );
    }

    if let Some(ref added_map) = diff.added_by_symbol {
        if added_map.is_empty() {
            let _ = writeln!(out, "\n#### Added ISA Features by Symbol\n\n_None._");
        } else {
            let _ = writeln!(out, "\n#### Added ISA Features by Symbol\n");
            let _ = writeln!(out, "| Feature | Symbol | Count |");
            let _ = writeln!(out, "| --- | --- | ---: |");
            for (&feat, syms) in added_map {
                for s in syms {
                    let sym_name = match &s.member {
                        Some(m) => format!("{m}:{}", s.symbol),
                        None => s.symbol.clone(),
                    };
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} |",
                        feat.label(),
                        md_code_span(&sym_name),
                        s.count
                    );
                }
            }
        }
    }

    if let Some(ref removed_map) = diff.removed_by_symbol {
        if !removed_map.is_empty() {
            let _ = writeln!(out, "\n#### Removed ISA Features by Symbol\n");
            let _ = writeln!(out, "| Feature | Symbol | Count |");
            let _ = writeln!(out, "| --- | --- | ---: |");
            for (&feat, syms) in removed_map {
                for s in syms {
                    let sym_name = match &s.member {
                        Some(m) => format!("{m}:{}", s.symbol),
                        None => s.symbol.clone(),
                    };
                    let _ = writeln!(
                        out,
                        "| {} | {} | {} |",
                        feat.label(),
                        md_code_span(&sym_name),
                        s.count
                    );
                }
            }
        }
    }

    out
}

/// Renders all built-in microarchitecture target profiles in human-readable text.
pub fn render_profiles_text() -> String {
    render_profiles_text_with_custom(&[])
}

/// Renders built-in microarchitecture profiles plus optional custom profiles from `isa-audit.toml`.
pub fn render_profiles_text_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit target profiles:\n");
    for (heading, profiles) in [
        ("x86-64 profiles:", TargetProfile::X86_64_ALL),
        ("aarch64 profiles:", TargetProfile::AARCH64_ALL),
        ("riscv64 profiles:", TargetProfile::RISCV64_ALL),
    ] {
        let _ = writeln!(out, "{heading}");
        for &profile in profiles {
            let aliases = profile.aliases();
            let allowed = profile.allowed_features();
            let feat_ids: Vec<&str> = allowed.iter().map(|f| f.id()).collect();
            if aliases.is_empty() {
                let _ = writeln!(
                    out,
                    "  {:<15}\n    description : {}\n    features    : {}\n",
                    profile.id(),
                    profile.description(),
                    feat_ids.join(", ")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {:<15} (aliases: {})\n    description : {}\n    features    : {}\n",
                    profile.id(),
                    aliases.join(", "),
                    profile.description(),
                    feat_ids.join(", ")
                );
            }
        }
    }

    if !custom.is_empty() {
        let _ = writeln!(out, "custom profiles:");
        for profile in custom {
            let feat_ids: Vec<&str> = profile.allowed_features.iter().map(|f| f.id()).collect();
            let ext_part = match &profile.extends {
                Some(parent) => format!(", extends: {parent}"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  {:<15} (arch: {}{ext_part})\n    description : {}\n    features    : {}\n",
                profile.name,
                profile.arch,
                profile.description,
                feat_ids.join(", ")
            );
        }
    }

    let v4_allowed = TargetProfile::X86_64V4.allowed_features();
    let extra: Vec<&str> = IsaFeature::ALL_EXTENSIONS
        .iter()
        .copied()
        .filter(|f| f.arch() == TargetArch::X86_64 && !v4_allowed.contains(f))
        .map(IsaFeature::id)
        .collect();
    let _ = writeln!(
        out,
        "Standalone x86-64 extensions (outside x86-64-v1..v4; use --allow/--forbid):\n  {}",
        extra.join(", ")
    );
    out
}

/// Renders all built-in microarchitecture target profiles as strict RFC 8259 JSON.
pub fn render_profiles_json() -> String {
    render_profiles_json_with_custom(&[])
}

/// Renders built-in profiles and optional custom config profiles as strict RFC 8259 JSON.
pub fn render_profiles_json_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    out.push_str("  \"profiles\": [\n");

    for (idx, &profile) in TargetProfile::ALL.iter().enumerate() {
        let comma = if idx + 1 < TargetProfile::ALL.len() {
            ","
        } else {
            ""
        };
        let allowed = profile.allowed_features();
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"id\": {},", json_escape(profile.id()));
        let _ = writeln!(
            out,
            "      \"arch\": {},",
            json_escape(profile.arch().as_str())
        );
        out.push_str("      \"aliases\": [");
        for (a_idx, alias) in profile.aliases().iter().enumerate() {
            if a_idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(alias));
        }
        out.push_str("],\n");
        let _ = writeln!(
            out,
            "      \"description\": {},",
            json_escape(profile.description())
        );
        out.push_str("      \"features\": [");
        for (f_idx, feat) in allowed.iter().enumerate() {
            if f_idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(feat.id()));
        }
        out.push_str("]\n");
        let _ = writeln!(out, "    }}{comma}");
    }
    out.push_str("  ],\n");

    if !custom.is_empty() {
        out.push_str("  \"custom_profiles\": [\n");
        for (idx, profile) in custom.iter().enumerate() {
            let comma = if idx + 1 < custom.len() { "," } else { "" };
            let extends_json = match &profile.extends {
                Some(parent) => json_escape(parent),
                None => "null".to_string(),
            };
            let _ = writeln!(out, "    {{");
            let _ = writeln!(out, "      \"id\": {},", json_escape(&profile.name));
            let _ = writeln!(
                out,
                "      \"arch\": {},",
                json_escape(profile.arch.as_str())
            );
            let _ = writeln!(out, "      \"extends\": {extends_json},");
            let _ = writeln!(
                out,
                "      \"description\": {},",
                json_escape(&profile.description)
            );
            out.push_str("      \"allow\": [");
            for (f_idx, feat) in profile.allow.iter().enumerate() {
                if f_idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(feat.id()));
            }
            out.push_str("],\n");
            out.push_str("      \"forbid\": [");
            for (f_idx, feat) in profile.forbid.iter().enumerate() {
                if f_idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(feat.id()));
            }
            out.push_str("],\n");
            out.push_str("      \"features\": [");
            for (f_idx, feat) in profile.allowed_features.iter().enumerate() {
                if f_idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(feat.id()));
            }
            out.push_str("]\n");
            let _ = writeln!(out, "    }}{comma}");
        }
        out.push_str("  ],\n");
    }

    let v4_allowed = TargetProfile::X86_64V4.allowed_features();
    let extra: Vec<IsaFeature> = IsaFeature::ALL_EXTENSIONS
        .iter()
        .copied()
        .filter(|f| f.arch() == TargetArch::X86_64 && !v4_allowed.contains(f))
        .collect();
    out.push_str("  \"extra_extensions\": [");
    for (idx, feat) in extra.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("]\n}\n");
    out
}

/// Renders all built-in microarchitecture target profiles as GitHub-flavored Markdown.
pub fn render_profiles_markdown() -> String {
    render_profiles_markdown_with_custom(&[])
}

/// Renders built-in profiles plus optional custom config profiles as GitHub-flavored Markdown.
pub fn render_profiles_markdown_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit Target Profiles");
    for (heading, profiles) in [
        ("x86-64", TargetProfile::X86_64_ALL),
        ("aarch64", TargetProfile::AARCH64_ALL),
        ("riscv64", TargetProfile::RISCV64_ALL),
    ] {
        let _ = writeln!(out, "\n#### {heading}\n");
        let _ = writeln!(out, "| Profile | Aliases | Description | Features |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");

        for &profile in profiles {
            let aliases: Vec<String> = profile.aliases().iter().map(|a| md_code_span(a)).collect();
            let allowed = profile.allowed_features();
            let feats: Vec<String> = allowed.iter().map(|f| md_code_span(f.id())).collect();
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                md_code_span(profile.id()),
                aliases.join(", "),
                profile.description(),
                feats.join(", ")
            );
        }
    }

    if !custom.is_empty() {
        let _ = writeln!(out, "\n#### custom\n");
        let _ = writeln!(out, "| Profile | Arch | Extends | Description | Features |");
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for profile in custom {
            let ext_cell = match &profile.extends {
                Some(p) => md_code_span(p),
                None => "-".to_string(),
            };
            let feats: Vec<String> = profile
                .allowed_features
                .iter()
                .map(|f| md_code_span(f.id()))
                .collect();
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} | {} |",
                md_code_span(&profile.name),
                profile.arch.as_str(),
                ext_cell,
                profile.description.replace('|', "\\|"),
                feats.join(", ")
            );
        }
    }

    let v4_allowed = TargetProfile::X86_64V4.allowed_features();
    let extra: Vec<String> = IsaFeature::ALL_EXTENSIONS
        .iter()
        .copied()
        .filter(|f| f.arch() == TargetArch::X86_64 && !v4_allowed.contains(f))
        .map(|f| md_code_span(f.id()))
        .collect();
    let _ = writeln!(
        out,
        "\n#### Standalone Extensions (outside `x86-64-v1`..`v4`)\n\n{}",
        extra.join(", ")
    );
    out
}

fn write_profiles_csv_row(out: &mut String, cols: [&str; 7]) {
    let [source, profile, arch, aliases, extends, description, features] = cols;
    let _ = writeln!(
        out,
        "{},{},{},{},{},{},{}",
        csv_escape(source),
        csv_escape(profile),
        csv_escape(arch),
        csv_escape(aliases),
        csv_escape(extends),
        csv_escape(description),
        csv_escape(features),
    );
}

const PROFILES_CSV_HEADER: &str = "source,profile,arch,aliases,extends,description,features\n";

/// Renders all built-in microarchitecture target profiles as strict RFC 4180 CSV.
pub fn render_profiles_csv() -> String {
    render_profiles_csv_with_custom(&[])
}

/// Renders built-in target profiles plus optional custom config profiles as strict RFC 4180 CSV.
pub fn render_profiles_csv_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str(PROFILES_CSV_HEADER);
    for (arch_name, profiles) in [
        ("x86-64", TargetProfile::X86_64_ALL),
        ("aarch64", TargetProfile::AARCH64_ALL),
        ("riscv64", TargetProfile::RISCV64_ALL),
    ] {
        for &profile in profiles {
            let aliases = profile.aliases().join(";");
            let allowed = profile.allowed_features();
            let features: Vec<&str> = allowed.iter().map(|f| f.id()).collect();
            write_profiles_csv_row(
                &mut out,
                [
                    "built-in",
                    profile.id(),
                    arch_name,
                    &aliases,
                    "",
                    profile.description(),
                    &features.join(";"),
                ],
            );
        }
    }
    for profile in custom {
        let features: Vec<&str> = profile.allowed_features.iter().map(|f| f.id()).collect();
        write_profiles_csv_row(
            &mut out,
            [
                "custom",
                &profile.name,
                profile.arch.as_str(),
                "",
                profile.extends.as_deref().unwrap_or(""),
                &profile.description,
                &features.join(";"),
            ],
        );
    }
    out
}

fn gh_escape_prop(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            ':' => out.push_str("%3A"),
            ',' => out.push_str("%2C"),
            c => out.push(c),
        }
    }
    out
}

fn gh_escape_msg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            c => out.push(c),
        }
    }
    out
}

fn write_github_findings(out: &mut String, report: &AuditReport) {
    let file_prop = gh_escape_prop(&report.path);
    for f in &report.findings {
        let loc_part = match &f.member {
            Some(m) => format!("{m}:{}", f.section),
            None => f.section.clone(),
        };
        let sym_part = match &f.symbol {
            Some(s) => format!(" in {s}+0x{:x}", f.symbol_offset),
            None => String::new(),
        };
        let title = gh_escape_prop(&format!("isa-audit/{}", f.feature.id()));
        let msg = gh_escape_msg(&format!(
            "Forbidden {} instruction ({}) at 0x{:x} ({loc_part}{sym_part}) [{}]",
            f.feature.label(),
            f.mnemonic,
            f.vaddr,
            hex_bytes(&f.bytes)
        ));
        let _ = writeln!(out, "::error file={file_prop},title={title}::{msg}");
    }
    if report.violations_truncated {
        let omitted = report
            .total_violations
            .saturating_sub(report.findings.len() as u64);
        let msg = gh_escape_msg(&format!(
            "{omitted} additional violation(s) omitted; increase --max-findings to inspect"
        ));
        let _ = writeln!(
            out,
            "::notice file={file_prop},title=isa-audit/summary::{msg}"
        );
    }
}

/// Renders GitHub Actions workflow annotations (`::error` / `::notice`) for an audit report.
pub fn render_github(report: &AuditReport) -> String {
    let mut out = String::new();
    if !report.findings.is_empty() {
        write_github_findings(&mut out, report);
        return out;
    }

    let file_prop = gh_escape_prop(&report.path);
    if !report.forbidden_policy.is_empty() {
        let msg = gh_escape_msg(&format!(
            "PASS (min-profile: {}, {} instructions scanned, 0 violations)",
            report.min_profile, report.total_instructions
        ));
        let _ = writeln!(out, "::notice file={file_prop},title=isa-audit/pass::{msg}");
    } else {
        let non_base: Vec<&str> = report
            .feature_counts
            .keys()
            .filter(|&&f| !f.is_baseline())
            .map(|f| f.label())
            .collect();
        let feat_desc = if non_base.is_empty() {
            "baseline only".to_string()
        } else {
            non_base.join(", ")
        };
        let msg = gh_escape_msg(&format!(
            "min-profile: {} ({} instructions scanned; features: {feat_desc})",
            report.min_profile, report.total_instructions
        ));
        let _ = writeln!(out, "::notice file={file_prop},title=isa-audit/scan::{msg}");
    }
    out
}

/// Renders GitHub Actions workflow annotations (`::error` / `::notice`) for a binary diff.
pub fn render_diff_github(diff: &DiffReport) -> String {
    let mut out = String::new();
    let after_prop = gh_escape_prop(&diff.after_path);

    for &feat in &diff.added_features {
        let after_count = diff
            .deltas
            .iter()
            .find(|d| d.feature == feat)
            .map(|d| d.after)
            .unwrap_or(0);
        let title = gh_escape_prop(&format!("isa-audit/{}", feat.id()));
        let sym_suffix = diff_symbol_suffix(diff, feat);
        let msg = gh_escape_msg(&format!(
            "ISA regression: {} newly introduced ({after_count} instruction(s)) compared to {} (profile: {} -> {}){sym_suffix}",
            feat.label(),
            diff.before_path,
            diff.before_min_profile,
            diff.after_min_profile
        ));
        let _ = writeln!(out, "::error file={after_prop},title={title}::{msg}");
    }

    if !diff.removed_features.is_empty() {
        let removed: Vec<&str> = diff.removed_features.iter().map(|f| f.label()).collect();
        let msg = gh_escape_msg(&format!(
            "Removed ISA features compared to {}: {} (profile: {} -> {})",
            diff.before_path,
            removed.join(", "),
            diff.before_min_profile,
            diff.after_min_profile
        ));
        let _ = writeln!(
            out,
            "::notice file={after_prop},title=isa-audit/diff::{msg}"
        );
    } else if diff.added_features.is_empty() {
        let ignored_note = if diff.ignored_added_features.is_empty() {
            String::new()
        } else {
            let names: Vec<&str> = diff
                .ignored_added_features
                .iter()
                .map(|f| f.label())
                .collect();
            format!(" (ignored: {})", names.join(", "))
        };
        let msg = gh_escape_msg(&format!(
            "No ISA feature regressions compared to {} (profile: {} -> {}){ignored_note}",
            diff.before_path, diff.before_min_profile, diff.after_min_profile
        ));
        let _ = writeln!(
            out,
            "::notice file={after_prop},title=isa-audit/diff::{msg}"
        );
    }

    out
}

/// Renders a human-readable terminal report for a directory-to-directory ISA diff.
pub fn render_dir_diff_text(report: &DirDiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit directory diff:");
    let _ = writeln!(out, "  before          : {}", report.before_dir);
    let _ = writeln!(out, "  after           : {}", report.after_dir);
    let _ = writeln!(
        out,
        "  matched files   : {} ({} regressed, {} improved, {} unchanged)",
        report.matched.len(),
        report.regressed_count(),
        report.improved_count(),
        report.unchanged_count()
    );
    let _ = writeln!(
        out,
        "  unmatched files : {} added, {} removed ({} skipped non-ELF, {} excluded)",
        report.added_files.len(),
        report.removed_files.len(),
        report.skipped_non_elf,
        report.excluded
    );

    if !report.matched.is_empty() {
        let _ = writeln!(out, "\nMatched Binaries:");
        let _ = writeln!(
            out,
            "  {:<10} {:<8} {:<25} {:<20}   PATH",
            "STATUS", "ARCH", "PROFILE", "CHANGES"
        );
        let _ = writeln!(out, "  {}", "-".repeat(82));
        for entry in &report.matched {
            let d = &entry.diff;
            let status = if d.has_regression() {
                "REGRESSED"
            } else if d.is_improved() {
                "IMPROVED"
            } else if !d.ignored_added_features.is_empty() {
                "IGNORED"
            } else {
                "same"
            };
            let profile = format!("{} -> {}", d.before_min_profile, d.after_min_profile);
            let mut change_parts = Vec::new();
            if !d.added_features.is_empty() {
                let names: Vec<&str> = d.added_features.iter().map(|f| f.label()).collect();
                change_parts.push(format!("+{}", names.join(",")));
            }
            if !d.ignored_added_features.is_empty() {
                let names: Vec<&str> = d.ignored_added_features.iter().map(|f| f.label()).collect();
                change_parts.push(format!("~{}", names.join(",")));
            }
            if !d.removed_features.is_empty() {
                let names: Vec<&str> = d.removed_features.iter().map(|f| f.label()).collect();
                change_parts.push(format!("-{}", names.join(",")));
            }
            let changes = if change_parts.is_empty() {
                "-".to_string()
            } else {
                change_parts.join(" ")
            };
            let _ = writeln!(
                out,
                "  {:<10} {:<8} {:<25} {:<20}   {}",
                status, d.arch, profile, changes, entry.rel_path
            );
        }
    }

    if !report.added_files.is_empty() {
        let _ = writeln!(out, "\nAdded Binaries ({}):", report.added_files.len());
        for rel in &report.added_files {
            let _ = writeln!(out, "  + {rel}");
        }
    }
    if !report.removed_files.is_empty() {
        let _ = writeln!(out, "\nRemoved Binaries ({}):", report.removed_files.len());
        for rel in &report.removed_files {
            let _ = writeln!(out, "  - {rel}");
        }
    }

    let has_any_sym = report
        .matched
        .iter()
        .any(|e| e.diff.added_by_symbol.is_some() || e.diff.removed_by_symbol.is_some());
    if has_any_sym {
        let mut wrote_header = false;
        for entry in &report.matched {
            if let Some(ref map) = entry.diff.added_by_symbol {
                for (&feat, syms) in map {
                    if !wrote_header {
                        let _ = writeln!(out, "\nAdded ISA Features by Symbol:");
                        wrote_header = true;
                    }
                    let _ = writeln!(
                        out,
                        "  {} [{}]: {}",
                        entry.rel_path,
                        feat.label(),
                        format_symbol_attributions(syms, 10)
                    );
                }
            }
        }
    }

    out
}

/// Renders a strict RFC 8259 JSON report for a directory-to-directory ISA diff.
pub fn render_dir_diff_json(report: &DirDiffReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"dir-diff\",");
    let _ = writeln!(
        out,
        "  \"before_dir\": {},",
        json_escape(&report.before_dir)
    );
    let _ = writeln!(out, "  \"after_dir\": {},", json_escape(&report.after_dir));
    let _ = writeln!(out, "  \"regressed\": {},", report.has_regression());
    let _ = writeln!(out, "  \"matched_count\": {},", report.matched.len());
    let _ = writeln!(out, "  \"regressed_count\": {},", report.regressed_count());
    let _ = writeln!(out, "  \"improved_count\": {},", report.improved_count());
    let _ = writeln!(out, "  \"unchanged_count\": {},", report.unchanged_count());
    let _ = writeln!(
        out,
        "  \"added_files_count\": {},",
        report.added_files.len()
    );
    let _ = writeln!(
        out,
        "  \"removed_files_count\": {},",
        report.removed_files.len()
    );
    let _ = writeln!(out, "  \"skipped_non_elf\": {},", report.skipped_non_elf);
    let _ = writeln!(out, "  \"excluded\": {},", report.excluded);

    out.push_str("  \"added_files\": [");
    for (idx, rel) in report.added_files.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(rel));
    }
    out.push_str("],\n");

    out.push_str("  \"removed_files\": [");
    for (idx, rel) in report.removed_files.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(rel));
    }
    out.push_str("],\n");

    if report.matched.is_empty() {
        out.push_str("  \"diffs\": []\n");
    } else {
        out.push_str("  \"diffs\": [\n");
        for (idx, entry) in report.matched.iter().enumerate() {
            let comma = if idx + 1 < report.matched.len() {
                ","
            } else {
                ""
            };
            write_diff_json(&mut out, &entry.diff, Some(&entry.rel_path), "    ");
            let _ = writeln!(out, "{comma}");
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

/// Renders a GitHub-flavored Markdown report for a directory-to-directory ISA diff.
pub fn render_dir_diff_markdown(report: &DirDiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit Directory Diff\n");
    let _ = writeln!(out, "- Before: {}", md_code_span(&report.before_dir));
    let _ = writeln!(out, "- After: {}", md_code_span(&report.after_dir));
    let _ = writeln!(
        out,
        "- Matched files: {} ({} regressed, {} improved, {} unchanged)",
        report.matched.len(),
        report.regressed_count(),
        report.improved_count(),
        report.unchanged_count()
    );
    let _ = writeln!(
        out,
        "- Unmatched files: {} added, {} removed ({} skipped non-ELF, {} excluded)",
        report.added_files.len(),
        report.removed_files.len(),
        report.skipped_non_elf,
        report.excluded
    );

    if !report.matched.is_empty() {
        let _ = writeln!(
            out,
            "\n| File | Arch | Profile | Added | Ignored | Removed | Status |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- |");
        for entry in &report.matched {
            let d = &entry.diff;
            let status = if d.has_regression() {
                "REGRESSED"
            } else if d.is_improved() {
                "IMPROVED"
            } else if !d.ignored_added_features.is_empty() {
                "IGNORED"
            } else {
                "same"
            };
            let added = if d.added_features.is_empty() {
                "-".to_string()
            } else {
                d.added_features
                    .iter()
                    .map(|f| f.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let ignored = if d.ignored_added_features.is_empty() {
                "-".to_string()
            } else {
                d.ignored_added_features
                    .iter()
                    .map(|f| f.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let removed = if d.removed_features.is_empty() {
                "-".to_string()
            } else {
                d.removed_features
                    .iter()
                    .map(|f| f.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` -> `{}` | {} | {} | {} | {} |",
                md_code_span(&entry.rel_path),
                d.arch,
                d.before_min_profile,
                d.after_min_profile,
                added,
                ignored,
                removed,
                status
            );
        }
    }

    if !report.added_files.is_empty() {
        let _ = writeln!(out, "\n#### Added Binaries\n");
        for rel in &report.added_files {
            let _ = writeln!(out, "- {}", md_code_span(rel));
        }
    }
    if !report.removed_files.is_empty() {
        let _ = writeln!(out, "\n#### Removed Binaries\n");
        for rel in &report.removed_files {
            let _ = writeln!(out, "- {}", md_code_span(rel));
        }
    }

    let mut sym_rows: Vec<(&str, IsaFeature, &SymbolFeatureAttribution)> = Vec::new();
    for entry in &report.matched {
        if let Some(ref map) = entry.diff.added_by_symbol {
            for (&feat, syms) in map {
                for s in syms {
                    sym_rows.push((entry.rel_path.as_str(), feat, s));
                }
            }
        }
    }
    if !sym_rows.is_empty() {
        let _ = writeln!(out, "\n#### Added ISA Features by Symbol\n");
        let _ = writeln!(out, "| File | Feature | Symbol | Count |");
        let _ = writeln!(out, "| --- | --- | --- | ---: |");
        for (rel, feat, s) in sym_rows {
            let sym_name = match &s.member {
                Some(m) => format!("{m}:{}", s.symbol),
                None => s.symbol.clone(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                md_code_span(rel),
                feat.label(),
                md_code_span(&sym_name),
                s.count
            );
        }
    }

    out
}

/// Renders a SARIF 2.1.0 report aggregating all ISA regressions across a directory diff.
pub fn render_dir_diff_sarif(report: &DirDiffReport) -> String {
    let mut rule_indices: BTreeMap<IsaFeature, usize> = BTreeMap::new();
    let mut rules: Vec<SarifRule> = Vec::new();
    let mut results: Vec<(&DirDiffEntry, IsaFeature, usize)> = Vec::new();

    for entry in &report.matched {
        for &feat in &entry.diff.added_features {
            let rule_index = *rule_indices.entry(feat).or_insert_with(|| {
                let idx = rules.len();
                rules.push(SarifRule {
                    id: format!("isa-audit/added-{}", feat.id()),
                    name: format!("Added{}", sarif_rule_pascal_suffix(feat)),
                    short_description: format!("Newly introduced {} instruction(s)", feat.label()),
                    full_description: format!(
                        "Reports when a directory diff introduces {} instructions absent from the baseline build.",
                        feat.label()
                    ),
                    default_level: "error",
                });
                idx
            });
            results.push((entry, feat, rule_index));
        }
    }

    let mut out = String::new();
    write_sarif_driver_header(&mut out, &rules);

    if results.is_empty() {
        out.push_str("      \"results\": []\n    }\n  ]\n}\n");
        return out;
    }

    out.push_str("      \"results\": [\n");
    for (idx, &(entry, feat, rule_index)) in results.iter().enumerate() {
        let comma = if idx + 1 < results.len() { "," } else { "" };
        let d = &entry.diff;
        let after_count = d
            .deltas
            .iter()
            .find(|row| row.feature == feat)
            .map(|row| row.after)
            .unwrap_or(0);
        let sym_suffix = diff_symbol_suffix(d, feat);
        let msg = format!(
            "ISA regression: {} newly introduced ({after_count} instruction(s)) in {} (profile: {} -> {}){sym_suffix}",
            feat.label(),
            entry.rel_path,
            d.before_min_profile,
            d.after_min_profile
        );
        let uri = sarif_uri(&d.after_path);
        let _ = writeln!(out, "        {{");
        let _ = writeln!(
            out,
            "          \"ruleId\": {},",
            json_escape(&rules[rule_index].id)
        );
        let _ = writeln!(out, "          \"ruleIndex\": {rule_index},");
        let _ = writeln!(out, "          \"level\": \"error\",");
        let _ = writeln!(
            out,
            "          \"message\": {{\"text\": {}}},",
            json_escape(&msg)
        );
        let _ = writeln!(
            out,
            "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]",
            json_escape(&uri)
        );
        let _ = writeln!(out, "        }}{comma}");
    }

    out.push_str("      ]\n    }\n  ]\n}\n");
    out
}

fn format_diff_symbols_csv(diff: &DiffReport) -> String {
    let mut items: Vec<String> = Vec::new();
    for (prefix, map) in [("+", &diff.added_by_symbol), ("-", &diff.removed_by_symbol)] {
        if let Some(sym_map) = map {
            for (feat, syms) in sym_map {
                for s in syms {
                    let sym_name = match &s.member {
                        Some(m) => format!("{m}::{}", s.symbol),
                        None => s.symbol.clone(),
                    };
                    items.push(format!("{prefix}{}:{sym_name}({})", feat.id(), s.count));
                }
            }
        }
    }
    items.join(";")
}

fn write_diff_csv_row(out: &mut String, target: &str, diff: &DiffReport) {
    let status = if diff.has_regression() {
        "regressed"
    } else if diff.is_improved() {
        "improved"
    } else {
        "unchanged"
    };
    let added: String = diff
        .added_features
        .iter()
        .map(|f| f.id())
        .collect::<Vec<_>>()
        .join(";");
    let removed: String = diff
        .removed_features
        .iter()
        .map(|f| f.id())
        .collect::<Vec<_>>()
        .join(";");
    let ignored: String = diff
        .ignored_added_features
        .iter()
        .map(|f| f.id())
        .collect::<Vec<_>>()
        .join(";");
    let feature_deltas: String = diff
        .deltas
        .iter()
        .filter(|d| {
            d.delta != 0
                || diff.added_features.contains(&d.feature)
                || diff.removed_features.contains(&d.feature)
                || diff.ignored_added_features.contains(&d.feature)
        })
        .map(|d| format!("{}:{}:{}:{:+}", d.feature.id(), d.before, d.after, d.delta))
        .collect::<Vec<_>>()
        .join(";");
    let symbols = format_diff_symbols_csv(diff);

    let _ = writeln!(
        out,
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        csv_escape(target),
        status,
        csv_escape(diff.arch.as_str()),
        csv_escape(&diff.before_path),
        csv_escape(&diff.after_path),
        csv_escape(diff.before_min_profile),
        csv_escape(diff.after_min_profile),
        diff.before_instructions,
        diff.after_instructions,
        csv_escape(&added),
        csv_escape(&removed),
        csv_escape(&ignored),
        csv_escape(&feature_deltas),
        diff.has_regression(),
        csv_escape(&symbols),
    );
}

const DIFF_CSV_HEADER: &str = "target,status,arch,before_path,after_path,before_min_profile,after_min_profile,before_insns,after_insns,added_features,removed_features,ignored_features,feature_deltas,regression,symbols\n";

/// Renders a strict RFC 4180 CSV report for a single binary or archive ISA diff.
pub fn render_diff_csv(diff: &DiffReport) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(DIFF_CSV_HEADER);
    write_diff_csv_row(&mut out, &diff.after_path, diff);
    out
}

/// Renders a strict RFC 4180 CSV report for a directory-to-directory or batch ISA diff.
pub fn render_dir_diff_csv(report: &DirDiffReport) -> String {
    let rows = report.matched.len() + report.added_files.len() + report.removed_files.len();
    let mut out = String::with_capacity(192 + rows * 160);
    out.push_str(DIFF_CSV_HEADER);
    for entry in &report.matched {
        write_diff_csv_row(&mut out, &entry.rel_path, &entry.diff);
    }
    for rel in &report.added_files {
        let escaped = csv_escape(rel);
        let _ = writeln!(out, "{escaped},added_file,,,{escaped},,,,,,,,,,false,");
    }
    for rel in &report.removed_files {
        let escaped = csv_escape(rel);
        let _ = writeln!(out, "{escaped},removed_file,,{escaped},,,,,,,,,,,false,");
    }
    out
}

/// Renders GitHub Actions workflow annotations (`::error` / `::notice`) for a directory diff.
pub fn render_dir_diff_github(report: &DirDiffReport) -> String {
    let mut out = String::new();
    let mut emitted_any = false;

    for entry in &report.matched {
        let d = &entry.diff;
        let file_prop = gh_escape_prop(&d.after_path);
        for &feat in &d.added_features {
            emitted_any = true;
            let after_count = d
                .deltas
                .iter()
                .find(|row| row.feature == feat)
                .map(|row| row.after)
                .unwrap_or(0);
            let title = gh_escape_prop(&format!("isa-audit/{}", feat.id()));
            let sym_suffix = diff_symbol_suffix(d, feat);
            let msg = gh_escape_msg(&format!(
                "ISA regression in {}: {} newly introduced ({after_count} instruction(s), profile: {} -> {}){sym_suffix}",
                entry.rel_path, feat.label(), d.before_min_profile, d.after_min_profile
            ));
            let _ = writeln!(out, "::error file={file_prop},title={title}::{msg}");
        }
        if !d.removed_features.is_empty() {
            emitted_any = true;
            let removed: Vec<&str> = d.removed_features.iter().map(|f| f.label()).collect();
            let msg = gh_escape_msg(&format!(
                "Removed ISA features in {}: {} (profile: {} -> {})",
                entry.rel_path,
                removed.join(", "),
                d.before_min_profile,
                d.after_min_profile
            ));
            let _ = writeln!(out, "::notice file={file_prop},title=isa-audit/diff::{msg}");
        }
    }

    if !emitted_any {
        let msg = gh_escape_msg(&format!(
            "No ISA feature regressions across {} matched file(s) ({} added, {} removed)",
            report.matched.len(),
            report.added_files.len(),
            report.removed_files.len()
        ));
        let _ = writeln!(out, "::notice title=isa-audit/diff::{msg}");
    }

    out
}

struct BatchTotals {
    files_scanned: usize,
    files_passed: usize,
    files_failed: usize,
    passed: bool,
    total_bytes_scanned: usize,
    total_instructions: u64,
    invalid_steps: u64,
    total_violations: u64,
    suppressed_violations: u64,
    violations_truncated: bool,
    forbidden_policy: BTreeSet<IsaFeature>,
    feature_counts: BTreeMap<IsaFeature, u64>,
    arch_label: &'static str,
    min_profile: &'static str,
}

impl BatchTotals {
    fn from_reports(reports: &[AuditReport]) -> Self {
        let files_scanned = reports.len();
        let files_passed = reports.iter().filter(|r| r.passed()).count();
        let files_failed = files_scanned - files_passed;
        let mut total_bytes_scanned = 0usize;
        let mut total_instructions = 0u64;
        let mut invalid_steps = 0u64;
        let mut total_violations = 0u64;
        let mut suppressed_violations = 0u64;
        let mut violations_truncated = false;
        let mut forbidden_policy = BTreeSet::new();
        let mut feature_counts: BTreeMap<IsaFeature, u64> = BTreeMap::new();
        let mut common_arch: Option<TargetArch> = None;
        let mut mixed_arch = false;

        for r in reports {
            if let Some(prev) = common_arch {
                if prev != r.arch {
                    mixed_arch = true;
                }
            } else {
                common_arch = Some(r.arch);
            }
            total_bytes_scanned += r.total_bytes_scanned;
            total_instructions += r.total_instructions;
            invalid_steps += r.invalid_steps;
            total_violations += r.total_violations;
            suppressed_violations += r.suppressed_violations;
            violations_truncated |= r.violations_truncated;
            forbidden_policy.extend(r.forbidden_policy.iter().copied());
            for (&feat, &count) in &r.feature_counts {
                *feature_counts.entry(feat).or_insert(0) += count;
            }
        }

        let observed: BTreeSet<IsaFeature> = feature_counts.keys().copied().collect();
        let (arch_label, min_profile) = if mixed_arch {
            ("mixed", "mixed")
        } else {
            let arch = common_arch.unwrap_or(TargetArch::X86_64);
            (arch.as_str(), infer_min_profile_for_arch(arch, &observed))
        };

        Self {
            files_scanned,
            files_passed,
            files_failed,
            passed: files_failed == 0,
            total_bytes_scanned,
            total_instructions,
            invalid_steps,
            total_violations,
            suppressed_violations,
            violations_truncated,
            forbidden_policy,
            feature_counts,
            arch_label,
            min_profile,
        }
    }
}

fn collect_batch_symbols(
    reports: &[AuditReport],
    ranked_by_count: bool,
) -> Option<Vec<(&str, &SymbolSummary)>> {
    if !reports.iter().any(|r| r.by_symbol.is_some()) {
        return None;
    }
    let mut syms: Vec<(&str, &SymbolSummary)> = reports
        .iter()
        .flat_map(|r| {
            r.by_symbol
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(move |s| (r.path.as_str(), s))
        })
        .collect();
    if ranked_by_count {
        syms.sort_by(|a, b| {
            b.1.total_non_baseline
                .cmp(&a.1.total_non_baseline)
                .then_with(|| a.1.symbol.cmp(&b.1.symbol))
                .then_with(|| a.0.cmp(b.0))
                .then_with(|| a.1.member.cmp(&b.1.member))
                .then_with(|| a.1.section.cmp(&b.1.section))
        });
    } else {
        syms.sort_by(|a, b| {
            profile_rank(b.1.min_profile)
                .cmp(&profile_rank(a.1.min_profile))
                .then_with(|| b.1.total_non_baseline.cmp(&a.1.total_non_baseline))
                .then_with(|| b.1.feature_counts.len().cmp(&a.1.feature_counts.len()))
                .then_with(|| a.0.cmp(b.0))
                .then_with(|| a.1.member.cmp(&b.1.member))
                .then_with(|| a.1.symbol.cmp(&b.1.symbol))
                .then_with(|| a.1.section.cmp(&b.1.section))
        });
    }
    Some(syms)
}

/// Renders an aggregated human-readable terminal report across multiple audited targets.
pub fn render_batch_text(reports: &[AuditReport], skipped_non_elf: usize, top_n: usize) -> String {
    render_batch_text_with_top_symbols(reports, skipped_non_elf, top_n, None)
}

/// Renders an aggregated human-readable terminal report with an optional `--top-symbols` cap.
pub fn render_batch_text_with_top_symbols(
    reports: &[AuditReport],
    skipped_non_elf: usize,
    top_n: usize,
    top_symbols: Option<usize>,
) -> String {
    let totals = BatchTotals::from_reports(reports);
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit batch report:");
    let _ = writeln!(
        out,
        "  files scanned : {} ({} passed, {} failed, {} skipped non-ELF)",
        totals.files_scanned, totals.files_passed, totals.files_failed, skipped_non_elf
    );
    let _ = writeln!(out, "  arch          : {}", totals.arch_label);
    let _ = writeln!(out, "  min-profile   : {}", totals.min_profile);
    let _ = writeln!(
        out,
        "  decoded       : {} bytes, {} instructions ({} recovery steps)",
        totals.total_bytes_scanned, totals.total_instructions, totals.invalid_steps
    );

    if !totals.forbidden_policy.is_empty() {
        let status = if totals.passed { "PASS" } else { "FAIL" };
        let forbidden_list: Vec<&str> = totals.forbidden_policy.iter().map(|f| f.id()).collect();
        if totals.suppressed_violations > 0 {
            let _ = writeln!(
                out,
                "  policy-status : {status} (forbid: {}, violations: {}, suppressed: {})",
                forbidden_list.join(", "),
                totals.total_violations,
                totals.suppressed_violations
            );
        } else {
            let _ = writeln!(
                out,
                "  policy-status : {status} (forbid: {}, violations: {})",
                forbidden_list.join(", "),
                totals.total_violations
            );
        }
    }

    let _ = writeln!(out, "\nAudited Files:");
    let _ = writeln!(
        out,
        "  {:<6} {:<15} {:>10} {:>10}   PATH",
        "STATUS", "MIN-PROFILE", "INSNS", "VIOLATIONS"
    );
    let _ = writeln!(out, "  {}", "-".repeat(72));
    for r in reports {
        let status = if r.forbidden_policy.is_empty() {
            "ok"
        } else if r.passed() {
            "PASS"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "  {:<6} {:<15} {:>10} {:>10}   {}",
            status, r.min_profile, r.total_instructions, r.total_violations, r.path
        );
    }

    let _ = writeln!(out, "\nAggregate ISA Feature Breakdown:");
    let _ = writeln!(out, "  {:<18} {:>12}   {:>7}", "FEATURE", "COUNT", "STATUS");
    let _ = writeln!(out, "  {}", "-".repeat(42));
    let mut rows: Vec<(IsaFeature, u64)> = totals
        .feature_counts
        .iter()
        .map(|(&f, &c)| (f, c))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (feat, count) in rows {
        let tag = if totals.forbidden_policy.contains(&feat) {
            "FORBIDDEN"
        } else {
            "ok"
        };
        let _ = writeln!(out, "  {:<18} {:>12}   {:>7}", feat.label(), count, tag);
    }

    let all_findings: Vec<(&str, &Finding)> = reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r.path.as_str(), f)))
        .collect();
    if !all_findings.is_empty() {
        let shown = all_findings.len().min(top_n);
        let _ = writeln!(
            out,
            "\nForbidden Instruction Sites (showing {shown} of {}):",
            totals.total_violations
        );
        for &(path, f) in all_findings.iter().take(shown) {
            let base_loc = match &f.symbol {
                Some(sym) => format!("{sym}+0x{:x}", f.symbol_offset),
                None => format!("{}@0x{:x}", f.section, f.vaddr),
            };
            let loc = match &f.member {
                Some(member) => format!("{path}:{member}:{base_loc}"),
                None => format!("{path}:{base_loc}"),
            };
            let _ = writeln!(
                out,
                "  0x{:012x}  {:<10} {:<14} {:<40} [{}]",
                f.vaddr,
                f.feature.label(),
                f.mnemonic,
                loc,
                hex_bytes(&f.bytes)
            );
        }
        if totals.violations_truncated || shown < all_findings.len() {
            let _ = writeln!(
                out,
                "  ... ({} additional violation(s) omitted; increase --max-findings to inspect)",
                totals.total_violations.saturating_sub(shown as u64)
            );
        }
    }

    if reports.iter().any(|r| r.feature_samples.is_some()) {
        let show_bytes = reports.iter().any(|r| r.show_bytes);
        let mut any_sample = false;
        let _ = writeln!(out, "\nISA Extension Sample Sites:");
        for r in reports {
            if let Some(ref sample_map) = r.feature_samples {
                for (&feat, list) in sample_map {
                    for s in list {
                        any_sample = true;
                        let sec = match &s.member {
                            Some(m) => format!("{m}:{}", s.section),
                            None => s.section.clone(),
                        };
                        let sym = match &s.symbol {
                            Some(name) => format!("{name}+0x{:x}", s.symbol_offset),
                            None => "<unknown>".to_string(),
                        };
                        if show_bytes {
                            let _ = writeln!(
                                out,
                                "  {:<12} {}  vaddr=0x{:x}  file=0x{:x}  {}  {}  {}  [{}]",
                                feat.label(),
                                r.path,
                                s.vaddr,
                                s.file_offset,
                                sec,
                                sym,
                                s.mnemonic,
                                hex_bytes_compact(&s.bytes)
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "  {:<12} {}  vaddr=0x{:x}  file=0x{:x}  {}  {}  {}",
                                feat.label(),
                                r.path,
                                s.vaddr,
                                s.file_offset,
                                sec,
                                sym,
                                s.mnemonic
                            );
                        }
                    }
                }
            }
        }
        if !any_sample {
            let _ = writeln!(out, "  (none)");
        }
    }

    let per_report_truncated: usize = reports.iter().map(|r| r.truncated_symbols).sum();
    let ranked_by_top_symbols = top_symbols.is_some() || per_report_truncated > 0;
    if let Some(all_syms) = collect_batch_symbols(reports, ranked_by_top_symbols) {
        let total_syms = all_syms.len() + per_report_truncated;
        if total_syms == 0 {
            let _ = writeln!(out, "\nNon-Baseline ISA Features by Symbol: (none)");
        } else {
            let sym_limit = top_symbols.unwrap_or(top_n);
            let shown = all_syms.len().min(sym_limit);
            let _ = writeln!(
                out,
                "\nNon-Baseline ISA Features by Symbol (showing {shown} of {total_syms}):",
            );
            let _ = writeln!(
                out,
                "  {:<42} {:<15} {:>7}   FEATURES",
                "SYMBOL", "MIN-PROFILE", "INSNS"
            );
            let _ = writeln!(out, "  {}", "-".repeat(78));
            for &(path, sym) in all_syms.iter().take(shown) {
                let display_sym = match &sym.member {
                    Some(m) => format!("{path}:{m}:{}", sym.symbol),
                    None => format!("{path}:{}", sym.symbol),
                };
                let mut feats: Vec<(IsaFeature, u64)> =
                    sym.feature_counts.iter().map(|(&f, &c)| (f, c)).collect();
                feats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let feat_summary: Vec<String> = feats
                    .iter()
                    .map(|(f, c)| format!("{} ({c})", f.label()))
                    .collect();
                let _ = writeln!(
                    out,
                    "  {:<42} {:<15} {:>7}   {}",
                    display_sym,
                    sym.min_profile,
                    sym.total_non_baseline,
                    feat_summary.join(", ")
                );
            }
            let omitted = total_syms.saturating_sub(shown);
            if omitted > 0 {
                if ranked_by_top_symbols {
                    let _ = writeln!(out, "  ... and {omitted} more symbols");
                } else {
                    let _ = writeln!(
                        out,
                        "  ... ({omitted} additional symbol(s) omitted; increase --top to inspect)",
                    );
                }
            }
        }
    }

    out
}

/// Renders an aggregated strict RFC 8259 JSON report across multiple audited targets.
pub fn render_batch_json(reports: &[AuditReport], skipped_non_elf: usize) -> String {
    let totals = BatchTotals::from_reports(reports);
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"batch\",");
    let _ = writeln!(out, "  \"arch\": {},", json_escape(totals.arch_label));
    let _ = writeln!(out, "  \"passed\": {},", totals.passed);
    let _ = writeln!(
        out,
        "  \"min_profile\": {},",
        json_escape(totals.min_profile)
    );
    let _ = writeln!(out, "  \"files_scanned\": {},", totals.files_scanned);
    let _ = writeln!(out, "  \"files_passed\": {},", totals.files_passed);
    let _ = writeln!(out, "  \"files_failed\": {},", totals.files_failed);
    let _ = writeln!(out, "  \"skipped_non_elf\": {skipped_non_elf},");
    let _ = writeln!(
        out,
        "  \"total_bytes_scanned\": {},",
        totals.total_bytes_scanned
    );
    let _ = writeln!(
        out,
        "  \"total_instructions\": {},",
        totals.total_instructions
    );
    let _ = writeln!(out, "  \"invalid_steps\": {},", totals.invalid_steps);
    let _ = writeln!(out, "  \"total_violations\": {},", totals.total_violations);
    let _ = writeln!(
        out,
        "  \"suppressed_violations\": {},",
        totals.suppressed_violations
    );
    let _ = writeln!(
        out,
        "  \"violations_truncated\": {},",
        totals.violations_truncated
    );

    out.push_str("  \"forbidden_policy\": [");
    for (idx, f) in totals.forbidden_policy.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(f.id()));
    }
    out.push_str("],\n");

    out.push_str("  \"features\": {\n");
    let feat_len = totals.feature_counts.len();
    for (idx, (feat, count)) in totals.feature_counts.iter().enumerate() {
        let comma = if idx + 1 < feat_len { "," } else { "" };
        let _ = writeln!(out, "    {}: {}{comma}", json_escape(feat.id()), count);
    }
    out.push_str("  },\n");

    if reports.iter().any(|r| r.by_symbol.is_some()) {
        let total_truncated: usize = reports.iter().map(|r| r.truncated_symbols).sum();
        let _ = writeln!(out, "  \"truncated_symbols\": {total_truncated},");
    }

    if reports.is_empty() {
        out.push_str("  \"reports\": []\n");
    } else {
        out.push_str("  \"reports\": [\n");
        for (idx, r) in reports.iter().enumerate() {
            let comma = if idx + 1 < reports.len() { "," } else { "" };
            write_report_json(&mut out, r, "    ");
            let _ = writeln!(out, "{comma}");
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

/// Renders an aggregated GitHub-flavored Markdown report across multiple audited targets.
pub fn render_batch_markdown(
    reports: &[AuditReport],
    skipped_non_elf: usize,
    top_n: usize,
) -> String {
    render_batch_markdown_with_top_symbols(reports, skipped_non_elf, top_n, None)
}

/// Renders an aggregated GitHub-flavored Markdown report with an optional `--top-symbols` cap.
pub fn render_batch_markdown_with_top_symbols(
    reports: &[AuditReport],
    skipped_non_elf: usize,
    top_n: usize,
    top_symbols: Option<usize>,
) -> String {
    let totals = BatchTotals::from_reports(reports);
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit Batch Report\n");
    let _ = writeln!(
        out,
        "- Files scanned: {} ({} passed, {} failed, {} skipped non-ELF)",
        totals.files_scanned, totals.files_passed, totals.files_failed, skipped_non_elf
    );
    let _ = writeln!(out, "- Architecture: `{}`", totals.arch_label);
    let _ = writeln!(out, "- Minimum profile: `{}`", totals.min_profile);
    let _ = writeln!(
        out,
        "- Decoded: {} bytes, {} instructions ({} recovery steps)",
        totals.total_bytes_scanned, totals.total_instructions, totals.invalid_steps
    );
    if !totals.forbidden_policy.is_empty() {
        let status = if totals.passed { "PASS" } else { "FAIL" };
        let forbidden_list: Vec<&str> = totals.forbidden_policy.iter().map(|f| f.id()).collect();
        if totals.suppressed_violations > 0 {
            let _ = writeln!(
                out,
                "- Policy status: **{status}** (forbid: `{}`, violations: {}, suppressed: {})",
                forbidden_list.join(", "),
                totals.total_violations,
                totals.suppressed_violations
            );
        } else {
            let _ = writeln!(
                out,
                "- Policy status: **{status}** (forbid: `{}`, violations: {})",
                forbidden_list.join(", "),
                totals.total_violations
            );
        }
    }

    let _ = writeln!(
        out,
        "\n| File | Min Profile | Instructions | Violations | Status |"
    );
    let _ = writeln!(out, "| --- | --- | ---: | ---: | --- |");
    for r in reports {
        let status = if r.forbidden_policy.is_empty() {
            "ok"
        } else if r.passed() {
            "PASS"
        } else {
            "FAIL"
        };
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} | {} |",
            md_code_span(&r.path),
            r.min_profile,
            r.total_instructions,
            r.total_violations,
            status
        );
    }

    let _ = writeln!(out, "\n#### Aggregate ISA Feature Breakdown\n");
    let _ = writeln!(out, "| Feature | Count | Status |");
    let _ = writeln!(out, "| --- | ---: | --- |");
    let mut rows: Vec<(IsaFeature, u64)> = totals
        .feature_counts
        .iter()
        .map(|(&f, &c)| (f, c))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (feat, count) in rows {
        let tag = if totals.forbidden_policy.contains(&feat) {
            "FORBIDDEN"
        } else {
            "ok"
        };
        let _ = writeln!(out, "| {} | {} | {} |", feat.label(), count, tag);
    }

    let all_findings: Vec<(&str, &Finding)> = reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r.path.as_str(), f)))
        .collect();
    if !all_findings.is_empty() {
        let shown = all_findings.len().min(top_n);
        let _ = writeln!(
            out,
            "\n#### Forbidden Instruction Sites (showing {shown} of {})\n",
            totals.total_violations
        );
        let _ = writeln!(
            out,
            "| File | Address | Feature | Mnemonic | Location | Bytes |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
        for &(path, f) in all_findings.iter().take(shown) {
            let base_loc = match &f.symbol {
                Some(sym) => format!("{sym}+0x{:x}", f.symbol_offset),
                None => format!("{}@0x{:x}", f.section, f.vaddr),
            };
            let loc = match &f.member {
                Some(member) => format!("{member}:{base_loc}"),
                None => base_loc,
            };
            let _ = writeln!(
                out,
                "| {} | `0x{:012x}` | {} | {} | {} | `{}` |",
                md_code_span(path),
                f.vaddr,
                f.feature.label(),
                md_code_span(f.mnemonic),
                md_code_span(&loc),
                hex_bytes(&f.bytes)
            );
        }
        if totals.violations_truncated || shown < all_findings.len() {
            let _ = writeln!(
                out,
                "\n_{} additional violation(s) omitted; increase `--max-findings` to inspect._",
                totals.total_violations.saturating_sub(shown as u64)
            );
        }
    }

    if reports.iter().any(|r| r.feature_samples.is_some()) {
        let show_bytes = reports.iter().any(|r| r.show_bytes);
        let all_samples: Vec<(&str, &FeatureSample)> = reports
            .iter()
            .flat_map(|r| {
                r.feature_samples.iter().flat_map(move |m| {
                    m.values()
                        .flat_map(move |v| v.iter().map(move |s| (r.path.as_str(), s)))
                })
            })
            .collect();
        write_samples_markdown(&mut out, &all_samples, true, show_bytes);
    }

    let per_report_truncated: usize = reports.iter().map(|r| r.truncated_symbols).sum();
    let ranked_by_top_symbols = top_symbols.is_some() || per_report_truncated > 0;
    if let Some(all_syms) = collect_batch_symbols(reports, ranked_by_top_symbols) {
        let total_syms = all_syms.len() + per_report_truncated;
        if total_syms == 0 {
            let _ = writeln!(out, "\n#### Non-Baseline ISA Features by Symbol\n\n_None._");
        } else {
            let sym_limit = top_symbols.unwrap_or(top_n);
            let shown = all_syms.len().min(sym_limit);
            let _ = writeln!(
                out,
                "\n#### Non-Baseline ISA Features by Symbol (showing {shown} of {total_syms})\n",
            );
            let _ = writeln!(out, "| File | Symbol | Min Profile | Count | Features |");
            let _ = writeln!(out, "| --- | --- | --- | ---: | --- |");
            for &(path, sym) in all_syms.iter().take(shown) {
                let display_sym = match &sym.member {
                    Some(m) => format!("{m}:{}", sym.symbol),
                    None => sym.symbol.clone(),
                };
                let mut feats: Vec<(IsaFeature, u64)> =
                    sym.feature_counts.iter().map(|(&f, &c)| (f, c)).collect();
                feats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let feat_summary: Vec<String> = feats
                    .iter()
                    .map(|(f, c)| format!("{} ({c})", f.label()))
                    .collect();
                let _ = writeln!(
                    out,
                    "| {} | {} | `{}` | {} | {} |",
                    md_code_span(path),
                    md_code_span(&display_sym),
                    sym.min_profile,
                    sym.total_non_baseline,
                    feat_summary.join(", ")
                );
            }
            let omitted = total_syms.saturating_sub(shown);
            if omitted > 0 {
                if ranked_by_top_symbols {
                    let _ = writeln!(out, "\n_... and {omitted} more symbols_");
                } else {
                    let _ = writeln!(
                        out,
                        "\n_{omitted} additional symbol(s) omitted; increase `--top` to inspect._",
                    );
                }
            }
        }
    }

    out
}

/// Renders a single SARIF 2.1.0 run aggregating findings across multiple audited targets.
pub fn render_batch_sarif(reports: &[AuditReport]) -> String {
    let mut rule_indices: BTreeMap<IsaFeature, usize> = BTreeMap::new();
    let mut rules: Vec<SarifRule> = Vec::new();
    let mut entries: Vec<(String, bool, &Finding)> = Vec::new();

    for report in reports {
        let uri = sarif_uri(&report.path);
        let with_offsets = report.feature_samples.is_some();
        for f in &report.findings {
            rule_indices.entry(f.feature).or_insert_with(|| {
                let idx = rules.len();
                rules.push(SarifRule {
                    id: format!("isa-audit/forbidden-{}", f.feature.id()),
                    name: format!("Forbidden{}", sarif_rule_pascal_suffix(f.feature)),
                    short_description: format!("Forbidden {} instruction", f.feature.label()),
                    full_description: format!(
                        "Detects {} {} instructions disallowed by the configured isa-audit policy.",
                        report.arch,
                        f.feature.label()
                    ),
                    default_level: "error",
                });
                idx
            });
            entries.push((uri.clone(), with_offsets, f));
        }
    }

    let emit_sample_notes = entries.is_empty()
        && reports.iter().all(|r| r.forbidden_policy.is_empty())
        && reports.iter().any(|r| r.feature_samples.is_some());

    let mut sample_entries: Vec<(String, &FeatureSample)> = Vec::new();
    if emit_sample_notes {
        for report in reports {
            let uri = sarif_uri(&report.path);
            if let Some(ref sample_map) = report.feature_samples {
                for (&feat, list) in sample_map {
                    if !list.is_empty() {
                        rule_indices.entry(feat).or_insert_with(|| {
                            let idx = rules.len();
                            rules.push(SarifRule {
                                id: format!("isa-audit/sample-{}", feat.id()),
                                name: format!("Sample{}", sarif_rule_pascal_suffix(feat)),
                                short_description: format!("Sample {} instruction", feat.label()),
                                full_description: format!(
                                    "Records sample {} {} instruction sites for binary ISA debugging.",
                                    report.arch,
                                    feat.label()
                                ),
                                default_level: "note",
                            });
                            idx
                        });
                        for s in list {
                            sample_entries.push((uri.clone(), s));
                        }
                    }
                }
            }
        }
    }

    let mut out = String::new();
    write_sarif_driver_header(&mut out, &rules);

    if !entries.is_empty() {
        out.push_str("      \"results\": [\n");
        for (idx, (uri, with_offsets, f)) in entries.iter().enumerate() {
            let comma = if idx + 1 < entries.len() { "," } else { "" };
            let rule_index = rule_indices[&f.feature];
            let rule_id = &rules[rule_index].id;
            let loc_part = match &f.member {
                Some(m) => format!("{m}:{}", f.section),
                None => f.section.clone(),
            };
            let sym_part = match &f.symbol {
                Some(s) => format!(" in {s}+0x{:x}", f.symbol_offset),
                None => String::new(),
            };
            let msg = if *with_offsets {
                format!(
                    "Forbidden {} instruction ({}) at 0x{:x} (file 0x{:x}, {loc_part}{sym_part}) [{}] (disassemble: objdump -d --start-address=0x{:x})",
                    f.feature.label(),
                    f.mnemonic,
                    f.vaddr,
                    f.file_offset,
                    hex_bytes_compact(&f.bytes),
                    f.vaddr
                )
            } else {
                format!(
                    "Forbidden {} instruction ({}) at 0x{:x} ({loc_part}{sym_part}) [{}]",
                    f.feature.label(),
                    f.mnemonic,
                    f.vaddr,
                    hex_bytes(&f.bytes)
                )
            };
            let _ = writeln!(out, "        {{");
            let _ = writeln!(out, "          \"ruleId\": {},", json_escape(rule_id));
            let _ = writeln!(out, "          \"ruleIndex\": {rule_index},");
            let _ = writeln!(out, "          \"level\": \"error\",");
            let _ = writeln!(
                out,
                "          \"message\": {{\"text\": {}}},",
                json_escape(&msg)
            );
            if !f.bytes.is_empty() {
                let _ = writeln!(
                    out,
                    "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}, \"region\": {{\"byteOffset\": {}, \"byteLength\": {}}}}}}}]",
                    json_escape(uri),
                    f.file_offset,
                    f.bytes.len()
                );
            } else {
                let _ = writeln!(
                    out,
                    "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}}}}}]",
                    json_escape(uri)
                );
            }
            let _ = writeln!(out, "        }}{comma}");
        }
        out.push_str("      ]\n    }\n  ]\n}\n");
        return out;
    }

    if !sample_entries.is_empty() {
        out.push_str("      \"results\": [\n");
        for (idx, (uri, s)) in sample_entries.iter().enumerate() {
            let comma = if idx + 1 < sample_entries.len() {
                ","
            } else {
                ""
            };
            let rule_index = rule_indices[&s.feature];
            let rule_id = &rules[rule_index].id;
            let loc_part = match &s.member {
                Some(m) => format!("{m}:{}", s.section),
                None => s.section.clone(),
            };
            let sym_part = match &s.symbol {
                Some(sym) => format!(" in {sym}+0x{:x}", s.symbol_offset),
                None => String::new(),
            };
            let msg = format!(
                "Detected {} instruction ({}) at 0x{:x} (file 0x{:x}, {loc_part}{sym_part}) [{}] (disassemble: objdump -d --start-address=0x{:x})",
                s.feature.label(),
                s.mnemonic,
                s.vaddr,
                s.file_offset,
                hex_bytes_compact(&s.bytes),
                s.vaddr
            );
            let _ = writeln!(out, "        {{");
            let _ = writeln!(out, "          \"ruleId\": {},", json_escape(rule_id));
            let _ = writeln!(out, "          \"ruleIndex\": {rule_index},");
            let _ = writeln!(out, "          \"level\": \"note\",");
            let _ = writeln!(
                out,
                "          \"message\": {{\"text\": {}}},",
                json_escape(&msg)
            );
            let _ = writeln!(
                out,
                "          \"locations\": [{{\"physicalLocation\": {{\"artifactLocation\": {{\"uri\": {}}}, \"region\": {{\"byteOffset\": {}, \"byteLength\": {}}}}}}}]",
                json_escape(uri),
                s.file_offset,
                s.bytes.len()
            );
            let _ = writeln!(out, "        }}{comma}");
        }
        out.push_str("      ]\n    }\n  ]\n}\n");
        return out;
    }

    out.push_str("      \"results\": []\n    }\n  ]\n}\n");
    out
}

/// Renders GitHub Actions workflow annotations aggregated across multiple audited targets.
pub fn render_batch_github(reports: &[AuditReport]) -> String {
    let totals = BatchTotals::from_reports(reports);
    let mut out = String::new();

    let has_findings = reports.iter().any(|r| !r.findings.is_empty());
    if has_findings {
        for r in reports {
            if !r.findings.is_empty() {
                write_github_findings(&mut out, r);
            }
        }
        return out;
    }

    if !totals.forbidden_policy.is_empty() {
        let msg = gh_escape_msg(&format!(
            "PASS: scanned {} file(s), min-profile: {}, {} instructions, 0 violations",
            totals.files_scanned, totals.min_profile, totals.total_instructions
        ));
        let _ = writeln!(out, "::notice title=isa-audit/pass::{msg}");
    } else {
        let msg = gh_escape_msg(&format!(
            "Scanned {} file(s), min-profile: {}, {} instructions",
            totals.files_scanned, totals.min_profile, totals.total_instructions
        ));
        let _ = writeln!(out, "::notice title=isa-audit/scan::{msg}");
    }
    out
}

/// Renders a single audited binary/archive report as strict RFC 4180 CSV.
///
/// Header columns:
/// `path,arch,container,profile,status,min_profile,total_insns,non_baseline_insns,features,violation_count`
pub fn render_csv(report: &AuditReport) -> String {
    render_batch_csv(std::slice::from_ref(report))
}

/// Renders one or more audited binary/archive reports as strict RFC 4180 CSV.
///
/// Header columns:
/// `path,arch,container,profile,status,min_profile,total_insns,non_baseline_insns,features,violation_count`
pub fn render_batch_csv(reports: &[AuditReport]) -> String {
    let mut out = String::with_capacity(128 + reports.len() * 128);
    out.push_str(
        "path,arch,container,profile,status,min_profile,total_insns,non_baseline_insns,features,violation_count\n",
    );
    for report in reports {
        let status = if report.forbidden_policy.is_empty() {
            "SCAN"
        } else if report.passed() {
            "PASS"
        } else {
            "FAIL"
        };
        let non_baseline_insns: u64 = report
            .feature_counts
            .iter()
            .filter(|(f, _)| !f.is_baseline())
            .map(|(_, &c)| c)
            .sum();
        let mut feature_ids: Vec<&str> = report
            .feature_counts
            .keys()
            .filter(|f| !f.is_baseline())
            .map(|f| f.id())
            .collect();
        feature_ids.sort_unstable();
        let features_str = feature_ids.join(";");

        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&report.path),
            csv_escape(report.arch.as_str()),
            csv_escape(report.container),
            csv_escape(report.target_profile.as_deref().unwrap_or("")),
            status,
            csv_escape(report.min_profile),
            report.total_instructions,
            non_baseline_insns,
            csv_escape(&features_str),
            report.total_violations
        );
    }
    out
}

/// Summary metrics for an `isa-audit bench` throughput run.
#[derive(Debug, Clone)]
pub struct BenchReport {
    pub path: String,
    pub arch: Option<String>,
    pub section_filter: Option<String>,
    pub executable_bytes: usize,
    pub instructions_per_pass: u64,
    pub iterations: usize,
    pub elapsed_secs: f64,
    pub mib_per_sec: f64,
    pub m_insns_per_sec: f64,
    pub ns_per_insn: f64,
}

/// Renders benchmark results in human-readable terminal format.
pub fn render_bench_text(bench: &BenchReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit benchmark: {}", bench.path);
    if let Some(ref arch) = bench.arch {
        let _ = writeln!(out, "  arch             : {arch}");
    }
    if let Some(ref sec) = bench.section_filter {
        let _ = writeln!(out, "  section          : {sec}");
    }
    let _ = writeln!(
        out,
        "  executable bytes : {} ({} instructions/pass)",
        bench.executable_bytes, bench.instructions_per_pass
    );
    let _ = writeln!(out, "  iterations       : {}", bench.iterations);
    let _ = writeln!(out, "  elapsed          : {:.4} s", bench.elapsed_secs);
    let _ = writeln!(
        out,
        "  throughput       : {:.2} MiB/s ({:.2} M insns/s, {:.2} ns/insn)",
        bench.mib_per_sec, bench.m_insns_per_sec, bench.ns_per_insn
    );
    out
}

fn write_bench_entry_json(out: &mut String, bench: &BenchReport, pad: &str) {
    let arch_json = match &bench.arch {
        Some(a) => json_escape(a),
        None => "null".to_string(),
    };
    let section_json = match &bench.section_filter {
        Some(sec) => json_escape(sec),
        None => "null".to_string(),
    };
    let insns_per_sec = bench.m_insns_per_sec * 1_000_000.0;
    let _ = writeln!(out, "{pad}{{");
    let _ = writeln!(out, "{pad}  \"arch\": {arch_json},");
    let _ = writeln!(out, "{pad}  \"path\": {},", json_escape(&bench.path));
    let _ = writeln!(out, "{pad}  \"section_filter\": {section_json},");
    let _ = writeln!(
        out,
        "{pad}  \"executable_bytes\": {},",
        bench.executable_bytes
    );
    let _ = writeln!(
        out,
        "{pad}  \"instructions_per_pass\": {},",
        bench.instructions_per_pass
    );
    let _ = writeln!(out, "{pad}  \"iterations\": {},", bench.iterations);
    let _ = writeln!(out, "{pad}  \"elapsed_secs\": {:.6},", bench.elapsed_secs);
    let _ = writeln!(out, "{pad}  \"mib_per_sec\": {:.2},", bench.mib_per_sec);
    let _ = writeln!(out, "{pad}  \"insns_per_sec\": {:.2},", insns_per_sec);
    let _ = writeln!(
        out,
        "{pad}  \"m_insns_per_sec\": {:.2},",
        bench.m_insns_per_sec
    );
    let _ = writeln!(out, "{pad}  \"ns_per_insn\": {:.2}", bench.ns_per_insn);
    let _ = write!(out, "{pad}}}");
}

/// Renders benchmark results as strict RFC 8259 JSON.
pub fn render_bench_json(bench: &BenchReport) -> String {
    let arch_json = match &bench.arch {
        Some(a) => json_escape(a),
        None => "null".to_string(),
    };
    let section_json = match &bench.section_filter {
        Some(sec) => json_escape(sec),
        None => "null".to_string(),
    };
    let insns_per_sec = bench.m_insns_per_sec * 1_000_000.0;
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"bench\",");
    let _ = writeln!(out, "  \"arch\": {arch_json},");
    let _ = writeln!(out, "  \"path\": {},", json_escape(&bench.path));
    let _ = writeln!(out, "  \"section_filter\": {section_json},");
    let _ = writeln!(out, "  \"executable_bytes\": {},", bench.executable_bytes);
    let _ = writeln!(
        out,
        "  \"instructions_per_pass\": {},",
        bench.instructions_per_pass
    );
    let _ = writeln!(out, "  \"iterations\": {},", bench.iterations);
    let _ = writeln!(out, "  \"elapsed_secs\": {:.6},", bench.elapsed_secs);
    let _ = writeln!(out, "  \"mib_per_sec\": {:.2},", bench.mib_per_sec);
    let _ = writeln!(out, "  \"insns_per_sec\": {:.2},", insns_per_sec);
    let _ = writeln!(out, "  \"m_insns_per_sec\": {:.2},", bench.m_insns_per_sec);
    let _ = writeln!(out, "  \"ns_per_insn\": {:.2}", bench.ns_per_insn);
    out.push_str("}\n");
    out
}

/// Renders multi-architecture benchmark suite results (`bench --arch all`) in terminal format.
pub fn render_bench_suite_text(results: &[BenchReport]) -> String {
    let mut out = String::new();
    let iters = results.first().map(|r| r.iterations).unwrap_or(0);
    let _ = writeln!(
        out,
        "isa-audit multi-architecture benchmark (synthetic, {iters} iterations/arch):"
    );
    let _ = writeln!(
        out,
        "  {:<10} {:>10} {:>12} {:>10} {:>11} {:>12} {:>9}",
        "ARCH", "BYTES", "INSNS/PASS", "ELAPSED", "MiB/s", "M INSNS/s", "ns/INSN"
    );
    let _ = writeln!(out, "  {}", "-".repeat(80));
    for r in results {
        let arch = r.arch.as_deref().unwrap_or("unknown");
        let _ = writeln!(
            out,
            "  {:<10} {:>10} {:>12} {:>8.4} s {:>11.2} {:>12.2} {:>9.2}",
            arch,
            r.executable_bytes,
            r.instructions_per_pass,
            r.elapsed_secs,
            r.mib_per_sec,
            r.m_insns_per_sec,
            r.ns_per_insn
        );
    }
    out
}

/// Renders multi-architecture benchmark suite results (`bench --arch all`) as strict RFC 8259 JSON.
pub fn render_bench_suite_json(results: &[BenchReport]) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"bench\",");
    let _ = writeln!(out, "  \"arch\": \"all\",");
    if results.is_empty() {
        out.push_str("  \"results\": []\n");
    } else {
        out.push_str("  \"results\": [\n");
        for (idx, r) in results.iter().enumerate() {
            let comma = if idx + 1 < results.len() { "," } else { "" };
            write_bench_entry_json(&mut out, r, "    ");
            let _ = writeln!(out, "{comma}");
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    out
}

fn fmt_finite(val: f64, decimals: usize) -> String {
    if val.is_finite() {
        format!("{val:.decimals$}")
    } else {
        String::new()
    }
}

fn write_bench_csv_row(out: &mut String, b: &BenchReport) {
    let arch = b.arch.as_deref().unwrap_or("");
    let section = b.section_filter.as_deref().unwrap_or("");
    let insns_per_sec = if b.m_insns_per_sec.is_finite() {
        b.m_insns_per_sec * 1_000_000.0
    } else {
        f64::NAN
    };
    let _ = writeln!(
        out,
        "{},{},{},{},{},{},{},{},{},{},{}",
        csv_escape(arch),
        csv_escape(&b.path),
        csv_escape(section),
        b.executable_bytes,
        b.instructions_per_pass,
        b.iterations,
        fmt_finite(b.elapsed_secs, 6),
        fmt_finite(b.mib_per_sec, 2),
        fmt_finite(insns_per_sec, 2),
        fmt_finite(b.m_insns_per_sec, 2),
        fmt_finite(b.ns_per_insn, 2),
    );
}

const BENCH_CSV_HEADER: &str = "arch,path,section,executable_bytes,instructions_per_pass,iterations,elapsed_secs,mib_per_sec,insns_per_sec,m_insns_per_sec,ns_per_insn\n";

/// Renders benchmark results as GitHub-flavored Markdown.
pub fn render_bench_markdown(bench: &BenchReport) -> String {
    render_bench_table_markdown("isa-audit benchmark", std::slice::from_ref(bench))
}

/// Renders multi-architecture benchmark suite results as GitHub-flavored Markdown.
pub fn render_bench_suite_markdown(results: &[BenchReport]) -> String {
    render_bench_table_markdown("isa-audit multi-architecture benchmark", results)
}

fn render_bench_table_markdown(heading: &str, results: &[BenchReport]) -> String {
    let mut out = String::with_capacity(512 + results.len() * 120);
    let _ = writeln!(out, "### {heading}\n");
    let _ = writeln!(
        out,
        "| Arch | Target | Section | Bytes | Insns/Pass | Iterations | Elapsed (s) | MiB/s | M insns/s | ns/insn |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for r in results {
        let arch = r.arch.as_deref().unwrap_or("-");
        let section = r.section_filter.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            md_cell(arch),
            md_code_span(&r.path),
            md_code_span(section),
            r.executable_bytes,
            r.instructions_per_pass,
            r.iterations,
            fmt_finite(r.elapsed_secs, 4),
            fmt_finite(r.mib_per_sec, 2),
            fmt_finite(r.m_insns_per_sec, 2),
            fmt_finite(r.ns_per_insn, 2),
        );
    }
    out
}

/// Renders single-target benchmark results as strict RFC 4180 CSV.
pub fn render_bench_csv(bench: &BenchReport) -> String {
    render_bench_suite_csv(std::slice::from_ref(bench))
}

/// Renders multi-architecture benchmark suite results (`bench --arch all`) as strict RFC 4180 CSV.
pub fn render_bench_suite_csv(results: &[BenchReport]) -> String {
    let mut out = String::with_capacity(256 + results.len() * 128);
    out.push_str(BENCH_CSV_HEADER);
    for r in results {
        write_bench_csv_row(&mut out, r);
    }
    out
}

fn md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::analyzer::{FeatureDelta, Finding, SectionSummary, SymbolSummary};

    #[test]
    fn sarif_uri_normalizes_slashes_dot_prefix_and_percent_encodes() {
        assert_eq!(sarif_uri("./build/app.elf"), "build/app.elf");
        assert_eq!(sarif_uri("././nested/bin.o"), "nested/bin.o");
        assert_eq!(sarif_uri("./"), ".");
        assert_eq!(
            sarif_uri(".\\build\\my app\\app [1]#2.elf"),
            "build/my%20app/app%20%5B1%5D%232.elf"
        );
        assert_eq!(
            sarif_uri("C:\\Users\\Jane Doe\\bin\\lib%test.a"),
            "C:/Users/Jane%20Doe/bin/lib%25test.a"
        );
        assert_eq!(sarif_uri("C:\\dir\\a:b.o"), "C:/dir/a%3Ab.o");
        assert_eq!(sarif_uri("c:/work/app.o"), "c:/work/app.o");
        assert_eq!(sarif_uri("foo:bar.o"), "foo%3Abar.o");
        assert_eq!(sarif_uri("./a:b/c:d.elf"), "a%3Ab/c%3Ad.elf");
        assert_eq!(sarif_uri("/tmp/build:1/app.elf"), "/tmp/build%3A1/app.elf");
        assert_eq!(sarif_uri("C:relative.o"), "C%3Arelative.o");
    }

    #[test]
    fn render_sarif_emits_driver_rules_rule_index_and_normalized_uri() {
        let mut forbidden_policy = BTreeSet::new();
        forbidden_policy.insert(IsaFeature::Fma3);
        forbidden_policy.insert(IsaFeature::Avx2);

        let report = AuditReport {
            path: ".\\build\\my app\\kernel [1].o".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 16,
                instructions: 3,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 16,
            total_instructions: 3,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 2), (IsaFeature::Avx2, 1)]),
            min_profile: "x86-64-v3",
            forbidden_policy,
            total_violations: 3,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: vec![
                Finding {
                    member: None,
                    feature: IsaFeature::Fma3,
                    mnemonic: "vfmadd",
                    section: ".text".to_string(),
                    vaddr: 0x401000,
                    file_offset: 0x1000,
                    symbol: Some("kernel_fn".to_string()),
                    symbol_offset: 0,
                    bytes: vec![0xc4, 0xe2, 0x75, 0xa8, 0xc2],
                },
                Finding {
                    member: None,
                    feature: IsaFeature::Avx2,
                    mnemonic: "vpermq",
                    section: ".text".to_string(),
                    vaddr: 0x401005,
                    file_offset: 0x1005,
                    symbol: Some("kernel_fn".to_string()),
                    symbol_offset: 5,
                    bytes: vec![0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b],
                },
                Finding {
                    member: None,
                    feature: IsaFeature::Fma3,
                    mnemonic: "vfmadd",
                    section: ".text".to_string(),
                    vaddr: 0x40100b,
                    file_offset: 0x100b,
                    symbol: Some("kernel_fn".to_string()),
                    symbol_offset: 11,
                    bytes: vec![0xc4, 0xe2, 0x75, 0xa8, 0xc2],
                },
            ],
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let sarif = render_sarif(&report);
        assert!(sarif.contains("\"rules\": ["));
        assert!(sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
        assert!(sarif.contains("\"id\": \"isa-audit/forbidden-fma3\""));
        assert!(sarif.contains("\"name\": \"ForbiddenFma3\""));
        assert!(sarif.contains("\"id\": \"isa-audit/forbidden-avx2\""));
        assert!(sarif.contains("\"name\": \"ForbiddenAvx2\""));
        assert!(sarif.contains("\"defaultConfiguration\": {\"level\": \"error\"}"));
        assert!(sarif.contains("\"uri\": \"build/my%20app/kernel%20%5B1%5D.o\""));
        // Two occurrences of ruleIndex 0 (FMA3) and one of ruleIndex 1 (AVX2)
        assert_eq!(sarif.matches("\"ruleIndex\": 0").count(), 2);
        assert_eq!(sarif.matches("\"ruleIndex\": 1").count(), 1);
        // Each rule appears once in driver.rules
        assert_eq!(
            sarif
                .matches("\"id\": \"isa-audit/forbidden-fma3\"")
                .count(),
            1
        );
        assert_eq!(
            sarif
                .matches("\"id\": \"isa-audit/forbidden-avx2\"")
                .count(),
            1
        );

        let clean_report = AuditReport {
            findings: Vec::new(),
            total_violations: 0,
            ..report
        };
        let clean_sarif = render_sarif(&clean_report);
        assert!(clean_sarif.contains("\"rules\": []"));
        assert!(clean_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
        assert!(clean_sarif.contains("\"results\": []"));
    }

    #[test]
    fn render_diff_sarif_emits_rules_and_results_for_added_features() {
        let mut added = BTreeSet::new();
        added.insert(IsaFeature::Avx2);
        added.insert(IsaFeature::Fma3);

        let diff = DiffReport {
            arch: TargetArch::X86_64,
            before_path: "./before/app.elf".to_string(),
            after_path: "C:\\out\\my app\\after.elf".to_string(),
            before_min_profile: "avx-no-fma",
            after_min_profile: "x86-64-v3",
            before_instructions: 100,
            after_instructions: 110,
            deltas: vec![
                FeatureDelta {
                    feature: IsaFeature::Avx2,
                    before: 0,
                    after: 4,
                    delta: 4,
                },
                FeatureDelta {
                    feature: IsaFeature::Fma3,
                    before: 0,
                    after: 2,
                    delta: 2,
                },
            ],
            added_features: added,
            ignored_added_features: BTreeSet::new(),
            removed_features: BTreeSet::new(),
            added_by_symbol: None,
            removed_by_symbol: None,
        };

        let sarif = render_diff_sarif(&diff);
        assert!(sarif.contains("\"version\": \"2.1.0\""));
        assert!(sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
        assert!(sarif.contains("\"id\": \"isa-audit/added-avx2\""));
        assert!(sarif.contains("\"name\": \"AddedAvx2\""));
        assert!(sarif.contains("\"id\": \"isa-audit/added-fma3\""));
        assert!(sarif.contains("\"name\": \"AddedFma3\""));
        assert!(sarif.contains("\"ruleIndex\": 0"));
        assert!(sarif.contains("\"ruleIndex\": 1"));
        assert!(sarif.contains("\"uri\": \"C:/out/my%20app/after.elf\""));
        assert!(sarif.contains("4 instruction(s)"));
        assert!(sarif.contains("2 instruction(s)"));

        let clean_diff = DiffReport {
            added_features: BTreeSet::new(),
            ..diff
        };
        let clean_sarif = render_diff_sarif(&clean_diff);
        assert!(clean_sarif.contains("\"rules\": []"));
        assert!(clean_sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
        assert!(clean_sarif.contains("\"results\": []"));
    }

    #[test]
    fn render_json_includes_sections_scanned_and_violations_truncated() {
        let report = AuditReport {
            path: "app.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![
                SectionSummary {
                    name: ".init".to_string(),
                    vaddr: 0x401000,
                    size: 16,
                    instructions: 4,
                    invalid_steps: 0,
                },
                SectionSummary {
                    name: ".text".to_string(),
                    vaddr: 0x402000,
                    size: 64,
                    instructions: 12,
                    invalid_steps: 1,
                },
            ],
            total_bytes_scanned: 80,
            total_instructions: 16,
            invalid_steps: 1,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 5)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 5,
            suppressed_violations: 0,
            violations_truncated: true,
            findings: vec![Finding {
                member: None,
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd",
                section: ".text".to_string(),
                vaddr: 0x402000,
                file_offset: 0x2000,
                symbol: None,
                symbol_offset: 0,
                bytes: vec![0xc4, 0xe2, 0x75, 0xa8, 0xc2],
            }],
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let json = render_json(&report);
        assert!(json.contains("\"violations_truncated\": true"));
        assert!(json.contains("\"sections_scanned\": ["));
        assert!(json.contains(
            "{\"name\": \".init\", \"vaddr\": \"0x401000\", \"size\": 16, \"instructions\": 4, \"invalid_steps\": 0},"
        ));
        assert!(json.contains(
            "{\"name\": \".text\", \"vaddr\": \"0x402000\", \"size\": 64, \"instructions\": 12, \"invalid_steps\": 1}"
        ));
    }

    #[test]
    fn render_markdown_escapes_pipes_backticks_and_newlines() {
        assert_eq!(md_code_span("plain.o"), "`plain.o`");
        assert_eq!(md_code_span("a|b`c\nd"), "``a\\|b`c d``");
        assert_eq!(md_code_span("a``b"), "```a``b```");
        assert_eq!(md_code_span("`edge`"), "`` `edge` ``");
        assert_eq!(md_code_span(" lead"), "`  lead `");
        assert_eq!(md_code_span("trail\n"), "` trail  `");

        let report = AuditReport {
            path: "dir|1/bin`x\ny\rz.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 5,
                instructions: 1,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 5,
            total_instructions: 1,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 1)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 1,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: vec![Finding {
                member: Some("mem|a`b.o".to_string()),
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd",
                section: ".text".to_string(),
                vaddr: 0x401000,
                file_offset: 0x1000,
                symbol: Some("fn|pipe`tick\nrow".to_string()),
                symbol_offset: 0,
                bytes: vec![0xc4, 0xe2, 0x75, 0xa8, 0xc2],
            }],
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let md = render_markdown(&report, 10);
        assert!(!md.contains('\r'));
        assert!(
            !md.contains("\\`"),
            "backticks inside Markdown code spans must use longer fences, not backslashes:\n{md}"
        );
        let heading = md.lines().next().unwrap();
        assert_eq!(heading, "### isa-audit: ``dir\\|1/bin`x y z.elf``");

        let finding_row = md
            .lines()
            .find(|l| l.starts_with("| `0x000000401000`"))
            .expect("finding row present");
        assert!(finding_row.contains("``mem\\|a`b.o:fn\\|pipe`tick row+0x0``"));
        // Unescaped column separator count must remain exactly 6 (5 columns)
        let unescaped_pipes = finding_row.replace("\\|", "").matches('|').count();
        assert_eq!(unescaped_pipes, 6);
    }

    #[test]
    fn renders_by_symbol_breakdown_in_text_json_and_markdown() {
        let report = AuditReport {
            path: "app.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 32,
                instructions: 6,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 32,
            total_instructions: 6,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 2), (IsaFeature::Avx, 1)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::new(),
            total_violations: 0,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: Some(vec![
                SymbolSummary {
                    member: None,
                    symbol: "fma_hot".to_string(),
                    section: ".text".to_string(),
                    min_profile: "x86-64-v3",
                    feature_counts: BTreeMap::from([(IsaFeature::Fma3, 2)]),
                    total_non_baseline: 2,
                },
                SymbolSummary {
                    member: None,
                    symbol: "avx_cold".to_string(),
                    section: ".text".to_string(),
                    min_profile: "avx-no-fma",
                    feature_counts: BTreeMap::from([(IsaFeature::Avx, 1)]),
                    total_non_baseline: 1,
                },
            ]),
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let text = render_text(&report, 1);
        assert!(text.contains("Non-Baseline ISA Features by Symbol (showing 1 of 2):"));
        assert!(text.contains("fma_hot"));
        assert!(!text.contains("avx_cold"));
        assert!(text.contains("1 additional symbol(s) omitted"));

        let md = render_markdown(&report, 1);
        assert!(md.contains("#### Non-Baseline ISA Features by Symbol (showing 1 of 2)"));
        assert!(md.contains("| `fma_hot` | `x86-64-v3` | 2 | FMA3 (2) |"));
        assert!(md.contains("1 additional symbol(s) omitted"));

        let json = render_json(&report);
        assert!(json.contains("\"by_symbol\": ["));
        assert!(json.contains("\"symbol\": \"fma_hot\""));
        assert!(json.contains("\"symbol\": \"avx_cold\""));
        assert!(json.contains("\"features\": {\"fma3\": 2}"));
    }

    #[test]
    fn render_github_and_diff_github_emit_escaped_annotations() {
        let failing = AuditReport {
            path: "dir:1/my,bin%2.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 5,
                instructions: 1,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 5,
            total_instructions: 1,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 3)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 3,
            suppressed_violations: 0,
            violations_truncated: true,
            findings: vec![Finding {
                member: Some("unit.o".to_string()),
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd",
                section: ".text".to_string(),
                vaddr: 0x401000,
                file_offset: 0x1000,
                symbol: Some("fma_fn".to_string()),
                symbol_offset: 0,
                bytes: vec![0xc4, 0xe2, 0x71, 0xa8, 0xc2],
            }],
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let gh_fail = render_github(&failing);
        assert!(gh_fail.contains(
            "::error file=dir%3A1/my%2Cbin%252.elf,title=isa-audit/fma3::Forbidden FMA3 instruction (vfmadd) at 0x401000 (unit.o:.text in fma_fn+0x0) [c4 e2 71 a8 c2]"
        ));
        assert!(gh_fail.contains(
            "::notice file=dir%3A1/my%2Cbin%252.elf,title=isa-audit/summary::2 additional violation(s) omitted"
        ));

        let passing = AuditReport {
            path: "ok.elf".to_string(),
            findings: Vec::new(),
            total_violations: 0,
            violations_truncated: false,
            ..failing.clone()
        };
        let gh_pass = render_github(&passing);
        assert!(gh_pass.contains("::notice file=ok.elf,title=isa-audit/pass::PASS"));

        let scan_only = AuditReport {
            forbidden_policy: BTreeSet::new(),
            ..passing
        };
        let gh_scan = render_github(&scan_only);
        assert!(gh_scan.contains("::notice file=ok.elf,title=isa-audit/scan::min-profile:"));

        let diff = DiffReport {
            arch: TargetArch::X86_64,
            before_path: "before.elf".to_string(),
            after_path: "after:1.elf".to_string(),
            before_min_profile: "avx-no-fma",
            after_min_profile: "x86-64-v3",
            before_instructions: 10,
            after_instructions: 12,
            deltas: vec![FeatureDelta {
                feature: IsaFeature::Fma3,
                before: 0,
                after: 2,
                delta: 2,
            }],
            added_features: BTreeSet::from([IsaFeature::Fma3]),
            ignored_added_features: BTreeSet::new(),
            removed_features: BTreeSet::new(),
            added_by_symbol: None,
            removed_by_symbol: None,
        };
        let gh_diff = render_diff_github(&diff);
        assert!(gh_diff.contains(
            "::error file=after%3A1.elf,title=isa-audit/fma3::ISA regression: FMA3 newly introduced (2 instruction(s))"
        ));

        let clean_diff = DiffReport {
            added_features: BTreeSet::new(),
            ..diff
        };
        let gh_clean = render_diff_github(&clean_diff);
        assert!(gh_clean.contains("::notice file=after%3A1.elf,title=isa-audit/diff::No ISA"));
    }

    #[test]
    fn render_profiles_markdown_lists_all_profiles_and_extensions() {
        let md = render_profiles_markdown();
        assert!(md.contains("### isa-audit Target Profiles"));
        assert!(md.contains("| Profile | Aliases | Description | Features |"));
        for &p in TargetProfile::ALL {
            assert!(
                md.contains(&format!("| `{}` |", p.id())),
                "missing profile {}",
                p.id()
            );
        }
        assert!(md.contains("#### Standalone Extensions"));
        assert!(md.contains("`avx512fp16`"));
    }

    #[test]
    fn render_batch_formats_aggregate_multi_file_reports() {
        let pass_rep = AuditReport {
            path: "build/a.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 8,
                instructions: 2,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 8,
            total_instructions: 2,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Baseline, 1), (IsaFeature::Avx, 1)]),
            min_profile: "avx-no-fma",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 0,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };
        let fail_rep = AuditReport {
            path: "build/b fma.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: vec![SectionSummary {
                name: ".text".to_string(),
                vaddr: 0x401000,
                size: 5,
                instructions: 1,
                invalid_steps: 0,
            }],
            total_bytes_scanned: 5,
            total_instructions: 1,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Fma3, 1)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 1,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: vec![Finding {
                member: None,
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd",
                section: ".text".to_string(),
                vaddr: 0x401000,
                file_offset: 0x1000,
                symbol: None,
                symbol_offset: 0,
                bytes: vec![0xc4, 0xe2, 0x71, 0xa8, 0xc2],
            }],
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let reports = [pass_rep.clone(), fail_rep];

        let text = render_batch_text(&reports, 2, 25);
        assert!(text.contains("files scanned : 2 (1 passed, 1 failed, 2 skipped non-ELF)"));
        assert!(text.contains("min-profile   : x86-64-v3"));
        assert!(text.contains("policy-status : FAIL"));

        let json = render_batch_json(&reports, 2);
        assert!(json.contains("\"mode\": \"batch\""));
        assert!(json.contains("\"passed\": false"));
        assert!(json.contains("\"files_scanned\": 2"));
        assert!(json.contains("\"skipped_non_elf\": 2"));
        assert!(json.contains("\"reports\": ["));

        let md = render_batch_markdown(&reports, 2, 25);
        assert!(md.contains("### isa-audit Batch Report"));
        assert!(md.contains("| `build/a.elf` | `avx-no-fma` | 2 | 0 | PASS |"));
        assert!(md.contains("| `build/b fma.elf` | `x86-64-v3` | 1 | 1 | FAIL |"));

        let sarif = render_batch_sarif(&reports);
        assert!(sarif.contains("\"invocations\": [{\"executionSuccessful\": true}]"));
        assert!(sarif.contains("\"id\": \"isa-audit/forbidden-fma3\""));
        assert!(sarif.contains("\"uri\": \"build/b%20fma.elf\""));
        assert_eq!(sarif.matches("\"runs\": [").count(), 1);

        let gh = render_batch_github(&reports);
        assert!(gh.contains("::error file=build/b fma.elf,title=isa-audit/fma3::"));

        let gh_all_pass = render_batch_github(&[pass_rep]);
        assert!(gh_all_pass.contains("::notice title=isa-audit/pass::PASS: scanned 1 file(s)"));
    }

    #[test]
    fn render_batch_by_symbol_renders_ranked_tables_in_text_and_markdown() {
        let rep_a = AuditReport {
            path: "build/a.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 16,
            total_instructions: 4,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Avx, 1)]),
            min_profile: "avx-no-fma",
            forbidden_policy: BTreeSet::new(),
            total_violations: 0,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: Some(vec![SymbolSummary {
                member: None,
                symbol: "avx_cold".to_string(),
                section: ".text".to_string(),
                min_profile: "avx-no-fma",
                feature_counts: BTreeMap::from([(IsaFeature::Avx, 1)]),
                total_non_baseline: 1,
            }]),
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };
        let rep_b = AuditReport {
            path: "build/b.a".to_string(),
            arch: TargetArch::X86_64,
            container: "archive",
            target_profile: None,
            members_scanned: vec!["kern.o".to_string()],
            sections_scanned: Vec::new(),
            total_bytes_scanned: 32,
            total_instructions: 6,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::AvxVnni, 2)]),
            min_profile: "zen5",
            forbidden_policy: BTreeSet::new(),
            total_violations: 0,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: Some(vec![SymbolSummary {
                member: Some("kern.o".to_string()),
                symbol: "vnni_hot".to_string(),
                section: ".text".to_string(),
                min_profile: "zen5",
                feature_counts: BTreeMap::from([(IsaFeature::AvxVnni, 2)]),
                total_non_baseline: 2,
            }]),
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let reports = [rep_a.clone(), rep_b];

        // Full listing ranks zen5 symbol ahead of avx-no-fma symbol across files.
        let text_all = render_batch_text(&reports, 0, 10);
        assert!(text_all.contains("Non-Baseline ISA Features by Symbol (showing 2 of 2):"));
        let pos_vnni = text_all
            .find("build/b.a:kern.o:vnni_hot")
            .expect("vnni_hot present");
        let pos_avx = text_all
            .find("build/a.elf:avx_cold")
            .expect("avx_cold present");
        assert!(pos_vnni < pos_avx);

        // top_n = 1 truncates and prints omission notice.
        let text_top1 = render_batch_text(&reports, 0, 1);
        assert!(text_top1.contains("Non-Baseline ISA Features by Symbol (showing 1 of 2):"));
        assert!(text_top1.contains("build/b.a:kern.o:vnni_hot"));
        assert!(!text_top1.contains("build/a.elf:avx_cold"));
        assert!(text_top1.contains("1 additional symbol(s) omitted"));

        let md_all = render_batch_markdown(&reports, 0, 10);
        assert!(md_all.contains("#### Non-Baseline ISA Features by Symbol (showing 2 of 2)"));
        assert!(md_all.contains("| `build/b.a` | `kern.o:vnni_hot` | `zen5` | 2 | AVX-VNNI (2) |"));
        assert!(md_all.contains("| `build/a.elf` | `avx_cold` | `avx-no-fma` | 1 | AVX (1) |"));

        let md_top1 = render_batch_markdown(&reports, 0, 1);
        assert!(md_top1.contains("1 additional symbol(s) omitted"));

        // Empty by_symbol renders clean empty marker.
        let empty_rep = AuditReport {
            by_symbol: Some(Vec::new()),
            ..rep_a
        };
        assert!(render_batch_text(std::slice::from_ref(&empty_rep), 0, 10)
            .contains("Non-Baseline ISA Features by Symbol: (none)"));
        assert!(render_batch_markdown(&[empty_rep], 0, 10)
            .contains("#### Non-Baseline ISA Features by Symbol\n\n_None._"));
    }

    #[test]
    fn renders_suppressed_violations_across_text_json_markdown_and_batch() {
        let rep = AuditReport {
            path: "dispatch.elf".to_string(),
            arch: TargetArch::X86_64,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 24,
            total_instructions: 6,
            invalid_steps: 0,
            feature_counts: BTreeMap::from([(IsaFeature::Avx2, 3)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Avx2]),
            total_violations: 0,
            suppressed_violations: 3,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        };

        let text = render_text(&rep, 10);
        assert!(text.contains("policy-status : PASS (forbid: avx2, violations: 0, suppressed: 3)"));

        let json = render_json(&rep);
        assert!(json.contains("\"passed\": true"));
        assert!(json.contains("\"total_violations\": 0"));
        assert!(json.contains("\"suppressed_violations\": 3"));

        let md = render_markdown(&rep, 10);
        assert!(
            md.contains("- Policy status: **PASS** (forbid: `avx2`, violations: 0, suppressed: 3)")
        );

        let batch_text = render_batch_text(std::slice::from_ref(&rep), 0, 10);
        assert!(batch_text
            .contains("policy-status : PASS (forbid: avx2, violations: 0, suppressed: 3)"));

        let batch_json = render_batch_json(std::slice::from_ref(&rep), 0);
        assert!(batch_json.contains("\"suppressed_violations\": 3"));

        let batch_md = render_batch_markdown(&[rep], 0, 10);
        assert!(batch_md
            .contains("- Policy status: **PASS** (forbid: `avx2`, violations: 0, suppressed: 3)"));
    }

    #[test]
    fn diff_csv_renders_regression_improvement_and_dir_diff_rows() {
        use crate::diff::{
            DiffReport, DirDiffEntry, DirDiffReport, FeatureDelta, SymbolFeatureAttribution,
        };

        let mut added_by_symbol = BTreeMap::new();
        added_by_symbol.insert(
            IsaFeature::Avx2,
            vec![SymbolFeatureAttribution {
                member: Some("vec.o".to_string()),
                symbol: "fast_mix,v2".to_string(),
                section: ".text".to_string(),
                count: 4,
            }],
        );
        let reg_diff = DiffReport {
            arch: TargetArch::X86_64,
            before_path: "old/app.elf".to_string(),
            after_path: "new/app,1.elf".to_string(),
            before_min_profile: "x86-64-v2",
            after_min_profile: "x86-64-v3",
            before_instructions: 100,
            after_instructions: 112,
            deltas: vec![FeatureDelta {
                feature: IsaFeature::Avx2,
                before: 0,
                after: 4,
                delta: 4,
            }],
            added_features: BTreeSet::from([IsaFeature::Avx2]),
            ignored_added_features: BTreeSet::new(),
            removed_features: BTreeSet::new(),
            added_by_symbol: Some(added_by_symbol),
            removed_by_symbol: None,
        };
        let single_csv = render_diff_csv(&reg_diff);
        let mut lines = single_csv.lines();
        assert_eq!(
            lines.next().unwrap(),
            "target,status,arch,before_path,after_path,before_min_profile,after_min_profile,before_insns,after_insns,added_features,removed_features,ignored_features,feature_deltas,regression,symbols"
        );
        let row = lines.next().unwrap();
        assert!(row.starts_with("\"new/app,1.elf\",regressed,x86-64,old/app.elf,\"new/app,1.elf\",x86-64-v2,x86-64-v3,100,112,avx2,,,avx2:0:4:+4,true,"));
        assert!(row.contains("\"+avx2:vec.o::fast_mix,v2(4)\""));

        let imp_diff = DiffReport {
            arch: TargetArch::X86_64,
            before_path: "old/lib.a".to_string(),
            after_path: "new/lib.a".to_string(),
            before_min_profile: "x86-64-v3",
            after_min_profile: "x86-64-v2",
            before_instructions: 80,
            after_instructions: 70,
            deltas: vec![FeatureDelta {
                feature: IsaFeature::Avx2,
                before: 3,
                after: 0,
                delta: -3,
            }],
            added_features: BTreeSet::new(),
            ignored_added_features: BTreeSet::new(),
            removed_features: BTreeSet::from([IsaFeature::Avx2]),
            added_by_symbol: None,
            removed_by_symbol: None,
        };
        let dir_rep = DirDiffReport {
            before_dir: "old".to_string(),
            after_dir: "new".to_string(),
            matched: vec![
                DirDiffEntry {
                    rel_path: "app,1.elf".to_string(),
                    diff: reg_diff,
                },
                DirDiffEntry {
                    rel_path: "lib.a".to_string(),
                    diff: imp_diff,
                },
            ],
            added_files: vec!["extra.so".to_string()],
            removed_files: vec!["legacy.so".to_string()],
            skipped_non_elf: 0,
            excluded: 0,
        };
        let dir_csv = render_dir_diff_csv(&dir_rep);
        let dir_lines: Vec<&str> = dir_csv.lines().collect();
        assert_eq!(dir_lines.len(), 5);
        assert!(dir_lines[2].contains("lib.a,improved,x86-64"));
        assert!(dir_lines[2].contains(",avx2,,avx2:3:0:-3,false,"));
        assert_eq!(
            dir_lines[3],
            "extra.so,added_file,,,extra.so,,,,,,,,,,false,"
        );
        assert_eq!(
            dir_lines[4],
            "legacy.so,removed_file,,legacy.so,,,,,,,,,,,false,"
        );
    }

    #[test]
    fn renders_profiles_csv_and_bench_markdown_and_csv_cleanly() {
        let custom = vec![CustomProfile {
            name: "fleet,v1|test".to_string(),
            arch: TargetArch::X86_64,
            extends: Some("x86-64-v3".to_string()),
            allow: BTreeSet::from([IsaFeature::Avx2]),
            forbid: BTreeSet::new(),
            allowed_features: BTreeSet::from([IsaFeature::Avx2]),
            description: "node \"alpha\"".to_string(),
        }];
        let p_csv = render_profiles_csv_with_custom(&custom);
        assert!(p_csv.starts_with("source,profile,arch,aliases,extends,description,features\n"));
        assert!(p_csv.contains("built-in,x86-64-v3,x86-64,"));
        assert!(p_csv
            .contains("custom,\"fleet,v1|test\",x86-64,,x86-64-v3,\"node \"\"alpha\"\"\",avx2"));

        let bench = BenchReport {
            path: "bin|\"a,1\"".to_string(),
            arch: Some("x86-64".to_string()),
            section_filter: Some(".text".to_string()),
            executable_bytes: 1024,
            instructions_per_pass: 256,
            iterations: 5,
            elapsed_secs: 0.25,
            mib_per_sec: 120.5,
            m_insns_per_sec: 50.25,
            ns_per_insn: 19.9,
        };
        let md = render_bench_markdown(&bench);
        assert!(md.contains("### isa-audit benchmark"));
        assert!(md.contains("| x86-64 |"));
        let csv = render_bench_csv(&bench);
        assert!(csv.starts_with("arch,path,section,executable_bytes,"));
        assert!(csv.contains(
            "x86-64,\"bin|\"\"a,1\"\"\",.text,1024,256,5,0.250000,120.50,50250000.00,50.25,19.90\n"
        ));
    }
}
