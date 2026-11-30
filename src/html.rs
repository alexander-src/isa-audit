use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::analyzer::{AuditReport, FeatureSample, Finding, SymbolSummary};
use crate::diff::{DiffReport, DirDiffReport, SymbolFeatureAttribution};
use crate::isa::{infer_min_profile_for_arch, profile_rank, IsaFeature, TargetArch};

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent markup injection / XSS.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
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

const REPORT_CSS: &str = "\
:root{--bg:#f8fafc;--surface:#ffffff;--surface-alt:#f1f5f9;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--code-bg:#e2e8f0;--pass-bg:#dcfce7;--pass-fg:#166534;--fail-bg:#fee2e2;--fail-fg:#991b1b;--warn-bg:#fef3c7;--warn-fg:#92400e;--info-bg:#e0f2fe;--info-fg:#075985;--accent:#2563eb;}
@media(prefers-color-scheme:dark){:root{--bg:#0b1120;--surface:#111827;--surface-alt:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#94a3b8;--code-bg:#1e293b;--pass-bg:#14532d;--pass-fg:#bbf7d0;--fail-bg:#7f1d1d;--fail-fg:#fecaca;--warn-bg:#78350f;--warn-fg:#fde68a;--info-bg:#0c4a6e;--info-fg:#bae6fd;--accent:#60a5fa;}}
*{box-sizing:border-box;}
body{margin:0;padding:24px 16px 48px;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Cantarell,sans-serif;line-height:1.5;}
.container{max-width:1120px;margin:0 auto;}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:20px;padding-bottom:16px;border-bottom:1px solid var(--border);}
h1{margin:0;font-size:1.35rem;font-weight:700;word-break:break-word;}
h2{margin:28px 0 12px;font-size:1.05rem;font-weight:700;}
.subtitle{margin:4px 0 0;color:var(--muted);font-size:0.9rem;word-break:break-word;}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:0.78rem;font-weight:700;letter-spacing:0.03em;text-transform:uppercase;white-space:nowrap;}
.badge-pass{background:var(--pass-bg);color:var(--pass-fg);}
.badge-fail{background:var(--fail-bg);color:var(--fail-fg);}
.badge-warn{background:var(--warn-bg);color:var(--warn-fg);}
.badge-info{background:var(--info-bg);color:var(--info-fg);}
.badge-muted{background:var(--surface-alt);color:var(--muted);border:1px solid var(--border);}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:20px;}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px;}
.card-label{font-size:0.76rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);margin-bottom:4px;}
.card-value{font-size:1.25rem;font-weight:700;font-variant-numeric:tabular-nums;word-break:break-word;}
.card-sub{font-size:0.8rem;color:var(--muted);margin-top:4px;}
.callout{background:var(--surface);border:1px solid var(--border);border-left:4px solid var(--accent);border-radius:8px;padding:12px 14px;margin-bottom:16px;font-size:0.9rem;}
.callout-fail{border-left-color:var(--fail-fg);}
.callout-pass{border-left-color:var(--pass-fg);}
.pill-row{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 18px;}
.table-wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--border);border-radius:10px;}
table{width:100%;border-collapse:collapse;font-size:0.88rem;}
th,td{padding:9px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;}
tr:last-child td{border-bottom:none;}
th{background:var(--surface-alt);font-size:0.76rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);white-space:nowrap;}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}
tr.row-fail td{background:color-mix(in srgb,var(--fail-bg) 35%,transparent);}
tr.row-pass td{background:color-mix(in srgb,var(--pass-bg) 35%,transparent);}
tr.row-warn td{background:color-mix(in srgb,var(--warn-bg) 35%,transparent);}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:0.84em;background:var(--code-bg);padding:1px 5px;border-radius:4px;word-break:break-word;}
.bar-track{width:96px;height:7px;background:var(--surface-alt);border-radius:999px;overflow:hidden;display:inline-block;vertical-align:middle;margin-right:8px;}
.bar-fill{height:100%;background:var(--accent);border-radius:999px;}
.bar-fill-fail{background:var(--fail-fg);}
.note{margin:10px 0 0;color:var(--muted);font-size:0.84rem;}
.file-list{margin:8px 0 0;padding-left:20px;}
.file-list li{margin:4px 0;}
footer{margin-top:32px;padding-top:12px;border-top:1px solid var(--border);color:var(--muted);font-size:0.8rem;}";

fn write_html_head(out: &mut String, title: &str) {
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(out, "<title>{}</title>", html_escape(title));
    let _ = writeln!(out, "<style>\n{REPORT_CSS}\n</style>");
    out.push_str("</head>\n<body>\n<div class=\"container\">\n");
}

fn write_html_foot(out: &mut String) {
    let _ = writeln!(
        out,
        "<footer>Generated by isa-audit v{}</footer>",
        html_escape(env!("CARGO_PKG_VERSION"))
    );
    out.push_str("</div>\n</body>\n</html>\n");
}

fn write_card(out: &mut String, label: &str, value_html: &str, sub: Option<&str>) {
    out.push_str("<div class=\"card\">");
    let _ = write!(
        out,
        "<div class=\"card-label\">{}</div>",
        html_escape(label)
    );
    let _ = write!(out, "<div class=\"card-value\">{value_html}</div>");
    if let Some(s) = sub {
        let _ = write!(out, "<div class=\"card-sub\">{}</div>", html_escape(s));
    }
    out.push_str("</div>\n");
}

fn write_feature_breakdown_table(
    out: &mut String,
    heading: &str,
    feature_counts: &BTreeMap<IsaFeature, u64>,
    forbidden_policy: &BTreeSet<IsaFeature>,
    total_instructions: u64,
) {
    let _ = writeln!(out, "<h2>{}</h2>", html_escape(heading));
    if feature_counts.is_empty() {
        out.push_str("<p class=\"note\">No instructions decoded.</p>\n");
        return;
    }

    let mut rows: Vec<(IsaFeature, u64)> = feature_counts.iter().map(|(&f, &c)| (f, c)).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let denom = total_instructions.max(1) as f64;
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    out.push_str(
        "<th>Feature</th><th>ID</th><th class=\"num\">Count</th><th>Share</th><th>Status</th>",
    );
    out.push_str("</tr></thead>\n<tbody>\n");
    for (feat, count) in rows {
        let forbidden = forbidden_policy.contains(&feat);
        let pct = (count as f64 / denom) * 100.0;
        let width = pct.clamp(0.0, 100.0);
        let row_class = if forbidden { " class=\"row-fail\"" } else { "" };
        let fill_class = if forbidden {
            "bar-fill bar-fill-fail"
        } else {
            "bar-fill"
        };
        let badge = if forbidden {
            "<span class=\"badge badge-fail\">FORBIDDEN</span>"
        } else {
            "<span class=\"badge badge-muted\">ok</span>"
        };
        let _ = writeln!(
            out,
            "<tr{row_class}><td>{}</td><td><code>{}</code></td><td class=\"num\">{count}</td><td><span class=\"bar-track\"><span class=\"{fill_class}\" style=\"width:{width:.1}%\"></span></span>{pct:.1}%</td><td>{badge}</td></tr>",
            html_escape(feat.label()),
            html_escape(feat.id()),
        );
    }
    out.push_str("</tbody></table></div>\n");
}

fn write_findings_table(
    out: &mut String,
    findings: &[(&str, &Finding)],
    include_file_col: bool,
    total_violations: u64,
    violations_truncated: bool,
    top_n: usize,
) {
    if findings.is_empty() {
        return;
    }
    let shown = findings.len().min(top_n);
    let _ = writeln!(
        out,
        "<h2>Forbidden Instruction Sites (showing {shown} of {total_violations})</h2>"
    );
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    if include_file_col {
        out.push_str("<th>File</th>");
    }
    out.push_str(
        "<th>Address</th><th>Feature</th><th>Mnemonic</th><th>Location</th><th>Bytes</th>",
    );
    out.push_str("</tr></thead>\n<tbody>\n");
    for &(path, f) in findings.iter().take(shown) {
        let base_loc = match &f.symbol {
            Some(sym) => format!("{sym}+0x{:x}", f.symbol_offset),
            None => format!("{}@0x{:x}", f.section, f.vaddr),
        };
        let loc = match &f.member {
            Some(member) => format!("{member}:{base_loc}"),
            None => base_loc,
        };
        out.push_str("<tr class=\"row-fail\">");
        if include_file_col {
            let _ = write!(out, "<td><code>{}</code></td>", html_escape(path));
        }
        let _ = writeln!(
            out,
            "<td><code>0x{:012x}</code></td><td><span class=\"badge badge-fail\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
            f.vaddr,
            html_escape(f.feature.label()),
            html_escape(f.mnemonic),
            html_escape(&loc),
            html_escape(&hex_bytes(&f.bytes)),
        );
    }
    out.push_str("</tbody></table></div>\n");
    if violations_truncated || shown < findings.len() {
        let omitted = total_violations.saturating_sub(shown as u64);
        let _ = writeln!(
            out,
            "<p class=\"note\">{omitted} additional violation(s) omitted; increase <code>--max-findings</code> or <code>--top</code> to inspect.</p>"
        );
    }
}

fn write_samples_table(
    out: &mut String,
    samples: &[(&str, &FeatureSample)],
    include_file_col: bool,
    show_bytes: bool,
) {
    out.push_str("<h2>ISA Extension Sample Sites</h2>\n");
    if samples.is_empty() {
        out.push_str("<p class=\"note\">No non-baseline instruction samples recorded.</p>\n");
        return;
    }
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    if include_file_col {
        out.push_str("<th>File</th>");
    }
    out.push_str("<th>Feature</th><th>Section</th><th>VAddr</th><th>File Offset</th><th>Symbol</th><th>Mnemonic</th>");
    if show_bytes {
        out.push_str("<th>Bytes</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
    for &(path, s) in samples {
        let sec_display = match &s.member {
            Some(m) => format!("{m}:{}", s.section),
            None => s.section.clone(),
        };
        let sym_display = match &s.symbol {
            Some(sym) => format!("{sym}+0x{:x}", s.symbol_offset),
            None => "<unknown>".to_string(),
        };
        out.push_str("<tr>");
        if include_file_col {
            let _ = write!(out, "<td><code>{}</code></td>", html_escape(path));
        }
        let _ = write!(
            out,
            "<td><span class=\"badge badge-info\">{}</span></td><td><code>{}</code></td><td><code>0x{:x}</code></td><td><code>0x{:x}</code></td><td><code>{}</code></td><td><code>{}</code></td>",
            html_escape(s.feature.label()),
            html_escape(&sec_display),
            s.vaddr,
            s.file_offset,
            html_escape(&sym_display),
            html_escape(s.mnemonic),
        );
        if show_bytes {
            let _ = write!(
                out,
                "<td><code>{}</code></td>",
                html_escape(&hex_bytes_compact(&s.bytes))
            );
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table></div>\n");
    if let Some(&(_, first)) = samples.first() {
        let _ = writeln!(
            out,
            "<p class=\"note\">Disassemble example: <code>objdump -d --start-address=0x{:x}</code></p>",
            first.vaddr
        );
    }
}

fn write_symbols_table(
    out: &mut String,
    syms: &[(&str, &SymbolSummary)],
    include_file_col: bool,
    top_n: usize,
    truncated_symbols: usize,
    ranked_by_top_symbols: bool,
) {
    let total_syms = syms.len() + truncated_symbols;
    if total_syms == 0 {
        out.push_str("<h2>Non-Baseline ISA Features by Symbol</h2>\n<p class=\"note\">None.</p>\n");
        return;
    }
    let shown = syms.len().min(top_n);
    let _ = writeln!(
        out,
        "<h2>Non-Baseline ISA Features by Symbol (showing {shown} of {total_syms})</h2>",
    );
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    if include_file_col {
        out.push_str("<th>File</th>");
    }
    out.push_str(
        "<th>Symbol</th><th>Min Profile</th><th class=\"num\">Insns</th><th>Features</th>",
    );
    out.push_str("</tr></thead>\n<tbody>\n");
    for &(path, sym) in syms.iter().take(shown) {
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
        out.push_str("<tr>");
        if include_file_col {
            let _ = write!(out, "<td><code>{}</code></td>", html_escape(path));
        }
        let _ = writeln!(
            out,
            "<td><code>{}</code></td><td><code>{}</code></td><td class=\"num\">{}</td><td>{}</td></tr>",
            html_escape(&display_sym),
            html_escape(sym.min_profile),
            sym.total_non_baseline,
            html_escape(&feat_summary.join(", ")),
        );
    }
    out.push_str("</tbody></table></div>\n");
    let omitted = total_syms.saturating_sub(shown);
    if omitted > 0 {
        if ranked_by_top_symbols || truncated_symbols > 0 {
            let _ = writeln!(out, "<p class=\"note\">... and {omitted} more symbols</p>",);
        } else {
            let _ = writeln!(
                out,
                "<p class=\"note\">{omitted} additional symbol(s) omitted; increase <code>--top</code> to inspect.</p>",
            );
        }
    }
}

/// Renders a self-contained, zero-JavaScript, dark/light HTML report for a single audited binary.
pub fn render_html(report: &AuditReport, top_n: usize) -> String {
    let mut out = String::with_capacity(8 * 1024);
    write_html_head(&mut out, &format!("isa-audit: {}", report.path));

    let has_policy = !report.forbidden_policy.is_empty();
    let header_badge = if !has_policy {
        "<span class=\"badge badge-info\">SCAN</span>"
    } else if report.passed() {
        "<span class=\"badge badge-pass\">PASS</span>"
    } else {
        "<span class=\"badge badge-fail\">FAIL</span>"
    };

    out.push_str("<header><div>");
    let _ = writeln!(
        out,
        "<h1>isa-audit: <code>{}</code></h1>",
        html_escape(&report.path)
    );
    out.push_str("<p class=\"subtitle\">Static binary ISA extension audit</p></div>");
    let _ = writeln!(out, "<div>{header_badge}</div></header>");

    // Summary cards
    out.push_str("<section class=\"cards\">\n");
    write_card(
        &mut out,
        "Architecture",
        &format!("<code>{}</code>", html_escape(report.arch.as_str())),
        None,
    );
    write_card(
        &mut out,
        "Minimum Profile",
        &format!("<code>{}</code>", html_escape(report.min_profile)),
        None,
    );
    let insn_sub = if report.members_scanned.is_empty() {
        format!(
            "{} section(s), {} bytes, {} recovery",
            report.sections_scanned.len(),
            report.total_bytes_scanned,
            report.invalid_steps
        )
    } else {
        format!(
            "{} member(s), {} section(s), {} bytes",
            report.members_scanned.len(),
            report.sections_scanned.len(),
            report.total_bytes_scanned
        )
    };
    write_card(
        &mut out,
        "Instructions",
        &report.total_instructions.to_string(),
        Some(&insn_sub),
    );
    let ext_count = report
        .feature_counts
        .keys()
        .filter(|&&f| !f.is_baseline())
        .count();
    let feat_sub = format!("{} total feature bucket(s)", report.feature_counts.len());
    write_card(
        &mut out,
        "Extensions Detected",
        &ext_count.to_string(),
        Some(&feat_sub),
    );
    if has_policy {
        let status_html = if report.passed() {
            "<span class=\"badge badge-pass\">PASS</span>"
        } else {
            "<span class=\"badge badge-fail\">FAIL</span>"
        };
        let sub = if report.suppressed_violations > 0 {
            format!(
                "{} violation(s), {} suppressed",
                report.total_violations, report.suppressed_violations
            )
        } else {
            format!("{} violation(s)", report.total_violations)
        };
        write_card(&mut out, "Policy Status", status_html, Some(&sub));
    }
    out.push_str("</section>\n");

    if has_policy {
        let callout_class = if report.passed() {
            "callout callout-pass"
        } else {
            "callout callout-fail"
        };
        let forbidden_list: Vec<&str> = report.forbidden_policy.iter().map(|f| f.id()).collect();
        let _ = writeln!(
            out,
            "<div class=\"{callout_class}\"><strong>Forbidden policy:</strong> <code>{}</code></div>",
            html_escape(&forbidden_list.join(", "))
        );
    }

    write_feature_breakdown_table(
        &mut out,
        "ISA Feature Breakdown",
        &report.feature_counts,
        &report.forbidden_policy,
        report.total_instructions,
    );

    let findings_refs: Vec<(&str, &Finding)> = report
        .findings
        .iter()
        .map(|f| (report.path.as_str(), f))
        .collect();
    write_findings_table(
        &mut out,
        &findings_refs,
        false,
        report.total_violations,
        report.violations_truncated,
        top_n,
    );

    if let Some(ref sample_map) = report.feature_samples {
        let sample_refs: Vec<(&str, &FeatureSample)> = sample_map
            .values()
            .flat_map(|v| v.iter().map(|s| (report.path.as_str(), s)))
            .collect();
        write_samples_table(&mut out, &sample_refs, false, report.show_bytes);
    }

    if let Some(ref syms) = report.by_symbol {
        let sym_refs: Vec<(&str, &SymbolSummary)> =
            syms.iter().map(|s| (report.path.as_str(), s)).collect();
        write_symbols_table(
            &mut out,
            &sym_refs,
            false,
            top_n,
            report.truncated_symbols,
            report.truncated_symbols > 0,
        );
    }

    write_html_foot(&mut out);
    out
}

/// Renders a self-contained, zero-JavaScript, dark/light HTML report across multiple audited targets.
pub fn render_batch_html(reports: &[AuditReport], skipped_non_elf: usize, top_n: usize) -> String {
    render_batch_html_with_top_symbols(reports, skipped_non_elf, top_n, None)
}

/// Renders a self-contained HTML batch report with an optional `--top-symbols` cap on aggregated symbols.
pub fn render_batch_html_with_top_symbols(
    reports: &[AuditReport],
    skipped_non_elf: usize,
    top_n: usize,
    top_symbols: Option<usize>,
) -> String {
    let files_scanned = reports.len();
    let files_passed = reports.iter().filter(|r| r.passed()).count();
    let files_failed = files_scanned - files_passed;
    let passed = files_failed == 0;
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

    let has_policy = !forbidden_policy.is_empty();
    let header_badge = if !has_policy {
        "<span class=\"badge badge-info\">SCAN</span>"
    } else if passed {
        "<span class=\"badge badge-pass\">PASS</span>"
    } else {
        "<span class=\"badge badge-fail\">FAIL</span>"
    };

    let mut out = String::with_capacity(12 * 1024);
    write_html_head(&mut out, "isa-audit Batch Report");

    out.push_str("<header><div>");
    out.push_str("<h1>isa-audit Batch Report</h1>");
    let _ = writeln!(
        out,
        "<p class=\"subtitle\">{files_scanned} audited target(s), {skipped_non_elf} skipped non-binary file(s)</p></div>"
    );
    let _ = writeln!(out, "<div>{header_badge}</div></header>");

    out.push_str("<section class=\"cards\">\n");
    write_card(
        &mut out,
        "Files Scanned",
        &files_scanned.to_string(),
        Some(&format!("{files_passed} passed, {files_failed} failed")),
    );
    write_card(
        &mut out,
        "Architecture",
        &format!("<code>{}</code>", html_escape(arch_label)),
        None,
    );
    write_card(
        &mut out,
        "Minimum Profile",
        &format!("<code>{}</code>", html_escape(min_profile)),
        None,
    );
    write_card(
        &mut out,
        "Instructions",
        &total_instructions.to_string(),
        Some(&format!(
            "{total_bytes_scanned} bytes, {invalid_steps} recovery"
        )),
    );
    if has_policy {
        let status_html = if passed {
            "<span class=\"badge badge-pass\">PASS</span>"
        } else {
            "<span class=\"badge badge-fail\">FAIL</span>"
        };
        let sub = if suppressed_violations > 0 {
            format!("{total_violations} violation(s), {suppressed_violations} suppressed")
        } else {
            format!("{total_violations} violation(s)")
        };
        write_card(&mut out, "Policy Status", status_html, Some(&sub));
    }
    out.push_str("</section>\n");

    if has_policy {
        let callout_class = if passed {
            "callout callout-pass"
        } else {
            "callout callout-fail"
        };
        let forbidden_list: Vec<&str> = forbidden_policy.iter().map(|f| f.id()).collect();
        let _ = writeln!(
            out,
            "<div class=\"{callout_class}\"><strong>Forbidden policy:</strong> <code>{}</code></div>",
            html_escape(&forbidden_list.join(", "))
        );
    }

    // Audited files table
    out.push_str("<h2>Audited Targets</h2>\n");
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    out.push_str("<th>File</th><th>Arch</th><th>Min Profile</th><th class=\"num\">Instructions</th><th class=\"num\">Violations</th><th>Status</th>");
    out.push_str("</tr></thead>\n<tbody>\n");
    for r in reports {
        let (row_class, badge) = if r.forbidden_policy.is_empty() {
            ("", "<span class=\"badge badge-muted\">ok</span>")
        } else if r.passed() {
            (
                " class=\"row-pass\"",
                "<span class=\"badge badge-pass\">PASS</span>",
            )
        } else {
            (
                " class=\"row-fail\"",
                "<span class=\"badge badge-fail\">FAIL</span>",
            )
        };
        let _ = writeln!(
            out,
            "<tr{row_class}><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{badge}</td></tr>",
            html_escape(&r.path),
            html_escape(r.arch.as_str()),
            html_escape(r.min_profile),
            r.total_instructions,
            r.total_violations,
        );
    }
    out.push_str("</tbody></table></div>\n");

    write_feature_breakdown_table(
        &mut out,
        "Aggregate ISA Feature Breakdown",
        &feature_counts,
        &forbidden_policy,
        total_instructions,
    );

    let all_findings: Vec<(&str, &Finding)> = reports
        .iter()
        .flat_map(|r| r.findings.iter().map(move |f| (r.path.as_str(), f)))
        .collect();
    write_findings_table(
        &mut out,
        &all_findings,
        true,
        total_violations,
        violations_truncated,
        top_n,
    );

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
        write_samples_table(&mut out, &all_samples, true, show_bytes);
    }

    if reports.iter().any(|r| r.by_symbol.is_some()) {
        let per_report_truncated: usize = reports.iter().map(|r| r.truncated_symbols).sum();
        let ranked_by_top_symbols = top_symbols.is_some() || per_report_truncated > 0;
        let mut all_syms: Vec<(&str, &SymbolSummary)> = reports
            .iter()
            .flat_map(|r| {
                r.by_symbol
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(move |s| (r.path.as_str(), s))
            })
            .collect();
        if ranked_by_top_symbols {
            all_syms.sort_by(|a, b| {
                b.1.total_non_baseline
                    .cmp(&a.1.total_non_baseline)
                    .then_with(|| a.1.symbol.cmp(&b.1.symbol))
                    .then_with(|| a.0.cmp(b.0))
                    .then_with(|| a.1.member.cmp(&b.1.member))
                    .then_with(|| a.1.section.cmp(&b.1.section))
            });
        } else {
            all_syms.sort_by(|a, b| {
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
        let sym_top = top_symbols.unwrap_or(top_n);
        write_symbols_table(
            &mut out,
            &all_syms,
            true,
            sym_top,
            per_report_truncated,
            ranked_by_top_symbols,
        );
    }

    write_html_foot(&mut out);
    out
}

fn write_diff_symbol_table(
    out: &mut String,
    heading: &str,
    map: &BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>>,
    badge_class: &str,
) {
    let _ = writeln!(out, "<h2>{}</h2>", html_escape(heading));
    if map.is_empty() {
        out.push_str("<p class=\"note\">None.</p>\n");
        return;
    }
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    out.push_str("<th>Feature</th><th>Symbol</th><th>Section</th><th class=\"num\">Count</th>");
    out.push_str("</tr></thead>\n<tbody>\n");
    for (&feat, syms) in map {
        if syms.is_empty() {
            let _ = writeln!(
                out,
                "<tr><td><span class=\"badge {badge_class}\">{}</span></td><td><code>&lt;unknown&gt;</code></td><td>-</td><td class=\"num\">-</td></tr>",
                html_escape(feat.label()),
            );
            continue;
        }
        for s in syms {
            let sym_name = match &s.member {
                Some(m) => format!("{m}:{}", s.symbol),
                None => s.symbol.clone(),
            };
            let _ = writeln!(
                out,
                "<tr><td><span class=\"badge {badge_class}\">{}</span></td><td><code>{}</code></td><td><code>{}</code></td><td class=\"num\">{}</td></tr>",
                html_escape(feat.label()),
                html_escape(&sym_name),
                html_escape(&s.section),
                s.count,
            );
        }
    }
    out.push_str("</tbody></table></div>\n");
}

/// Renders a self-contained, zero-JavaScript, dark/light HTML diff report for two audited binaries.
pub fn render_diff_html(diff: &DiffReport) -> String {
    let mut out = String::with_capacity(8 * 1024);
    write_html_head(
        &mut out,
        &format!(
            "isa-audit diff: {} -> {}",
            diff.before_path, diff.after_path
        ),
    );

    let header_badge = if diff.has_regression() {
        "<span class=\"badge badge-fail\">REGRESSED</span>"
    } else if diff.is_improved() {
        "<span class=\"badge badge-pass\">IMPROVED</span>"
    } else if !diff.ignored_added_features.is_empty() {
        "<span class=\"badge badge-warn\">IGNORED ADDITIONS</span>"
    } else {
        "<span class=\"badge badge-pass\">NO REGRESSION</span>"
    };

    out.push_str("<header><div>");
    out.push_str("<h1>isa-audit ISA Diff</h1>");
    let _ = writeln!(
        out,
        "<p class=\"subtitle\"><code>{}</code> &rarr; <code>{}</code></p></div>",
        html_escape(&diff.before_path),
        html_escape(&diff.after_path),
    );
    let _ = writeln!(out, "<div>{header_badge}</div></header>");

    out.push_str("<section class=\"cards\">\n");
    write_card(
        &mut out,
        "Architecture",
        &format!("<code>{}</code>", html_escape(diff.arch.as_str())),
        None,
    );
    write_card(
        &mut out,
        "Minimum Profile",
        &format!(
            "<code>{}</code> &rarr; <code>{}</code>",
            html_escape(diff.before_min_profile),
            html_escape(diff.after_min_profile)
        ),
        None,
    );
    let insn_delta = diff.after_instructions as i64 - diff.before_instructions as i64;
    write_card(
        &mut out,
        "Instructions",
        &format!(
            "{} &rarr; {}",
            diff.before_instructions, diff.after_instructions
        ),
        Some(&format!("delta: {insn_delta:+}")),
    );
    write_card(
        &mut out,
        "Feature Changes",
        &format!(
            "+{} / -{}",
            diff.added_features.len(),
            diff.removed_features.len()
        ),
        Some(&format!(
            "{} ignored addition(s)",
            diff.ignored_added_features.len()
        )),
    );
    out.push_str("</section>\n");

    if !diff.added_features.is_empty()
        || !diff.ignored_added_features.is_empty()
        || !diff.removed_features.is_empty()
    {
        out.push_str("<div class=\"pill-row\">\n");
        for &feat in &diff.added_features {
            let _ = writeln!(
                out,
                "<span class=\"badge badge-fail\">+ {}</span>",
                html_escape(feat.label())
            );
        }
        for &feat in &diff.ignored_added_features {
            let _ = writeln!(
                out,
                "<span class=\"badge badge-warn\">~ {} (ignored)</span>",
                html_escape(feat.label())
            );
        }
        for &feat in &diff.removed_features {
            let _ = writeln!(
                out,
                "<span class=\"badge badge-pass\">- {}</span>",
                html_escape(feat.label())
            );
        }
        out.push_str("</div>\n");
    }

    out.push_str("<h2>ISA Feature Deltas</h2>\n");
    out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
    out.push_str("<th>Feature</th><th>ID</th><th class=\"num\">Before</th><th class=\"num\">After</th><th class=\"num\">Delta</th><th>Status</th>");
    out.push_str("</tr></thead>\n<tbody>\n");
    for row in &diff.deltas {
        let (row_class, badge) = if diff.added_features.contains(&row.feature) {
            (
                " class=\"row-fail\"",
                "<span class=\"badge badge-fail\">ADDED</span>",
            )
        } else if diff.ignored_added_features.contains(&row.feature) {
            (
                " class=\"row-warn\"",
                "<span class=\"badge badge-warn\">IGNORED</span>",
            )
        } else if diff.removed_features.contains(&row.feature) {
            (
                " class=\"row-pass\"",
                "<span class=\"badge badge-pass\">REMOVED</span>",
            )
        } else if row.delta != 0 {
            ("", "<span class=\"badge badge-info\">changed</span>")
        } else {
            ("", "<span class=\"badge badge-muted\">same</span>")
        };
        let _ = writeln!(
            out,
            "<tr{row_class}><td>{}</td><td><code>{}</code></td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:+}</td><td>{badge}</td></tr>",
            html_escape(row.feature.label()),
            html_escape(row.feature.id()),
            row.before,
            row.after,
            row.delta,
        );
    }
    out.push_str("</tbody></table></div>\n");

    if let Some(ref added_map) = diff.added_by_symbol {
        write_diff_symbol_table(
            &mut out,
            "Added ISA Features by Symbol",
            added_map,
            "badge-fail",
        );
    }
    if let Some(ref removed_map) = diff.removed_by_symbol {
        if !removed_map.is_empty() {
            write_diff_symbol_table(
                &mut out,
                "Removed ISA Features by Symbol",
                removed_map,
                "badge-pass",
            );
        }
    }

    write_html_foot(&mut out);
    out
}

/// Renders a self-contained, zero-JavaScript, dark/light HTML report for a directory, batch, or
/// Universal/Fat slice diff.
pub fn render_dir_diff_html(report: &DirDiffReport) -> String {
    let mut out = String::with_capacity(12 * 1024);
    write_html_head(
        &mut out,
        &format!(
            "isa-audit Directory Diff: {} -> {}",
            report.before_dir, report.after_dir
        ),
    );

    let regressed = report.regressed_count();
    let improved = report.improved_count();
    let unchanged = report.unchanged_count();
    let header_badge = if report.has_regression() {
        "<span class=\"badge badge-fail\">REGRESSED</span>"
    } else if improved > 0 {
        "<span class=\"badge badge-pass\">IMPROVED</span>"
    } else {
        "<span class=\"badge badge-pass\">NO REGRESSION</span>"
    };

    out.push_str("<header><div>");
    out.push_str("<h1>isa-audit Directory Diff</h1>");
    let _ = writeln!(
        out,
        "<p class=\"subtitle\"><code>{}</code> &rarr; <code>{}</code></p></div>",
        html_escape(&report.before_dir),
        html_escape(&report.after_dir),
    );
    let _ = writeln!(out, "<div>{header_badge}</div></header>");

    out.push_str("<section class=\"cards\">\n");
    write_card(
        &mut out,
        "Matched Targets",
        &report.matched.len().to_string(),
        Some(&format!("{unchanged} unchanged")),
    );
    write_card(&mut out, "Regressed", &regressed.to_string(), None);
    write_card(&mut out, "Improved", &improved.to_string(), None);
    write_card(
        &mut out,
        "Unmatched Files",
        &format!(
            "+{} / -{}",
            report.added_files.len(),
            report.removed_files.len()
        ),
        Some(&format!(
            "{} skipped non-binary, {} excluded",
            report.skipped_non_elf, report.excluded
        )),
    );
    out.push_str("</section>\n");

    if !report.matched.is_empty() {
        out.push_str("<h2>Matched Targets</h2>\n");
        out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
        out.push_str("<th>Target</th><th>Arch</th><th>Profile</th><th>Added</th><th>Ignored</th><th>Removed</th><th>Status</th>");
        out.push_str("</tr></thead>\n<tbody>\n");
        for entry in &report.matched {
            let d = &entry.diff;
            let (row_class, badge) = if d.has_regression() {
                (
                    " class=\"row-fail\"",
                    "<span class=\"badge badge-fail\">REGRESSED</span>",
                )
            } else if d.is_improved() {
                (
                    " class=\"row-pass\"",
                    "<span class=\"badge badge-pass\">IMPROVED</span>",
                )
            } else if !d.ignored_added_features.is_empty() {
                (
                    " class=\"row-warn\"",
                    "<span class=\"badge badge-warn\">IGNORED</span>",
                )
            } else {
                ("", "<span class=\"badge badge-muted\">same</span>")
            };
            let format_pills = |set: &BTreeSet<IsaFeature>, cls: &str| -> String {
                if set.is_empty() {
                    "-".to_string()
                } else {
                    set.iter()
                        .map(|f| {
                            format!(
                                "<span class=\"badge {cls}\">{}</span>",
                                html_escape(f.label())
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                }
            };
            let _ = writeln!(
                out,
                "<tr{row_class}><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code> &rarr; <code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{badge}</td></tr>",
                html_escape(&entry.rel_path),
                html_escape(d.arch.as_str()),
                html_escape(d.before_min_profile),
                html_escape(d.after_min_profile),
                format_pills(&d.added_features, "badge-fail"),
                format_pills(&d.ignored_added_features, "badge-warn"),
                format_pills(&d.removed_features, "badge-pass"),
            );
        }
        out.push_str("</tbody></table></div>\n");
    }

    if !report.added_files.is_empty() {
        let _ = writeln!(
            out,
            "<h2>Added Targets ({})</h2>\n<ul class=\"file-list\">",
            report.added_files.len()
        );
        for rel in &report.added_files {
            let _ = writeln!(out, "<li><code>{}</code></li>", html_escape(rel));
        }
        out.push_str("</ul>\n");
    }

    if !report.removed_files.is_empty() {
        let _ = writeln!(
            out,
            "<h2>Removed Targets ({})</h2>\n<ul class=\"file-list\">",
            report.removed_files.len()
        );
        for rel in &report.removed_files {
            let _ = writeln!(out, "<li><code>{}</code></li>", html_escape(rel));
        }
        out.push_str("</ul>\n");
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
        out.push_str("<h2>Added ISA Features by Symbol</h2>\n");
        out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr>");
        out.push_str("<th>Target</th><th>Feature</th><th>Symbol</th><th class=\"num\">Count</th>");
        out.push_str("</tr></thead>\n<tbody>\n");
        for (rel, feat, s) in sym_rows {
            let sym_name = match &s.member {
                Some(m) => format!("{m}:{}", s.symbol),
                None => s.symbol.clone(),
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td><span class=\"badge badge-fail\">{}</span></td><td><code>{}</code></td><td class=\"num\">{}</td></tr>",
                html_escape(rel),
                html_escape(feat.label()),
                html_escape(&sym_name),
                s.count,
            );
        }
        out.push_str("</tbody></table></div>\n");
    }

    write_html_foot(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{FeatureDelta, SectionSummary};
    use crate::diff::DirDiffEntry;

    #[test]
    fn html_escape_neutralizes_xss_payloads_and_emits_zero_js_csp_friendly_document() {
        let xss = "<script>alert('x\"&')</script>";
        assert_eq!(
            html_escape(xss),
            "&lt;script&gt;alert(&#39;x&quot;&amp;&#39;)&lt;/script&gt;"
        );

        let report = AuditReport {
            path: format!("build/{xss}.elf"),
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
            feature_counts: BTreeMap::from([(IsaFeature::Baseline, 2), (IsaFeature::Fma3, 1)]),
            min_profile: "x86-64-v3",
            forbidden_policy: BTreeSet::from([IsaFeature::Fma3]),
            total_violations: 1,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: vec![Finding {
                member: Some("bad<img>.o".to_string()),
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd",
                section: ".text".to_string(),
                vaddr: 0x401000,
                file_offset: 0x1000,
                symbol: Some(xss.to_string()),
                symbol_offset: 0,
                bytes: vec![0xc4, 0xe2, 0x71, 0xa8, 0xc2],
            }],
            by_symbol: Some(vec![SymbolSummary {
                member: Some("bad<img>.o".to_string()),
                symbol: xss.to_string(),
                section: ".text".to_string(),
                min_profile: "x86-64-v3",
                feature_counts: BTreeMap::from([(IsaFeature::Fma3, 1)]),
                total_non_baseline: 1,
            }]),
            truncated_symbols: 0,
            feature_samples: Some(BTreeMap::from([(
                IsaFeature::Fma3,
                vec![FeatureSample {
                    member: Some("bad<img>.o".to_string()),
                    feature: IsaFeature::Fma3,
                    mnemonic: "vfmadd",
                    section: ".text".to_string(),
                    vaddr: 0x401000,
                    file_offset: 0x1000,
                    symbol: Some(xss.to_string()),
                    symbol_offset: 0,
                    bytes: vec![0xc4, 0xe2, 0x71, 0xa8, 0xc2],
                }],
            )])),
            show_bytes: true,
        };

        let html = render_html(&report, 10);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("prefers-color-scheme:dark"));
        assert!(
            !html.contains("<script>"),
            "HTML report must not contain raw <script>"
        );
        assert!(!html.contains("bad<img>.o"), "HTML must escape member tags");
        assert!(html.contains("&lt;script&gt;alert(&#39;x&quot;&amp;&#39;)&lt;/script&gt;"));
        assert!(html.contains("badge-fail"));
        assert!(html.contains("x86-64-v3"));
        assert!(html.contains("ISA Extension Sample Sites"));
        assert!(html.contains("c4e271a8c2"));
        assert!(html.contains("objdump -d --start-address=0x401000"));
        assert!(html.contains("Non-Baseline ISA Features by Symbol"));
        assert!(!html.contains('\u{2014}'));
        assert!(!html.contains('\u{2013}'));

        let batch = render_batch_html(std::slice::from_ref(&report), 1, 10);
        assert!(!batch.contains("<script>"));
        assert!(batch.contains("isa-audit Batch Report"));
        assert!(batch.contains("Aggregate ISA Feature Breakdown"));
        assert!(batch.contains("Non-Baseline ISA Features by Symbol"));
    }

    #[test]
    fn diff_and_dir_diff_html_highlight_added_removed_and_escape_paths() {
        let diff = DiffReport {
            arch: TargetArch::AArch64,
            before_path: "old/<before>.elf".to_string(),
            after_path: "new/<after>.elf".to_string(),
            before_min_profile: "armv8.1-a",
            after_min_profile: "neoverse-v1",
            before_instructions: 10,
            after_instructions: 12,
            deltas: vec![
                FeatureDelta {
                    feature: IsaFeature::ArmCrc32,
                    before: 2,
                    after: 0,
                    delta: -2,
                },
                FeatureDelta {
                    feature: IsaFeature::ArmSve,
                    before: 0,
                    after: 4,
                    delta: 4,
                },
            ],
            added_features: BTreeSet::from([IsaFeature::ArmSve]),
            ignored_added_features: BTreeSet::new(),
            removed_features: BTreeSet::from([IsaFeature::ArmCrc32]),
            added_by_symbol: Some(BTreeMap::from([(
                IsaFeature::ArmSve,
                vec![SymbolFeatureAttribution {
                    member: None,
                    symbol: "sve_<kern>".to_string(),
                    section: ".text".to_string(),
                    count: 4,
                }],
            )])),
            removed_by_symbol: Some(BTreeMap::from([(
                IsaFeature::ArmCrc32,
                vec![SymbolFeatureAttribution {
                    member: None,
                    symbol: "crc_old".to_string(),
                    section: ".text".to_string(),
                    count: 2,
                }],
            )])),
        };

        let html = render_diff_html(&diff);
        assert!(html.contains("REGRESSED"));
        assert!(html.contains("+ ARM-SVE"));
        assert!(html.contains("- ARM-CRC32"));
        assert!(html.contains("old/&lt;before&gt;.elf"));
        assert!(html.contains("sve_&lt;kern&gt;"));
        assert!(!html.contains("<before>"));
        assert!(!html.contains("<script"));

        let dir_diff = DirDiffReport {
            before_dir: "v1".to_string(),
            after_dir: "v2".to_string(),
            matched: vec![DirDiffEntry {
                rel_path: "bin/<app>".to_string(),
                diff,
            }],
            added_files: vec!["bin/<new>".to_string()],
            removed_files: vec!["bin/<old>".to_string()],
            skipped_non_elf: 1,
            excluded: 2,
        };
        let dir_html = render_dir_diff_html(&dir_diff);
        assert!(dir_html.contains("isa-audit Directory Diff"));
        assert!(dir_html.contains("bin/&lt;app&gt;"));
        assert!(dir_html.contains("bin/&lt;new&gt;"));
        assert!(dir_html.contains("bin/&lt;old&gt;"));
        assert!(!dir_html.contains("<app>"));
    }
}
