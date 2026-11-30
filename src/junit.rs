use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::analyzer::{AuditReport, FeatureSample, Finding};
use crate::diff::{DiffReport, DirDiffReport};
use crate::isa::IsaFeature;

/// Escapes text content for XML 1.0 and strips illegal XML 1.0 control characters.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes an XML 1.0 attribute value, encoding tabs/newlines as numeric character references
/// and stripping illegal XML 1.0 control characters.
pub fn xml_escape_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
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

fn write_property(out: &mut String, indent: &str, name: &str, value: &str) {
    let _ = writeln!(
        out,
        "{indent}<property name=\"{}\" value=\"{}\"/>",
        xml_escape_attr(name),
        xml_escape_attr(value)
    );
}

fn format_finding_line(f: &Finding) -> String {
    let loc = match &f.member {
        Some(m) => format!("{m}:{}", f.section),
        None => f.section.clone(),
    };
    let sym = match &f.symbol {
        Some(name) => format!(" in {name}+0x{:x}", f.symbol_offset),
        None => String::new(),
    };
    if f.bytes.is_empty() {
        format!(
            "[{}] {} at 0x{:x} (file 0x{:x}, {loc}{sym})",
            f.feature.label(),
            f.mnemonic,
            f.vaddr,
            f.file_offset
        )
    } else {
        format!(
            "[{}] {} at 0x{:x} (file 0x{:x}, {loc}{sym}) [{}]",
            f.feature.label(),
            f.mnemonic,
            f.vaddr,
            f.file_offset,
            hex_bytes_compact(&f.bytes)
        )
    }
}

fn format_sample_line(s: &FeatureSample, show_bytes: bool) -> String {
    let loc = match &s.member {
        Some(m) => format!("{m}:{}", s.section),
        None => s.section.clone(),
    };
    let sym = match &s.symbol {
        Some(name) => format!(" in {name}+0x{:x}", s.symbol_offset),
        None => String::new(),
    };
    if show_bytes && !s.bytes.is_empty() {
        format!(
            "sample [{}] {} at 0x{:x} (file 0x{:x}, {loc}{sym}) [{}]",
            s.feature.label(),
            s.mnemonic,
            s.vaddr,
            s.file_offset,
            hex_bytes_compact(&s.bytes)
        )
    } else {
        format!(
            "sample [{}] {} at 0x{:x} (file 0x{:x}, {loc}{sym})",
            s.feature.label(),
            s.mnemonic,
            s.vaddr,
            s.file_offset
        )
    }
}

fn non_baseline_summary(report: &AuditReport) -> String {
    let parts: Vec<String> = report
        .feature_counts
        .iter()
        .filter(|(f, _)| !f.is_baseline())
        .map(|(f, c)| format!("{}={c}", f.id()))
        .collect();
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

struct RenderedCase {
    classname: String,
    name: String,
    failure_type: Option<&'static str>,
    failure_message: Option<String>,
    failure_body: Option<String>,
    system_out: Option<String>,
}

fn build_audit_cases(report: &AuditReport) -> Vec<RenderedCase> {
    let classname = format!("isa-audit.{}", report.arch.as_str());

    // Archive reports expand into one testcase per scanned member (`archive.a(member.o)`).
    if !report.members_scanned.is_empty() {
        let mut cases = Vec::with_capacity(report.members_scanned.len() + 1);
        let mut member_failure_cases = 0usize;

        for member in &report.members_scanned {
            let member_findings: Vec<&Finding> = report
                .findings
                .iter()
                .filter(|f| f.member.as_deref() == Some(member.as_str()))
                .collect();
            let member_name = format!("{}({member})", report.path);

            let (failure_type, failure_message, failure_body) = if !member_findings.is_empty() {
                member_failure_cases += 1;
                let msg = format!(
                    "Found {} forbidden ISA finding(s) in {member_name} (archive min profile: {})",
                    member_findings.len(),
                    report.min_profile
                );
                let mut body = String::new();
                for f in &member_findings {
                    let _ = writeln!(body, "{}", format_finding_line(f));
                }
                if report.violations_truncated {
                    let _ = writeln!(
                        body,
                        "(detailed findings truncated; archive total violations: {})",
                        report.total_violations
                    );
                }
                (Some("IsaPolicyViolation"), Some(msg), Some(body))
            } else {
                (None, None, None)
            };

            let mut sys_out = format!(
                "arch={} min_profile={}",
                report.arch.as_str(),
                report.min_profile
            );
            if let Some(ref sym_list) = report.by_symbol {
                let mut member_feats: BTreeSet<&'static str> = BTreeSet::new();
                for s in sym_list {
                    if s.member.as_deref() == Some(member.as_str()) {
                        for &f in s.feature_counts.keys() {
                            member_feats.insert(f.id());
                        }
                    }
                }
                if !member_feats.is_empty() {
                    let joined: Vec<&str> = member_feats.into_iter().collect();
                    let _ = write!(sys_out, " extensions={}", joined.join(","));
                }
            }
            if let Some(ref sample_map) = report.feature_samples {
                for samples in sample_map.values() {
                    for s in samples {
                        if s.member.as_deref() == Some(member.as_str()) {
                            let _ =
                                write!(sys_out, "\n{}", format_sample_line(s, report.show_bytes));
                        }
                    }
                }
            }

            cases.push(RenderedCase {
                classname: classname.clone(),
                name: member_name,
                failure_type,
                failure_message,
                failure_body,
                system_out: Some(sys_out),
            });
        }

        // Guard against `--max-findings 0` with non-zero violations on an archive so failures >= 1.
        if !report.passed() && member_failure_cases == 0 {
            cases.push(RenderedCase {
                classname,
                name: report.path.clone(),
                failure_type: Some("IsaPolicyViolation"),
                failure_message: Some(format!(
                    "Found {} forbidden ISA instruction(s) in {} (detailed findings truncated)",
                    report.total_violations, report.path
                )),
                failure_body: Some(format!(
                    "arch={} min_profile={} total_violations={} extensions={}",
                    report.arch.as_str(),
                    report.min_profile,
                    report.total_violations,
                    non_baseline_summary(report)
                )),
                system_out: None,
            });
        }

        return cases;
    }

    let (failure_type, failure_message, failure_body) = if !report.passed() {
        let msg = format!(
            "Found {} forbidden ISA instruction(s) in {} (min profile: {})",
            report.total_violations, report.path, report.min_profile
        );
        let mut body = String::new();
        for f in &report.findings {
            let _ = writeln!(body, "{}", format_finding_line(f));
        }
        if report.violations_truncated {
            let _ = writeln!(
                body,
                "(showing {} of {} total violations)",
                report.findings.len(),
                report.total_violations
            );
        }
        if report.suppressed_violations > 0 {
            let _ = writeln!(
                body,
                "suppressed_violations={}",
                report.suppressed_violations
            );
        }
        if body.is_empty() {
            let _ = writeln!(
                body,
                "total_violations={} extensions={}",
                report.total_violations,
                non_baseline_summary(report)
            );
        }
        (Some("IsaPolicyViolation"), Some(msg), Some(body))
    } else {
        (None, None, None)
    };

    let mut sys_out = format!(
        "arch={} min_profile={} instructions={} extensions={}",
        report.arch.as_str(),
        report.min_profile,
        report.total_instructions,
        non_baseline_summary(report)
    );
    if report.suppressed_violations > 0 {
        let _ = write!(
            sys_out,
            " suppressed_violations={}",
            report.suppressed_violations
        );
    }
    if let Some(ref sample_map) = report.feature_samples {
        for samples in sample_map.values() {
            for s in samples {
                let _ = write!(sys_out, "\n{}", format_sample_line(s, report.show_bytes));
            }
        }
    }

    vec![RenderedCase {
        classname,
        name: report.path.clone(),
        failure_type,
        failure_message,
        failure_body,
        system_out: Some(sys_out),
    }]
}

fn write_testcase(out: &mut String, case: &RenderedCase) {
    let has_children = case.failure_message.is_some() || case.system_out.is_some();
    if !has_children {
        let _ = writeln!(
            out,
            "    <testcase classname=\"{}\" name=\"{}\"/>",
            xml_escape_attr(&case.classname),
            xml_escape_attr(&case.name)
        );
        return;
    }

    let _ = writeln!(
        out,
        "    <testcase classname=\"{}\" name=\"{}\">",
        xml_escape_attr(&case.classname),
        xml_escape_attr(&case.name)
    );
    if let (Some(ftype), Some(fmsg)) = (case.failure_type, case.failure_message.as_deref()) {
        if let Some(body) = case.failure_body.as_deref() {
            let _ = writeln!(
                out,
                "      <failure message=\"{}\" type=\"{}\">{}</failure>",
                xml_escape_attr(fmsg),
                xml_escape_attr(ftype),
                xml_escape(body.trim_end())
            );
        } else {
            let _ = writeln!(
                out,
                "      <failure message=\"{}\" type=\"{}\"/>",
                xml_escape_attr(fmsg),
                xml_escape_attr(ftype)
            );
        }
    }
    if let Some(sys_out) = case.system_out.as_deref() {
        let _ = writeln!(
            out,
            "      <system-out>{}</system-out>",
            xml_escape(sys_out)
        );
    }
    out.push_str("    </testcase>\n");
}

/// Renders a single binary or archive `AuditReport` as JUnit XML for CI test reporters
/// (GitLab CI, Jenkins, Azure DevOps, GitHub Actions).
pub fn render_junit(report: &AuditReport) -> String {
    let cases = build_audit_cases(report);
    let tests = cases.len();
    let failures = cases.iter().filter(|c| c.failure_message.is_some()).count();

    let mut out = String::with_capacity(1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"isa-audit\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"isa-audit\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    out.push_str("    <properties>\n");
    write_property(&mut out, "      ", "tool", "isa-audit");
    write_property(&mut out, "      ", "version", env!("CARGO_PKG_VERSION"));
    write_property(&mut out, "      ", "path", &report.path);
    write_property(&mut out, "      ", "arch", report.arch.as_str());
    write_property(&mut out, "      ", "min_profile", report.min_profile);
    write_property(
        &mut out,
        "      ",
        "instructions",
        &report.total_instructions.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "bytes_scanned",
        &report.total_bytes_scanned.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "total_violations",
        &report.total_violations.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "suppressed_violations",
        &report.suppressed_violations.to_string(),
    );
    if !report.members_scanned.is_empty() {
        write_property(
            &mut out,
            "      ",
            "members_scanned",
            &report.members_scanned.len().to_string(),
        );
    }
    out.push_str("    </properties>\n");
    for case in &cases {
        write_testcase(&mut out, case);
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

/// Renders an aggregated batch of `AuditReport`s (multi-file, recursive directory, or
/// Universal/Fat slices) as JUnit XML.
pub fn render_batch_junit(reports: &[AuditReport]) -> String {
    let mut cases: Vec<RenderedCase> = Vec::new();
    let mut arches: BTreeSet<&'static str> = BTreeSet::new();
    let mut total_instructions = 0u64;
    let mut total_violations = 0u64;
    let mut files_passed = 0usize;
    let mut files_failed = 0usize;

    for report in reports {
        arches.insert(report.arch.as_str());
        total_instructions += report.total_instructions;
        total_violations += report.total_violations;
        if report.passed() {
            files_passed += 1;
        } else {
            files_failed += 1;
        }
        cases.extend(build_audit_cases(report));
    }

    let arch_label = match arches.len() {
        0 => "none",
        1 => *arches.iter().next().unwrap(),
        _ => "mixed",
    };

    let tests = cases.len();
    let failures = cases.iter().filter(|c| c.failure_message.is_some()).count();

    let mut out = String::with_capacity(2048);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"isa-audit\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"isa-audit\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    out.push_str("    <properties>\n");
    write_property(&mut out, "      ", "tool", "isa-audit");
    write_property(&mut out, "      ", "version", env!("CARGO_PKG_VERSION"));
    write_property(&mut out, "      ", "arch", arch_label);
    write_property(
        &mut out,
        "      ",
        "files_audited",
        &reports.len().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "files_passed",
        &files_passed.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "files_failed",
        &files_failed.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "total_instructions",
        &total_instructions.to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "total_violations",
        &total_violations.to_string(),
    );
    out.push_str("    </properties>\n");
    for case in &cases {
        write_testcase(&mut out, case);
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

fn join_features(set: &BTreeSet<IsaFeature>) -> String {
    if set.is_empty() {
        return String::new();
    }
    set.iter().map(|f| f.id()).collect::<Vec<_>>().join(", ")
}

fn build_diff_case(name: String, diff: &DiffReport) -> RenderedCase {
    let classname = format!("isa-audit.diff.{}", diff.arch.as_str());
    let (failure_type, failure_message, failure_body) = if diff.has_regression() {
        let added_list = join_features(&diff.added_features);
        let msg = format!(
            "ISA regression detected in {name}: added {added_list} ({} -> {})",
            diff.before_min_profile, diff.after_min_profile
        );
        let mut body = format!(
            "arch={} profile={} -> {}\nadded_features={added_list}\n",
            diff.arch.as_str(),
            diff.before_min_profile,
            diff.after_min_profile
        );
        for d in &diff.deltas {
            if diff.added_features.contains(&d.feature) {
                let _ = writeln!(
                    body,
                    "+ {} ({}): {} -> {} (+{})",
                    d.feature.label(),
                    d.feature.id(),
                    d.before,
                    d.after,
                    d.delta
                );
            }
        }
        if let Some(ref sym_map) = diff.added_by_symbol {
            for (&feat, syms) in sym_map {
                for s in syms {
                    let loc = match &s.member {
                        Some(m) => format!("{m}:{}", s.symbol),
                        None => s.symbol.clone(),
                    };
                    let _ = writeln!(
                        body,
                        "  symbol [{}] {loc} ({}): +{}",
                        feat.label(),
                        s.section,
                        s.count
                    );
                }
            }
        }
        (Some("IsaRegression"), Some(msg), Some(body))
    } else {
        (None, None, None)
    };

    let removed = join_features(&diff.removed_features);
    let ignored = join_features(&diff.ignored_added_features);
    let mut sys_out = format!(
        "arch={} profile={} -> {} instructions={} -> {}",
        diff.arch.as_str(),
        diff.before_min_profile,
        diff.after_min_profile,
        diff.before_instructions,
        diff.after_instructions
    );
    if !ignored.is_empty() {
        let _ = write!(sys_out, " ignored_added={ignored}");
    }
    if !removed.is_empty() {
        let _ = write!(sys_out, " removed={removed}");
    }

    RenderedCase {
        classname,
        name,
        failure_type,
        failure_message,
        failure_body,
        system_out: Some(sys_out),
    }
}

/// Renders a single binary/archive/snapshot `DiffReport` as JUnit XML.
pub fn render_diff_junit(diff: &DiffReport) -> String {
    let case_name = format!("{} -> {}", diff.before_path, diff.after_path);
    let case = build_diff_case(case_name, diff);
    let failures = usize::from(case.failure_message.is_some());

    let mut out = String::with_capacity(1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"isa-audit-diff\" tests=\"1\" failures=\"{failures}\" errors=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"isa-audit-diff\" tests=\"1\" failures=\"{failures}\" errors=\"0\">"
    );
    out.push_str("    <properties>\n");
    write_property(&mut out, "      ", "tool", "isa-audit");
    write_property(&mut out, "      ", "version", env!("CARGO_PKG_VERSION"));
    write_property(&mut out, "      ", "arch", diff.arch.as_str());
    write_property(&mut out, "      ", "before", &diff.before_path);
    write_property(&mut out, "      ", "after", &diff.after_path);
    write_property(
        &mut out,
        "      ",
        "before_min_profile",
        diff.before_min_profile,
    );
    write_property(
        &mut out,
        "      ",
        "after_min_profile",
        diff.after_min_profile,
    );
    write_property(
        &mut out,
        "      ",
        "added_features",
        &join_features(&diff.added_features),
    );
    write_property(
        &mut out,
        "      ",
        "ignored_added_features",
        &join_features(&diff.ignored_added_features),
    );
    write_property(
        &mut out,
        "      ",
        "removed_features",
        &join_features(&diff.removed_features),
    );
    out.push_str("    </properties>\n");
    write_testcase(&mut out, &case);
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

/// Renders a directory-to-directory or batch-snapshot `DirDiffReport` as JUnit XML.
pub fn render_dir_diff_junit(report: &DirDiffReport) -> String {
    let cases: Vec<RenderedCase> = report
        .matched
        .iter()
        .map(|entry| build_diff_case(entry.rel_path.clone(), &entry.diff))
        .collect();
    let tests = cases.len();
    let failures = cases.iter().filter(|c| c.failure_message.is_some()).count();

    let mut out = String::with_capacity(2048);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"isa-audit-diff\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"isa-audit-diff\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">"
    );
    out.push_str("    <properties>\n");
    write_property(&mut out, "      ", "tool", "isa-audit");
    write_property(&mut out, "      ", "version", env!("CARGO_PKG_VERSION"));
    write_property(&mut out, "      ", "before", &report.before_dir);
    write_property(&mut out, "      ", "after", &report.after_dir);
    write_property(
        &mut out,
        "      ",
        "files_matched",
        &report.matched.len().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "files_regressed",
        &report.regressed_count().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "files_improved",
        &report.improved_count().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "files_unchanged",
        &report.unchanged_count().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "added_files",
        &report.added_files.len().to_string(),
    );
    write_property(
        &mut out,
        "      ",
        "removed_files",
        &report.removed_files.len().to_string(),
    );
    out.push_str("    </properties>\n");
    for case in &cases {
        write_testcase(&mut out, case);
    }
    out.push_str("  </testsuite>\n");
    out.push_str("</testsuites>\n");
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::diff::{diff_reports_with_options, DiffOptions, DirDiffEntry};
    use crate::isa::TargetArch;

    fn sample_report(path: &str, arch: TargetArch, violation: bool) -> AuditReport {
        let mut feature_counts = BTreeMap::new();
        feature_counts.insert(IsaFeature::Baseline, 8);
        feature_counts.insert(IsaFeature::Fma3, 1);
        let findings = if violation {
            vec![Finding {
                member: None,
                feature: IsaFeature::Fma3,
                mnemonic: "vfmadd213ps",
                section: ".text".to_string(),
                vaddr: 0x40_1004,
                file_offset: 0x44,
                symbol: Some("hot<fn>&\"x\"".to_string()),
                symbol_offset: 4,
                bytes: vec![0xc4, 0xe2, 0x71, 0xa8, 0xc2],
            }]
        } else {
            Vec::new()
        };
        AuditReport {
            path: path.to_string(),
            arch,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 16,
            total_instructions: 9,
            invalid_steps: 0,
            feature_counts,
            min_profile: "x86-64-v3",
            forbidden_policy: if violation {
                BTreeSet::from([IsaFeature::Fma3])
            } else {
                BTreeSet::new()
            },
            total_violations: u64::from(violation),
            suppressed_violations: 0,
            violations_truncated: false,
            findings,
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        }
    }

    #[test]
    fn xml_escape_sanitizes_entities_and_illegal_xml10_control_chars() {
        assert_eq!(
            xml_escape("a&b<c>d\"e'f\x00\x07\x1b\u{ffff}\n\t"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f\n\t"
        );
        assert_eq!(
            xml_escape_attr("line1\nline2\t\"&<>'\x01"),
            "line1&#10;line2&#9;&quot;&amp;&lt;&gt;&apos;"
        );
    }

    #[test]
    fn renders_single_archive_batch_and_diff_junit_xml_cleanly() {
        let failing = sample_report("dist/app<1>&'2'.elf\x00", TargetArch::X86_64, true);
        let xml = render_junit(&failing);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("tests=\"1\" failures=\"1\" errors=\"0\""));
        assert!(xml.contains("dist/app&lt;1&gt;&amp;&apos;2&apos;.elf"));
        assert!(!xml.contains('\0'));
        assert!(xml.contains("<failure message="));
        assert!(xml.contains("type=\"IsaPolicyViolation\""));
        assert!(xml.contains("hot&lt;fn&gt;&amp;&quot;x&quot;+0x4"));
        assert!(xml.contains("[c4e271a8c2]"));

        // Archive expands each member as `<archive>(<member>)`
        let mut ar = sample_report("libmath.a", TargetArch::X86_64, true);
        ar.members_scanned = vec!["base.o".to_string(), "fma.o".to_string()];
        ar.findings[0].member = Some("fma.o".to_string());
        let ar_xml = render_junit(&ar);
        assert!(ar_xml.contains("tests=\"2\" failures=\"1\" errors=\"0\""));
        assert!(ar_xml.contains("name=\"libmath.a(base.o)\""));
        assert!(ar_xml.contains("name=\"libmath.a(fma.o)\""));

        // Archive with max_findings=0 still records failure
        let mut ar_trunc = sample_report("libtrunc.a", TargetArch::X86_64, true);
        ar_trunc.members_scanned = vec!["a.o".to_string()];
        ar_trunc.findings.clear();
        ar_trunc.violations_truncated = true;
        let trunc_xml = render_junit(&ar_trunc);
        assert!(trunc_xml.contains("failures=\"1\""));

        // Batch JUnit
        let ok = sample_report("dist/clean.elf", TargetArch::X86_64, false);
        let batch_xml = render_batch_junit(&[ok.clone(), ar]);
        assert!(batch_xml.contains("tests=\"3\" failures=\"1\" errors=\"0\""));
        assert!(batch_xml.contains("name=\"files_audited\" value=\"2\""));

        // Diff + dir diff JUnit
        let mut before = sample_report("old.elf", TargetArch::X86_64, false);
        before.feature_counts.remove(&IsaFeature::Fma3);
        before.min_profile = "x86-64-v1";
        let diff = diff_reports_with_options(&before, &ok, &DiffOptions::default());
        let diff_xml = render_diff_junit(&diff);
        assert!(diff_xml.contains("tests=\"1\" failures=\"1\" errors=\"0\""));
        assert!(diff_xml.contains("type=\"IsaRegression\""));
        assert!(diff_xml.contains("fma3"));

        let dir_diff = DirDiffReport {
            before_dir: "v1".to_string(),
            after_dir: "v2".to_string(),
            matched: vec![DirDiffEntry {
                rel_path: "bin/app".to_string(),
                diff,
            }],
            added_files: Vec::new(),
            removed_files: Vec::new(),
            skipped_non_elf: 0,
            excluded: 0,
        };
        let dir_xml = render_dir_diff_junit(&dir_diff);
        assert!(dir_xml.contains("tests=\"1\" failures=\"1\" errors=\"0\""));
        assert!(dir_xml.contains("name=\"bin/app\""));
    }
}
