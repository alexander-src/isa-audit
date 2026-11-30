use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::analyzer::AuditReport;
use crate::isa::IsaFeature;
use crate::matrix::csv_escape;

/// Frequency entry in a fleet-wide minimum-profile histogram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileHistogramEntry {
    pub profile: String,
    pub binary_count: usize,
}

/// Frequency entry for a non-baseline ISA feature across a scanned fleet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureFrequencyEntry {
    pub feature: IsaFeature,
    pub binary_count: usize,
    pub total_instructions: u64,
}

/// Aggregated fleet summary computed from one or more `AuditReport`s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSummary {
    pub is_check: bool,
    pub passed: bool,
    pub total_binaries: usize,
    pub passed_binaries: usize,
    pub failed_binaries: usize,
    pub skipped_non_binary: usize,
    pub total_bytes_scanned: usize,
    pub total_instructions: u64,
    pub non_baseline_instructions: u64,
    pub total_violations: u64,
    pub suppressed_violations: u64,
    pub by_arch: BTreeMap<String, usize>,
    pub by_container: BTreeMap<String, usize>,
    pub profile_histogram: Vec<ProfileHistogramEntry>,
    pub feature_frequency: Vec<FeatureFrequencyEntry>,
}

impl FleetSummary {
    /// Aggregates one or more `AuditReport`s into a deterministic fleet summary.
    pub fn from_reports(
        reports: &[AuditReport],
        is_check: bool,
        skipped_non_binary: usize,
    ) -> Self {
        let total_binaries = reports.len();
        let passed_binaries = reports.iter().filter(|r| r.passed()).count();
        let failed_binaries = total_binaries - passed_binaries;
        let passed = failed_binaries == 0;

        let mut total_bytes_scanned = 0usize;
        let mut total_instructions = 0u64;
        let mut non_baseline_instructions = 0u64;
        let mut total_violations = 0u64;
        let mut suppressed_violations = 0u64;
        let mut by_arch: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_container: BTreeMap<String, usize> = BTreeMap::new();
        let mut profile_counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut feat_stats: BTreeMap<IsaFeature, (usize, u64)> = BTreeMap::new();

        for report in reports {
            total_bytes_scanned += report.total_bytes_scanned;
            total_instructions += report.total_instructions;
            total_violations += report.total_violations;
            suppressed_violations += report.suppressed_violations;

            *by_arch.entry(report.arch.as_str().to_string()).or_insert(0) += 1;
            *by_container
                .entry(report.container.to_string())
                .or_insert(0) += 1;
            *profile_counts.entry(report.min_profile).or_insert(0) += 1;

            for (&feat, &count) in &report.feature_counts {
                if feat.is_baseline() || count == 0 {
                    continue;
                }
                non_baseline_instructions += count;
                let entry = feat_stats.entry(feat).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += count;
            }
        }

        let mut profile_histogram: Vec<ProfileHistogramEntry> = profile_counts
            .into_iter()
            .map(|(profile, binary_count)| ProfileHistogramEntry {
                profile: profile.to_string(),
                binary_count,
            })
            .collect();
        profile_histogram.sort_by(|a, b| {
            b.binary_count
                .cmp(&a.binary_count)
                .then_with(|| a.profile.cmp(&b.profile))
        });

        let mut feature_frequency: Vec<FeatureFrequencyEntry> = feat_stats
            .into_iter()
            .map(
                |(feature, (binary_count, total_instructions))| FeatureFrequencyEntry {
                    feature,
                    binary_count,
                    total_instructions,
                },
            )
            .collect();
        feature_frequency.sort_by(|a, b| {
            b.binary_count
                .cmp(&a.binary_count)
                .then_with(|| b.total_instructions.cmp(&a.total_instructions))
                .then_with(|| a.feature.id().cmp(b.feature.id()))
        });

        Self {
            is_check,
            passed,
            total_binaries,
            passed_binaries,
            failed_binaries,
            skipped_non_binary,
            total_bytes_scanned,
            total_instructions,
            non_baseline_instructions,
            total_violations,
            suppressed_violations,
            by_arch,
            by_container,
            profile_histogram,
            feature_frequency,
        }
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn pct(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 * 100.0) / total as f64
    }
}

/// Renders a fleet summary in human-readable terminal format.
pub fn render_summary_text(summary: &FleetSummary, top_n: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit fleet summary:");
    if summary.is_check {
        let _ = writeln!(
            out,
            "  binaries scanned : {} ({} passed, {} failed, {} skipped non-binary)",
            summary.total_binaries,
            summary.passed_binaries,
            summary.failed_binaries,
            summary.skipped_non_binary
        );
        let status = if summary.passed { "PASS" } else { "FAIL" };
        if summary.suppressed_violations > 0 {
            let _ = writeln!(
                out,
                "  policy status    : {status} (violations: {}, suppressed: {})",
                summary.total_violations, summary.suppressed_violations
            );
        } else {
            let _ = writeln!(
                out,
                "  policy status    : {status} (violations: {})",
                summary.total_violations
            );
        }
    } else {
        let _ = writeln!(
            out,
            "  binaries scanned : {} ({} skipped non-binary)",
            summary.total_binaries, summary.skipped_non_binary
        );
    }
    let _ = writeln!(
        out,
        "  instructions     : {} total ({} non-baseline), {} bytes",
        summary.total_instructions, summary.non_baseline_instructions, summary.total_bytes_scanned
    );

    let _ = writeln!(out, "\nBy Architecture:");
    if summary.by_arch.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for (arch, count) in &summary.by_arch {
            let _ = writeln!(out, "  {:<18} {:>8}", arch, count);
        }
    }

    let _ = writeln!(out, "\nBy Container:");
    if summary.by_container.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for (container, count) in &summary.by_container {
            let _ = writeln!(out, "  {:<18} {:>8}", container, count);
        }
    }

    let _ = writeln!(out, "\nMinimum Profile Histogram:");
    if summary.profile_histogram.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for entry in &summary.profile_histogram {
            let _ = writeln!(
                out,
                "  {:<18} {:>8}  ({:5.1}%)",
                entry.profile,
                entry.binary_count,
                pct(entry.binary_count, summary.total_binaries)
            );
        }
    }

    if summary.feature_frequency.is_empty() {
        let _ = writeln!(out, "\nNon-Baseline ISA Feature Frequency: (none)");
    } else {
        let total = summary.feature_frequency.len();
        let shown = total.min(top_n);
        let _ = writeln!(
            out,
            "\nNon-Baseline ISA Feature Frequency (showing {shown} of {total}):"
        );
        let _ = writeln!(
            out,
            "  {:<18} {:>10} {:>12}",
            "FEATURE", "BINARIES", "INSNS"
        );
        let _ = writeln!(out, "  {}", "-".repeat(42));
        for entry in summary.feature_frequency.iter().take(shown) {
            let _ = writeln!(
                out,
                "  {:<18} {:>10} {:>12}",
                entry.feature.label(),
                entry.binary_count,
                entry.total_instructions
            );
        }
        let omitted = total.saturating_sub(shown);
        if omitted > 0 {
            let _ = writeln!(out, "  ... and {omitted} more features");
        }
    }

    out
}

/// Renders a fleet summary as strict RFC 8259 JSON.
pub fn render_summary_json(summary: &FleetSummary, feature_limit: Option<usize>) -> String {
    let command = if summary.is_check { "check" } else { "scan" };
    let total_feats = summary.feature_frequency.len();
    let shown_feats = feature_limit
        .map(|n| total_feats.min(n))
        .unwrap_or(total_feats);
    let truncated_features = total_feats.saturating_sub(shown_feats);

    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"summary\",");
    let _ = writeln!(out, "  \"command\": \"{command}\",");
    let _ = writeln!(out, "  \"passed\": {},", summary.passed);
    let _ = writeln!(out, "  \"total_binaries\": {},", summary.total_binaries);
    let _ = writeln!(out, "  \"passed_binaries\": {},", summary.passed_binaries);
    let _ = writeln!(out, "  \"failed_binaries\": {},", summary.failed_binaries);
    let _ = writeln!(
        out,
        "  \"skipped_non_binary\": {},",
        summary.skipped_non_binary
    );
    let _ = writeln!(
        out,
        "  \"total_bytes_scanned\": {},",
        summary.total_bytes_scanned
    );
    let _ = writeln!(
        out,
        "  \"total_instructions\": {},",
        summary.total_instructions
    );
    let _ = writeln!(
        out,
        "  \"non_baseline_instructions\": {},",
        summary.non_baseline_instructions
    );
    let _ = writeln!(out, "  \"total_violations\": {},", summary.total_violations);
    let _ = writeln!(
        out,
        "  \"suppressed_violations\": {},",
        summary.suppressed_violations
    );

    if summary.by_arch.is_empty() {
        out.push_str("  \"by_arch\": {},\n");
    } else {
        out.push_str("  \"by_arch\": {\n");
        let len = summary.by_arch.len();
        for (idx, (arch, count)) in summary.by_arch.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(out, "    {}: {}{comma}", json_escape(arch), count);
        }
        out.push_str("  },\n");
    }

    if summary.by_container.is_empty() {
        out.push_str("  \"by_container\": {},\n");
    } else {
        out.push_str("  \"by_container\": {\n");
        let len = summary.by_container.len();
        for (idx, (container, count)) in summary.by_container.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(out, "    {}: {}{comma}", json_escape(container), count);
        }
        out.push_str("  },\n");
    }

    if summary.profile_histogram.is_empty() {
        out.push_str("  \"profile_histogram\": [],\n");
    } else {
        out.push_str("  \"profile_histogram\": [\n");
        let len = summary.profile_histogram.len();
        for (idx, entry) in summary.profile_histogram.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"profile\": {}, \"binary_count\": {}}}{comma}",
                json_escape(&entry.profile),
                entry.binary_count
            );
        }
        out.push_str("  ],\n");
    }

    if shown_feats == 0 {
        out.push_str("  \"feature_frequency\": [],\n");
    } else {
        out.push_str("  \"feature_frequency\": [\n");
        for (idx, entry) in summary
            .feature_frequency
            .iter()
            .take(shown_feats)
            .enumerate()
        {
            let comma = if idx + 1 < shown_feats { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"feature\": {}, \"label\": {}, \"binary_count\": {}, \"total_instructions\": {}}}{comma}",
                json_escape(entry.feature.id()),
                json_escape(entry.feature.label()),
                entry.binary_count,
                entry.total_instructions
            );
        }
        out.push_str("  ],\n");
    }
    let _ = writeln!(out, "  \"truncated_features\": {truncated_features}");
    out.push_str("}\n");
    out
}

/// Renders a fleet summary as GitHub-flavored Markdown tables.
pub fn render_summary_markdown(summary: &FleetSummary, top_n: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit Fleet Summary\n");
    if summary.is_check {
        let status = if summary.passed { "PASS" } else { "FAIL" };
        let _ = writeln!(
            out,
            "- Binaries scanned: {} ({} passed, {} failed, {} skipped non-binary)",
            summary.total_binaries,
            summary.passed_binaries,
            summary.failed_binaries,
            summary.skipped_non_binary
        );
        if summary.suppressed_violations > 0 {
            let _ = writeln!(
                out,
                "- Policy status: **{status}** (violations: {}, suppressed: {})",
                summary.total_violations, summary.suppressed_violations
            );
        } else {
            let _ = writeln!(
                out,
                "- Policy status: **{status}** (violations: {})",
                summary.total_violations
            );
        }
    } else {
        let _ = writeln!(
            out,
            "- Binaries scanned: {} ({} skipped non-binary)",
            summary.total_binaries, summary.skipped_non_binary
        );
    }
    let _ = writeln!(
        out,
        "- Instructions: {} total ({} non-baseline), {} bytes",
        summary.total_instructions, summary.non_baseline_instructions, summary.total_bytes_scanned
    );

    let _ = writeln!(out, "\n#### By Architecture\n");
    if summary.by_arch.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        let _ = writeln!(out, "| Architecture | Binaries |");
        let _ = writeln!(out, "| --- | ---: |");
        for (arch, count) in &summary.by_arch {
            let _ = writeln!(out, "| `{arch}` | {count} |");
        }
    }

    let _ = writeln!(out, "\n#### By Container\n");
    if summary.by_container.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        let _ = writeln!(out, "| Container | Binaries |");
        let _ = writeln!(out, "| --- | ---: |");
        for (container, count) in &summary.by_container {
            let _ = writeln!(out, "| `{container}` | {count} |");
        }
    }

    let _ = writeln!(out, "\n#### Minimum Profile Histogram\n");
    if summary.profile_histogram.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        let _ = writeln!(out, "| Minimum Profile | Binaries | Share |");
        let _ = writeln!(out, "| --- | ---: | ---: |");
        for entry in &summary.profile_histogram {
            let _ = writeln!(
                out,
                "| `{}` | {} | {:.1}% |",
                entry.profile,
                entry.binary_count,
                pct(entry.binary_count, summary.total_binaries)
            );
        }
    }

    if summary.feature_frequency.is_empty() {
        let _ = writeln!(out, "\n#### Non-Baseline ISA Feature Frequency\n\n_None._");
    } else {
        let total = summary.feature_frequency.len();
        let shown = total.min(top_n);
        let _ = writeln!(
            out,
            "\n#### Non-Baseline ISA Feature Frequency (showing {shown} of {total})\n"
        );
        let _ = writeln!(out, "| Feature | Binaries | Instructions |");
        let _ = writeln!(out, "| --- | ---: | ---: |");
        for entry in summary.feature_frequency.iter().take(shown) {
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                entry.feature.label(),
                entry.binary_count,
                entry.total_instructions
            );
        }
        let omitted = total.saturating_sub(shown);
        if omitted > 0 {
            let _ = writeln!(out, "\n_... and {omitted} more features_");
        }
    }

    out
}

/// Renders a fleet summary as strict RFC 4180 CSV (`section,key,count,instructions`).
pub fn render_summary_csv(summary: &FleetSummary, feature_limit: Option<usize>) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("section,key,count,instructions\n");
    let _ = writeln!(
        out,
        "totals,binaries_scanned,{},{}",
        summary.total_binaries, summary.total_instructions
    );
    let _ = writeln!(
        out,
        "totals,non_baseline_insns,{},{}",
        summary.total_binaries, summary.non_baseline_instructions
    );
    if summary.is_check {
        let _ = writeln!(out, "totals,passed_binaries,{},0", summary.passed_binaries);
        let _ = writeln!(out, "totals,failed_binaries,{},0", summary.failed_binaries);
        let _ = writeln!(out, "totals,violations,{},0", summary.total_violations);
    }
    for (arch, count) in &summary.by_arch {
        let _ = writeln!(out, "arch,{},{},0", csv_escape(arch), count);
    }
    for (container, count) in &summary.by_container {
        let _ = writeln!(out, "container,{},{},0", csv_escape(container), count);
    }
    for entry in &summary.profile_histogram {
        let _ = writeln!(
            out,
            "profile,{},{},0",
            csv_escape(&entry.profile),
            entry.binary_count
        );
    }
    let total_feats = summary.feature_frequency.len();
    let shown_feats = feature_limit
        .map(|n| total_feats.min(n))
        .unwrap_or(total_feats);
    for entry in summary.feature_frequency.iter().take(shown_feats) {
        let _ = writeln!(
            out,
            "feature,{},{},{}",
            csv_escape(entry.feature.id()),
            entry.binary_count,
            entry.total_instructions
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::isa::TargetArch;

    fn sample_report(
        path: &str,
        arch: TargetArch,
        container: &'static str,
        min_profile: &'static str,
        feats: &[(IsaFeature, u64)],
        violations: u64,
    ) -> AuditReport {
        let feature_counts: BTreeMap<IsaFeature, u64> = feats.iter().copied().collect();
        let total_instructions: u64 = feature_counts.values().sum();
        AuditReport {
            path: path.to_string(),
            arch,
            container,
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 64,
            total_instructions,
            invalid_steps: 0,
            feature_counts,
            min_profile,
            forbidden_policy: if violations > 0 {
                BTreeSet::from([IsaFeature::Fma3])
            } else {
                BTreeSet::new()
            },
            total_violations: violations,
            suppressed_violations: 0,
            violations_truncated: false,
            findings: Vec::new(),
            by_symbol: None,
            truncated_symbols: 0,
            feature_samples: None,
            show_bytes: false,
        }
    }

    #[test]
    fn fleet_summary_sorts_profile_histogram_and_feature_frequency_deterministically() {
        let reports = vec![
            sample_report(
                "a.elf",
                TargetArch::X86_64,
                "elf64",
                "x86-64-v3",
                &[
                    (IsaFeature::Baseline, 10),
                    (IsaFeature::Avx, 4),
                    (IsaFeature::Fma3, 2),
                ],
                2,
            ),
            sample_report(
                "b.a",
                TargetArch::X86_64,
                "archive",
                "x86-64-v3",
                &[
                    (IsaFeature::Baseline, 8),
                    (IsaFeature::Avx, 3),
                    (IsaFeature::Avx2, 5),
                ],
                0,
            ),
            sample_report(
                "c.elf",
                TargetArch::AArch64,
                "elf64",
                "armv8.1-a",
                &[(IsaFeature::Armv8Base, 6), (IsaFeature::ArmLse, 2)],
                0,
            ),
            sample_report(
                "d.elf",
                TargetArch::RiscV64,
                "elf64",
                "rva22u64",
                &[(IsaFeature::RiscvBase, 4), (IsaFeature::RiscvZba, 2)],
                0,
            ),
        ];

        let summary = FleetSummary::from_reports(&reports, true, 3);
        assert!(!summary.passed);
        assert_eq!(summary.total_binaries, 4);
        assert_eq!(summary.passed_binaries, 3);
        assert_eq!(summary.failed_binaries, 1);
        assert_eq!(summary.skipped_non_binary, 3);
        assert_eq!(summary.total_instructions, 46);
        assert_eq!(summary.non_baseline_instructions, 18);
        assert_eq!(summary.total_violations, 2);

        // Histogram: x86-64-v3 (2) first, then armv8.1-a (1) before rva22u64 (1) alphabetically
        let hist: Vec<(&str, usize)> = summary
            .profile_histogram
            .iter()
            .map(|e| (e.profile.as_str(), e.binary_count))
            .collect();
        assert_eq!(
            hist,
            vec![("x86-64-v3", 2), ("armv8.1-a", 1), ("rva22u64", 1)]
        );

        // Feature frequency: avx (2 bins, 7 insns), avx2 (1 bin, 5 insns), then tied (1 bin, 2 insns) sorted alphabetically by id
        let freqs: Vec<(&str, usize, u64)> = summary
            .feature_frequency
            .iter()
            .map(|e| (e.feature.id(), e.binary_count, e.total_instructions))
            .collect();
        assert_eq!(
            freqs,
            vec![
                ("avx", 2, 7),
                ("avx2", 1, 5),
                ("arm-lse", 1, 2),
                ("fma3", 1, 2),
                ("rv-zba", 1, 2),
            ]
        );

        let text = render_summary_text(&summary, 2);
        assert!(text.contains("binaries scanned : 4 (3 passed, 1 failed, 3 skipped non-binary)"));
        assert!(text.contains("policy status    : FAIL (violations: 2)"));
        assert!(text.contains("Non-Baseline ISA Feature Frequency (showing 2 of 5):"));
        assert!(text.contains("... and 3 more features"));

        let md = render_summary_markdown(&summary, 2);
        assert!(md.contains("- Policy status: **FAIL** (violations: 2)"));
        assert!(md.contains("_... and 3 more features_"));

        let json = render_summary_json(&summary, Some(2));
        assert!(json.contains("\"mode\": \"summary\""));
        assert!(json.contains("\"truncated_features\": 3"));

        let csv = render_summary_csv(&summary, Some(2));
        assert!(csv.starts_with("section,key,count,instructions\n"));
        assert!(csv.contains("profile,x86-64-v3,2,0\n"));
        assert!(csv.contains("feature,avx,2,7\n"));
        assert!(csv.contains("feature,avx2,1,5\n"));
        assert!(!csv.contains("feature,fma3,"));
    }
}
