use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr;

use crate::analyzer::MatrixScanTarget;
use crate::config::{CustomProfile, PolicyConfig};
use crate::html::html_escape;
use crate::isa::{IsaFeature, TargetArch, TargetProfile};

/// Color theme for HTML compatibility matrix output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HtmlTheme {
    #[default]
    Auto,
    Dark,
    Light,
}

impl HtmlTheme {
    /// Canonical lowercase theme identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            HtmlTheme::Auto => "auto",
            HtmlTheme::Dark => "dark",
            HtmlTheme::Light => "light",
        }
    }
}

impl FromStr for HtmlTheme {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(HtmlTheme::Auto),
            "dark" => Ok(HtmlTheme::Dark),
            "light" => Ok(HtmlTheme::Light),
            other => Err(format!(
                "unsupported --theme '{other}' (expected auto, dark, or light)"
            )),
        }
    }
}

/// A resolved profile specification (built-in or custom) evaluated in `isa-audit matrix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixProfileSpec {
    pub id: String,
    pub arch: TargetArch,
    pub is_custom: bool,
    pub description: String,
    pub allowed_features: BTreeSet<IsaFeature>,
}

impl MatrixProfileSpec {
    /// Builds a matrix profile specification from a built-in `TargetProfile`.
    pub fn from_builtin(profile: TargetProfile) -> Self {
        Self {
            id: profile.id().to_string(),
            arch: profile.arch(),
            is_custom: false,
            description: profile.description().to_string(),
            allowed_features: profile.allowed_features(),
        }
    }

    /// Builds a matrix profile specification from a custom `[profiles.<name>]` definition.
    pub fn from_custom(profile: &CustomProfile) -> Self {
        Self {
            id: profile.name.clone(),
            arch: profile.arch,
            is_custom: true,
            description: profile.description.clone(),
            allowed_features: profile.allowed_features.clone(),
        }
    }
}

/// Parses comma-separated `--profiles` arguments against built-in profiles and custom config profiles.
pub fn resolve_matrix_profiles(
    raw_lists: &[String],
    cfg: &PolicyConfig,
) -> Result<Vec<MatrixProfileSpec>, String> {
    let mut specs = Vec::new();
    let mut seen: BTreeSet<(TargetArch, String)> = BTreeSet::new();

    for raw in raw_lists {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let spec = if let Ok(builtin) = TargetProfile::from_str(trimmed) {
                MatrixProfileSpec::from_builtin(builtin)
            } else if let Some(custom) = cfg.get_custom_profile(trimmed) {
                MatrixProfileSpec::from_custom(custom)
            } else {
                return Err(TargetProfile::from_str(trimmed).unwrap_err());
            };
            if seen.insert((spec.arch, spec.id.clone())) {
                specs.push(spec);
            }
        }
    }

    if specs.is_empty() {
        return Err("--profiles list cannot be empty".to_string());
    }
    Ok(specs)
}

/// Compatibility evaluation of one binary against a single profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixCell {
    pub profile_id: String,
    pub is_custom: bool,
    pub compatible: bool,
    /// Un-suppressed non-baseline features disallowed by this profile, with instruction counts.
    pub blocking_features: BTreeMap<IsaFeature, u64>,
    pub blocking_instructions: u64,
}

/// Single-pass compatibility matrix result for one binary (or Universal/Fat slice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixEntry {
    pub path: String,
    pub arch: TargetArch,
    pub total_instructions: u64,
    pub total_bytes_scanned: usize,
    pub members_scanned: Vec<String>,
    /// Un-suppressed non-baseline ISA features observed during the single decode pass.
    pub effective_features: BTreeMap<IsaFeature, u64>,
    /// Total non-baseline instructions exempted by `--allow-symbol` / `--ignore-ifunc`.
    pub suppressed_instructions: u64,
    /// Lowest-tier built-in profile for `arch` that passes (`None` -> `"none"` if exceeded).
    pub minimum_profile: Option<&'static str>,
    pub cells: Vec<MatrixCell>,
}

impl MatrixEntry {
    /// Returns the display string for `minimum_profile` (`"none"` when unsupported).
    pub fn minimum_profile_str(&self) -> &'static str {
        self.minimum_profile.unwrap_or("none")
    }

    /// Number of compatible profiles evaluated for this binary.
    pub fn compatible_count(&self) -> usize {
        self.cells.iter().filter(|c| c.compatible).count()
    }
}

/// Aggregated multi-profile compatibility matrix across one or more audited binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixReport {
    pub entries: Vec<MatrixEntry>,
    pub skipped_non_elf: usize,
}

/// Computes the lowest-tier built-in profile supporting every effective non-baseline feature.
pub fn compute_minimum_profile(
    arch: TargetArch,
    effective_features: &BTreeMap<IsaFeature, u64>,
) -> Option<&'static str> {
    for &profile in TargetProfile::for_arch(arch) {
        let allowed = profile.allowed_features();
        if effective_features
            .iter()
            .filter(|(_, &cnt)| cnt > 0)
            .all(|(feat, _)| allowed.contains(feat))
        {
            return Some(profile.id());
        }
    }
    None
}

/// Evaluates single-pass scan targets against all applicable built-in and custom profiles.
pub fn evaluate_matrix(
    targets: &[MatrixScanTarget],
    explicit_profiles: Option<&[MatrixProfileSpec]>,
    custom_profiles: &[CustomProfile],
    skipped_non_elf: usize,
) -> Result<MatrixReport, String> {
    let mut entries = Vec::with_capacity(targets.len());

    for target in targets {
        let arch = target.report.arch;
        let profiles: Vec<MatrixProfileSpec> = match explicit_profiles {
            Some(explicit) => {
                let matching: Vec<MatrixProfileSpec> = explicit
                    .iter()
                    .filter(|p| p.arch == arch)
                    .cloned()
                    .collect();
                if matching.is_empty() {
                    let req: Vec<&str> = explicit.iter().map(|p| p.id.as_str()).collect();
                    return Err(format!(
                        "none of the requested --profiles ({}) match {arch} binary '{}'",
                        req.join(", "),
                        target.report.path
                    ));
                }
                matching
            }
            None => {
                let mut all: Vec<MatrixProfileSpec> = TargetProfile::for_arch(arch)
                    .iter()
                    .copied()
                    .map(MatrixProfileSpec::from_builtin)
                    .collect();
                for custom in custom_profiles {
                    if custom.arch == arch {
                        all.push(MatrixProfileSpec::from_custom(custom));
                    }
                }
                all
            }
        };

        let minimum_profile = compute_minimum_profile(arch, &target.effective_features);
        let mut cells = Vec::with_capacity(profiles.len());
        for spec in &profiles {
            let mut blocking_features = BTreeMap::new();
            let mut blocking_instructions = 0u64;
            for (&feat, &count) in &target.effective_features {
                if count > 0 && !spec.allowed_features.contains(&feat) {
                    blocking_features.insert(feat, count);
                    blocking_instructions += count;
                }
            }
            cells.push(MatrixCell {
                profile_id: spec.id.clone(),
                is_custom: spec.is_custom,
                compatible: blocking_features.is_empty(),
                blocking_features,
                blocking_instructions,
            });
        }

        entries.push(MatrixEntry {
            path: target.report.path.clone(),
            arch,
            total_instructions: target.report.total_instructions,
            total_bytes_scanned: target.report.total_bytes_scanned,
            members_scanned: target.report.members_scanned.clone(),
            effective_features: target.effective_features.clone(),
            suppressed_instructions: target.suppressed_instructions,
            minimum_profile,
            cells,
        });
    }

    Ok(MatrixReport {
        entries,
        skipped_non_elf,
    })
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
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn md_code_span(s: &str) -> String {
    let sanitized = s.replace('\r', "").replace('\n', " ").replace('|', "\\|");
    let mut max_ticks = 0usize;
    let mut cur = 0usize;
    for ch in sanitized.chars() {
        if ch == '`' {
            cur += 1;
            max_ticks = max_ticks.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_ticks + 1);
    if sanitized.starts_with('`') || sanitized.ends_with('`') {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

fn format_feature_counts(map: &BTreeMap<IsaFeature, u64>) -> String {
    if map.is_empty() {
        return "none".to_string();
    }
    map.iter()
        .map(|(f, c)| format!("{} ({c})", f.id()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_single_entry_text(out: &mut String, entry: &MatrixEntry) {
    let _ = writeln!(out, "isa-audit compatibility matrix: {}", entry.path);
    let _ = writeln!(out, "  arch            : {}", entry.arch);
    let _ = writeln!(
        out,
        "  instructions    : {} ({} bytes)",
        entry.total_instructions, entry.total_bytes_scanned
    );
    if !entry.members_scanned.is_empty() {
        let _ = writeln!(out, "  archive members : {}", entry.members_scanned.len());
    }
    let _ = writeln!(out, "  minimum profile : {}", entry.minimum_profile_str());
    if entry.suppressed_instructions > 0 {
        let _ = writeln!(
            out,
            "  suppressed      : {} non-baseline instruction(s) exempted",
            entry.suppressed_instructions
        );
    }
    let _ = writeln!(
        out,
        "  extensions      : {}",
        format_feature_counts(&entry.effective_features)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "{:<20} {:<8} BLOCKING FEATURES", "PROFILE", "STATUS");
    let _ = writeln!(out, "{}", "-".repeat(74));

    let mut has_custom = false;
    for cell in &entry.cells {
        let label = if cell.is_custom {
            has_custom = true;
            format!("{}*", cell.profile_id)
        } else {
            cell.profile_id.clone()
        };
        if cell.compatible {
            let _ = writeln!(out, "{:<20} {:<8} -", label, "PASS");
        } else {
            let _ = writeln!(
                out,
                "{:<20} {:<8} {} [{} insns]",
                label,
                "FAIL",
                format_feature_counts(&cell.blocking_features),
                cell.blocking_instructions
            );
        }
    }
    if has_custom {
        let _ = writeln!(out, "\n* custom profile from config file");
    }
}

/// Renders a human-readable terminal compatibility matrix report.
pub fn render_matrix_text(report: &MatrixReport) -> String {
    let mut out = String::new();
    if report.entries.is_empty() {
        let _ = writeln!(
            out,
            "isa-audit compatibility matrix: 0 binaries audited (skipped {} non-auditable files)",
            report.skipped_non_elf
        );
        return out;
    }

    if report.entries.len() == 1 {
        render_single_entry_text(&mut out, &report.entries[0]);
        return out;
    }

    let _ = writeln!(
        out,
        "isa-audit compatibility matrix ({} binaries audited, {} non-auditable skipped)\n",
        report.entries.len(),
        report.skipped_non_elf
    );
    let _ = writeln!(
        out,
        "{:<34} {:<9} {:<16} {:<10} FAILING PROFILES",
        "BINARY", "ARCH", "MIN PROFILE", "COMPAT"
    );
    let _ = writeln!(out, "{}", "-".repeat(92));
    for entry in &report.entries {
        let compat = format!("{}/{}", entry.compatible_count(), entry.cells.len());
        let failing: Vec<&str> = entry
            .cells
            .iter()
            .filter(|c| !c.compatible)
            .map(|c| c.profile_id.as_str())
            .collect();
        let failing_str = if failing.is_empty() {
            "-".to_string()
        } else {
            failing.join(", ")
        };
        let _ = writeln!(
            out,
            "{:<34} {:<9} {:<16} {:<10} {}",
            entry.path,
            entry.arch.as_str(),
            entry.minimum_profile_str(),
            compat,
            failing_str
        );
    }

    for entry in &report.entries {
        out.push('\n');
        render_single_entry_text(&mut out, entry);
    }
    out
}

/// Renders the compatibility matrix as strict RFC 8259 JSON.
pub fn render_matrix_json(report: &MatrixReport) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"matrix\",");
    let _ = writeln!(out, "  \"files_audited\": {},", report.entries.len());
    let _ = writeln!(out, "  \"skipped_non_elf\": {},", report.skipped_non_elf);
    out.push_str("  \"entries\": [\n");

    for (e_idx, entry) in report.entries.iter().enumerate() {
        let e_comma = if e_idx + 1 < report.entries.len() {
            ","
        } else {
            ""
        };
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"path\": {},", json_escape(&entry.path));
        let _ = writeln!(out, "      \"arch\": {},", json_escape(entry.arch.as_str()));
        let _ = writeln!(
            out,
            "      \"total_instructions\": {},",
            entry.total_instructions
        );
        let _ = writeln!(
            out,
            "      \"total_bytes_scanned\": {},",
            entry.total_bytes_scanned
        );
        out.push_str("      \"members_scanned\": [");
        for (m_idx, m) in entry.members_scanned.iter().enumerate() {
            if m_idx > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(m));
        }
        out.push_str("],\n");
        let _ = writeln!(
            out,
            "      \"suppressed_instructions\": {},",
            entry.suppressed_instructions
        );
        let _ = writeln!(
            out,
            "      \"minimum_profile\": {},",
            json_escape(entry.minimum_profile_str())
        );

        out.push_str("      \"effective_features\": {");
        for (f_idx, (feat, count)) in entry.effective_features.iter().enumerate() {
            if f_idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "{}: {count}", json_escape(feat.id()));
        }
        out.push_str("},\n");

        out.push_str("      \"profiles\": [\n");
        for (c_idx, cell) in entry.cells.iter().enumerate() {
            let c_comma = if c_idx + 1 < entry.cells.len() {
                ","
            } else {
                ""
            };
            out.push_str("        {");
            let _ = write!(
                out,
                "\"id\": {}, \"custom\": {}, \"compatible\": {}, \"blocking_instructions\": {}, \"blocking_features\": {{",
                json_escape(&cell.profile_id),
                cell.is_custom,
                cell.compatible,
                cell.blocking_instructions
            );
            for (b_idx, (feat, count)) in cell.blocking_features.iter().enumerate() {
                if b_idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{}: {count}", json_escape(feat.id()));
            }
            let _ = writeln!(out, "}}}}{c_comma}");
        }
        out.push_str("      ]\n");
        let _ = writeln!(out, "    }}{e_comma}");
    }

    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Escapes a single CSV field strictly per RFC 4180.
///
/// Fields containing `,`, `"`, `\n`, or `\r` are enclosed in double quotes with internal
/// double quotes doubled (`""`).
pub fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

/// Renders the compatibility matrix as strict RFC 4180 CSV (`path,arch,minimum_profile,...`).
///
/// Each profile column holds `PASS`, `FAIL:<feat>(<count>);...`, or `N/A` when a profile
/// belongs to another architecture during a mixed-architecture sweep.
pub fn render_matrix_csv(report: &MatrixReport) -> String {
    let mut columns: Vec<String> = Vec::new();
    let mut seen_cols: BTreeSet<String> = BTreeSet::new();
    for entry in &report.entries {
        for cell in &entry.cells {
            if seen_cols.insert(cell.profile_id.clone()) {
                columns.push(cell.profile_id.clone());
            }
        }
    }

    let mut out = String::with_capacity(512 + report.entries.len() * 128);
    out.push_str("path,arch,minimum_profile,instructions,suppressed_instructions");
    for col in &columns {
        out.push(',');
        out.push_str(&csv_escape(col));
    }
    out.push('\n');

    for entry in &report.entries {
        let cell_map: BTreeMap<&str, &MatrixCell> = entry
            .cells
            .iter()
            .map(|c| (c.profile_id.as_str(), c))
            .collect();
        let _ = write!(
            out,
            "{},{},{},{},{}",
            csv_escape(&entry.path),
            csv_escape(entry.arch.as_str()),
            csv_escape(entry.minimum_profile_str()),
            entry.total_instructions,
            entry.suppressed_instructions
        );
        for col in &columns {
            out.push(',');
            match cell_map.get(col.as_str()) {
                Some(cell) if cell.compatible => out.push_str("PASS"),
                Some(cell) => {
                    let blockers = cell
                        .blocking_features
                        .iter()
                        .map(|(f, c)| format!("{}({c})", f.id()))
                        .collect::<Vec<_>>()
                        .join(";");
                    let value = format!("FAIL:{blockers}");
                    out.push_str(&csv_escape(&value));
                }
                None => out.push_str("N/A"),
            }
        }
        out.push('\n');
    }

    out
}

/// Renders the compatibility matrix as GitHub-flavored Markdown.
pub fn render_matrix_markdown(report: &MatrixReport) -> String {
    let mut out = String::new();
    if report.entries.is_empty() {
        let _ = writeln!(out, "### isa-audit Compatibility Matrix\n");
        let _ = writeln!(
            out,
            "No auditable binaries found ({} non-auditable files skipped).",
            report.skipped_non_elf
        );
        return out;
    }

    if report.entries.len() == 1 {
        let entry = &report.entries[0];
        let _ = writeln!(
            out,
            "### isa-audit Compatibility Matrix: {}\n",
            md_code_span(&entry.path)
        );
        let _ = writeln!(
            out,
            "- Architecture: `{}`\n- Minimum built-in profile: `{}`\n- Instructions scanned: {} ({} bytes)\n- Active extensions: {}",
            entry.arch.as_str(),
            entry.minimum_profile_str(),
            entry.total_instructions,
            entry.total_bytes_scanned,
            if entry.effective_features.is_empty() {
                "none".to_string()
            } else {
                entry
                    .effective_features
                    .iter()
                    .map(|(f, c)| format!("`{}` ({c})", f.id()))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
        if entry.suppressed_instructions > 0 {
            let _ = writeln!(
                out,
                "- Suppressed instructions: {}",
                entry.suppressed_instructions
            );
        }
        let _ = writeln!(
            out,
            "\n| Profile | Kind | Status | Blocking Features | Blocking Insns |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | ---: |");
        for cell in &entry.cells {
            let kind = if cell.is_custom { "custom" } else { "built-in" };
            let status = if cell.compatible { "PASS" } else { "FAIL" };
            let blockers = if cell.blocking_features.is_empty() {
                "-".to_string()
            } else {
                cell.blocking_features
                    .iter()
                    .map(|(f, c)| format!("`{}` ({c})", f.id()))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | {kind} | **{status}** | {blockers} | {} |",
                md_code_span(&cell.profile_id),
                cell.blocking_instructions
            );
        }
        return out;
    }

    let _ = writeln!(out, "### isa-audit Compatibility Matrix\n");
    let _ = writeln!(
        out,
        "Audited **{}** binaries ({} non-auditable skipped).\n",
        report.entries.len(),
        report.skipped_non_elf
    );

    // Group entries by architecture so each matrix table has consistent profile columns.
    let mut by_arch: BTreeMap<TargetArch, Vec<&MatrixEntry>> = BTreeMap::new();
    for entry in &report.entries {
        by_arch.entry(entry.arch).or_default().push(entry);
    }

    for (arch, group) in &by_arch {
        let _ = writeln!(out, "#### {}\n", arch.as_str());
        let cols: Vec<&str> = group[0]
            .cells
            .iter()
            .map(|c| c.profile_id.as_str())
            .collect();
        out.push_str("| Binary | Min Profile |");
        for col in &cols {
            let _ = write!(out, " {} |", md_code_span(col));
        }
        out.push('\n');
        out.push_str("| --- | --- |");
        for _ in &cols {
            out.push_str(" :---: |");
        }
        out.push('\n');

        for entry in group {
            let _ = write!(
                out,
                "| {} | `{}` |",
                md_code_span(&entry.path),
                entry.minimum_profile_str()
            );
            for cell in &entry.cells {
                if cell.compatible {
                    out.push_str(" PASS |");
                } else {
                    let _ = write!(out, " FAIL ({}) |", cell.blocking_features.len());
                }
            }
            out.push('\n');
        }
        out.push('\n');
    }

    // Blocking details table for all failing cells
    let mut failing_rows: Vec<(&MatrixEntry, &MatrixCell)> = Vec::new();
    for entry in &report.entries {
        for cell in &entry.cells {
            if !cell.compatible {
                failing_rows.push((entry, cell));
            }
        }
    }
    if !failing_rows.is_empty() {
        let _ = writeln!(out, "#### Blocking Features\n");
        let _ = writeln!(
            out,
            "| Binary | Profile | Blocking Features | Blocking Insns |"
        );
        let _ = writeln!(out, "| --- | --- | --- | ---: |");
        for (entry, cell) in failing_rows {
            let blockers = cell
                .blocking_features
                .iter()
                .map(|(f, c)| format!("`{}` ({c})", f.id()))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "| {} | {} | {blockers} | {} |",
                md_code_span(&entry.path),
                md_code_span(&cell.profile_id),
                cell.blocking_instructions
            );
        }
    }

    out
}

const MATRIX_LIGHT_VARS: &str = "--bg:#f8fafc;--surface:#ffffff;--surface-alt:#f1f5f9;--border:#cbd5e1;--text:#0f172a;--muted:#475569;--code-bg:#e2e8f0;--pass-bg:#dcfce7;--pass-fg:#166534;--fail-bg:#fee2e2;--fail-fg:#991b1b;--info-bg:#e0f2fe;--info-fg:#075985;--accent:#2563eb;";
const MATRIX_DARK_VARS: &str = "--bg:#0b1120;--surface:#111827;--surface-alt:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#94a3b8;--code-bg:#1e293b;--pass-bg:#14532d;--pass-fg:#bbf7d0;--fail-bg:#7f1d1d;--fail-fg:#fecaca;--info-bg:#0c4a6e;--info-fg:#bae6fd;--accent:#60a5fa;";

const MATRIX_COMMON_CSS: &str = "\
*{box-sizing:border-box;}
body{margin:0;padding:24px 16px 48px;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Cantarell,sans-serif;line-height:1.5;}
.container{max-width:1240px;margin:0 auto;}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:20px;padding-bottom:16px;border-bottom:1px solid var(--border);}
h1{margin:0;font-size:1.35rem;font-weight:700;word-break:break-word;}
h2{margin:28px 0 12px;font-size:1.05rem;font-weight:700;}
.subtitle{margin:4px 0 0;color:var(--muted);font-size:0.9rem;word-break:break-word;}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:20px;}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px;}
.card-label{font-size:0.76rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);margin-bottom:4px;}
.card-value{font-size:1.2rem;font-weight:700;font-variant-numeric:tabular-nums;word-break:break-word;}
.card-sub{font-size:0.8rem;color:var(--muted);margin-top:4px;}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:0.75rem;font-weight:700;letter-spacing:0.03em;text-transform:uppercase;white-space:nowrap;}
.badge-pass{background:var(--pass-bg);color:var(--pass-fg);}
.badge-fail{background:var(--fail-bg);color:var(--fail-fg);}
.badge-info{background:var(--info-bg);color:var(--info-fg);}
.badge-custom{background:var(--surface-alt);color:var(--accent);border:1px solid var(--border);margin-left:6px;font-size:0.68rem;}
.table-wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--border);border-radius:10px;margin-bottom:18px;}
table{width:100%;border-collapse:collapse;font-size:0.86rem;}
th,td{padding:9px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;}
tr:last-child td{border-bottom:none;}
th{background:var(--surface-alt);font-size:0.74rem;text-transform:uppercase;letter-spacing:0.04em;color:var(--muted);white-space:nowrap;}
.cell-center{text-align:center;white-space:nowrap;}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap;}
tr.row-fail td{background:color-mix(in srgb,var(--fail-bg) 25%,transparent);}
tr.row-pass td{background:color-mix(in srgb,var(--pass-bg) 22%,transparent);}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:0.84em;background:var(--code-bg);padding:1px 5px;border-radius:4px;word-break:break-word;}
.pill{display:inline-block;margin:2px 4px 2px 0;padding:1px 6px;border-radius:5px;background:var(--code-bg);font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:0.78rem;}
footer{margin-top:32px;padding-top:12px;border-top:1px solid var(--border);color:var(--muted);font-size:0.8rem;}";

/// Renders a self-contained, zero-JavaScript HTML compatibility matrix report.
pub fn render_matrix_html(report: &MatrixReport, theme: HtmlTheme) -> String {
    let mut out = String::with_capacity(4096);
    let title = if report.entries.len() == 1 {
        format!("isa-audit matrix: {}", report.entries[0].path)
    } else {
        format!(
            "isa-audit compatibility matrix ({} binaries)",
            report.entries.len()
        )
    };

    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(out, "<title>{}</title>", html_escape(&title));
    out.push_str("<style>\n");
    match theme {
        HtmlTheme::Auto => {
            let _ = writeln!(out, ":root{{{MATRIX_LIGHT_VARS}}}");
            let _ = writeln!(
                out,
                "@media(prefers-color-scheme:dark){{:root{{{MATRIX_DARK_VARS}}}}}"
            );
        }
        HtmlTheme::Dark => {
            let _ = writeln!(out, ":root{{{MATRIX_DARK_VARS}}}");
        }
        HtmlTheme::Light => {
            let _ = writeln!(out, ":root{{{MATRIX_LIGHT_VARS}}}");
        }
    }
    let _ = writeln!(out, "{MATRIX_COMMON_CSS}");
    out.push_str("</style>\n</head>\n<body>\n<div class=\"container\">\n");

    let total_cells: usize = report.entries.iter().map(|e| e.cells.len()).sum();
    let pass_cells: usize = report
        .entries
        .iter()
        .map(MatrixEntry::compatible_count)
        .sum();
    let total_suppressed: u64 = report
        .entries
        .iter()
        .map(|e| e.suppressed_instructions)
        .sum();

    out.push_str("<header>\n<div>\n");
    let _ = writeln!(out, "<h1>{}</h1>", html_escape(&title));
    let _ = writeln!(
        out,
        "<p class=\"subtitle\">Single-pass ISA profile compatibility matrix (theme: {})</p>",
        theme.as_str()
    );
    out.push_str("</div>\n");
    let _ = writeln!(
        out,
        "<span class=\"badge badge-info\">isa-audit v{}</span>",
        html_escape(env!("CARGO_PKG_VERSION"))
    );
    out.push_str("</header>\n");

    out.push_str("<div class=\"cards\">\n");
    let _ = writeln!(
        out,
        "<div class=\"card\"><div class=\"card-label\">Binaries Audited</div><div class=\"card-value\">{}</div></div>",
        report.entries.len()
    );
    if report.entries.len() == 1 {
        let e = &report.entries[0];
        let _ = writeln!(
            out,
            "<div class=\"card\"><div class=\"card-label\">Architecture</div><div class=\"card-value\"><code>{}</code></div></div>",
            html_escape(e.arch.as_str())
        );
        let _ = writeln!(
            out,
            "<div class=\"card\"><div class=\"card-label\">Minimum Profile</div><div class=\"card-value\"><code>{}</code></div></div>",
            html_escape(e.minimum_profile_str())
        );
    }
    let _ = writeln!(
        out,
        "<div class=\"card\"><div class=\"card-label\">Compatible Checks</div><div class=\"card-value\">{pass_cells} / {total_cells}</div></div>"
    );
    if total_suppressed > 0 {
        let _ = writeln!(
            out,
            "<div class=\"card\"><div class=\"card-label\">Exempted Insns</div><div class=\"card-value\">{total_suppressed}</div></div>"
        );
    }
    out.push_str("</div>\n");

    if report.entries.len() == 1 {
        let entry = &report.entries[0];
        out.push_str("<h2>Profile Compatibility</h2>\n");
        out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr><th>Profile</th><th>Status</th><th>Blocking Features</th><th class=\"num\">Blocking Insns</th></tr></thead>\n<tbody>\n");
        for cell in &entry.cells {
            let row_cls = if cell.compatible {
                "row-pass"
            } else {
                "row-fail"
            };
            let badge = if cell.compatible {
                "<span class=\"badge badge-pass\">PASS</span>"
            } else {
                "<span class=\"badge badge-fail\">FAIL</span>"
            };
            let custom_pill = if cell.is_custom {
                "<span class=\"badge badge-custom\">custom</span>"
            } else {
                ""
            };
            let blockers = if cell.blocking_features.is_empty() {
                "-".to_string()
            } else {
                let mut s = String::new();
                for (f, c) in &cell.blocking_features {
                    let _ = write!(
                        s,
                        "<span class=\"pill\">{} ({c})</span>",
                        html_escape(f.id())
                    );
                }
                s
            };
            let _ = writeln!(
                out,
                "<tr class=\"{row_cls}\"><td><code>{}</code>{custom_pill}</td><td>{badge}</td><td>{blockers}</td><td class=\"num\">{}</td></tr>",
                html_escape(&cell.profile_id),
                cell.blocking_instructions
            );
        }
        out.push_str("</tbody></table></div>\n");
    } else if !report.entries.is_empty() {
        let mut by_arch: BTreeMap<TargetArch, Vec<&MatrixEntry>> = BTreeMap::new();
        for entry in &report.entries {
            by_arch.entry(entry.arch).or_default().push(entry);
        }

        for (arch, group) in &by_arch {
            let _ = writeln!(
                out,
                "<h2>Compatibility Grid ({})</h2>",
                html_escape(arch.as_str())
            );
            out.push_str(
                "<div class=\"table-wrap\"><table>\n<thead><tr><th>Binary</th><th>Min Profile</th>",
            );
            for cell in &group[0].cells {
                let custom_tag = if cell.is_custom { "*" } else { "" };
                let _ = write!(
                    out,
                    "<th class=\"cell-center\">{}{custom_tag}</th>",
                    html_escape(&cell.profile_id)
                );
            }
            out.push_str("</tr></thead>\n<tbody>\n");
            for entry in group {
                let _ = write!(
                    out,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td>",
                    html_escape(&entry.path),
                    html_escape(entry.minimum_profile_str())
                );
                for cell in &entry.cells {
                    if cell.compatible {
                        out.push_str("<td class=\"cell-center\"><span class=\"badge badge-pass\">PASS</span></td>");
                    } else {
                        let tip = format_feature_counts(&cell.blocking_features);
                        let _ = write!(
                            out,
                            "<td class=\"cell-center\" title=\"{}\"><span class=\"badge badge-fail\">FAIL ({})</span></td>",
                            html_escape(&tip),
                            cell.blocking_features.len()
                        );
                    }
                }
                out.push_str("</tr>\n");
            }
            out.push_str("</tbody></table></div>\n");
        }

        // Blocking details table
        let mut failing_rows: Vec<(&MatrixEntry, &MatrixCell)> = Vec::new();
        for entry in &report.entries {
            for cell in &entry.cells {
                if !cell.compatible {
                    failing_rows.push((entry, cell));
                }
            }
        }
        if !failing_rows.is_empty() {
            out.push_str("<h2>Blocking Feature Details</h2>\n");
            out.push_str("<div class=\"table-wrap\"><table>\n<thead><tr><th>Binary</th><th>Profile</th><th>Blocking Features</th><th class=\"num\">Blocking Insns</th></tr></thead>\n<tbody>\n");
            for (entry, cell) in failing_rows {
                let mut blockers = String::new();
                for (f, c) in &cell.blocking_features {
                    let _ = write!(
                        blockers,
                        "<span class=\"pill\">{} ({c})</span>",
                        html_escape(f.id())
                    );
                }
                let _ = writeln!(
                    out,
                    "<tr class=\"row-fail\"><td><code>{}</code></td><td><code>{}</code></td><td>{blockers}</td><td class=\"num\">{}</td></tr>",
                    html_escape(&entry.path),
                    html_escape(&cell.profile_id),
                    cell.blocking_instructions
                );
            }
            out.push_str("</tbody></table></div>\n");
        }
    }

    let _ = writeln!(
        out,
        "<footer>Generated by isa-audit v{}</footer>",
        html_escape(env!("CARGO_PKG_VERSION"))
    );
    out.push_str("</div>\n</body>\n</html>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{audit_input_matrix_multi, AuditOptions};

    fn minimal_elf(e_machine: u16, text: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        let text_off = buf.len() as u64;
        buf.extend_from_slice(text);
        let shstrtab_off = buf.len() as u64;
        let shstrtab = b"\0.text\0.shstrtab\0";
        buf.extend_from_slice(shstrtab);
        while buf.len() % 8 != 0 {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        let push_shdr = |out: &mut Vec<u8>,
                         sh_name: u32,
                         sh_type: u32,
                         sh_flags: u64,
                         sh_offset: u64,
                         sh_size: u64| {
            let mut sh = [0u8; 64];
            sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
            sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
            sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
            sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
            sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
            out.extend_from_slice(&sh);
        };
        push_shdr(&mut buf, 0, 0, 0, 0, 0);
        push_shdr(&mut buf, 1, 1, 0x6, text_off, text.len() as u64);
        push_shdr(&mut buf, 7, 3, 0, shstrtab_off, shstrtab.len() as u64);

        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[16..18].copy_from_slice(&1u16.to_le_bytes());
        buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&3u16.to_le_bytes());
        buf[62..64].copy_from_slice(&2u16.to_le_bytes());
        buf
    }

    #[test]
    fn evaluates_single_pass_matrix_minimum_profile_and_unsupported_none() {
        // x86-64 binary with AVX2 + FMA3 -> minimum_profile = x86-64-v3
        let x86_v3 = minimal_elf(
            62,
            &[
                0xC5, 0xFD, 0xFE, 0xC1, // vpaddd ymm0, ymm0, ymm1 (AVX2)
                0xC4, 0xE2, 0x71, 0xA8, 0xC2, // vfmadd213ps (FMA3)
                0xC3,
            ],
        );
        let targets = audit_input_matrix_multi("app.elf", &x86_v3, &AuditOptions::default())
            .expect("scan x86");
        let rep = evaluate_matrix(&targets, None, &[], 0).expect("matrix");
        assert_eq!(rep.entries.len(), 1);
        let e = &rep.entries[0];
        assert_eq!(e.minimum_profile, Some("x86-64-v3"));
        assert_eq!(e.cells.len(), TargetProfile::X86_64_ALL.len());
        assert!(!e.cells[0].compatible); // x86-64-v1
        assert!(!e.cells[1].compatible); // x86-64-v2
        assert!(!e.cells[2].compatible); // avx-no-fma
        assert!(e.cells[3].compatible); // x86-64-v3

        // RISC-V 64 binary with RV-Zbc (clmul, outside all RVA profiles) -> minimum_profile = None ("none")
        let rv_zbc = minimal_elf(243, &[0xB3, 0x10, 0x31, 0x0A, 0x82, 0x80]);
        let targets =
            audit_input_matrix_multi("rv.elf", &rv_zbc, &AuditOptions::default()).expect("scan rv");
        let rep = evaluate_matrix(&targets, None, &[], 0).expect("matrix rv");
        assert_eq!(rep.entries[0].minimum_profile, None);
        assert_eq!(rep.entries[0].minimum_profile_str(), "none");
        assert!(rep.entries[0].cells.iter().all(|c| !c.compatible));

        // Verify HTML themes emit expected CSS & zero <script>
        let html_dark = render_matrix_html(&rep, HtmlTheme::Dark);
        let html_light = render_matrix_html(&rep, HtmlTheme::Light);
        let html_auto = render_matrix_html(&rep, HtmlTheme::Auto);
        assert!(!html_dark.contains("<script"));
        assert!(html_dark.contains("#0b1120") && !html_dark.contains("prefers-color-scheme"));
        assert!(html_light.contains("#f8fafc") && !html_light.contains("prefers-color-scheme"));
        assert!(html_auto.contains("prefers-color-scheme:dark"));
    }
}
