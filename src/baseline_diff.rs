use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr;

use crate::analyzer::AuditReport;
use crate::isa::{profile_rank, TargetArch};
use crate::matrix::csv_escape;

/// Strategy used to pair binaries between an OLD and NEW baseline JSON report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchBy {
    /// Match binaries by normalized path (`\` converted to `/`, leading `./` stripped).
    Path,
    /// Match binaries by filename basename (useful when CI builds live in different temp dirs).
    Basename,
}

impl MatchBy {
    /// Canonical lowercase CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            MatchBy::Path => "path",
            MatchBy::Basename => "basename",
        }
    }
}

impl FromStr for MatchBy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "path" => Ok(MatchBy::Path),
            "basename" | "name" => Ok(MatchBy::Basename),
            other => Err(format!(
                "unsupported --match-by '{other}' (expected path or basename)"
            )),
        }
    }
}

/// Direction of change in minimum required ISA level between OLD and NEW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelDirection {
    /// Required ISA tier increased (drops support for older CPUs).
    Upgraded,
    /// Required ISA tier decreased (broader CPU compatibility).
    Downgraded,
    /// Required ISA tier stayed the same.
    Unchanged,
}

impl LevelDirection {
    /// Canonical lowercase string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            LevelDirection::Upgraded => "upgraded",
            LevelDirection::Downgraded => "downgraded",
            LevelDirection::Unchanged => "unchanged",
        }
    }
}

/// Options controlling offline JSON baseline comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineDiffOptions {
    /// Key matching mode (`path` or `basename`).
    pub match_by: MatchBy,
    /// When true, treat any newly added non-baseline extension (even within the same ISA tier) as a regression.
    pub strict_extensions: bool,
}

impl Default for BaselineDiffOptions {
    fn default() -> Self {
        Self {
            match_by: MatchBy::Path,
            strict_extensions: false,
        }
    }
}

/// Binary present in only one side (added in NEW or removed from OLD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineBinaryEntry {
    pub key: String,
    pub path: String,
    pub arch: TargetArch,
    pub min_level: String,
    pub extensions: Vec<String>,
}

/// Matched binary whose architecture, minimum ISA level, or non-baseline extensions changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineChangedEntry {
    pub key: String,
    pub old_path: String,
    pub new_path: String,
    pub old_arch: TargetArch,
    pub new_arch: TargetArch,
    pub old_level: String,
    pub new_level: String,
    pub level_direction: LevelDirection,
    pub added_extensions: Vec<String>,
    pub removed_extensions: Vec<String>,
    pub regression: bool,
}

/// Fleet-level aggregate counters for a baseline diff run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineDiffSummary {
    pub total_old: usize,
    pub total_new: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
    pub upgraded: usize,
    pub downgraded: usize,
    pub extensions_added_count: usize,
    pub regressions: usize,
}

/// Complete deterministic offline comparison between two saved `isa-audit` JSON scan reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineDiffReport {
    pub old_source: String,
    pub new_source: String,
    pub match_by: MatchBy,
    pub strict_extensions: bool,
    pub summary: BaselineDiffSummary,
    pub added: Vec<BaselineBinaryEntry>,
    pub removed: Vec<BaselineBinaryEntry>,
    pub changed: Vec<BaselineChangedEntry>,
}

impl BaselineDiffReport {
    /// Returns true if any matched binary regressed under the active gating policy.
    pub fn has_regression(&self) -> bool {
        self.summary.regressions > 0
    }
}

fn normalize_path_key(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn match_key(raw_path: &str, match_by: MatchBy) -> String {
    let normalized = normalize_path_key(raw_path);
    match match_by {
        MatchBy::Path => normalized,
        MatchBy::Basename => normalized
            .rsplit('/')
            .next()
            .unwrap_or(&normalized)
            .to_string(),
    }
}

fn sorted_non_baseline_extensions(report: &AuditReport) -> Vec<String> {
    let mut exts: Vec<String> = report
        .feature_counts
        .iter()
        .filter(|(&feat, &count)| !feat.is_baseline() && count > 0)
        .map(|(&feat, _)| feat.id().to_string())
        .collect();
    exts.sort_unstable();
    exts
}

fn index_reports<'a>(
    reports: &'a [AuditReport],
    side: &str,
    match_by: MatchBy,
) -> Result<BTreeMap<String, &'a AuditReport>, String> {
    let mut map: BTreeMap<String, &'a AuditReport> = BTreeMap::new();
    for report in reports {
        let key = match_key(&report.path, match_by);
        if let Some(prev) = map.insert(key.clone(), report) {
            return match match_by {
                MatchBy::Basename => Err(format!(
                    "duplicate basename '{key}' in {side} report ('{}' and '{}'); use --match-by path instead",
                    prev.path, report.path
                )),
                MatchBy::Path => Err(format!(
                    "duplicate path '{key}' in {side} report ('{}' and '{}')",
                    prev.path, report.path
                )),
            };
        }
    }
    Ok(map)
}

/// Compares two sets of parsed `isa-audit` JSON scan reports offline.
pub fn compare_baseline_reports(
    old_source: impl Into<String>,
    new_source: impl Into<String>,
    old_reports: &[AuditReport],
    new_reports: &[AuditReport],
    opts: BaselineDiffOptions,
) -> Result<BaselineDiffReport, String> {
    let old_map = index_reports(old_reports, "OLD", opts.match_by)?;
    let new_map = index_reports(new_reports, "NEW", opts.match_by)?;

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for k in old_map.keys() {
        all_keys.insert(k.as_str());
    }
    for k in new_map.keys() {
        all_keys.insert(k.as_str());
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0usize;
    let mut upgraded = 0usize;
    let mut downgraded = 0usize;
    let mut extensions_added_count = 0usize;
    let mut regressions = 0usize;

    for key in all_keys {
        match (old_map.get(key), new_map.get(key)) {
            (None, Some(&new_rep)) => {
                added.push(BaselineBinaryEntry {
                    key: key.to_string(),
                    path: new_rep.path.clone(),
                    arch: new_rep.arch,
                    min_level: new_rep.min_profile.to_string(),
                    extensions: sorted_non_baseline_extensions(new_rep),
                });
            }
            (Some(&old_rep), None) => {
                removed.push(BaselineBinaryEntry {
                    key: key.to_string(),
                    path: old_rep.path.clone(),
                    arch: old_rep.arch,
                    min_level: old_rep.min_profile.to_string(),
                    extensions: sorted_non_baseline_extensions(old_rep),
                });
            }
            (Some(&old_rep), Some(&new_rep)) => {
                let old_ext_set: BTreeSet<String> = sorted_non_baseline_extensions(old_rep)
                    .into_iter()
                    .collect();
                let new_ext_set: BTreeSet<String> = sorted_non_baseline_extensions(new_rep)
                    .into_iter()
                    .collect();

                let added_extensions: Vec<String> =
                    new_ext_set.difference(&old_ext_set).cloned().collect();
                let removed_extensions: Vec<String> =
                    old_ext_set.difference(&new_ext_set).cloned().collect();

                let level_direction = if old_rep.arch == new_rep.arch {
                    let old_rank = profile_rank(old_rep.min_profile);
                    let new_rank = profile_rank(new_rep.min_profile);
                    if new_rank > old_rank {
                        LevelDirection::Upgraded
                    } else if new_rank < old_rank {
                        LevelDirection::Downgraded
                    } else {
                        LevelDirection::Unchanged
                    }
                } else {
                    LevelDirection::Unchanged
                };

                let is_unchanged = old_rep.arch == new_rep.arch
                    && old_rep.min_profile == new_rep.min_profile
                    && added_extensions.is_empty()
                    && removed_extensions.is_empty();

                if is_unchanged {
                    unchanged += 1;
                    continue;
                }

                let regression = level_direction == LevelDirection::Upgraded
                    || (opts.strict_extensions && !added_extensions.is_empty());

                if level_direction == LevelDirection::Upgraded {
                    upgraded += 1;
                } else if level_direction == LevelDirection::Downgraded {
                    downgraded += 1;
                }
                extensions_added_count += added_extensions.len();
                if regression {
                    regressions += 1;
                }

                changed.push(BaselineChangedEntry {
                    key: key.to_string(),
                    old_path: old_rep.path.clone(),
                    new_path: new_rep.path.clone(),
                    old_arch: old_rep.arch,
                    new_arch: new_rep.arch,
                    old_level: old_rep.min_profile.to_string(),
                    new_level: new_rep.min_profile.to_string(),
                    level_direction,
                    added_extensions,
                    removed_extensions,
                    regression,
                });
            }
            (None, None) => unreachable!(),
        }
    }

    let summary = BaselineDiffSummary {
        total_old: old_reports.len(),
        total_new: new_reports.len(),
        added: added.len(),
        removed: removed.len(),
        changed: changed.len(),
        unchanged,
        upgraded,
        downgraded,
        extensions_added_count,
        regressions,
    };

    Ok(BaselineDiffReport {
        old_source: old_source.into(),
        new_source: new_source.into(),
        match_by: opts.match_by,
        strict_extensions: opts.strict_extensions,
        summary,
        added,
        removed,
        changed,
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
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(item));
    }
    out.push(']');
    out
}

fn md_code_span(s: &str) -> String {
    let clean = s.replace(['\r', '\n'], " ").replace('|', "\\|");
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in clean.chars() {
        if ch == '`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    let pad = if clean.starts_with('`')
        || clean.ends_with('`')
        || clean.starts_with(' ')
        || clean.ends_with(' ')
    {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{clean}{pad}{fence}")
}

fn format_arch_pair(old_arch: TargetArch, new_arch: TargetArch) -> String {
    if old_arch == new_arch {
        new_arch.as_str().to_string()
    } else {
        format!("{old_arch}->{new_arch}")
    }
}

/// Renders an offline baseline diff report in human-readable terminal format.
pub fn render_baseline_diff_text(report: &BaselineDiffReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    let _ = writeln!(out, "isa-audit baseline-diff:");
    let _ = writeln!(out, "  old               : {}", report.old_source);
    let _ = writeln!(out, "  new               : {}", report.new_source);
    let _ = writeln!(
        out,
        "  options           : match-by={}, strict-extensions={}",
        report.match_by.as_str(),
        report.strict_extensions
    );
    let _ = writeln!(
        out,
        "  binaries          : {} old, {} new ({} changed, {} unchanged, {} added, {} removed)",
        s.total_old, s.total_new, s.changed, s.unchanged, s.added, s.removed
    );
    let _ = writeln!(
        out,
        "  isa drift         : {} upgraded, {} downgraded, {} added extension(s), {} regression(s)",
        s.upgraded, s.downgraded, s.extensions_added_count, s.regressions
    );

    if report.changed.is_empty() && report.added.is_empty() && report.removed.is_empty() {
        let _ = writeln!(out, "\nNo ISA differences detected.");
        return out;
    }

    if !report.changed.is_empty() {
        let _ = writeln!(out, "\nChanged Binaries ({}):", report.changed.len());
        let _ = writeln!(
            out,
            "  {:<28} {:<10} {:<24} {:<10} {:<10} EXTENSIONS",
            "BINARY", "ARCH", "LEVEL", "DIRECTION", "REGRESSION"
        );
        let _ = writeln!(out, "  {}", "-".repeat(100));
        for entry in &report.changed {
            let level = if entry.old_level == entry.new_level {
                entry.new_level.clone()
            } else {
                format!("{} -> {}", entry.old_level, entry.new_level)
            };
            let mut ext_parts = Vec::new();
            if !entry.added_extensions.is_empty() {
                ext_parts.push(format!("+{}", entry.added_extensions.join(",+")));
            }
            if !entry.removed_extensions.is_empty() {
                ext_parts.push(format!("-{}", entry.removed_extensions.join(",-")));
            }
            let ext_display = if ext_parts.is_empty() {
                "-".to_string()
            } else {
                ext_parts.join(" ")
            };
            let _ = writeln!(
                out,
                "  {:<28} {:<10} {:<24} {:<10} {:<10} {}",
                entry.key,
                format_arch_pair(entry.old_arch, entry.new_arch),
                level,
                entry.level_direction.as_str(),
                if entry.regression { "YES" } else { "no" },
                ext_display
            );
        }
    }

    if !report.added.is_empty() {
        let _ = writeln!(out, "\nAdded Binaries ({}):", report.added.len());
        for entry in &report.added {
            let ext = if entry.extensions.is_empty() {
                "baseline".to_string()
            } else {
                entry.extensions.join(", ")
            };
            let _ = writeln!(
                out,
                "  + {} ({}, {}, {})",
                entry.key, entry.arch, entry.min_level, ext
            );
        }
    }

    if !report.removed.is_empty() {
        let _ = writeln!(out, "\nRemoved Binaries ({}):", report.removed.len());
        for entry in &report.removed {
            let ext = if entry.extensions.is_empty() {
                "baseline".to_string()
            } else {
                entry.extensions.join(", ")
            };
            let _ = writeln!(
                out,
                "  - {} ({}, {}, {})",
                entry.key, entry.arch, entry.min_level, ext
            );
        }
    }

    out
}

/// Renders an offline baseline diff report as strict RFC 8259 JSON.
pub fn render_baseline_diff_json(report: &BaselineDiffReport) -> String {
    let s = &report.summary;
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"baseline-diff\",");
    let _ = writeln!(
        out,
        "  \"old_source\": {},",
        json_escape(&report.old_source)
    );
    let _ = writeln!(
        out,
        "  \"new_source\": {},",
        json_escape(&report.new_source)
    );
    let _ = writeln!(
        out,
        "  \"match_by\": {},",
        json_escape(report.match_by.as_str())
    );
    let _ = writeln!(
        out,
        "  \"strict_extensions\": {},",
        report.strict_extensions
    );
    let _ = writeln!(out, "  \"has_regression\": {},", report.has_regression());

    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"total_old\": {},", s.total_old);
    let _ = writeln!(out, "    \"total_new\": {},", s.total_new);
    let _ = writeln!(out, "    \"added\": {},", s.added);
    let _ = writeln!(out, "    \"removed\": {},", s.removed);
    let _ = writeln!(out, "    \"changed\": {},", s.changed);
    let _ = writeln!(out, "    \"unchanged\": {},", s.unchanged);
    let _ = writeln!(out, "    \"upgraded\": {},", s.upgraded);
    let _ = writeln!(out, "    \"downgraded\": {},", s.downgraded);
    let _ = writeln!(
        out,
        "    \"extensions_added_count\": {},",
        s.extensions_added_count
    );
    let _ = writeln!(out, "    \"regressions\": {}", s.regressions);
    out.push_str("  },\n");

    if report.added.is_empty() {
        out.push_str("  \"added\": [],\n");
    } else {
        out.push_str("  \"added\": [\n");
        let len = report.added.len();
        for (idx, entry) in report.added.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"key\": {}, \"path\": {}, \"arch\": {}, \"min_level\": {}, \"extensions\": {}}}{comma}",
                json_escape(&entry.key),
                json_escape(&entry.path),
                json_escape(entry.arch.as_str()),
                json_escape(&entry.min_level),
                json_string_array(&entry.extensions)
            );
        }
        out.push_str("  ],\n");
    }

    if report.removed.is_empty() {
        out.push_str("  \"removed\": [],\n");
    } else {
        out.push_str("  \"removed\": [\n");
        let len = report.removed.len();
        for (idx, entry) in report.removed.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"key\": {}, \"path\": {}, \"arch\": {}, \"min_level\": {}, \"extensions\": {}}}{comma}",
                json_escape(&entry.key),
                json_escape(&entry.path),
                json_escape(entry.arch.as_str()),
                json_escape(&entry.min_level),
                json_string_array(&entry.extensions)
            );
        }
        out.push_str("  ],\n");
    }

    if report.changed.is_empty() {
        out.push_str("  \"changed\": []\n");
    } else {
        out.push_str("  \"changed\": [\n");
        let len = report.changed.len();
        for (idx, entry) in report.changed.iter().enumerate() {
            let comma = if idx + 1 < len { "," } else { "" };
            let _ = writeln!(
                out,
                "    {{\"key\": {}, \"old_path\": {}, \"new_path\": {}, \"old_arch\": {}, \"new_arch\": {}, \"old_level\": {}, \"new_level\": {}, \"level_direction\": {}, \"added_extensions\": {}, \"removed_extensions\": {}, \"regression\": {}}}{comma}",
                json_escape(&entry.key),
                json_escape(&entry.old_path),
                json_escape(&entry.new_path),
                json_escape(entry.old_arch.as_str()),
                json_escape(entry.new_arch.as_str()),
                json_escape(&entry.old_level),
                json_escape(&entry.new_level),
                json_escape(entry.level_direction.as_str()),
                json_string_array(&entry.added_extensions),
                json_string_array(&entry.removed_extensions),
                entry.regression
            );
        }
        out.push_str("  ]\n");
    }

    out.push_str("}\n");
    out
}

/// Renders an offline baseline diff report as GitHub-flavored Markdown.
pub fn render_baseline_diff_markdown(report: &BaselineDiffReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    let _ = writeln!(out, "### isa-audit Baseline Diff\n");
    let _ = writeln!(out, "- Old: {}", md_code_span(&report.old_source));
    let _ = writeln!(out, "- New: {}", md_code_span(&report.new_source));
    let _ = writeln!(
        out,
        "- Match by: `{}` (strict extensions: `{}`)",
        report.match_by.as_str(),
        report.strict_extensions
    );
    let _ = writeln!(
        out,
        "- Binaries: {} old, {} new ({} changed, {} unchanged, {} added, {} removed)",
        s.total_old, s.total_new, s.changed, s.unchanged, s.added, s.removed
    );
    let _ = writeln!(
        out,
        "- ISA drift: {} upgraded, {} downgraded, {} added extension(s), **{} regression(s)**",
        s.upgraded, s.downgraded, s.extensions_added_count, s.regressions
    );

    if !report.changed.is_empty() {
        let _ = writeln!(out, "\n#### Changed Binaries\n");
        let _ = writeln!(
            out,
            "| Binary | Arch | Old Level | New Level | Direction | Added Extensions | Removed Extensions | Regression |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- | --- |");
        for entry in &report.changed {
            let added_str = if entry.added_extensions.is_empty() {
                "-".to_string()
            } else {
                entry.added_extensions.join(", ")
            };
            let removed_str = if entry.removed_extensions.is_empty() {
                "-".to_string()
            } else {
                entry.removed_extensions.join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | `{}` | `{}` | {} | {} | {} |",
                md_code_span(&entry.key),
                format_arch_pair(entry.old_arch, entry.new_arch),
                entry.old_level,
                entry.new_level,
                entry.level_direction.as_str(),
                added_str,
                removed_str,
                if entry.regression { "**YES**" } else { "no" }
            );
        }
    }

    if !report.added.is_empty() {
        let _ = writeln!(out, "\n#### Added Binaries\n");
        let _ = writeln!(out, "| Binary | Arch | Min Level | Extensions |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for entry in &report.added {
            let ext_str = if entry.extensions.is_empty() {
                "-".to_string()
            } else {
                entry.extensions.join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                md_code_span(&entry.key),
                entry.arch,
                entry.min_level,
                ext_str
            );
        }
    }

    if !report.removed.is_empty() {
        let _ = writeln!(out, "\n#### Removed Binaries\n");
        let _ = writeln!(out, "| Binary | Arch | Min Level | Extensions |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for entry in &report.removed {
            let ext_str = if entry.extensions.is_empty() {
                "-".to_string()
            } else {
                entry.extensions.join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | `{}` | `{}` | {} |",
                md_code_span(&entry.key),
                entry.arch,
                entry.min_level,
                ext_str
            );
        }
    }

    if report.changed.is_empty() && report.added.is_empty() && report.removed.is_empty() {
        let _ = writeln!(out, "\n_No ISA differences detected._");
    }

    out
}

/// Renders an offline baseline diff report as strict RFC 4180 CSV.
///
/// Header columns:
/// `key,status,arch,old_level,new_level,level_direction,added_extensions,removed_extensions,regression,path`
pub fn render_baseline_diff_csv(report: &BaselineDiffReport) -> String {
    let mut out = String::with_capacity(
        256 + (report.changed.len() + report.added.len() + report.removed.len()) * 96,
    );
    out.push_str(
        "key,status,arch,old_level,new_level,level_direction,added_extensions,removed_extensions,regression,path\n",
    );
    for entry in &report.changed {
        let _ = writeln!(
            out,
            "{},changed,{},{},{},{},{},{},{},{}",
            csv_escape(&entry.key),
            csv_escape(&format_arch_pair(entry.old_arch, entry.new_arch)),
            csv_escape(&entry.old_level),
            csv_escape(&entry.new_level),
            entry.level_direction.as_str(),
            csv_escape(&entry.added_extensions.join(";")),
            csv_escape(&entry.removed_extensions.join(";")),
            entry.regression,
            csv_escape(&entry.new_path)
        );
    }
    for entry in &report.added {
        let _ = writeln!(
            out,
            "{},added,{},,{},added,{},,false,{}",
            csv_escape(&entry.key),
            csv_escape(entry.arch.as_str()),
            csv_escape(&entry.min_level),
            csv_escape(&entry.extensions.join(";")),
            csv_escape(&entry.path)
        );
    }
    for entry in &report.removed {
        let _ = writeln!(
            out,
            "{},removed,{},{},,removed,,{},false,{}",
            csv_escape(&entry.key),
            csv_escape(entry.arch.as_str()),
            csv_escape(&entry.min_level),
            csv_escape(&entry.extensions.join(";")),
            csv_escape(&entry.path)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::isa::IsaFeature;

    fn make_rep(
        path: &str,
        arch: TargetArch,
        min_profile: &'static str,
        feats: &[IsaFeature],
    ) -> AuditReport {
        let mut feature_counts = BTreeMap::new();
        feature_counts.insert(arch.baseline_feature(), 10);
        for &f in feats {
            feature_counts.insert(f, 2);
        }
        AuditReport {
            path: path.to_string(),
            arch,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 64,
            total_instructions: feature_counts.values().sum(),
            invalid_steps: 0,
            feature_counts,
            min_profile,
            forbidden_policy: BTreeSet::new(),
            total_violations: 0,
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
    fn baseline_diff_classifies_upgrade_downgrade_same_tier_and_strict_mode() {
        let old_reps = vec![
            make_rep(
                "build-old/same.elf",
                TargetArch::X86_64,
                "x86-64-v2",
                &[IsaFeature::Popcnt],
            ),
            make_rep(
                "build-old/upgraded.elf",
                TargetArch::X86_64,
                "x86-64-v2",
                &[IsaFeature::Popcnt],
            ),
            make_rep(
                "build-old/downgraded.elf",
                TargetArch::X86_64,
                "x86-64-v3",
                &[IsaFeature::Fma3],
            ),
            make_rep(
                "build-old/same_tier_ext.elf",
                TargetArch::X86_64,
                "avx-no-fma",
                &[IsaFeature::Avx],
            ),
            make_rep(
                "build-old/removed.elf",
                TargetArch::AArch64,
                "armv8.1-a",
                &[IsaFeature::ArmLse],
            ),
        ];
        let new_reps = vec![
            make_rep(
                "build-new/same.elf",
                TargetArch::X86_64,
                "x86-64-v2",
                &[IsaFeature::Popcnt],
            ),
            make_rep(
                "build-new/upgraded.elf",
                TargetArch::X86_64,
                "x86-64-v3",
                &[IsaFeature::Popcnt, IsaFeature::Fma3],
            ),
            make_rep(
                "build-new/downgraded.elf",
                TargetArch::X86_64,
                "x86-64-v2",
                &[IsaFeature::Popcnt],
            ),
            make_rep(
                "build-new/same_tier_ext.elf",
                TargetArch::X86_64,
                "avx-no-fma",
                &[IsaFeature::Avx, IsaFeature::Aes],
            ),
            make_rep(
                "build-new/added.elf",
                TargetArch::RiscV64,
                "rva22u64",
                &[IsaFeature::RiscvZba],
            ),
        ];

        // Default (non-strict): only tier upgrade counts as regression
        let rep = compare_baseline_reports(
            "old.json",
            "new.json",
            &old_reps,
            &new_reps,
            BaselineDiffOptions {
                match_by: MatchBy::Basename,
                strict_extensions: false,
            },
        )
        .expect("baseline diff");
        assert_eq!(rep.summary.total_old, 5);
        assert_eq!(rep.summary.total_new, 5);
        assert_eq!(rep.summary.unchanged, 1);
        assert_eq!(rep.summary.changed, 3);
        assert_eq!(rep.summary.added, 1);
        assert_eq!(rep.summary.removed, 1);
        assert_eq!(rep.summary.upgraded, 1);
        assert_eq!(rep.summary.downgraded, 1);
        assert_eq!(rep.summary.regressions, 1);
        assert!(rep.has_regression());

        let same_tier = rep
            .changed
            .iter()
            .find(|c| c.key == "same_tier_ext.elf")
            .unwrap();
        assert_eq!(same_tier.level_direction, LevelDirection::Unchanged);
        assert_eq!(same_tier.added_extensions, vec!["aes"]);
        assert!(!same_tier.regression);

        // Strict extensions: same-tier extension addition ALSO counts as regression
        let strict = compare_baseline_reports(
            "old.json",
            "new.json",
            &old_reps,
            &new_reps,
            BaselineDiffOptions {
                match_by: MatchBy::Basename,
                strict_extensions: true,
            },
        )
        .expect("strict baseline diff");
        assert_eq!(strict.summary.regressions, 3); // upgraded (fma3) + downgraded (popcnt added) + same_tier (aes added)
        let same_tier_strict = strict
            .changed
            .iter()
            .find(|c| c.key == "same_tier_ext.elf")
            .unwrap();
        assert!(same_tier_strict.regression);
    }

    #[test]
    fn duplicate_basename_returns_clear_error() {
        let dup = vec![
            make_rep("bin/app", TargetArch::X86_64, "x86-64-v1", &[]),
            make_rep("lib/app", TargetArch::X86_64, "x86-64-v1", &[]),
        ];
        let err = compare_baseline_reports(
            "old.json",
            "new.json",
            &dup,
            &[],
            BaselineDiffOptions {
                match_by: MatchBy::Basename,
                strict_extensions: false,
            },
        )
        .unwrap_err();
        assert!(err.contains("duplicate basename 'app'"));
    }
}
