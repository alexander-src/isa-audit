use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::analyzer::{audit_path_multi, AuditOptions, AuditReport};
use crate::isa::{IsaFeature, TargetArch};
use crate::walk::{discover_targets, DiscoverOptions};

/// Per-feature instruction count delta between two audited binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureDelta {
    pub feature: IsaFeature,
    pub before: u64,
    pub after: u64,
    pub delta: i64,
}

/// Attribution of an added or removed ISA feature to a specific function symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolFeatureAttribution {
    pub member: Option<String>,
    pub symbol: String,
    pub section: String,
    pub count: u64,
}

/// Options controlling binary and directory ISA diffs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffOptions {
    /// Non-baseline ISA features excluded from regression failure.
    pub ignore_features: BTreeSet<IsaFeature>,
    /// When true, attribute added and removed ISA features to specific ELF/Mach-O symbols.
    pub by_symbol: bool,
    /// Optional explicit architecture selector (e.g. `--arch x86-64`) for Universal/Fat binaries.
    pub arch_filter: Option<TargetArch>,
}

/// Comparison of ISA extension usage between a baseline (`before`) and updated (`after`) binary.
#[derive(Debug, Clone)]
pub struct DiffReport {
    pub arch: TargetArch,
    pub before_path: String,
    pub after_path: String,
    pub before_min_profile: &'static str,
    pub after_min_profile: &'static str,
    pub before_instructions: u64,
    pub after_instructions: u64,
    pub deltas: Vec<FeatureDelta>,
    /// Newly introduced non-baseline ISA extensions NOT excluded by `--ignore`.
    pub added_features: BTreeSet<IsaFeature>,
    /// Newly introduced non-baseline ISA extensions suppressed by `--ignore`.
    pub ignored_added_features: BTreeSet<IsaFeature>,
    /// Non-baseline ISA extensions present in `before` and completely absent in `after`.
    pub removed_features: BTreeSet<IsaFeature>,
    /// Per-symbol attribution for each feature in `added_features` when `--by-symbol` is enabled.
    pub added_by_symbol: Option<BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>>>,
    /// Per-symbol attribution for each feature in `removed_features` when `--by-symbol` is enabled.
    pub removed_by_symbol: Option<BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>>>,
}

impl DiffReport {
    /// Returns true if `after` introduces at least one non-ignored, non-baseline ISA extension.
    pub fn has_regression(&self) -> bool {
        !self.added_features.is_empty()
    }

    /// Returns true if `after` removes at least one extension without introducing non-ignored regressions.
    pub fn is_improved(&self) -> bool {
        !self.has_regression() && !self.removed_features.is_empty()
    }
}

/// Matched binary diff entry inside a directory-to-directory diff.
#[derive(Debug, Clone)]
pub struct DirDiffEntry {
    /// `/`-normalized relative path inside both directories.
    pub rel_path: String,
    /// Binary-level diff report for this matched target.
    pub diff: DiffReport,
}

/// Result of comparing two directories of x86-64/AArch64/RISC-V 64 binaries and `.a` archives.
#[derive(Debug, Clone)]
pub struct DirDiffReport {
    pub before_dir: String,
    pub after_dir: String,
    pub matched: Vec<DirDiffEntry>,
    pub added_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub skipped_non_elf: usize,
    pub excluded: usize,
}

impl DirDiffReport {
    /// Returns true if any matched binary introduced a non-ignored ISA regression.
    pub fn has_regression(&self) -> bool {
        self.matched.iter().any(|e| e.diff.has_regression())
    }

    /// Number of matched binaries with regressions.
    pub fn regressed_count(&self) -> usize {
        self.matched
            .iter()
            .filter(|e| e.diff.has_regression())
            .count()
    }

    /// Number of matched binaries that removed ISA extensions without regressing.
    pub fn improved_count(&self) -> usize {
        self.matched.iter().filter(|e| e.diff.is_improved()).count()
    }

    /// Number of matched binaries that neither regressed nor improved.
    pub fn unchanged_count(&self) -> usize {
        self.matched.len() - self.regressed_count() - self.improved_count()
    }
}

/// Compares two audit reports using default diff options (no ignored features, no symbol breakdown).
pub fn diff_reports(before: &AuditReport, after: &AuditReport) -> DiffReport {
    diff_reports_with_options(before, after, &DiffOptions::default())
}

/// Validates that `before`, `after`, and any `--ignore` features have matching architectures.
pub fn validate_diff_arches(
    before: &AuditReport,
    after: &AuditReport,
    ignore_features: &BTreeSet<IsaFeature>,
) -> Result<(), String> {
    if before.arch != after.arch {
        return Err(format!(
            "architecture mismatch in diff: '{}' is {}, while '{}' is {}",
            before.path, before.arch, after.path, after.arch
        ));
    }
    for &feat in ignore_features {
        if feat.arch() != before.arch {
            return Err(format!(
                "architecture mismatch in --ignore: feature '{}' belongs to {}, but diff targets {}",
                feat.id(),
                feat.arch(),
                before.arch
            ));
        }
    }
    Ok(())
}

fn attribute_features_to_symbols(
    report: &AuditReport,
    target_features: &BTreeSet<IsaFeature>,
) -> BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>> {
    let mut map: BTreeMap<IsaFeature, Vec<SymbolFeatureAttribution>> = BTreeMap::new();
    let Some(ref syms) = report.by_symbol else {
        return map;
    };
    for &feat in target_features {
        let mut entries: Vec<SymbolFeatureAttribution> = syms
            .iter()
            .filter_map(|sym| {
                let count = sym.feature_counts.get(&feat).copied().unwrap_or(0);
                if count > 0 {
                    Some(SymbolFeatureAttribution {
                        member: sym.member.clone(),
                        symbol: sym.symbol.clone(),
                        section: sym.section.clone(),
                        count,
                    })
                } else {
                    None
                }
            })
            .collect();
        entries.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.member.cmp(&b.member))
                .then_with(|| a.symbol.cmp(&b.symbol))
                .then_with(|| a.section.cmp(&b.section))
        });
        map.insert(feat, entries);
    }
    map
}

/// Compares two audit reports with configurable `--ignore` exclusions and `--by-symbol` attribution.
pub fn diff_reports_with_options(
    before: &AuditReport,
    after: &AuditReport,
    opts: &DiffOptions,
) -> DiffReport {
    let mut keys: BTreeSet<IsaFeature> = BTreeSet::new();
    keys.extend(before.feature_counts.keys().copied());
    keys.extend(after.feature_counts.keys().copied());

    let mut deltas = Vec::with_capacity(keys.len());
    let mut added_features = BTreeSet::new();
    let mut ignored_added_features = BTreeSet::new();
    let mut removed_features = BTreeSet::new();

    for feature in keys {
        let before_count = before.feature_counts.get(&feature).copied().unwrap_or(0);
        let after_count = after.feature_counts.get(&feature).copied().unwrap_or(0);
        let delta = after_count as i64 - before_count as i64;
        if !feature.is_baseline() {
            if before_count == 0 && after_count > 0 {
                if opts.ignore_features.contains(&feature) {
                    ignored_added_features.insert(feature);
                } else {
                    added_features.insert(feature);
                }
            } else if before_count > 0 && after_count == 0 {
                removed_features.insert(feature);
            }
        }
        deltas.push(FeatureDelta {
            feature,
            before: before_count,
            after: after_count,
            delta,
        });
    }

    let (added_by_symbol, removed_by_symbol) = if opts.by_symbol {
        (
            Some(attribute_features_to_symbols(after, &added_features)),
            Some(attribute_features_to_symbols(before, &removed_features)),
        )
    } else {
        (None, None)
    };

    DiffReport {
        arch: after.arch,
        before_path: before.path.clone(),
        after_path: after.path.clone(),
        before_min_profile: before.min_profile,
        after_min_profile: after.min_profile,
        before_instructions: before.total_instructions,
        after_instructions: after.total_instructions,
        deltas,
        added_features,
        ignored_added_features,
        removed_features,
        added_by_symbol,
        removed_by_symbol,
    }
}

fn rel_path_key(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    normalize_rel_path(&rel.to_string_lossy())
}

fn normalize_rel_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

/// Returns true if `reports` looks like the architecture slices of a single Universal/Fat binary
/// (at least 2 reports, unique architectures, all sharing the same stem before `(x86_64)`/`(arm64)`).
pub fn is_single_binary_fat_slices(reports: &[AuditReport]) -> bool {
    if reports.len() < 2 {
        return false;
    }
    let mut arches = BTreeSet::new();
    let mut common_stem: Option<&str> = None;
    for r in reports {
        if !arches.insert(r.arch) {
            return false;
        }
        let suffix = format!("({})", r.arch.slice_label());
        let Some(stem) = r.path.strip_suffix(&suffix) else {
            return false;
        };
        if let Some(prev) = common_stem {
            if prev != stem {
                return false;
            }
        } else {
            common_stem = Some(stem);
        }
    }
    true
}

/// Computes all directory-boundary ancestor prefixes (longest first, ending with `""`) shared by `paths`.
fn candidate_dir_prefixes(paths: &[String]) -> Vec<String> {
    if paths.is_empty() {
        return vec![String::new()];
    }
    // Common directory prefix of all normalized paths (always ends with '/' or is empty).
    let mut common: Vec<&str> = match paths[0].rfind('/') {
        Some(idx) => paths[0][..idx].split('/').collect(),
        None => Vec::new(),
    };
    for p in &paths[1..] {
        let dir_parts: Vec<&str> = match p.rfind('/') {
            Some(idx) => p[..idx].split('/').collect(),
            None => Vec::new(),
        };
        let keep = common
            .iter()
            .zip(dir_parts.iter())
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(keep);
    }

    let mut prefixes = Vec::with_capacity(common.len() + 1);
    for len in (1..=common.len()).rev() {
        let mut pref = common[..len].join("/");
        pref.push('/');
        prefixes.push(pref);
    }
    prefixes.push(String::new());
    prefixes
}

fn strip_prefix_key(path: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        path.to_string()
    } else {
        path.strip_prefix(prefix).unwrap_or(path).to_string()
    }
}

fn map_reports_with_prefix<'a>(
    norm_paths: &[String],
    reports: &'a [AuditReport],
    prefix: &str,
) -> BTreeMap<String, &'a AuditReport> {
    let mut map = BTreeMap::new();
    for (p, r) in norm_paths.iter().zip(reports.iter()) {
        let key = strip_prefix_key(p, prefix);
        map.insert(key, r);
    }
    map
}

fn diff_report_maps(
    before_label: &str,
    after_label: &str,
    before_map: &BTreeMap<String, &AuditReport>,
    after_map: &BTreeMap<String, &AuditReport>,
    skipped_non_elf: usize,
    excluded: usize,
    diff_opts: &DiffOptions,
) -> Result<DirDiffReport, String> {
    let mut matched = Vec::new();
    let mut added_files = Vec::new();
    let mut removed_files = Vec::new();
    let mut observed_arches: BTreeSet<TargetArch> = BTreeSet::new();

    for (rel, before_rep) in before_map {
        if let Some(after_rep) = after_map.get(rel) {
            if before_rep.arch != after_rep.arch {
                return Err(format!(
                    "architecture mismatch for '{rel}': '{}' is {}, while '{}' is {}",
                    before_rep.path, before_rep.arch, after_rep.path, after_rep.arch
                ));
            }
            observed_arches.insert(before_rep.arch);
            let diff = diff_reports_with_options(before_rep, after_rep, diff_opts);
            matched.push(DirDiffEntry {
                rel_path: rel.clone(),
                diff,
            });
        } else {
            removed_files.push(rel.clone());
        }
    }

    for rel in after_map.keys() {
        if !before_map.contains_key(rel) {
            added_files.push(rel.clone());
        }
    }

    if !observed_arches.is_empty() {
        for &feat in &diff_opts.ignore_features {
            if !observed_arches.contains(&feat.arch()) {
                let arches: Vec<&str> = observed_arches.iter().map(|a| a.as_str()).collect();
                return Err(format!(
                    "architecture mismatch in --ignore: feature '{}' belongs to {}, but matched binaries are {}",
                    feat.id(),
                    feat.arch(),
                    arches.join(", ")
                ));
            }
        }
    }

    Ok(DirDiffReport {
        before_dir: before_label.to_string(),
        after_dir: after_label.to_string(),
        matched,
        added_files,
        removed_files,
        skipped_non_elf,
        excluded,
    })
}

/// Diffs two batch JSON report collections by aligning their common directory prefixes.
pub fn diff_batch_reports(
    before_label: &str,
    after_label: &str,
    before_reports: &[AuditReport],
    after_reports: &[AuditReport],
    diff_opts: &DiffOptions,
) -> Result<DirDiffReport, String> {
    let before_norms: Vec<String> = before_reports
        .iter()
        .map(|r| normalize_rel_path(&r.path))
        .collect();
    let after_norms: Vec<String> = after_reports
        .iter()
        .map(|r| normalize_rel_path(&r.path))
        .collect();

    let before_cands = candidate_dir_prefixes(&before_norms);
    let after_cands = candidate_dir_prefixes(&after_norms);

    let mut best_score: Option<(usize, usize)> = None;
    let mut best_pair = (before_cands[0].as_str(), after_cands[0].as_str());

    for bp in &before_cands {
        let b_keys: BTreeSet<String> = before_norms
            .iter()
            .map(|p| strip_prefix_key(p, bp))
            .collect();
        for ap in &after_cands {
            let matches = after_norms
                .iter()
                .filter(|p| b_keys.contains(&strip_prefix_key(p, ap)))
                .count();
            let score = (matches, bp.len() + ap.len());
            if best_score.map_or(true, |prev| score > prev) {
                best_score = Some(score);
                best_pair = (bp.as_str(), ap.as_str());
            }
        }
    }

    let before_map = map_reports_with_prefix(&before_norms, before_reports, best_pair.0);
    let after_map = map_reports_with_prefix(&after_norms, after_reports, best_pair.1);

    diff_report_maps(
        before_label,
        after_label,
        &before_map,
        &after_map,
        0,
        0,
        diff_opts,
    )
}

/// Diffs a batch JSON snapshot against a live directory (in either direction).
///
/// When `snapshot_is_before` is `true`, compares `snapshot_reports` (`before`) against `dir` (`after`);
/// when `false`, compares `dir` (`before`) against `snapshot_reports` (`after`).
pub fn diff_snapshot_and_directory(
    snapshot_label: &str,
    snapshot_reports: &[AuditReport],
    dir: &Path,
    snapshot_is_before: bool,
    discover_opts: &DiscoverOptions,
    section_filter: Option<String>,
    diff_opts: &DiffOptions,
) -> Result<DirDiffReport, String> {
    let disc = discover_targets(&[dir.to_path_buf()], discover_opts)?;
    let audit_opts = AuditOptions {
        section_filter,
        by_symbol: diff_opts.by_symbol,
        arch_filter: diff_opts.arch_filter,
        ..AuditOptions::default()
    };

    let mut dir_entries: Vec<(String, AuditReport)> = Vec::new();
    for file in &disc.files {
        let rel = rel_path_key(dir, file);
        let file_str = file.to_string_lossy();
        let reps = audit_path_multi(file, &audit_opts)?;
        if reps.len() == 1 {
            let r = reps.into_iter().next().unwrap();
            let suffix = format!("({})", r.arch.slice_label());
            let key = if r.path.ends_with(&suffix) && !file_str.ends_with(&suffix) {
                format!("{rel}{suffix}")
            } else {
                rel
            };
            dir_entries.push((key, r));
        } else {
            for r in reps {
                let slice_rel = format!("{rel}({})", r.arch.slice_label());
                dir_entries.push((slice_rel, r));
            }
        }
    }

    let dir_map: BTreeMap<String, &AuditReport> =
        dir_entries.iter().map(|(k, r)| (k.clone(), r)).collect();

    let snap_norms: Vec<String> = snapshot_reports
        .iter()
        .map(|r| normalize_rel_path(&r.path))
        .collect();
    let snap_cands = candidate_dir_prefixes(&snap_norms);

    let mut best_score: Option<(usize, usize)> = None;
    let mut best_prefix = snap_cands[0].as_str();
    for sp in &snap_cands {
        let matches = snap_norms
            .iter()
            .filter(|p| dir_map.contains_key(&strip_prefix_key(p, sp)))
            .count();
        let score = (matches, sp.len());
        if best_score.map_or(true, |prev| score > prev) {
            best_score = Some(score);
            best_prefix = sp.as_str();
        }
    }

    let snap_map = map_reports_with_prefix(&snap_norms, snapshot_reports, best_prefix);
    let dir_label = dir.to_string_lossy().into_owned();

    if snapshot_is_before {
        diff_report_maps(
            snapshot_label,
            &dir_label,
            &snap_map,
            &dir_map,
            disc.skipped_non_elf,
            disc.excluded,
            diff_opts,
        )
    } else {
        diff_report_maps(
            &dir_label,
            snapshot_label,
            &dir_map,
            &snap_map,
            disc.skipped_non_elf,
            disc.excluded,
            diff_opts,
        )
    }
}

/// Diffs two multi-slice audit report lists (such as Universal/Fat Mach-O binaries) by matching
/// slices by architecture into a `DirDiffReport`.
pub fn diff_report_slices(
    before_label: &str,
    after_label: &str,
    before_reports: &[AuditReport],
    after_reports: &[AuditReport],
    diff_opts: &DiffOptions,
) -> Result<DirDiffReport, String> {
    let mut before_by_arch: BTreeMap<TargetArch, &AuditReport> = BTreeMap::new();
    for r in before_reports {
        before_by_arch.insert(r.arch, r);
    }
    let mut after_by_arch: BTreeMap<TargetArch, &AuditReport> = BTreeMap::new();
    for r in after_reports {
        after_by_arch.insert(r.arch, r);
    }

    let mut matched = Vec::new();
    let mut added_files = Vec::new();
    let mut removed_files = Vec::new();
    let mut observed_arches: BTreeSet<TargetArch> = BTreeSet::new();

    for (&arch, before_rep) in &before_by_arch {
        let label = format!("({})", arch.slice_label());
        if let Some(after_rep) = after_by_arch.get(&arch) {
            observed_arches.insert(arch);
            let diff = diff_reports_with_options(before_rep, after_rep, diff_opts);
            matched.push(DirDiffEntry {
                rel_path: label,
                diff,
            });
        } else {
            removed_files.push(label);
        }
    }
    for &arch in after_by_arch.keys() {
        if !before_by_arch.contains_key(&arch) {
            added_files.push(format!("({})", arch.slice_label()));
        }
    }

    if !observed_arches.is_empty() {
        for &feat in &diff_opts.ignore_features {
            if !observed_arches.contains(&feat.arch()) {
                let arches: Vec<&str> = observed_arches.iter().map(|a| a.as_str()).collect();
                return Err(format!(
                    "architecture mismatch in --ignore: feature '{}' belongs to {}, but matched slices are {}",
                    feat.id(),
                    feat.arch(),
                    arches.join(", ")
                ));
            }
        }
    }

    Ok(DirDiffReport {
        before_dir: before_label.to_string(),
        after_dir: after_label.to_string(),
        matched,
        added_files,
        removed_files,
        skipped_non_elf: 0,
        excluded: 0,
    })
}

/// Discovers and diffs matching x86-64/AArch64/RISC-V 64 ELF64, 64-bit Mach-O, Universal/Fat binaries,
/// and `.a` archives across two directories.
pub fn diff_directories(
    before_dir: &Path,
    after_dir: &Path,
    discover_opts: &DiscoverOptions,
    section_filter: Option<String>,
    diff_opts: &DiffOptions,
) -> Result<DirDiffReport, String> {
    let before_disc = discover_targets(&[before_dir.to_path_buf()], discover_opts)?;
    let after_disc = discover_targets(&[after_dir.to_path_buf()], discover_opts)?;

    let mut before_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for p in before_disc.files {
        before_map.insert(rel_path_key(before_dir, &p), p);
    }
    let mut after_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for p in after_disc.files {
        after_map.insert(rel_path_key(after_dir, &p), p);
    }

    let skipped_non_elf = before_disc.skipped_non_elf + after_disc.skipped_non_elf;
    let excluded = before_disc.excluded + after_disc.excluded;

    if before_map.is_empty() && after_map.is_empty() {
        if excluded > 0 {
            return Err(format!(
                "no auditable ELF64/Mach-O/PE32+ binaries or .a archives found in either directory (skipped {skipped_non_elf} non-matching file(s), excluded {excluded} by pattern)"
            ));
        }
        return Err(format!(
            "no auditable ELF64/Mach-O/PE32+ binaries or .a archives found in either directory (skipped {skipped_non_elf} non-matching file(s))"
        ));
    }

    let audit_opts = AuditOptions {
        section_filter,
        by_symbol: diff_opts.by_symbol,
        arch_filter: diff_opts.arch_filter,
        ..AuditOptions::default()
    };

    let mut matched = Vec::new();
    let mut added_files = Vec::new();
    let mut removed_files = Vec::new();
    let mut observed_arches: BTreeSet<TargetArch> = BTreeSet::new();

    for (rel, before_path) in &before_map {
        if let Some(after_path) = after_map.get(rel) {
            let before_reps = audit_path_multi(before_path, &audit_opts)?;
            let after_reps = audit_path_multi(after_path, &audit_opts)?;
            if before_reps.len() == 1 && after_reps.len() == 1 {
                let before_rep = &before_reps[0];
                let after_rep = &after_reps[0];
                if before_rep.arch != after_rep.arch {
                    return Err(format!(
                        "architecture mismatch for '{rel}': '{}' is {}, while '{}' is {}",
                        before_rep.path, before_rep.arch, after_rep.path, after_rep.arch
                    ));
                }
                observed_arches.insert(before_rep.arch);
                let diff = diff_reports_with_options(before_rep, after_rep, diff_opts);
                matched.push(DirDiffEntry {
                    rel_path: rel.clone(),
                    diff,
                });
            } else {
                let mut before_by_arch: BTreeMap<TargetArch, &AuditReport> = BTreeMap::new();
                for r in &before_reps {
                    before_by_arch.insert(r.arch, r);
                }
                let mut after_by_arch: BTreeMap<TargetArch, &AuditReport> = BTreeMap::new();
                for r in &after_reps {
                    after_by_arch.insert(r.arch, r);
                }
                for (&arch, before_rep) in &before_by_arch {
                    let slice_rel = format!("{rel}({})", arch.slice_label());
                    if let Some(after_rep) = after_by_arch.get(&arch) {
                        observed_arches.insert(arch);
                        let diff = diff_reports_with_options(before_rep, after_rep, diff_opts);
                        matched.push(DirDiffEntry {
                            rel_path: slice_rel,
                            diff,
                        });
                    } else {
                        removed_files.push(slice_rel);
                    }
                }
                for &arch in after_by_arch.keys() {
                    if !before_by_arch.contains_key(&arch) {
                        added_files.push(format!("{rel}({})", arch.slice_label()));
                    }
                }
            }
        } else {
            removed_files.push(rel.clone());
        }
    }

    for rel in after_map.keys() {
        if !before_map.contains_key(rel) {
            added_files.push(rel.clone());
        }
    }

    if !observed_arches.is_empty() {
        for &feat in &diff_opts.ignore_features {
            if !observed_arches.contains(&feat.arch()) {
                let arches: Vec<&str> = observed_arches.iter().map(|a| a.as_str()).collect();
                return Err(format!(
                    "architecture mismatch in --ignore: feature '{}' belongs to {}, but matched binaries are {}",
                    feat.id(),
                    feat.arch(),
                    arches.join(", ")
                ));
            }
        }
    }

    Ok(DirDiffReport {
        before_dir: before_dir.to_string_lossy().into_owned(),
        after_dir: after_dir.to_string_lossy().into_owned(),
        matched,
        added_files,
        removed_files,
        skipped_non_elf,
        excluded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::{audit_binary, SymbolSummary};
    use crate::elf::{ElfBinary, ExecSection, SymbolSpan};

    fn synthetic_report(
        path: &str,
        arch: TargetArch,
        feature_counts: BTreeMap<IsaFeature, u64>,
        min_profile: &'static str,
        by_symbol: Option<Vec<SymbolSummary>>,
    ) -> AuditReport {
        AuditReport {
            path: path.to_string(),
            arch,
            container: "elf64",
            target_profile: None,
            members_scanned: Vec::new(),
            sections_scanned: Vec::new(),
            total_bytes_scanned: 32,
            total_instructions: feature_counts.values().sum(),
            invalid_steps: 0,
            feature_counts,
            min_profile,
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
    fn diff_options_ignore_excludes_expected_additions_while_failing_unexpected() {
        let before = synthetic_report(
            "before.elf",
            TargetArch::X86_64,
            BTreeMap::from([(IsaFeature::Baseline, 10)]),
            "x86-64-v1",
            None,
        );
        let after = synthetic_report(
            "after.elf",
            TargetArch::X86_64,
            BTreeMap::from([
                (IsaFeature::Baseline, 10),
                (IsaFeature::Avx2, 3),
                (IsaFeature::Fma3, 2),
            ]),
            "x86-64-v3",
            None,
        );

        // Partial ignore: avx2 ignored, fma3 still regresses.
        let partial = diff_reports_with_options(
            &before,
            &after,
            &DiffOptions {
                ignore_features: BTreeSet::from([IsaFeature::Avx2]),
                by_symbol: false,
                ..DiffOptions::default()
            },
        );
        assert!(partial.has_regression());
        assert_eq!(partial.added_features, BTreeSet::from([IsaFeature::Fma3]));
        assert_eq!(
            partial.ignored_added_features,
            BTreeSet::from([IsaFeature::Avx2])
        );

        // Full ignore: both avx2 and fma3 ignored -> no regression.
        let clean = diff_reports_with_options(
            &before,
            &after,
            &DiffOptions {
                ignore_features: BTreeSet::from([IsaFeature::Avx2, IsaFeature::Fma3]),
                by_symbol: false,
                ..DiffOptions::default()
            },
        );
        assert!(!clean.has_regression());
        assert!(clean.added_features.is_empty());
        assert_eq!(
            clean.ignored_added_features,
            BTreeSet::from([IsaFeature::Avx2, IsaFeature::Fma3])
        );

        // Architecture mismatch validation rejects cross-arch --ignore features.
        assert!(
            validate_diff_arches(&before, &after, &BTreeSet::from([IsaFeature::ArmLse])).is_err()
        );
    }

    #[test]
    fn diff_by_symbol_attributes_added_and_removed_features_on_x86_and_aarch64() {
        // AArch64: before has CRC32 in old_crc_fn; after removes CRC32 and adds SVE in two symbols.
        let mut before_code = Vec::new();
        before_code.extend_from_slice(&[0x20, 0x40, 0xc2, 0x1a]); // crc32b
        before_code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]); // ret

        let mut after_code = Vec::new();
        // 0..8: sve_small -> 1 SVE add + ret
        after_code.extend_from_slice(&[0x20, 0x00, 0xa2, 0x04]);
        after_code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]);
        // 8..20: sve_hot -> 2 SVE add + ret
        after_code.extend_from_slice(&[0x20, 0x00, 0xa2, 0x04]);
        after_code.extend_from_slice(&[0x20, 0x00, 0xa2, 0x04]);
        after_code.extend_from_slice(&[0xc0, 0x03, 0x5f, 0xd6]);

        let base = 0x401000u64;
        let elf_before = ElfBinary {
            arch: TargetArch::AArch64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &before_code,
            }],
            symbols: vec![SymbolSpan {
                name: "old_crc_fn".to_string(),
                section_index: 1,
                addr: base,
                size: 8,
                is_ifunc: false,
            }],
        };
        let elf_after = ElfBinary {
            arch: TargetArch::AArch64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &after_code,
            }],
            symbols: vec![
                SymbolSpan {
                    name: "sve_small".to_string(),
                    section_index: 1,
                    addr: base,
                    size: 8,
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "sve_hot".to_string(),
                    section_index: 1,
                    addr: base + 8,
                    size: 12,
                    is_ifunc: false,
                },
            ],
        };

        let opts = AuditOptions {
            by_symbol: true,
            ..AuditOptions::default()
        };
        let rep_before = audit_binary("before.arm64", &elf_before, &opts);
        let rep_after = audit_binary("after.arm64", &elf_after, &opts);

        let diff = diff_reports_with_options(
            &rep_before,
            &rep_after,
            &DiffOptions {
                ignore_features: BTreeSet::new(),
                by_symbol: true,
                ..DiffOptions::default()
            },
        );
        assert!(diff.has_regression());
        assert_eq!(diff.arch, TargetArch::AArch64);
        assert_eq!(diff.added_features, BTreeSet::from([IsaFeature::ArmSve]));
        assert_eq!(
            diff.removed_features,
            BTreeSet::from([IsaFeature::ArmCrc32])
        );

        let added_map = diff.added_by_symbol.expect("added_by_symbol present");
        let sve_syms = &added_map[&IsaFeature::ArmSve];
        assert_eq!(sve_syms.len(), 2);
        assert_eq!(sve_syms[0].symbol, "sve_hot");
        assert_eq!(sve_syms[0].count, 2);
        assert_eq!(sve_syms[1].symbol, "sve_small");
        assert_eq!(sve_syms[1].count, 1);

        let removed_map = diff.removed_by_symbol.expect("removed_by_symbol present");
        let crc_syms = &removed_map[&IsaFeature::ArmCrc32];
        assert_eq!(crc_syms.len(), 1);
        assert_eq!(crc_syms[0].symbol, "old_crc_fn");
        assert_eq!(crc_syms[0].count, 1);
    }
}
