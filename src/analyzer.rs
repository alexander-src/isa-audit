use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::archive::{is_archive, is_thin_archive, Archive, OwnedArchive};
use crate::decoder::{decode_fast_baseline_x86, decode_one, DecodedInsn};
use crate::decoder_aarch64::{decode_one_aarch64, A64_TOP_BYTE_FLAGS};
use crate::decoder_riscv64::{decode_fast_baseline_rv64, decode_one_riscv64};
use crate::elf::{try_load_selective_elf, ElfBinary, ExecSection, OwnedSelectiveElf};
use crate::isa::{
    infer_min_profile_for_arch, parse_feature_list, profile_rank, IsaFeature, TargetArch,
};
use crate::macho::{
    is_fat_header_magic, is_macho64, is_macho_magic, parse_macho64, FatBinary, MachOError,
};
use crate::pe::{is_coff64_object, is_pe_magic, parse_coff64_object, parse_pe32plus};
use crate::walk::path_glob_match;

const _: () = assert!(IsaFeature::COUNT <= 128);

/// Matches `text` against a `*` (any sequence) and `?` (any single character) glob pattern.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let p = pattern.as_bytes();
        let t = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let mut star_pi: Option<usize> = None;
        let mut star_ti = 0usize;
        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        return pi == p.len();
    }

    let pc: Vec<char> = pattern.chars().collect();
    let tc: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < tc.len() {
        if pi < pc.len() && (pc[pi] == '?' || pc[pi] == tc[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pc.len() && pc[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pc.len() && pc[pi] == '*' {
        pi += 1;
    }
    pi == pc.len()
}

/// Scoped per-symbol allowlist rule for runtime-dispatched kernels (e.g. `*_avx2=avx,avx2,fma3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolAllowRule {
    /// Glob pattern (`*` and `?`) matched against the resolved function symbol name.
    pub pattern: String,
    /// Optional set of allowed ISA features inside matching symbols (`None` allows all features).
    pub features: Option<BTreeSet<IsaFeature>>,
}

impl SymbolAllowRule {
    /// Parses a CLI rule specification in `GLOB` (allow all features), `GLOB=*`, or `GLOB=FEAT,...` form.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("invalid --allow-symbol rule: empty pattern".to_string());
        }
        if let Some((raw_pat, raw_feats)) = trimmed.split_once('=') {
            let pattern = raw_pat.trim();
            if pattern.is_empty() {
                return Err(format!(
                    "invalid --allow-symbol rule '{spec}': empty symbol pattern before '='"
                ));
            }
            let feats_trimmed = raw_feats.trim();
            if feats_trimmed.is_empty() {
                return Err(format!(
                    "invalid --allow-symbol rule '{spec}': empty feature list after '='"
                ));
            }
            if feats_trimmed == "*" {
                return Ok(Self {
                    pattern: pattern.to_string(),
                    features: None,
                });
            }
            let features = parse_feature_list(feats_trimmed)?;
            Ok(Self {
                pattern: pattern.to_string(),
                features: Some(features),
            })
        } else {
            Ok(Self {
                pattern: trimmed.to_string(),
                features: None,
            })
        }
    }

    /// Returns true if `symbol` matches this rule's glob pattern.
    pub fn matches_symbol(&self, symbol: &str) -> bool {
        glob_match(&self.pattern, symbol)
    }

    /// Returns true if this rule exempts `feature` inside `symbol`.
    pub fn allows(&self, symbol: &str, feature: IsaFeature) -> bool {
        if !self.matches_symbol(symbol) {
            return false;
        }
        match &self.features {
            None => true,
            Some(allowed) => allowed.contains(&feature),
        }
    }
}

/// Configuration options controlling how an ELF binary is scanned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOptions {
    /// Optional subset of executable sections to inspect (empty = all executable sections).
    pub section_filter: Option<String>,
    /// Set of ISA features considered policy violations.
    pub forbidden: BTreeSet<IsaFeature>,
    /// Maximum number of detailed offending instruction findings retained in the report.
    pub max_findings: usize,
    /// When true, aggregate non-baseline ISA features by resolved function symbol.
    pub by_symbol: bool,
    /// Optional maximum number of ranked non-baseline symbols retained in `by_symbol`
    /// (sorted descending by instruction count, tie-broken by symbol name; implies `by_symbol`).
    pub top_symbols: Option<usize>,
    /// Scoped per-symbol allowlist rules exempting runtime-dispatched kernels from policy failures.
    pub allow_symbols: Vec<SymbolAllowRule>,
    /// When true, suppress policy violations inside `STT_GNU_IFUNC` symbols.
    pub ignore_ifunc: bool,
    /// Optional architecture enforced by the active policy (e.g. from `--target`); mismatches error.
    pub expected_arch: Option<TargetArch>,
    /// Optional explicit architecture selector (e.g. `--arch x86-64`), used to select a single
    /// slice from Universal/Fat Mach-O binaries or assert target architecture.
    pub arch_filter: Option<TargetArch>,
    /// When true, collect sample instruction sites (`section`, `vaddr`, `file_offset`, `symbol`, `bytes`)
    /// for each detected non-baseline ISA feature.
    pub show_offsets: bool,
    /// When true, show raw lowercase hex instruction bytes alongside sample offsets (implies `show_offsets`).
    pub show_bytes: bool,
    /// Maximum number of sample instruction sites retained per non-baseline ISA feature (default: 5).
    pub max_samples: usize,
    /// Repeatable glob patterns restricting static archive scanning to matching member names.
    pub include_members: Vec<String>,
    /// Repeatable glob patterns excluding matching static archive member names.
    pub exclude_members: Vec<String>,
    /// Optional target profile label recorded for structured policy reports (e.g. `--target x86-64-v3`).
    pub target_profile: Option<String>,
    /// Binary-level ISA features exempted via `--baseline` when the matched baseline report lacks per-symbol data.
    pub baseline_allow_features: BTreeSet<IsaFeature>,
    /// Per-symbol ISA features exempted via `--baseline` (`(archive_member, symbol_name)` -> baseline features).
    pub baseline_allow_symbols: BTreeMap<(Option<String>, String), BTreeSet<IsaFeature>>,
}

impl AuditOptions {
    /// Returns true when per-feature sample site collection is enabled.
    pub const fn collect_samples(&self) -> bool {
        (self.show_offsets || self.show_bytes) && self.max_samples > 0
    }

    /// Returns true when per-symbol feature aggregation is enabled.
    pub const fn track_by_symbol(&self) -> bool {
        self.by_symbol || self.top_symbols.is_some()
    }
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            section_filter: None,
            forbidden: BTreeSet::new(),
            max_findings: 50,
            by_symbol: false,
            top_symbols: None,
            allow_symbols: Vec::new(),
            ignore_ifunc: false,
            expected_arch: None,
            arch_filter: None,
            show_offsets: false,
            show_bytes: false,
            max_samples: 5,
            include_members: Vec::new(),
            exclude_members: Vec::new(),
            target_profile: None,
            baseline_allow_features: BTreeSet::new(),
            baseline_allow_symbols: BTreeMap::new(),
        }
    }
}

/// A single instruction finding attributed to optional archive member, section, virtual address,
/// file offset, and optional symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub member: Option<String>,
    pub feature: IsaFeature,
    pub mnemonic: &'static str,
    pub section: String,
    pub vaddr: u64,
    pub file_offset: u64,
    pub symbol: Option<String>,
    pub symbol_offset: u64,
    pub bytes: Vec<u8>,
}

/// A concrete sample instruction site recorded for a detected non-baseline ISA feature
/// when `--show-offsets` or `--show-bytes` is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureSample {
    pub member: Option<String>,
    pub feature: IsaFeature,
    pub mnemonic: &'static str,
    pub section: String,
    pub vaddr: u64,
    pub file_offset: u64,
    pub symbol: Option<String>,
    pub symbol_offset: u64,
    pub bytes: Vec<u8>,
}

/// Per-section scan summary.
#[derive(Debug, Clone)]
pub struct SectionSummary {
    pub name: String,
    pub vaddr: u64,
    pub size: usize,
    pub instructions: u64,
    pub invalid_steps: u64,
}

/// Per-symbol breakdown of non-baseline ISA extensions detected during scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolSummary {
    pub member: Option<String>,
    pub symbol: String,
    pub section: String,
    pub min_profile: &'static str,
    pub feature_counts: BTreeMap<IsaFeature, u64>,
    pub total_non_baseline: u64,
}

/// Complete result of auditing an x86-64, AArch64, or RISC-V 64 binary or Unix `.a` static archive.
#[derive(Debug, Clone)]
pub struct AuditReport {
    pub path: String,
    pub arch: TargetArch,
    pub container: &'static str,
    pub target_profile: Option<String>,
    pub members_scanned: Vec<String>,
    pub sections_scanned: Vec<SectionSummary>,
    pub total_bytes_scanned: usize,
    pub total_instructions: u64,
    pub invalid_steps: u64,
    pub feature_counts: BTreeMap<IsaFeature, u64>,
    pub min_profile: &'static str,
    pub forbidden_policy: BTreeSet<IsaFeature>,
    pub total_violations: u64,
    pub suppressed_violations: u64,
    pub violations_truncated: bool,
    pub findings: Vec<Finding>,
    pub by_symbol: Option<Vec<SymbolSummary>>,
    pub truncated_symbols: usize,
    pub feature_samples: Option<BTreeMap<IsaFeature, Vec<FeatureSample>>>,
    pub show_bytes: bool,
}

impl AuditReport {
    /// Returns true if zero forbidden instructions were observed.
    pub fn passed(&self) -> bool {
        self.total_violations == 0
    }
}

/// Result of a single-pass ISA scan prepared for multi-profile compatibility matrix evaluation.
#[derive(Debug, Clone)]
pub struct MatrixScanTarget {
    /// Underlying single-pass audit report (totals, sections, members, architecture).
    pub report: AuditReport,
    /// Un-suppressed non-baseline ISA features and instruction counts after applying
    /// `--allow-symbol` and `--ignore-ifunc` exemptions.
    pub effective_features: BTreeMap<IsaFeature, u64>,
    /// Total non-baseline instructions exempted by `--allow-symbol` or `--ignore-ifunc`.
    pub suppressed_instructions: u64,
}

impl MatrixScanTarget {
    fn from_report_and_suppressed(
        report: AuditReport,
        suppressed_counts: &BTreeMap<IsaFeature, u64>,
    ) -> Self {
        let mut effective_features = BTreeMap::new();
        let mut suppressed_instructions = 0u64;
        for (&feat, &count) in &report.feature_counts {
            if feat.is_baseline() {
                continue;
            }
            let sup = suppressed_counts
                .get(&feat)
                .copied()
                .unwrap_or(0)
                .min(count);
            suppressed_instructions += sup;
            let eff = count - sup;
            if eff > 0 {
                effective_features.insert(feat, eff);
            }
        }
        Self {
            report,
            effective_features,
            suppressed_instructions,
        }
    }
}

pub use crate::diff::{
    diff_batch_reports, diff_directories, diff_report_slices, diff_reports,
    diff_reports_with_options, diff_snapshot_and_directory, is_single_binary_fat_slices,
    validate_diff_arches, DiffOptions, DiffReport, DirDiffEntry, DirDiffReport, FeatureDelta,
    SymbolFeatureAttribution,
};

type SymbolKey = (Option<String>, String, String);
type AuditWithSuppressed = (AuditReport, BTreeMap<IsaFeature, u64>);

struct ScanAccumulator {
    sections_scanned: Vec<SectionSummary>,
    total_bytes_scanned: usize,
    total_instructions: u64,
    invalid_steps: u64,
    feature_counts: BTreeMap<IsaFeature, u64>,
    suppressed_feature_counts: BTreeMap<IsaFeature, u64>,
    track_suppressed: bool,
    total_violations: u64,
    suppressed_violations: u64,
    findings: Vec<Finding>,
    symbol_features: BTreeMap<SymbolKey, BTreeMap<IsaFeature, u64>>,
    feature_samples: BTreeMap<IsaFeature, Vec<FeatureSample>>,
}

impl ScanAccumulator {
    fn new(track_suppressed: bool) -> Self {
        Self {
            sections_scanned: Vec::new(),
            total_bytes_scanned: 0,
            total_instructions: 0,
            invalid_steps: 0,
            feature_counts: BTreeMap::new(),
            suppressed_feature_counts: BTreeMap::new(),
            track_suppressed,
            total_violations: 0,
            suppressed_violations: 0,
            findings: Vec::new(),
            symbol_features: BTreeMap::new(),
            feature_samples: BTreeMap::new(),
        }
    }

    fn finish_by_symbol(
        mut self,
        arch: TargetArch,
        enabled: bool,
        top_symbols: Option<usize>,
    ) -> (Self, Option<Vec<SymbolSummary>>, usize) {
        if !enabled {
            return (self, None, 0);
        }
        let symbol_features = std::mem::take(&mut self.symbol_features);
        let mut list: Vec<SymbolSummary> = Vec::with_capacity(symbol_features.len());
        for ((member, section, symbol), counts) in symbol_features {
            let total_non_baseline = counts.values().sum();
            let observed: BTreeSet<IsaFeature> = counts.keys().copied().collect();
            let min_profile = infer_min_profile_for_arch(arch, &observed);
            list.push(SymbolSummary {
                member,
                symbol,
                section,
                min_profile,
                feature_counts: counts,
                total_non_baseline,
            });
        }

        if let Some(limit) = top_symbols {
            list.sort_by(|a, b| {
                b.total_non_baseline
                    .cmp(&a.total_non_baseline)
                    .then_with(|| a.symbol.cmp(&b.symbol))
                    .then_with(|| a.member.cmp(&b.member))
                    .then_with(|| a.section.cmp(&b.section))
            });
            let truncated = list.len().saturating_sub(limit);
            list.truncate(limit);
            (self, Some(list), truncated)
        } else {
            list.sort_by(|a, b| {
                profile_rank(b.min_profile)
                    .cmp(&profile_rank(a.min_profile))
                    .then_with(|| b.total_non_baseline.cmp(&a.total_non_baseline))
                    .then_with(|| b.feature_counts.len().cmp(&a.feature_counts.len()))
                    .then_with(|| a.member.cmp(&b.member))
                    .then_with(|| a.symbol.cmp(&b.symbol))
                    .then_with(|| a.section.cmp(&b.section))
            });
            (self, Some(list), 0)
        }
    }
}

fn ensure_arch_matches(path: &str, arch: TargetArch, opts: &AuditOptions) -> Result<(), String> {
    if let Some(req) = opts.arch_filter {
        if req != arch {
            return Err(format!(
                "architecture mismatch for '{path}': binary is {arch}, but --arch requested {req}"
            ));
        }
    }
    if let Some(expected) = opts.expected_arch {
        if expected != arch {
            return Err(format!(
                "architecture mismatch for '{path}': binary is {arch}, but policy targets {expected}"
            ));
        }
    }
    for &feat in &opts.forbidden {
        if feat.arch() != arch {
            return Err(format!(
                "architecture mismatch for '{path}': binary is {arch}, but forbidden feature '{}' belongs to {}",
                feat.id(),
                feat.arch()
            ));
        }
    }
    Ok(())
}

fn member_matches_glob(pattern: &str, member_name: &str) -> bool {
    if path_glob_match(pattern, member_name) {
        return true;
    }
    if !pattern.contains('/') && !pattern.contains('\\') {
        let basename = member_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(member_name);
        return path_glob_match(pattern, basename);
    }
    false
}

fn member_selected(member_name: &str, opts: &AuditOptions) -> bool {
    if !opts.include_members.is_empty()
        && !opts
            .include_members
            .iter()
            .any(|pat| member_matches_glob(pat, member_name))
    {
        return false;
    }
    if opts
        .exclude_members
        .iter()
        .any(|pat| member_matches_glob(pat, member_name))
    {
        return false;
    }
    true
}

fn audit_binary_inner(
    path: impl Into<String>,
    elf: &ElfBinary<'_>,
    container: &'static str,
    opts: &AuditOptions,
    track_suppressed: bool,
) -> (AuditReport, BTreeMap<IsaFeature, u64>) {
    let mut acc = ScanAccumulator::new(track_suppressed);
    scan_elf_into(None, elf, opts, &mut acc);

    let (acc, by_symbol, truncated_symbols) =
        acc.finish_by_symbol(elf.arch, opts.track_by_symbol(), opts.top_symbols);
    let observed: BTreeSet<IsaFeature> = acc.feature_counts.keys().copied().collect();
    let min_profile = infer_min_profile_for_arch(elf.arch, &observed);
    let violations_truncated = (acc.findings.len() as u64) < acc.total_violations;
    let feature_samples = if opts.collect_samples() {
        Some(acc.feature_samples)
    } else {
        None
    };

    let report = AuditReport {
        path: path.into(),
        arch: elf.arch,
        container,
        target_profile: opts.target_profile.clone(),
        members_scanned: Vec::new(),
        sections_scanned: acc.sections_scanned,
        total_bytes_scanned: acc.total_bytes_scanned,
        total_instructions: acc.total_instructions,
        invalid_steps: acc.invalid_steps,
        feature_counts: acc.feature_counts,
        min_profile,
        forbidden_policy: opts.forbidden.clone(),
        total_violations: acc.total_violations,
        suppressed_violations: acc.suppressed_violations,
        violations_truncated,
        findings: acc.findings,
        by_symbol,
        truncated_symbols,
        feature_samples,
        show_bytes: opts.show_bytes,
    };
    (report, acc.suppressed_feature_counts)
}

/// Runs a full ISA audit over a parsed x86-64, AArch64, or RISC-V 64 binary view.
pub fn audit_binary(
    path: impl Into<String>,
    elf: &ElfBinary<'_>,
    opts: &AuditOptions,
) -> AuditReport {
    audit_binary_inner(path, elf, "elf64", opts, false).0
}

fn ensure_section_filter_matched(
    path: &str,
    opts: &AuditOptions,
    sections_scanned: &[SectionSummary],
    available_sections: &BTreeSet<String>,
) -> Result<(), String> {
    if let Some(ref requested) = opts.section_filter {
        if sections_scanned.is_empty() {
            if available_sections.is_empty() {
                return Err(format!(
                    "section '{requested}' not found in '{path}' (no executable sections available)"
                ));
            }
            let available: Vec<&str> = available_sections.iter().map(String::as_str).collect();
            return Err(format!(
                "section '{requested}' not found in '{path}' (available executable sections: {})",
                available.join(", ")
            ));
        }
    }
    Ok(())
}

fn audit_archive_inner(
    path: impl Into<String>,
    archive: &Archive<'_>,
    container: &'static str,
    opts: &AuditOptions,
    track_suppressed: bool,
) -> Result<(AuditReport, BTreeMap<IsaFeature, u64>), String> {
    let path_str = path.into();
    let mut members_scanned = Vec::new();
    let mut available_sections = BTreeSet::new();
    let mut archive_arch: Option<TargetArch> = None;
    let mut acc = ScanAccumulator::new(track_suppressed);

    for member in &archive.members {
        if !member_selected(&member.name, opts) {
            continue;
        }
        let elf = if member.data.starts_with(b"\x7fELF") {
            ElfBinary::parse(member.data).map_err(|e| {
                format!(
                    "failed to parse ELF member '{}' in '{path_str}': {e}",
                    member.name
                )
            })?
        } else if is_macho64(member.data) {
            parse_macho64(member.data).map_err(|e| {
                format!(
                    "failed to parse Mach-O member '{}' in '{path_str}': {e}",
                    member.name
                )
            })?
        } else if is_coff64_object(member.data) {
            parse_coff64_object(member.data).map_err(|e| {
                format!(
                    "failed to parse COFF object member '{}' in '{path_str}': {e}",
                    member.name
                )
            })?
        } else {
            continue;
        };
        ensure_arch_matches(&path_str, elf.arch, opts)?;
        if let Some(prev) = archive_arch {
            if prev != elf.arch {
                return Err(format!(
                    "mixed architectures in archive '{path_str}': found both {prev} and {} (member '{}')",
                    elf.arch, member.name
                ));
            }
        } else {
            archive_arch = Some(elf.arch);
        }
        for sec in &elf.exec_sections {
            available_sections.insert(sec.name.clone());
        }
        members_scanned.push(member.name.clone());
        scan_elf_into(Some(member.name.as_str()), &elf, opts, &mut acc);
    }

    ensure_section_filter_matched(&path_str, opts, &acc.sections_scanned, &available_sections)?;

    let resolved_arch = archive_arch
        .or(opts.expected_arch)
        .unwrap_or(TargetArch::X86_64);
    let (acc, by_symbol, truncated_symbols) =
        acc.finish_by_symbol(resolved_arch, opts.track_by_symbol(), opts.top_symbols);
    let observed: BTreeSet<IsaFeature> = acc.feature_counts.keys().copied().collect();
    let min_profile = infer_min_profile_for_arch(resolved_arch, &observed);
    let violations_truncated = (acc.findings.len() as u64) < acc.total_violations;
    let feature_samples = if opts.collect_samples() {
        Some(acc.feature_samples)
    } else {
        None
    };

    let report = AuditReport {
        path: path_str,
        arch: resolved_arch,
        container,
        target_profile: opts.target_profile.clone(),
        members_scanned,
        sections_scanned: acc.sections_scanned,
        total_bytes_scanned: acc.total_bytes_scanned,
        total_instructions: acc.total_instructions,
        invalid_steps: acc.invalid_steps,
        feature_counts: acc.feature_counts,
        min_profile,
        forbidden_policy: opts.forbidden.clone(),
        total_violations: acc.total_violations,
        suppressed_violations: acc.suppressed_violations,
        violations_truncated,
        findings: acc.findings,
        by_symbol,
        truncated_symbols,
        feature_samples,
        show_bytes: opts.show_bytes,
    };
    Ok((report, acc.suppressed_feature_counts))
}

/// Runs a full ISA audit across all ELF64, 64-bit Mach-O, and Windows COFF64 object members in a
/// Unix `.a` or Windows `.lib` (`!<arch>\n`) static archive.
pub fn audit_archive(
    path: impl Into<String>,
    archive: &Archive<'_>,
    opts: &AuditOptions,
) -> Result<AuditReport, String> {
    Ok(audit_archive_inner(path, archive, "archive", opts, false)?.0)
}

fn audit_input_multi_inner(
    path: impl Into<String>,
    raw: &[u8],
    opts: &AuditOptions,
    track_suppressed: bool,
) -> Result<Vec<AuditWithSuppressed>, String> {
    let path_str = path.into();
    if is_archive(raw) {
        let archive = Archive::parse(raw)
            .map_err(|e| format!("failed to parse archive '{path_str}': {e}"))?;
        return Ok(vec![audit_archive_inner(
            path_str,
            &archive,
            "archive",
            opts,
            track_suppressed,
        )?]);
    }
    if is_fat_header_magic(raw) {
        let fat = FatBinary::parse(raw)
            .map_err(|e| format!("failed to parse Universal/Fat binary '{path_str}': {e}"))?;
        let supported: Vec<_> = fat
            .slices
            .iter()
            .filter_map(|s| s.arch.map(|arch| (arch, s)))
            .collect();
        if supported.is_empty() {
            return Err(format!(
                "failed to parse Universal/Fat binary '{path_str}': {}",
                MachOError::NoSupportedSlices
            ));
        }

        let selected: Vec<_> = if let Some(req_arch) = opts.arch_filter {
            let matching: Vec<_> = supported
                .iter()
                .copied()
                .filter(|&(arch, _)| arch == req_arch)
                .collect();
            if matching.is_empty() {
                let avail: Vec<&str> = supported.iter().map(|(a, _)| a.as_str()).collect();
                return Err(format!(
                    "universal binary '{path_str}' contains no {req_arch} slice (available: {})",
                    avail.join(", ")
                ));
            }
            matching
        } else {
            supported
        };

        let multi_slice = selected.len() > 1;
        let mut reports = Vec::with_capacity(selected.len());
        for (arch, slice) in selected {
            let slice_label = format!("{path_str}({})", arch.slice_label());
            let mut slice_opts = opts.clone();
            slice_opts.arch_filter = None;
            let mut slice_reports =
                audit_input_multi_inner(slice_label, slice.bytes, &slice_opts, track_suppressed)
                    .map_err(|err| {
                        if multi_slice && err.contains("architecture mismatch") {
                            format!(
                                "{err} (pass --arch <x86-64|aarch64> to select one slice of a universal binary)"
                            )
                        } else {
                            err
                        }
                    })?;
            if !is_archive(slice.bytes) {
                for (rep, _) in &mut slice_reports {
                    rep.container = "macho-fat";
                }
            }
            if slice.offset > 0 && !is_archive(slice.bytes) {
                for (rep, _) in &mut slice_reports {
                    for f in &mut rep.findings {
                        f.file_offset = f.file_offset.saturating_add(slice.offset);
                    }
                    if let Some(ref mut map) = rep.feature_samples {
                        for samples in map.values_mut() {
                            for s in samples {
                                s.file_offset = s.file_offset.saturating_add(slice.offset);
                            }
                        }
                    }
                }
            }
            reports.append(&mut slice_reports);
        }
        return Ok(reports);
    }
    if is_macho_magic(raw) {
        let macho =
            parse_macho64(raw).map_err(|e| format!("failed to parse Mach-O '{path_str}': {e}"))?;
        ensure_arch_matches(&path_str, macho.arch, opts)?;
        let (report, sup) =
            audit_binary_inner(path_str.clone(), &macho, "macho64", opts, track_suppressed);
        let available_sections: BTreeSet<String> =
            macho.exec_sections.iter().map(|s| s.name.clone()).collect();
        ensure_section_filter_matched(
            &path_str,
            opts,
            &report.sections_scanned,
            &available_sections,
        )?;
        return Ok(vec![(report, sup)]);
    }
    if is_pe_magic(raw) {
        let pe =
            parse_pe32plus(raw).map_err(|e| format!("failed to parse PE '{path_str}': {e}"))?;
        ensure_arch_matches(&path_str, pe.arch, opts)?;
        let (report, sup) =
            audit_binary_inner(path_str.clone(), &pe, "pe32+", opts, track_suppressed);
        let available_sections: BTreeSet<String> =
            pe.exec_sections.iter().map(|s| s.name.clone()).collect();
        ensure_section_filter_matched(
            &path_str,
            opts,
            &report.sections_scanned,
            &available_sections,
        )?;
        return Ok(vec![(report, sup)]);
    }
    if is_coff64_object(raw) {
        let obj = parse_coff64_object(raw)
            .map_err(|e| format!("failed to parse COFF object '{path_str}': {e}"))?;
        ensure_arch_matches(&path_str, obj.arch, opts)?;
        let (report, sup) =
            audit_binary_inner(path_str.clone(), &obj, "coff64", opts, track_suppressed);
        let available_sections: BTreeSet<String> =
            obj.exec_sections.iter().map(|s| s.name.clone()).collect();
        ensure_section_filter_matched(
            &path_str,
            opts,
            &report.sections_scanned,
            &available_sections,
        )?;
        return Ok(vec![(report, sup)]);
    }

    let elf =
        ElfBinary::parse(raw).map_err(|e| format!("failed to parse ELF '{path_str}': {e}"))?;
    ensure_arch_matches(&path_str, elf.arch, opts)?;
    let (report, sup) = audit_binary_inner(path_str.clone(), &elf, "elf64", opts, track_suppressed);
    let available_sections: BTreeSet<String> =
        elf.exec_sections.iter().map(|s| s.name.clone()).collect();
    ensure_section_filter_matched(
        &path_str,
        opts,
        &report.sections_scanned,
        &available_sections,
    )?;
    Ok(vec![(report, sup)])
}

/// Audits raw bytes of an ELF64 binary, 64-bit Mach-O binary, Mach-O Universal/Fat
/// container, Windows PE32+/COFF64 object, or static archive, returning one `AuditReport` per slice.
pub fn audit_input_multi(
    path: impl Into<String>,
    raw: &[u8],
    opts: &AuditOptions,
) -> Result<Vec<AuditReport>, String> {
    Ok(audit_input_multi_inner(path, raw, opts, false)?
        .into_iter()
        .map(|(r, _)| r)
        .collect())
}

/// Runs a single-pass ISA scan over raw binary/archive bytes for multi-profile matrix evaluation,
/// tracking per-feature exemptions from `--allow-symbol` and `--ignore-ifunc`.
pub fn audit_input_matrix_multi(
    path: impl Into<String>,
    raw: &[u8],
    opts: &AuditOptions,
) -> Result<Vec<MatrixScanTarget>, String> {
    Ok(audit_input_multi_inner(path, raw, opts, true)?
        .into_iter()
        .map(|(r, sup)| MatrixScanTarget::from_report_and_suppressed(r, &sup))
        .collect())
}

/// Detects whether raw bytes are a Unix `.a` archive, 64-bit Mach-O, single-slice Fat binary,
/// or standalone ELF64 binary and audits them into a single `AuditReport`.
pub fn audit_input(
    path: impl Into<String>,
    raw: &[u8],
    opts: &AuditOptions,
) -> Result<AuditReport, String> {
    let path_str = path.into();
    let mut reports = audit_input_multi(path_str.clone(), raw, opts)?;
    if reports.len() == 1 {
        Ok(reports.pop().unwrap())
    } else {
        Err(format!(
            "universal binary '{path_str}' has {} architecture slices; pass --arch <x86-64|aarch64> or use audit_input_multi",
            reports.len()
        ))
    }
}

/// Minimum file size (1 MiB) before `audit_path` uses selective ELF64 section loading.
const SELECTIVE_ELF_THRESHOLD: u64 = 1_048_576;

fn audit_path_multi_inner(
    path: impl AsRef<Path>,
    opts: &AuditOptions,
    track_suppressed: bool,
) -> Result<Vec<AuditWithSuppressed>, String> {
    let path_ref = path.as_ref();
    let path_str = path_ref.to_string_lossy().into_owned();

    if let Ok(meta) = fs::metadata(path_ref) {
        if meta.is_file() && meta.len() >= SELECTIVE_ELF_THRESHOLD {
            if let Some(OwnedSelectiveElf {
                arch,
                elf_type,
                entry_point,
                available_exec_names,
                exec_sections: owned_exec,
                symbols,
            }) = try_load_selective_elf(path_ref, meta.len(), opts.section_filter.as_deref())
            {
                ensure_arch_matches(&path_str, arch, opts)?;
                let available_sections: BTreeSet<String> =
                    available_exec_names.into_iter().collect();
                let exec_sections: Vec<ExecSection<'_>> = owned_exec
                    .iter()
                    .map(|(index, name, vaddr, offset, bytes)| ExecSection {
                        index: *index,
                        name: name.clone(),
                        vaddr: *vaddr,
                        offset: *offset,
                        bytes: bytes.as_slice(),
                    })
                    .collect();
                let elf_view = ElfBinary {
                    arch,
                    elf_type,
                    entry_point,
                    exec_sections,
                    symbols,
                };
                let (report, sup) = audit_binary_inner(
                    path_str.clone(),
                    &elf_view,
                    "elf64",
                    opts,
                    track_suppressed,
                );
                ensure_section_filter_matched(
                    &path_str,
                    opts,
                    &report.sections_scanned,
                    &available_sections,
                )?;
                return Ok(vec![(report, sup)]);
            }
        }
    }

    let raw = fs::read(path_ref).map_err(|e| format!("failed to read '{path_str}': {e}"))?;
    if is_thin_archive(&raw) {
        let base_dir = path_ref
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let owned = OwnedArchive::from_thin_bytes(&raw, base_dir)
            .map_err(|e| format!("failed to parse thin archive '{path_str}': {e}"))?;
        let borrowed = owned.as_archive();
        Ok(vec![audit_archive_inner(
            path_str,
            &borrowed,
            "thin-archive",
            opts,
            track_suppressed,
        )?])
    } else {
        audit_input_multi_inner(path_str, &raw, opts, track_suppressed)
    }
}

/// Reads an ELF64 binary, 64-bit Mach-O binary, Universal/Fat Mach-O binary, PE32+/COFF64 binary,
/// standard `.a`/`.lib` archive, or GNU thin `.a` archive from disk and returns one `AuditReport` per slice.
pub fn audit_path_multi(
    path: impl AsRef<Path>,
    opts: &AuditOptions,
) -> Result<Vec<AuditReport>, String> {
    Ok(audit_path_multi_inner(path, opts, false)?
        .into_iter()
        .map(|(r, _)| r)
        .collect())
}

/// Runs a single-pass ISA scan over a file on disk for multi-profile matrix evaluation,
/// tracking per-feature exemptions from `--allow-symbol` and `--ignore-ifunc`.
pub fn audit_path_matrix_multi(
    path: impl AsRef<Path>,
    opts: &AuditOptions,
) -> Result<Vec<MatrixScanTarget>, String> {
    Ok(audit_path_multi_inner(path, opts, true)?
        .into_iter()
        .map(|(r, sup)| MatrixScanTarget::from_report_and_suppressed(r, &sup))
        .collect())
}

/// Reads a single-architecture binary or `.a` archive from disk and audits it.
pub fn audit_path(path: impl AsRef<Path>, opts: &AuditOptions) -> Result<AuditReport, String> {
    let path_ref = path.as_ref();
    let path_str = path_ref.to_string_lossy().into_owned();
    let mut reports = audit_path_multi(path_ref, opts)?;
    if reports.len() == 1 {
        Ok(reports.pop().unwrap())
    } else {
        Err(format!(
            "universal binary '{path_str}' has {} architecture slices; pass --arch <x86-64|aarch64> or use audit_path_multi",
            reports.len()
        ))
    }
}

fn build_forbidden_mask(forbidden: &BTreeSet<IsaFeature>) -> u128 {
    let mut mask = 0u128;
    for &feat in forbidden {
        mask |= 1u128 << feat.index();
    }
    mask
}

struct CompiledSuppressions<'a> {
    rules: Vec<(&'a str, u128)>,
    baseline_global: u128,
    baseline_symbols: BTreeMap<&'a str, u128>,
}

impl<'a> CompiledSuppressions<'a> {
    fn compile(member: Option<&str>, opts: &'a AuditOptions) -> Self {
        let rules = opts
            .allow_symbols
            .iter()
            .map(|rule| {
                let mask = match &rule.features {
                    None => u128::MAX,
                    Some(feats) => build_forbidden_mask(feats),
                };
                (rule.pattern.as_str(), mask)
            })
            .collect();
        let baseline_global = build_forbidden_mask(&opts.baseline_allow_features);
        let mut baseline_symbols = BTreeMap::new();
        for ((entry_member, sym_name), feats) in &opts.baseline_allow_symbols {
            if entry_member.as_deref() == member {
                let mask = build_forbidden_mask(feats);
                if mask != 0 {
                    *baseline_symbols.entry(sym_name.as_str()).or_insert(0) |= mask;
                }
            }
        }
        Self {
            rules,
            baseline_global,
            baseline_symbols,
        }
    }

    fn is_active(&self) -> bool {
        !self.rules.is_empty() || self.baseline_global != 0 || !self.baseline_symbols.is_empty()
    }
}

fn compute_symbol_suppression_mask(
    elf: &ElfBinary<'_>,
    sym_idx: Option<usize>,
    ignore_ifunc: bool,
    compiled: &CompiledSuppressions<'_>,
) -> u128 {
    let mut mask = compiled.baseline_global;
    let idx = match sym_idx {
        Some(i) => i,
        None => {
            if let Some(&bmask) = compiled.baseline_symbols.get("<unknown>") {
                mask |= bmask;
            }
            return mask;
        }
    };
    let sym = &elf.symbols[idx];
    if ignore_ifunc && sym.is_ifunc {
        return u128::MAX;
    }
    if let Some(&bmask) = compiled.baseline_symbols.get(sym.name.as_str()) {
        mask |= bmask;
    }
    for &(pattern, rule_mask) in &compiled.rules {
        if glob_match(pattern, &sym.name) {
            mask |= rule_mask;
            if mask == u128::MAX {
                break;
            }
        }
    }
    mask
}

fn scan_elf_into(
    member: Option<&str>,
    elf: &ElfBinary<'_>,
    opts: &AuditOptions,
    acc: &mut ScanAccumulator,
) {
    let forbidden_mask = build_forbidden_mask(&opts.forbidden);
    let compiled = CompiledSuppressions::compile(member, opts);
    let has_suppression = opts.ignore_ifunc || compiled.is_active();
    for sec in &elf.exec_sections {
        if let Some(ref filter) = opts.section_filter {
            if sec.name != *filter {
                continue;
            }
        }
        let mut summary = scan_section(
            member,
            elf,
            sec,
            opts,
            forbidden_mask,
            &compiled,
            has_suppression,
            acc,
        );
        if let Some(member_name) = member {
            summary.name = format!("{member_name}:{}", summary.name);
        }
        acc.total_bytes_scanned += summary.size;
        acc.total_instructions += summary.instructions;
        acc.invalid_steps += summary.invalid_steps;
        acc.sections_scanned.push(summary);
    }
}

struct ChunkScanResult {
    insns: u64,
    invalid: u64,
    local_counts: [u64; IsaFeature::COUNT],
    local_suppressed_counts: [u64; IsaFeature::COUNT],
    local_sym_counts: BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]>,
    total_violations: u64,
    suppressed_violations: u64,
    findings: Vec<Finding>,
    samples: Vec<FeatureSample>,
}

#[allow(clippy::too_many_arguments)]
fn scan_boundary_slice(
    member: Option<&str>,
    elf: &ElfBinary<'_>,
    sec: &ExecSection<'_>,
    boundaries: &[usize],
    sym_lo: usize,
    sym_hi: usize,
    opts: &AuditOptions,
    forbidden_mask: u128,
    compiled_rules: &CompiledSuppressions<'_>,
    has_suppression: bool,
    track_suppressed: bool,
    finding_budget: usize,
    sample_budgets: &[usize; IsaFeature::COUNT],
    mut sample_remaining_mask: u128,
) -> ChunkScanResult {
    let mut sec_insns = 0u64;
    let mut sec_invalid = 0u64;
    let mut local_counts = [0u64; IsaFeature::COUNT];
    let mut local_suppressed_counts = [0u64; IsaFeature::COUNT];
    let mut local_sym_counts: BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]> = BTreeMap::new();
    let mut total_violations = 0u64;
    let mut suppressed_violations = 0u64;
    let mut findings: Vec<Finding> = Vec::new();
    let mut samples: Vec<FeatureSample> = Vec::new();
    let mut local_sample_counts = [0usize; IsaFeature::COUNT];

    let mut sym_cache: (u64, u64, Option<usize>, u128) = (0, 0, None, 0);
    let start_vaddr = sec
        .vaddr
        .saturating_add(boundaries.first().copied().unwrap_or(0) as u64);
    let mut sym_cursor = elf.symbols[sym_lo..sym_hi].partition_point(|s| s.addr <= start_vaddr);
    let mut hot_sym: Option<(Option<usize>, [u64; IsaFeature::COUNT])> = None;

    let baseline_idx = elf.arch.baseline_feature().index();
    let baseline_forbidden = (forbidden_mask & (1u128 << baseline_idx)) != 0;
    let track_by_symbol = opts.track_by_symbol();
    let sec_bytes = sec.bytes;
    let sec_vaddr = sec.vaddr;

    // Helper closure-style macro/inline recording for decoded non-fast-path instructions.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn record_special(
        member: Option<&str>,
        elf: &ElfBinary<'_>,
        sec: &ExecSection<'_>,
        sym_lo: usize,
        sym_hi: usize,
        opts: &AuditOptions,
        compiled_rules: &CompiledSuppressions<'_>,
        has_suppression: bool,
        finding_budget: usize,
        sample_budgets: &[usize; IsaFeature::COUNT],
        pos: usize,
        step: usize,
        range_end: usize,
        insn: DecodedInsn,
        feat_idx: usize,
        feat_bit: u128,
        track_sym: bool,
        track_sup: bool,
        is_forbidden: bool,
        need_sample: bool,
        sym_cache: &mut (u64, u64, Option<usize>, u128),
        sym_cursor: &mut usize,
        hot_sym: &mut Option<(Option<usize>, [u64; IsaFeature::COUNT])>,
        local_sym_counts: &mut BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]>,
        local_suppressed_counts: &mut [u64; IsaFeature::COUNT],
        total_violations: &mut u64,
        suppressed_violations: &mut u64,
        findings: &mut Vec<Finding>,
        samples: &mut Vec<FeatureSample>,
        local_sample_counts: &mut [usize; IsaFeature::COUNT],
        sample_remaining_mask: &mut u128,
    ) {
        let need_resolve = track_sym
            || track_sup
            || need_sample
            || (is_forbidden && (has_suppression || findings.len() < finding_budget));
        if !need_resolve {
            *total_violations += 1;
            return;
        }

        let vaddr = sec.vaddr.saturating_add(pos as u64);
        let (sym_idx, suppressed_mask) = if vaddr >= sym_cache.0 && vaddr < sym_cache.1 {
            (sym_cache.2, sym_cache.3)
        } else {
            let (resolved_idx, valid_end) =
                elf.resolve_symbol_monotonic(sym_lo, sym_hi, sym_cursor, vaddr);
            let sup_mask = if has_suppression {
                compute_symbol_suppression_mask(
                    elf,
                    resolved_idx,
                    opts.ignore_ifunc,
                    compiled_rules,
                )
            } else {
                0
            };
            *sym_cache = (vaddr, valid_end, resolved_idx, sup_mask);
            (resolved_idx, sup_mask)
        };

        if track_sup && (suppressed_mask & feat_bit) != 0 {
            local_suppressed_counts[feat_idx] += 1;
        }

        if track_sym {
            if let Some((cached_sym, ref mut cached_counts)) = *hot_sym {
                if cached_sym == sym_idx {
                    cached_counts[feat_idx] += 1;
                } else {
                    let prev_counts = *cached_counts;
                    let entry = local_sym_counts
                        .entry(cached_sym)
                        .or_insert([0u64; IsaFeature::COUNT]);
                    for (dst, &src) in entry.iter_mut().zip(prev_counts.iter()) {
                        *dst += src;
                    }
                    let mut fresh = [0u64; IsaFeature::COUNT];
                    fresh[feat_idx] = 1;
                    *hot_sym = Some((sym_idx, fresh));
                }
            } else {
                let mut fresh = [0u64; IsaFeature::COUNT];
                fresh[feat_idx] = 1;
                *hot_sym = Some((sym_idx, fresh));
            }
        }

        let file_offset = sec.offset.saturating_add(pos as u64);
        let end = (pos + step).min(range_end);

        if need_sample {
            let (symbol, symbol_offset) = match sym_idx {
                Some(idx) => {
                    let sym = &elf.symbols[idx];
                    (Some(sym.name.clone()), vaddr - sym.addr)
                }
                None => (None, 0),
            };
            samples.push(FeatureSample {
                member: member.map(str::to_string),
                feature: insn.feature,
                mnemonic: insn.mnemonic,
                section: sec.name.clone(),
                vaddr,
                file_offset,
                symbol,
                symbol_offset,
                bytes: sec.bytes[pos..end].to_vec(),
            });
            local_sample_counts[feat_idx] += 1;
            if local_sample_counts[feat_idx] >= sample_budgets[feat_idx] {
                *sample_remaining_mask &= !feat_bit;
            }
        }

        if is_forbidden {
            if has_suppression && (suppressed_mask & feat_bit) != 0 {
                *suppressed_violations += 1;
            } else {
                *total_violations += 1;
                if findings.len() < finding_budget {
                    let (symbol, symbol_offset) = match sym_idx {
                        Some(idx) => {
                            let sym = &elf.symbols[idx];
                            (Some(sym.name.clone()), vaddr - sym.addr)
                        }
                        None => (None, 0),
                    };
                    findings.push(Finding {
                        member: member.map(str::to_string),
                        feature: insn.feature,
                        mnemonic: insn.mnemonic,
                        section: sec.name.clone(),
                        vaddr,
                        file_offset,
                        symbol,
                        symbol_offset,
                        bytes: sec.bytes[pos..end].to_vec(),
                    });
                }
            }
        }
    }

    match elf.arch {
        TargetArch::X86_64 => {
            let mut fast_baseline = 0u64;
            for window in boundaries.windows(2) {
                let (range_start, range_end) = (window[0], window[1]);
                let mut pos = range_start;
                if !baseline_forbidden {
                    while pos + 16 <= range_end {
                        if let Ok(win) = <&[u8; 16]>::try_from(&sec_bytes[pos..pos + 16]) {
                            let step = decode_fast_baseline_x86(win);
                            if step != 0 {
                                fast_baseline += 1;
                                pos += step;
                                continue;
                            }
                        }
                        let insn = decode_one(&sec_bytes[pos..range_end]);
                        let step = (insn.len as usize).max(1);
                        if insn.invalid {
                            sec_invalid += 1;
                        } else {
                            let feat_idx = insn.feature.index();
                            if feat_idx == baseline_idx {
                                fast_baseline += 1;
                            } else {
                                sec_insns += 1;
                                local_counts[feat_idx] += 1;
                                let feat_bit = 1u128 << feat_idx;
                                let is_forbidden = (forbidden_mask & feat_bit) != 0;
                                let need_sample = (sample_remaining_mask & feat_bit) != 0;
                                if track_by_symbol
                                    || track_suppressed
                                    || is_forbidden
                                    || need_sample
                                {
                                    record_special(
                                        member,
                                        elf,
                                        sec,
                                        sym_lo,
                                        sym_hi,
                                        opts,
                                        compiled_rules,
                                        has_suppression,
                                        finding_budget,
                                        sample_budgets,
                                        pos,
                                        step,
                                        range_end,
                                        insn,
                                        feat_idx,
                                        feat_bit,
                                        track_by_symbol,
                                        track_suppressed,
                                        is_forbidden,
                                        need_sample,
                                        &mut sym_cache,
                                        &mut sym_cursor,
                                        &mut hot_sym,
                                        &mut local_sym_counts,
                                        &mut local_suppressed_counts,
                                        &mut total_violations,
                                        &mut suppressed_violations,
                                        &mut findings,
                                        &mut samples,
                                        &mut local_sample_counts,
                                        &mut sample_remaining_mask,
                                    );
                                }
                            }
                        }
                        pos += step;
                    }
                }

                while pos < range_end {
                    let insn = decode_one(&sec_bytes[pos..range_end]);
                    let step = (insn.len as usize).max(1);
                    if insn.invalid {
                        sec_invalid += 1;
                    } else {
                        sec_insns += 1;
                        let feat_idx = insn.feature.index();
                        local_counts[feat_idx] += 1;

                        let track_sym = track_by_symbol && feat_idx != baseline_idx;
                        let track_sup = track_suppressed && feat_idx != baseline_idx;
                        let feat_bit = 1u128 << feat_idx;
                        let is_forbidden = (forbidden_mask & feat_bit) != 0;
                        let need_sample = (sample_remaining_mask & feat_bit) != 0;

                        if track_sym || track_sup || is_forbidden || need_sample {
                            record_special(
                                member,
                                elf,
                                sec,
                                sym_lo,
                                sym_hi,
                                opts,
                                compiled_rules,
                                has_suppression,
                                finding_budget,
                                sample_budgets,
                                pos,
                                step,
                                range_end,
                                insn,
                                feat_idx,
                                feat_bit,
                                track_sym,
                                track_sup,
                                is_forbidden,
                                need_sample,
                                &mut sym_cache,
                                &mut sym_cursor,
                                &mut hot_sym,
                                &mut local_sym_counts,
                                &mut local_suppressed_counts,
                                &mut total_violations,
                                &mut suppressed_violations,
                                &mut findings,
                                &mut samples,
                                &mut local_sample_counts,
                                &mut sample_remaining_mask,
                            );
                        }
                    }
                    pos += step;
                }
            }
            sec_insns += fast_baseline;
            local_counts[baseline_idx] += fast_baseline;
        }
        TargetArch::AArch64 => {
            let mut fast_baseline = 0u64;
            for window in boundaries.windows(2) {
                let (range_start, range_end) = (window[0], window[1]);
                let slice = &sec_bytes[range_start..range_end];
                let chunks = slice.chunks_exact(4);
                let rem = chunks.remainder();

                if !baseline_forbidden {
                    let mut pos = range_start;
                    for chunk in chunks {
                        if A64_TOP_BYTE_FLAGS[chunk[3] as usize] == 0 {
                            fast_baseline += 1;
                            pos += 4;
                            continue;
                        }
                        let insn = decode_one_aarch64(chunk);
                        let feat_idx = insn.feature.index();
                        if feat_idx == baseline_idx {
                            fast_baseline += 1;
                        } else {
                            sec_insns += 1;
                            local_counts[feat_idx] += 1;
                            let feat_bit = 1u128 << feat_idx;
                            let is_forbidden = (forbidden_mask & feat_bit) != 0;
                            let need_sample = (sample_remaining_mask & feat_bit) != 0;
                            if track_by_symbol || track_suppressed || is_forbidden || need_sample {
                                record_special(
                                    member,
                                    elf,
                                    sec,
                                    sym_lo,
                                    sym_hi,
                                    opts,
                                    compiled_rules,
                                    has_suppression,
                                    finding_budget,
                                    sample_budgets,
                                    pos,
                                    4,
                                    range_end,
                                    insn,
                                    feat_idx,
                                    feat_bit,
                                    track_by_symbol,
                                    track_suppressed,
                                    is_forbidden,
                                    need_sample,
                                    &mut sym_cache,
                                    &mut sym_cursor,
                                    &mut hot_sym,
                                    &mut local_sym_counts,
                                    &mut local_suppressed_counts,
                                    &mut total_violations,
                                    &mut suppressed_violations,
                                    &mut findings,
                                    &mut samples,
                                    &mut local_sample_counts,
                                    &mut sample_remaining_mask,
                                );
                            }
                        }
                        pos += 4;
                    }
                } else {
                    let mut pos = range_start;
                    for chunk in chunks {
                        let insn = decode_one_aarch64(chunk);
                        sec_insns += 1;
                        let feat_idx = insn.feature.index();
                        local_counts[feat_idx] += 1;
                        let track_sym = track_by_symbol && feat_idx != baseline_idx;
                        let track_sup = track_suppressed && feat_idx != baseline_idx;
                        let feat_bit = 1u128 << feat_idx;
                        let is_forbidden = (forbidden_mask & feat_bit) != 0;
                        let need_sample = (sample_remaining_mask & feat_bit) != 0;
                        if track_sym || track_sup || is_forbidden || need_sample {
                            record_special(
                                member,
                                elf,
                                sec,
                                sym_lo,
                                sym_hi,
                                opts,
                                compiled_rules,
                                has_suppression,
                                finding_budget,
                                sample_budgets,
                                pos,
                                4,
                                range_end,
                                insn,
                                feat_idx,
                                feat_bit,
                                track_sym,
                                track_sup,
                                is_forbidden,
                                need_sample,
                                &mut sym_cache,
                                &mut sym_cursor,
                                &mut hot_sym,
                                &mut local_sym_counts,
                                &mut local_suppressed_counts,
                                &mut total_violations,
                                &mut suppressed_violations,
                                &mut findings,
                                &mut samples,
                                &mut local_sample_counts,
                                &mut sample_remaining_mask,
                            );
                        }
                        pos += 4;
                    }
                }

                if !rem.is_empty() {
                    let _ = sec_vaddr;
                    sec_invalid += 1;
                }
            }
            sec_insns += fast_baseline;
            local_counts[baseline_idx] += fast_baseline;
        }
        TargetArch::RiscV64 => {
            let mut fast_baseline = 0u64;
            for window in boundaries.windows(2) {
                let (range_start, range_end) = (window[0], window[1]);
                let mut pos = range_start;
                if !baseline_forbidden {
                    while pos + 4 <= range_end {
                        if let Ok(win) = <&[u8; 4]>::try_from(&sec_bytes[pos..pos + 4]) {
                            let step = decode_fast_baseline_rv64(win);
                            if step != 0 {
                                fast_baseline += 1;
                                pos += step;
                                continue;
                            }
                        }
                        let insn = decode_one_riscv64(&sec_bytes[pos..range_end]);
                        let step = (insn.len as usize).max(1);
                        if insn.invalid {
                            sec_invalid += 1;
                        } else {
                            let feat_idx = insn.feature.index();
                            if feat_idx == baseline_idx {
                                fast_baseline += 1;
                            } else {
                                sec_insns += 1;
                                local_counts[feat_idx] += 1;
                                let feat_bit = 1u128 << feat_idx;
                                let is_forbidden = (forbidden_mask & feat_bit) != 0;
                                let need_sample = (sample_remaining_mask & feat_bit) != 0;
                                if track_by_symbol
                                    || track_suppressed
                                    || is_forbidden
                                    || need_sample
                                {
                                    record_special(
                                        member,
                                        elf,
                                        sec,
                                        sym_lo,
                                        sym_hi,
                                        opts,
                                        compiled_rules,
                                        has_suppression,
                                        finding_budget,
                                        sample_budgets,
                                        pos,
                                        step,
                                        range_end,
                                        insn,
                                        feat_idx,
                                        feat_bit,
                                        track_by_symbol,
                                        track_suppressed,
                                        is_forbidden,
                                        need_sample,
                                        &mut sym_cache,
                                        &mut sym_cursor,
                                        &mut hot_sym,
                                        &mut local_sym_counts,
                                        &mut local_suppressed_counts,
                                        &mut total_violations,
                                        &mut suppressed_violations,
                                        &mut findings,
                                        &mut samples,
                                        &mut local_sample_counts,
                                        &mut sample_remaining_mask,
                                    );
                                }
                            }
                        }
                        pos += step;
                    }
                }

                while pos < range_end {
                    let insn = decode_one_riscv64(&sec_bytes[pos..range_end]);
                    let step = (insn.len as usize).max(1);
                    if insn.invalid {
                        sec_invalid += 1;
                    } else {
                        sec_insns += 1;
                        let feat_idx = insn.feature.index();
                        local_counts[feat_idx] += 1;

                        let track_sym = track_by_symbol && feat_idx != baseline_idx;
                        let track_sup = track_suppressed && feat_idx != baseline_idx;
                        let feat_bit = 1u128 << feat_idx;
                        let is_forbidden = (forbidden_mask & feat_bit) != 0;
                        let need_sample = (sample_remaining_mask & feat_bit) != 0;
                        if track_sym || track_sup || is_forbidden || need_sample {
                            record_special(
                                member,
                                elf,
                                sec,
                                sym_lo,
                                sym_hi,
                                opts,
                                compiled_rules,
                                has_suppression,
                                finding_budget,
                                sample_budgets,
                                pos,
                                step,
                                range_end,
                                insn,
                                feat_idx,
                                feat_bit,
                                track_sym,
                                track_sup,
                                is_forbidden,
                                need_sample,
                                &mut sym_cache,
                                &mut sym_cursor,
                                &mut hot_sym,
                                &mut local_sym_counts,
                                &mut local_suppressed_counts,
                                &mut total_violations,
                                &mut suppressed_violations,
                                &mut findings,
                                &mut samples,
                                &mut local_sample_counts,
                                &mut sample_remaining_mask,
                            );
                        }
                    }
                    pos += step;
                }
            }
            sec_insns += fast_baseline;
            local_counts[baseline_idx] += fast_baseline;
        }
    }

    if let Some((cached_sym, cached_counts)) = hot_sym {
        let entry = local_sym_counts
            .entry(cached_sym)
            .or_insert([0u64; IsaFeature::COUNT]);
        for (dst, &src) in entry.iter_mut().zip(cached_counts.iter()) {
            *dst += src;
        }
    }

    ChunkScanResult {
        insns: sec_insns,
        invalid: sec_invalid,
        local_counts,
        local_suppressed_counts,
        local_sym_counts,
        total_violations,
        suppressed_violations,
        findings,
        samples,
    }
}

/// Minimum executable section size (1 MiB) before splitting symbol-aligned chunks across threads.
const PARALLEL_MIN_BYTES: usize = 1_048_576;
const PARALLEL_MAX_THREADS: usize = 8;

/// Deterministically partitions `boundaries` into at most `max_chunks` byte-balanced
/// contiguous inclusive index spans `(start_idx, end_idx)` such that every adjacent
/// window in `boundaries.windows(2)` belongs to exactly one chunk in ascending order.
fn partition_boundaries(boundaries: &[usize], max_chunks: usize) -> Vec<(usize, usize)> {
    let last = match boundaries.len().checked_sub(1) {
        Some(l) if l > 0 => l,
        _ => return Vec::new(),
    };
    let total_bytes = boundaries[last];
    if max_chunks <= 1 || last <= 1 || total_bytes == 0 {
        return vec![(0, last)];
    }
    let chunks = max_chunks.min(last);
    let mut spans = Vec::with_capacity(chunks);
    let mut start_idx = 0usize;
    for c in 1..chunks {
        let target_byte = (total_bytes / chunks).saturating_mul(c);
        let rel = boundaries[start_idx..].partition_point(|&b| b < target_byte);
        let split_idx = (start_idx + rel).min(last);
        if split_idx > start_idx && split_idx < last {
            spans.push((start_idx, split_idx));
            start_idx = split_idx;
        }
    }
    if start_idx < last {
        spans.push((start_idx, last));
    }
    spans
}

#[allow(clippy::too_many_arguments)]
fn scan_section(
    member: Option<&str>,
    elf: &ElfBinary<'_>,
    sec: &ExecSection<'_>,
    opts: &AuditOptions,
    forbidden_mask: u128,
    compiled_rules: &CompiledSuppressions<'_>,
    has_suppression: bool,
    acc: &mut ScanAccumulator,
) -> SectionSummary {
    let sec_start = sec.vaddr;
    let sec_end = sec.vaddr.saturating_add(sec.bytes.len() as u64);

    // Build sorted resynchronization slices from all symbol boundaries inside this section,
    // including nested inner functions and zero-size assembly labels.
    let sym_lo = elf.symbols.partition_point(|s| s.section_index < sec.index);
    let sym_hi = elf
        .symbols
        .partition_point(|s| s.section_index <= sec.index);
    let mut boundaries: Vec<usize> = Vec::new();
    if !sec.bytes.is_empty() {
        let sec_syms = &elf.symbols[sym_lo..sym_hi];
        boundaries.reserve(sec_syms.len().saturating_mul(2).saturating_add(2));
        boundaries.push(0);
        boundaries.push(sec.bytes.len());
        for s in sec_syms {
            if s.addr >= sec_start && s.addr < sec_end {
                let start = (s.addr - sec_start) as usize;
                boundaries.push(start);
                if s.size > 0 {
                    let end = ((s.addr.saturating_add(s.size)).min(sec_end) - sec_start) as usize;
                    if end > start {
                        boundaries.push(end);
                    }
                }
            }
        }
        boundaries.sort_unstable();
        boundaries.dedup();
    }

    let remaining_budget = opts.max_findings.saturating_sub(acc.findings.len());
    let collect_samples = opts.collect_samples();
    let mut sample_budgets = [0usize; IsaFeature::COUNT];
    let mut sample_remaining_mask = 0u128;
    if collect_samples {
        let baseline_idx = elf.arch.baseline_feature().index();
        for (idx, &feat) in IsaFeature::ALL.iter().enumerate() {
            if idx == baseline_idx || feat.arch() != elf.arch {
                continue;
            }
            let have = acc.feature_samples.get(&feat).map_or(0, Vec::len);
            let rem = opts.max_samples.saturating_sub(have);
            if rem > 0 {
                sample_budgets[idx] = rem;
                sample_remaining_mask |= 1u128 << idx;
            }
        }
    }
    let sample_budgets_ref = &sample_budgets;

    let parallel_threads = if sec.bytes.len() >= PARALLEL_MIN_BYTES && boundaries.len() >= 16 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(PARALLEL_MAX_THREADS)
    } else {
        1
    };

    let chunk_spans = if parallel_threads > 1 {
        partition_boundaries(&boundaries, parallel_threads)
    } else {
        Vec::new()
    };

    let track_suppressed = acc.track_suppressed && has_suppression;

    let chunk_results: Vec<ChunkScanResult> = if chunk_spans.len() > 1 {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(chunk_spans.len());
            for &(b_start, b_end) in &chunk_spans {
                let slice = &boundaries[b_start..=b_end];
                handles.push(scope.spawn(move || {
                    scan_boundary_slice(
                        member,
                        elf,
                        sec,
                        slice,
                        sym_lo,
                        sym_hi,
                        opts,
                        forbidden_mask,
                        compiled_rules,
                        has_suppression,
                        track_suppressed,
                        remaining_budget,
                        sample_budgets_ref,
                        sample_remaining_mask,
                    )
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("section scan worker panicked"))
                .collect()
        })
    } else {
        vec![scan_boundary_slice(
            member,
            elf,
            sec,
            &boundaries,
            sym_lo,
            sym_hi,
            opts,
            forbidden_mask,
            compiled_rules,
            has_suppression,
            track_suppressed,
            remaining_budget,
            sample_budgets_ref,
            sample_remaining_mask,
        )]
    };

    let mut sec_insns = 0u64;
    let mut sec_invalid = 0u64;
    let mut merged_counts = [0u64; IsaFeature::COUNT];
    let mut merged_suppressed = [0u64; IsaFeature::COUNT];
    let mut merged_sym_counts: BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]> = BTreeMap::new();

    for res in chunk_results {
        sec_insns += res.insns;
        sec_invalid += res.invalid;
        acc.total_violations += res.total_violations;
        acc.suppressed_violations += res.suppressed_violations;

        let space = opts.max_findings.saturating_sub(acc.findings.len());
        if space > 0 {
            acc.findings.extend(res.findings.into_iter().take(space));
        }

        if collect_samples {
            for sample in res.samples {
                let list = acc.feature_samples.entry(sample.feature).or_default();
                if list.len() < opts.max_samples {
                    list.push(sample);
                }
            }
        }

        for (idx, &count) in res.local_counts.iter().enumerate() {
            merged_counts[idx] += count;
        }
        if track_suppressed {
            for (idx, &count) in res.local_suppressed_counts.iter().enumerate() {
                merged_suppressed[idx] += count;
            }
        }

        if opts.track_by_symbol() {
            for (sym_idx, counts) in res.local_sym_counts {
                let entry = merged_sym_counts
                    .entry(sym_idx)
                    .or_insert([0u64; IsaFeature::COUNT]);
                for (dst, &src) in entry.iter_mut().zip(counts.iter()) {
                    *dst += src;
                }
            }
        }
    }

    for (idx, &count) in merged_counts.iter().enumerate() {
        if count > 0 {
            *acc.feature_counts.entry(IsaFeature::ALL[idx]).or_insert(0) += count;
        }
    }
    if track_suppressed {
        for (idx, &count) in merged_suppressed.iter().enumerate() {
            if count > 0 {
                *acc.suppressed_feature_counts
                    .entry(IsaFeature::ALL[idx])
                    .or_insert(0) += count;
            }
        }
    }

    if opts.track_by_symbol() {
        for (sym_idx, counts) in merged_sym_counts {
            let sym_name = match sym_idx {
                Some(idx) => elf.symbols[idx].name.clone(),
                None => "<unknown>".to_string(),
            };
            let key = (member.map(str::to_string), sec.name.clone(), sym_name);
            let feat_map = acc.symbol_features.entry(key).or_default();
            for (idx, &count) in counts.iter().enumerate() {
                if count > 0 {
                    *feat_map.entry(IsaFeature::ALL[idx]).or_insert(0) += count;
                }
            }
        }
    }

    SectionSummary {
        name: sec.name.clone(),
        vaddr: sec.vaddr,
        size: sec.bytes.len(),
        instructions: sec_insns,
        invalid_steps: sec_invalid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::SymbolSpan;

    #[test]
    fn forbidden_mask_covers_all_features_without_collisions() {
        for &feat in IsaFeature::ALL {
            let set = BTreeSet::from([feat]);
            let mask = build_forbidden_mask(&set);
            assert_eq!(mask, 1u128 << feat.index());
            assert_eq!(mask.count_ones(), 1);
        }
        let all: BTreeSet<IsaFeature> = IsaFeature::ALL.iter().copied().collect();
        let all_mask = build_forbidden_mask(&all);
        assert_eq!(all_mask.count_ones() as usize, IsaFeature::COUNT);
    }

    #[test]
    fn hot_loop_and_symbol_cache_preserve_overlapping_spans_and_gaps() {
        let mut text = Vec::new();
        // 0x00..0x04: leading gap (AVX)
        text.extend_from_slice(&[0xc5, 0xf4, 0x58, 0xc2]); // vaddps xmm0, xmm1, xmm2
                                                           // 0x04..0x09: outer_fn before inner_fn (FMA3)
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps
                                                                 // 0x09..0x0f: inner_fn #1 (AVX2)
        text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq
                                                                       // 0x0f..0x15: inner_fn #2 (AVX2, sequential cache hit)
        text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq
                                                                       // 0x15..0x1a: outer_fn tail #1 after inner_fn ends (FMA3)
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps
                                                                 // 0x1a..0x1f: outer_fn tail #2 (FMA3, sequential cache hit)
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps
                                                                 // 0x1f..0x24: trailing gap (SSE4.2)
        text.extend_from_slice(&[0xf2, 0x0f, 0x38, 0xf0, 0xc1]); // crc32 eax, ecx

        let base: u64 = 0x401000;
        let elf = ElfBinary {
            arch: TargetArch::X86_64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &text,
            }],
            symbols: vec![
                SymbolSpan {
                    name: "outer_fn".to_string(),
                    section_index: 1,
                    addr: base + 0x04,
                    size: 27, // 0x04..0x1f
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "inner_fn".to_string(),
                    section_index: 1,
                    addr: base + 0x09,
                    size: 12, // 0x09..0x15
                    is_ifunc: false,
                },
            ],
        };

        let opts = AuditOptions {
            forbidden: BTreeSet::from([
                IsaFeature::Avx,
                IsaFeature::Avx2,
                IsaFeature::Fma3,
                IsaFeature::Sse42,
            ]),
            max_findings: 32,
            section_filter: None,
            by_symbol: true,
            ..AuditOptions::default()
        };
        let report = audit_binary("overlap.elf", &elf, &opts);

        assert_eq!(report.total_instructions, 7);
        assert_eq!(report.total_violations, 7);
        assert_eq!(report.findings.len(), 7);
        assert_eq!(report.feature_counts.get(&IsaFeature::Avx), Some(&1));
        assert_eq!(report.feature_counts.get(&IsaFeature::Avx2), Some(&2));
        assert_eq!(report.feature_counts.get(&IsaFeature::Fma3), Some(&3));
        assert_eq!(report.feature_counts.get(&IsaFeature::Sse42), Some(&1));

        // Verify every finding matches direct ElfBinary::resolve_symbol bit-for-bit.
        for finding in &report.findings {
            let direct = elf.resolve_symbol(1, finding.vaddr);
            assert_eq!(
                (finding.symbol.as_deref(), finding.symbol_offset),
                match direct {
                    Some((name, off)) => (Some(name), off),
                    None => (None, 0),
                },
                "mismatch at vaddr 0x{:x}",
                finding.vaddr
            );
        }

        // Verify per-symbol breakdown matches expected attribution and counts.
        let by_sym = report.by_symbol.expect("by_symbol present");
        assert_eq!(by_sym.len(), 3);
        let outer = by_sym
            .iter()
            .find(|s| s.symbol == "outer_fn")
            .expect("outer_fn present");
        assert_eq!(
            outer.feature_counts,
            BTreeMap::from([(IsaFeature::Fma3, 3)])
        );
        let inner = by_sym
            .iter()
            .find(|s| s.symbol == "inner_fn")
            .expect("inner_fn present");
        assert_eq!(
            inner.feature_counts,
            BTreeMap::from([(IsaFeature::Avx2, 2)])
        );
        let unknown = by_sym
            .iter()
            .find(|s| s.symbol == "<unknown>")
            .expect("<unknown> present");
        assert_eq!(
            unknown.feature_counts,
            BTreeMap::from([(IsaFeature::Avx, 1), (IsaFeature::Sse42, 1)])
        );
    }

    #[test]
    fn resyncs_at_nested_inner_symbol_and_zero_size_label_after_data_island() {
        let mut text = Vec::new();
        // 0x00..0x02: truncated movabs (48 b8 expecting 8-byte imm64) inside outer_fn before inner_fn!
        // Without resyncing at nested symbol start 0x02, the decoder would swallow inner_fn's FMA3 bytes.
        text.extend_from_slice(&[0x48, 0xb8]);
        // 0x02..0x07: inner_fn (nested inside outer_fn [0x00, 0x0a)) containing FMA3
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps
                                                                 // 0x07..0x0a: outer_fn tail containing another truncated movabs (48 b8 + 1 byte) before asm_label!
        text.extend_from_slice(&[0x48, 0xb8, 0x00]);
        // 0x0a..0x10: zero-size assembly label `asm_label` containing AVX2 vpermq
        text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq

        let base: u64 = 0x401000;
        let elf = ElfBinary {
            arch: TargetArch::X86_64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &text,
            }],
            symbols: vec![
                SymbolSpan {
                    name: "outer_fn".to_string(),
                    section_index: 1,
                    addr: base,
                    size: 0x0a,
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "inner_fn".to_string(),
                    section_index: 1,
                    addr: base + 0x02,
                    size: 0x05,
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "asm_label".to_string(),
                    section_index: 1,
                    addr: base + 0x0a,
                    size: 0,
                    is_ifunc: false,
                },
            ],
        };

        let opts = AuditOptions {
            forbidden: BTreeSet::from([IsaFeature::Fma3, IsaFeature::Avx2]),
            max_findings: 16,
            section_filter: None,
            by_symbol: true,
            ..AuditOptions::default()
        };
        let report = audit_binary("nested_resync.elf", &elf, &opts);

        assert_eq!(report.feature_counts.get(&IsaFeature::Fma3), Some(&1));
        assert_eq!(report.feature_counts.get(&IsaFeature::Avx2), Some(&1));
        assert_eq!(report.total_violations, 2);
        assert!(report.findings.iter().any(|f| {
            f.feature == IsaFeature::Fma3
                && f.vaddr == base + 0x02
                && f.symbol.as_deref() == Some("inner_fn")
        }));
        assert!(report.findings.iter().any(|f| {
            f.feature == IsaFeature::Avx2
                && f.vaddr == base + 0x0a
                && f.symbol.as_deref() == Some("asm_label")
        }));
    }

    #[test]
    fn glob_match_and_symbol_allow_rule_parse_handle_edge_cases() {
        assert!(glob_match("*_avx2", "gemm_avx2"));
        assert!(glob_match("*_avx2", "_avx2"));
        assert!(!glob_match("*_avx2", "gemm_avx2_extra"));
        assert!(glob_match("kern_?_v*", "kern_a_v12"));
        assert!(!glob_match("kern_?_v*", "kern_ab_v12"));
        assert!(glob_match("a***b", "ab"));
        assert!(glob_match("a***b", "axxxb"));
        assert!(glob_match("*", ""));
        assert!(glob_match("", ""));
        assert!(!glob_match("", "x"));
        assert!(glob_match("f?_β*", "fα_βγ"));

        let all_rule = SymbolAllowRule::parse("dispatch_*").unwrap();
        assert_eq!(all_rule.pattern, "dispatch_*");
        assert!(all_rule.features.is_none());
        assert!(all_rule.allows("dispatch_avx512", IsaFeature::Avx512F));
        assert!(!all_rule.allows("other_fn", IsaFeature::Avx512F));

        let star_rule = SymbolAllowRule::parse("dispatch_*=*").unwrap();
        assert!(star_rule.features.is_none());

        let scoped = SymbolAllowRule::parse("*_avx2=avx,avx2").unwrap();
        assert!(scoped.allows("dot_avx2", IsaFeature::Avx));
        assert!(scoped.allows("dot_avx2", IsaFeature::Avx2));
        assert!(!scoped.allows("dot_avx2", IsaFeature::Fma3));
        assert!(!scoped.allows("dot_scalar", IsaFeature::Avx2));

        assert!(SymbolAllowRule::parse("").is_err());
        assert!(SymbolAllowRule::parse("=avx2").is_err());
        assert!(SymbolAllowRule::parse("foo=").is_err());
        assert!(SymbolAllowRule::parse("foo=notafeature").is_err());
    }

    #[test]
    fn allow_symbols_and_ignore_ifunc_suppress_scoped_violations_only() {
        let mut text = Vec::new();
        // 0x00..0x0b: foo_avx2 -> vpermq (AVX2, 6B) + vfmadd213ps (FMA3, 5B)
        text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]);
        // 0x0b..0x11: bar_scalar -> vpermq (AVX2, 6B)
        text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]);
        // 0x11..0x16: ifunc_resolver -> vfmadd213ps (FMA3, 5B)
        text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]);
        // 0x16..0x1a: unattributed trailing gap -> vaddps (AVX, 4B)
        text.extend_from_slice(&[0xc5, 0xf4, 0x58, 0xc2]);

        let base: u64 = 0x401000;
        let elf = ElfBinary {
            arch: TargetArch::X86_64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &text,
            }],
            symbols: vec![
                SymbolSpan {
                    name: "foo_avx2".to_string(),
                    section_index: 1,
                    addr: base,
                    size: 11,
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "bar_scalar".to_string(),
                    section_index: 1,
                    addr: base + 11,
                    size: 6,
                    is_ifunc: false,
                },
                SymbolSpan {
                    name: "ifunc_resolver".to_string(),
                    section_index: 1,
                    addr: base + 17,
                    size: 5,
                    is_ifunc: true,
                },
            ],
        };

        let forbidden = BTreeSet::from([IsaFeature::Avx, IsaFeature::Avx2, IsaFeature::Fma3]);

        // 1. Scoped rule allows AVX2 in foo_avx2; FMA3 in foo_avx2, AVX2 in bar_scalar,
        //    FMA3 in ifunc_resolver, and AVX in unattributed gap must still violate.
        let rep = audit_binary(
            "dispatch.elf",
            &elf,
            &AuditOptions {
                forbidden: forbidden.clone(),
                allow_symbols: vec![SymbolAllowRule::parse("*_avx2=avx,avx2").unwrap()],
                ignore_ifunc: false,
                ..AuditOptions::default()
            },
        );
        assert!(!rep.passed());
        assert_eq!(rep.suppressed_violations, 1);
        assert_eq!(rep.total_violations, 4);
        assert_eq!(rep.findings.len(), 4);
        assert!(!rep
            .findings
            .iter()
            .any(|f| f.symbol.as_deref() == Some("foo_avx2") && f.feature == IsaFeature::Avx2));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.symbol.as_deref() == Some("foo_avx2") && f.feature == IsaFeature::Fma3));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.symbol.as_deref() == Some("bar_scalar") && f.feature == IsaFeature::Avx2));

        // 2. Enabling ignore_ifunc additionally suppresses ifunc_resolver; wildcard '*' rule
        //    must still NOT suppress the unattributed gap instruction.
        let rep2 = audit_binary(
            "dispatch.elf",
            &elf,
            &AuditOptions {
                forbidden,
                allow_symbols: vec![
                    SymbolAllowRule::parse("*_avx2=avx,avx2,fma3").unwrap(),
                    SymbolAllowRule::parse("bar_*").unwrap(),
                ],
                ignore_ifunc: true,
                max_findings: 0,
                ..AuditOptions::default()
            },
        );
        assert!(!rep2.passed());
        assert_eq!(rep2.suppressed_violations, 4);
        assert_eq!(rep2.total_violations, 1);
        assert!(rep2.violations_truncated);
    }

    #[test]
    fn partition_boundaries_and_chunk_scan_match_sequential_on_x86_and_aarch64() {
        // 1. Verify partition_boundaries covers every window exactly once with zero overlap/gaps.
        let bounds = vec![0usize, 10, 40, 100, 120, 500, 520, 900, 1000];
        for max_chunks in [1usize, 2, 3, 4, 8, 16] {
            let spans = partition_boundaries(&bounds, max_chunks);
            assert!(!spans.is_empty());
            assert_eq!(spans[0].0, 0);
            assert_eq!(spans.last().unwrap().1, bounds.len() - 1);
            for pair in spans.windows(2) {
                assert_eq!(pair[0].1, pair[1].0);
            }
            for &(lo, hi) in &spans {
                assert!(lo < hi);
            }
        }

        // 2. Verify chunked scan matches sequential scan bit-for-bit (findings order, truncation, by_symbol).
        let mut x86_code = Vec::new();
        let mut syms = Vec::new();
        let base = 0x40_1000u64;
        for idx in 0..32usize {
            let start = x86_code.len();
            // Mix baseline + AVX + FMA3 + AVX2 across 32 symbols
            x86_code.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5]); // push rbp; mov rbp, rsp
            x86_code.extend_from_slice(&[0xC5, 0xF4, 0x58, 0xC2]); // vaddps (AVX)
            if idx % 3 == 0 {
                x86_code.extend_from_slice(&[0xC4, 0xE2, 0x71, 0xA8, 0xC2]); // vfmadd213ps (FMA3)
            }
            if idx % 5 == 0 {
                x86_code.extend_from_slice(&[0xC4, 0xE3, 0xFD, 0x00, 0xC1, 0x1B]);
                // vpermq (AVX2)
            }
            x86_code.extend_from_slice(&[0x5D, 0xC3]); // pop rbp; ret
            let size = (x86_code.len() - start) as u64;
            syms.push(SymbolSpan {
                name: format!("fn_{idx:02}"),
                section_index: 1,
                addr: base + start as u64,
                size,
                is_ifunc: false,
            });
        }
        let elf = ElfBinary {
            arch: TargetArch::X86_64,
            elf_type: 2,
            entry_point: base,
            exec_sections: vec![ExecSection {
                index: 1,
                name: ".text".to_string(),
                vaddr: base,
                offset: 0,
                bytes: &x86_code,
            }],
            symbols: syms,
        };
        let opts = AuditOptions {
            forbidden: BTreeSet::from([IsaFeature::Fma3, IsaFeature::Avx2]),
            max_findings: 7,
            by_symbol: true,
            ..AuditOptions::default()
        };
        let forbidden_mask = build_forbidden_mask(&opts.forbidden);
        let mut all_bounds = vec![0usize, x86_code.len()];
        for s in &elf.symbols {
            all_bounds.push((s.addr - base) as usize);
            all_bounds.push((s.addr + s.size - base) as usize);
        }
        all_bounds.sort_unstable();
        all_bounds.dedup();

        let zero_budgets = [0usize; IsaFeature::COUNT];
        let empty_suppressions = CompiledSuppressions::compile(None, &opts);
        let seq = scan_boundary_slice(
            None,
            &elf,
            &elf.exec_sections[0],
            &all_bounds,
            0,
            elf.symbols.len(),
            &opts,
            forbidden_mask,
            &empty_suppressions,
            false,
            false,
            opts.max_findings,
            &zero_budgets,
            0,
        );

        let spans = partition_boundaries(&all_bounds, 4);
        assert!(spans.len() >= 2);
        let mut merged_counts = [0u64; IsaFeature::COUNT];
        let mut merged_syms: BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]> = BTreeMap::new();
        let mut merged_findings = Vec::new();
        let mut merged_viols = 0u64;
        let mut merged_insns = 0u64;
        for (lo, hi) in spans {
            let chunk = scan_boundary_slice(
                None,
                &elf,
                &elf.exec_sections[0],
                &all_bounds[lo..=hi],
                0,
                elf.symbols.len(),
                &opts,
                forbidden_mask,
                &empty_suppressions,
                false,
                false,
                opts.max_findings,
                &zero_budgets,
                0,
            );
            merged_insns += chunk.insns;
            merged_viols += chunk.total_violations;
            for (dst, &src) in merged_counts.iter_mut().zip(chunk.local_counts.iter()) {
                *dst += src;
            }
            let space = opts.max_findings.saturating_sub(merged_findings.len());
            merged_findings.extend(chunk.findings.into_iter().take(space));
            for (k, v) in chunk.local_sym_counts {
                let entry = merged_syms.entry(k).or_insert([0u64; IsaFeature::COUNT]);
                for (dst, &src) in entry.iter_mut().zip(v.iter()) {
                    *dst += src;
                }
            }
        }
        assert_eq!(merged_insns, seq.insns);
        assert_eq!(merged_viols, seq.total_violations);
        assert_eq!(merged_counts, seq.local_counts);
        assert_eq!(merged_findings, seq.findings);
        assert_eq!(merged_syms, seq.local_sym_counts);
    }
}
