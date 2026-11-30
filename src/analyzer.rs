use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::archive::{is_archive, is_thin_archive, Archive, OwnedArchive};
use crate::decoder::decode_one;
use crate::decoder_aarch64::decode_one_aarch64;
use crate::elf::{ElfBinary, ExecSection};
use crate::isa::{
    infer_min_profile_for_arch, parse_feature_list, profile_rank, IsaFeature, TargetArch,
};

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
    /// Scoped per-symbol allowlist rules exempting runtime-dispatched kernels from policy failures.
    pub allow_symbols: Vec<SymbolAllowRule>,
    /// When true, suppress policy violations inside `STT_GNU_IFUNC` symbols.
    pub ignore_ifunc: bool,
    /// Optional architecture enforced by the active policy (e.g. from `--target`); mismatches error.
    pub expected_arch: Option<TargetArch>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            section_filter: None,
            forbidden: BTreeSet::new(),
            max_findings: 50,
            by_symbol: false,
            allow_symbols: Vec::new(),
            ignore_ifunc: false,
            expected_arch: None,
        }
    }
}

/// A single instruction finding attributed to optional archive member, section, virtual address, and optional symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub member: Option<String>,
    pub feature: IsaFeature,
    pub mnemonic: &'static str,
    pub section: String,
    pub vaddr: u64,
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

/// Complete result of auditing an x86-64 or AArch64 ELF64 binary or Unix `.a` static archive.
#[derive(Debug, Clone)]
pub struct AuditReport {
    pub path: String,
    pub arch: TargetArch,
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
}

impl AuditReport {
    /// Returns true if zero forbidden instructions were observed.
    pub fn passed(&self) -> bool {
        self.total_violations == 0
    }
}

/// Per-feature instruction count delta between two audited binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureDelta {
    pub feature: IsaFeature,
    pub before: u64,
    pub after: u64,
    pub delta: i64,
}

/// Comparison of ISA extension usage between a baseline (`before`) and updated (`after`) binary.
#[derive(Debug, Clone)]
pub struct DiffReport {
    pub before_path: String,
    pub after_path: String,
    pub before_min_profile: &'static str,
    pub after_min_profile: &'static str,
    pub before_instructions: u64,
    pub after_instructions: u64,
    pub deltas: Vec<FeatureDelta>,
    pub added_features: BTreeSet<IsaFeature>,
    pub removed_features: BTreeSet<IsaFeature>,
}

impl DiffReport {
    /// Returns true if `after` introduces at least one non-baseline ISA extension absent in `before`.
    pub fn has_regression(&self) -> bool {
        !self.added_features.is_empty()
    }
}

/// Compares two audit reports and computes per-feature deltas and ISA regressions.
pub fn diff_reports(before: &AuditReport, after: &AuditReport) -> DiffReport {
    let mut keys: BTreeSet<IsaFeature> = BTreeSet::new();
    keys.extend(before.feature_counts.keys().copied());
    keys.extend(after.feature_counts.keys().copied());

    let mut deltas = Vec::with_capacity(keys.len());
    let mut added_features = BTreeSet::new();
    let mut removed_features = BTreeSet::new();

    for feature in keys {
        let before_count = before.feature_counts.get(&feature).copied().unwrap_or(0);
        let after_count = after.feature_counts.get(&feature).copied().unwrap_or(0);
        let delta = after_count as i64 - before_count as i64;
        if !feature.is_baseline() {
            if before_count == 0 && after_count > 0 {
                added_features.insert(feature);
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

    DiffReport {
        before_path: before.path.clone(),
        after_path: after.path.clone(),
        before_min_profile: before.min_profile,
        after_min_profile: after.min_profile,
        before_instructions: before.total_instructions,
        after_instructions: after.total_instructions,
        deltas,
        added_features,
        removed_features,
    }
}

type SymbolKey = (Option<String>, String, String);

struct ScanAccumulator {
    sections_scanned: Vec<SectionSummary>,
    total_bytes_scanned: usize,
    total_instructions: u64,
    invalid_steps: u64,
    feature_counts: BTreeMap<IsaFeature, u64>,
    total_violations: u64,
    suppressed_violations: u64,
    findings: Vec<Finding>,
    symbol_features: BTreeMap<SymbolKey, BTreeMap<IsaFeature, u64>>,
}

impl ScanAccumulator {
    fn new() -> Self {
        Self {
            sections_scanned: Vec::new(),
            total_bytes_scanned: 0,
            total_instructions: 0,
            invalid_steps: 0,
            feature_counts: BTreeMap::new(),
            total_violations: 0,
            suppressed_violations: 0,
            findings: Vec::new(),
            symbol_features: BTreeMap::new(),
        }
    }

    fn finish_by_symbol(
        self,
        arch: TargetArch,
        enabled: bool,
    ) -> (Self, Option<Vec<SymbolSummary>>) {
        if !enabled {
            return (self, None);
        }
        let mut list: Vec<SymbolSummary> = self
            .symbol_features
            .iter()
            .map(|((member, section, symbol), counts)| {
                let total_non_baseline = counts.values().sum();
                let observed: BTreeSet<IsaFeature> = counts.keys().copied().collect();
                let min_profile = infer_min_profile_for_arch(arch, &observed);
                SymbolSummary {
                    member: member.clone(),
                    symbol: symbol.clone(),
                    section: section.clone(),
                    min_profile,
                    feature_counts: counts.clone(),
                    total_non_baseline,
                }
            })
            .collect();

        list.sort_by(|a, b| {
            profile_rank(b.min_profile)
                .cmp(&profile_rank(a.min_profile))
                .then_with(|| b.total_non_baseline.cmp(&a.total_non_baseline))
                .then_with(|| b.feature_counts.len().cmp(&a.feature_counts.len()))
                .then_with(|| a.member.cmp(&b.member))
                .then_with(|| a.symbol.cmp(&b.symbol))
                .then_with(|| a.section.cmp(&b.section))
        });

        (self, Some(list))
    }
}

fn ensure_arch_matches(path: &str, arch: TargetArch, opts: &AuditOptions) -> Result<(), String> {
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

/// Runs a full ISA audit over a parsed x86-64 or AArch64 ELF64 binary.
pub fn audit_binary(
    path: impl Into<String>,
    elf: &ElfBinary<'_>,
    opts: &AuditOptions,
) -> AuditReport {
    let mut acc = ScanAccumulator::new();
    scan_elf_into(None, elf, opts, &mut acc);

    let (acc, by_symbol) = acc.finish_by_symbol(elf.arch, opts.by_symbol);
    let observed: BTreeSet<IsaFeature> = acc.feature_counts.keys().copied().collect();
    let min_profile = infer_min_profile_for_arch(elf.arch, &observed);
    let violations_truncated = (acc.findings.len() as u64) < acc.total_violations;

    AuditReport {
        path: path.into(),
        arch: elf.arch,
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
    }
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

/// Runs a full ISA audit across all ELF64 x86-64 or AArch64 object members in a Unix `.a` archive.
pub fn audit_archive(
    path: impl Into<String>,
    archive: &Archive<'_>,
    opts: &AuditOptions,
) -> Result<AuditReport, String> {
    let path_str = path.into();
    let mut members_scanned = Vec::new();
    let mut available_sections = BTreeSet::new();
    let mut archive_arch: Option<TargetArch> = None;
    let mut acc = ScanAccumulator::new();

    for member in &archive.members {
        if !member.data.starts_with(b"\x7fELF") {
            continue;
        }
        let elf = ElfBinary::parse(member.data).map_err(|e| {
            format!(
                "failed to parse ELF member '{}' in '{path_str}': {e}",
                member.name
            )
        })?;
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
    let (acc, by_symbol) = acc.finish_by_symbol(resolved_arch, opts.by_symbol);
    let observed: BTreeSet<IsaFeature> = acc.feature_counts.keys().copied().collect();
    let min_profile = infer_min_profile_for_arch(resolved_arch, &observed);
    let violations_truncated = (acc.findings.len() as u64) < acc.total_violations;

    Ok(AuditReport {
        path: path_str,
        arch: resolved_arch,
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
    })
}

/// Detects whether raw bytes are a Unix `.a` archive or standalone ELF64 binary and audits them.
pub fn audit_input(
    path: impl Into<String>,
    raw: &[u8],
    opts: &AuditOptions,
) -> Result<AuditReport, String> {
    let path_str = path.into();
    if is_archive(raw) {
        let archive = Archive::parse(raw)
            .map_err(|e| format!("failed to parse archive '{path_str}': {e}"))?;
        audit_archive(path_str, &archive, opts)
    } else {
        let elf =
            ElfBinary::parse(raw).map_err(|e| format!("failed to parse ELF '{path_str}': {e}"))?;
        ensure_arch_matches(&path_str, elf.arch, opts)?;
        let report = audit_binary(path_str.clone(), &elf, opts);
        let available_sections: BTreeSet<String> =
            elf.exec_sections.iter().map(|s| s.name.clone()).collect();
        ensure_section_filter_matched(
            &path_str,
            opts,
            &report.sections_scanned,
            &available_sections,
        )?;
        Ok(report)
    }
}

/// Reads an ELF64 binary, standard `.a` archive, or GNU thin `.a` archive from disk and audits it.
pub fn audit_path(path: impl AsRef<Path>, opts: &AuditOptions) -> Result<AuditReport, String> {
    let path_ref = path.as_ref();
    let path_str = path_ref.to_string_lossy().into_owned();
    let raw = fs::read(path_ref).map_err(|e| format!("failed to read '{path_str}': {e}"))?;
    if is_thin_archive(&raw) {
        let base_dir = path_ref
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let owned = OwnedArchive::from_thin_bytes(&raw, base_dir)
            .map_err(|e| format!("failed to parse thin archive '{path_str}': {e}"))?;
        let borrowed = owned.as_archive();
        audit_archive(path_str, &borrowed, opts)
    } else {
        audit_input(path_str, &raw, opts)
    }
}

fn build_forbidden_mask(forbidden: &BTreeSet<IsaFeature>) -> u128 {
    let mut mask = 0u128;
    for &feat in forbidden {
        mask |= 1u128 << feat.index();
    }
    mask
}

fn compile_allow_rules(rules: &[SymbolAllowRule]) -> Vec<(&str, u128)> {
    rules
        .iter()
        .map(|rule| {
            let mask = match &rule.features {
                None => u128::MAX,
                Some(feats) => build_forbidden_mask(feats),
            };
            (rule.pattern.as_str(), mask)
        })
        .collect()
}

fn compute_symbol_suppression_mask(
    elf: &ElfBinary<'_>,
    sym_idx: Option<usize>,
    ignore_ifunc: bool,
    compiled_rules: &[(&str, u128)],
) -> u128 {
    let idx = match sym_idx {
        Some(i) => i,
        None => return 0,
    };
    let sym = &elf.symbols[idx];
    if ignore_ifunc && sym.is_ifunc {
        return u128::MAX;
    }
    let mut mask = 0u128;
    for &(pattern, rule_mask) in compiled_rules {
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
    let compiled_rules = compile_allow_rules(&opts.allow_symbols);
    let has_suppression = opts.ignore_ifunc || !compiled_rules.is_empty();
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
            &compiled_rules,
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

#[allow(clippy::too_many_arguments)]
fn scan_section(
    member: Option<&str>,
    elf: &ElfBinary<'_>,
    sec: &ExecSection<'_>,
    opts: &AuditOptions,
    forbidden_mask: u128,
    compiled_rules: &[(&str, u128)],
    has_suppression: bool,
    acc: &mut ScanAccumulator,
) -> SectionSummary {
    let sec_start = sec.vaddr;
    let sec_end = sec.vaddr.saturating_add(sec.bytes.len() as u64);

    // Build sorted resynchronization slices from all symbol boundaries inside this section,
    // including nested inner functions and zero-size assembly labels.
    let mut boundaries: Vec<usize> = Vec::new();
    if !sec.bytes.is_empty() {
        boundaries.push(0);
        boundaries.push(sec.bytes.len());
        let sym_lo = elf.symbols.partition_point(|s| s.section_index < sec.index);
        let sym_hi = elf
            .symbols
            .partition_point(|s| s.section_index <= sec.index);
        for s in &elf.symbols[sym_lo..sym_hi] {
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

    let mut sec_insns = 0u64;
    let mut sec_invalid = 0u64;
    let mut local_counts = [0u64; IsaFeature::COUNT];
    let mut local_sym_counts: BTreeMap<Option<usize>, [u64; IsaFeature::COUNT]> = BTreeMap::new();
    let mut sym_cache: (u64, u64, Option<usize>, u128) = (0, 0, None, 0);
    let baseline_idx = elf.arch.baseline_feature().index();

    for window in boundaries.windows(2) {
        let (range_start, range_end) = (window[0], window[1]);
        let mut pos = range_start;
        while pos < range_end {
            let insn = match elf.arch {
                TargetArch::X86_64 => decode_one(&sec.bytes[pos..range_end]),
                TargetArch::AArch64 => decode_one_aarch64(&sec.bytes[pos..range_end]),
            };
            let step = (insn.len as usize).max(1);
            if insn.invalid {
                sec_invalid += 1;
            } else {
                sec_insns += 1;
                let feat_idx = insn.feature.index();
                local_counts[feat_idx] += 1;

                let track_sym = opts.by_symbol && feat_idx != baseline_idx;
                let feat_bit = 1u128 << feat_idx;
                let is_forbidden = (forbidden_mask & feat_bit) != 0;

                if track_sym || is_forbidden {
                    let need_resolve = track_sym
                        || (is_forbidden
                            && (has_suppression || acc.findings.len() < opts.max_findings));
                    if need_resolve {
                        let vaddr = sec.vaddr.saturating_add(pos as u64);
                        let (sym_idx, suppressed_mask) =
                            if vaddr >= sym_cache.0 && vaddr < sym_cache.1 {
                                (sym_cache.2, sym_cache.3)
                            } else {
                                let (resolved_idx, valid_end) =
                                    elf.resolve_symbol_cached(sec.index, vaddr);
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
                                sym_cache = (vaddr, valid_end, resolved_idx, sup_mask);
                                (resolved_idx, sup_mask)
                            };

                        if track_sym {
                            let entry = local_sym_counts
                                .entry(sym_idx)
                                .or_insert([0u64; IsaFeature::COUNT]);
                            entry[feat_idx] += 1;
                        }

                        if is_forbidden {
                            if has_suppression && (suppressed_mask & feat_bit) != 0 {
                                acc.suppressed_violations += 1;
                            } else {
                                acc.total_violations += 1;
                                if acc.findings.len() < opts.max_findings {
                                    let (symbol, symbol_offset) = match sym_idx {
                                        Some(idx) => {
                                            let sym = &elf.symbols[idx];
                                            (Some(sym.name.clone()), vaddr - sym.addr)
                                        }
                                        None => (None, 0),
                                    };
                                    let end = (pos + step).min(range_end);
                                    acc.findings.push(Finding {
                                        member: member.map(str::to_string),
                                        feature: insn.feature,
                                        mnemonic: insn.mnemonic,
                                        section: sec.name.clone(),
                                        vaddr,
                                        symbol,
                                        symbol_offset,
                                        bytes: sec.bytes[pos..end].to_vec(),
                                    });
                                }
                            }
                        }
                    } else {
                        acc.total_violations += 1;
                    }
                }
            }
            pos += step;
        }
    }

    for (idx, &count) in local_counts.iter().enumerate() {
        if count > 0 {
            *acc.feature_counts.entry(IsaFeature::ALL[idx]).or_insert(0) += count;
        }
    }

    if opts.by_symbol {
        for (sym_idx, counts) in local_sym_counts {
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
}
