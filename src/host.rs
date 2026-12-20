//! Runtime host CPU ISA feature detection for `isa-audit host` and `--target host`.
//!
//! All detection is implemented in safe Rust (`#![forbid(unsafe_code)]`) using
//! standard-library runtime probes on x86-64 and AArch64, supplemented on Linux
//! by intersecting CPU feature sets across all cores listed in `/proc/cpuinfo`
//! (covering newer x86-64 extensions on older Rust compilers and RISC-V 64 ISA strings).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::str::FromStr;

use crate::isa::{IsaFeature, TargetArch, TargetProfile};
use crate::report::json_escape;

/// Canonical target name accepted by `--target host` and `target = "host"`.
pub const HOST_TARGET_ID: &str = "host";

/// Default custom profile name emitted by `isa-audit host --format toml`.
pub const DEFAULT_HOST_PROFILE_NAME: &str = "host-snapshot";

/// Returns `true` when `raw` refers to the dynamic running-host target (`"host"` or `"native"`).
pub fn is_host_target_name(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "host" | "native")
}

/// Detected ISA capabilities for the running (or simulated) host CPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCapabilities {
    /// Host 64-bit CPU architecture.
    pub arch: TargetArch,
    /// Host operating system name (`std::env::consts::OS`).
    pub os: String,
    /// Optional human-readable CPU model string when reported by the OS.
    pub model_name: Option<String>,
    /// Detection backend description (for example `"std+procfs"` or `"std"`).
    pub source: String,
    /// Detected supported ISA features (always includes `arch.baseline_feature()`).
    pub supported: BTreeSet<IsaFeature>,
    /// Non-baseline ISA features for `arch` that were actively probed.
    pub probed: BTreeSet<IsaFeature>,
    /// Non-baseline ISA features for `arch` that could not be probed on this platform/compiler.
    pub unprobed: BTreeSet<IsaFeature>,
    /// Highest built-in [`TargetProfile`] for `arch` whose allowed features are all supported.
    pub highest_profile: TargetProfile,
}

impl HostCapabilities {
    /// Constructs a [`HostCapabilities`] snapshot from explicit supported and probed sets.
    pub fn from_sets(
        arch: TargetArch,
        os: impl Into<String>,
        model_name: Option<String>,
        source: impl Into<String>,
        mut supported: BTreeSet<IsaFeature>,
        probed: BTreeSet<IsaFeature>,
    ) -> Self {
        let baseline = arch.baseline_feature();
        supported.retain(|f| f.arch() == arch);
        supported.insert(baseline);

        let all_non_baseline: BTreeSet<IsaFeature> = IsaFeature::ALL
            .iter()
            .copied()
            .filter(|f| f.arch() == arch && !f.is_baseline())
            .collect();
        let probed_clean: BTreeSet<IsaFeature> = probed
            .into_iter()
            .filter(|f| f.arch() == arch && !f.is_baseline())
            .collect();
        let unprobed: BTreeSet<IsaFeature> = all_non_baseline
            .difference(&probed_clean)
            .copied()
            .collect();
        let highest_profile = highest_matching_profile(arch, &supported);

        Self {
            arch,
            os: os.into(),
            model_name,
            source: source.into(),
            supported,
            probed: probed_clean,
            unprobed,
            highest_profile,
        }
    }

    /// Returns all non-baseline ISA features supported beyond `self.highest_profile`.
    pub fn extra_features(&self) -> Vec<IsaFeature> {
        let base_allowed = self.highest_profile.allowed_features();
        self.supported
            .iter()
            .copied()
            .filter(|f| !f.is_baseline() && !base_allowed.contains(f))
            .collect()
    }

    /// Returns all non-baseline ISA features for `self.arch` that are not confirmed supported.
    ///
    /// Unprobed features are conservatively included so `--target host` never allows
    /// an instruction whose support was not verified.
    pub fn forbidden_features(&self) -> BTreeSet<IsaFeature> {
        IsaFeature::ALL
            .iter()
            .copied()
            .filter(|f| f.arch() == self.arch && !f.is_baseline() && !self.supported.contains(f))
            .collect()
    }
}

/// Returns the highest built-in [`TargetProfile`] for `arch` whose allowed feature set
/// is a subset of `supported`.
pub fn highest_matching_profile(
    arch: TargetArch,
    supported: &BTreeSet<IsaFeature>,
) -> TargetProfile {
    let profiles = TargetProfile::for_arch(arch);
    for &profile in profiles.iter().rev() {
        let allowed = profile.allowed_features();
        if allowed
            .iter()
            .all(|f| f.is_baseline() || supported.contains(f))
        {
            return profile;
        }
    }
    profiles[0]
}

/// Detects ISA capabilities of the current running host CPU.
///
/// Returns `Err` when running on an unsupported host architecture (anything other than
/// `x86_64`, `aarch64`, or `riscv64`).
pub fn detect_host() -> Result<HostCapabilities, String> {
    let arch = host_target_arch()?;
    let mut supported = BTreeSet::new();
    let mut probed = BTreeSet::new();
    let mut sources: Vec<&'static str> = Vec::new();
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut model_name: Option<String> = None;

    if probe_std_features(arch, &mut supported, &mut probed) {
        sources.push("std");
    }

    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") {
        let parsed = match arch {
            TargetArch::X86_64 => parse_linux_cpuinfo_x86(&raw),
            TargetArch::AArch64 => parse_linux_cpuinfo_aarch64(&raw),
            TargetArch::RiscV64 => parse_linux_cpuinfo_riscv64(&raw),
        };
        if let Some(info) = parsed {
            if model_name.is_none() {
                model_name = info.model_name;
            }
            // Only adopt procfs flags for features not already rejected by std (e.g. OS-disabled XSAVE),
            // while using procfs to cover features outside std's probe set.
            for feat in info.probed {
                if !probed.contains(&feat) {
                    probed.insert(feat);
                    if info.supported.contains(&feat) {
                        supported.insert(feat);
                    }
                }
            }
            sources.push("procfs");
        }
    }

    let source = if sources.is_empty() {
        "none".to_string()
    } else {
        sources.join("+")
    };

    Ok(HostCapabilities::from_sets(
        arch,
        std::env::consts::OS,
        model_name,
        source,
        supported,
        probed,
    ))
}

/// Returns the [`TargetArch`] matching the compiled host CPU architecture.
pub fn host_target_arch() -> Result<TargetArch, String> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(TargetArch::X86_64),
        "aarch64" => Ok(TargetArch::AArch64),
        "riscv64" => Ok(TargetArch::RiscV64),
        other => Err(format!(
            "host ISA detection is only supported on x86_64, aarch64, and riscv64 (current arch: '{other}')"
        )),
    }
}

/// Parsed feature information extracted from a Linux `/proc/cpuinfo` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCpuInfo {
    /// Optional CPU model string reported in `/proc/cpuinfo`.
    pub model_name: Option<String>,
    /// Supported non-baseline features intersected across all reported logical CPUs.
    pub supported: BTreeSet<IsaFeature>,
    /// Non-baseline features covered by the parser.
    pub probed: BTreeSet<IsaFeature>,
}

/// Parses x86-64 Linux `/proc/cpuinfo` text and intersects feature flags across all CPUs.
///
/// Intersecting across all `flags` lines avoids reporting extensions supported only by
/// performance cores on heterogeneous processors.
pub fn parse_linux_cpuinfo_x86(raw: &str) -> Option<ParsedCpuInfo> {
    let mut model_name = None;
    let mut common_flags: Option<BTreeSet<String>> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_trim = key.trim();
        let val_trim = val.trim();
        if model_name.is_none() && key_trim == "model name" && !val_trim.is_empty() {
            model_name = Some(val_trim.to_string());
        } else if key_trim == "flags" {
            let set: BTreeSet<String> = val_trim
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect();
            common_flags = Some(match common_flags {
                None => set,
                Some(prev) => prev.intersection(&set).cloned().collect(),
            });
        }
    }

    let flags = common_flags?;
    let has = |names: &[&str]| names.iter().any(|n| flags.contains(*n));
    let mut supported = BTreeSet::new();
    let table: &[(IsaFeature, &[&str])] = &[
        (IsaFeature::Sse3, &["pni", "sse3"]),
        (IsaFeature::Ssse3, &["ssse3"]),
        (IsaFeature::Sse41, &["sse4_1", "sse4.1"]),
        (IsaFeature::Sse42, &["sse4_2", "sse4.2"]),
        (IsaFeature::Popcnt, &["popcnt"]),
        (IsaFeature::Cmpxchg16b, &["cx16", "cmpxchg16b"]),
        (IsaFeature::Pclmulqdq, &["pclmulqdq"]),
        (IsaFeature::Aes, &["aes"]),
        (IsaFeature::Vaes, &["vaes"]),
        (IsaFeature::Vpclmulqdq, &["vpclmulqdq"]),
        (IsaFeature::Gfni, &["gfni"]),
        (IsaFeature::Movbe, &["movbe"]),
        (IsaFeature::Lzcnt, &["abm", "lzcnt"]),
        (IsaFeature::Bmi1, &["bmi1"]),
        (IsaFeature::Bmi2, &["bmi2"]),
        (IsaFeature::Adx, &["adx"]),
        (IsaFeature::Fsgsbase, &["fsgsbase"]),
        (IsaFeature::Sha, &["sha_ni", "sha"]),
        (IsaFeature::Sha512, &["sha512"]),
        (IsaFeature::Rdrand, &["rdrand"]),
        (IsaFeature::Rdseed, &["rdseed"]),
        (IsaFeature::Rdpid, &["rdpid"]),
        (IsaFeature::F16c, &["f16c"]),
        (IsaFeature::Avx, &["avx"]),
        (IsaFeature::Avx2, &["avx2"]),
        (IsaFeature::Fma3, &["fma", "fma3"]),
        (IsaFeature::AvxVnni, &["avx_vnni", "avxvnni"]),
        (IsaFeature::AvxVnniInt8, &["avx_vnni_int8", "avxvnniint8"]),
        (IsaFeature::AvxIfma, &["avx_ifma", "avxifma"]),
        (
            IsaFeature::AvxNeConvert,
            &["avx_ne_convert", "avxneconvert"],
        ),
        (IsaFeature::Avx512F, &["avx512f"]),
        (IsaFeature::Avx512Vl, &["avx512vl"]),
        (IsaFeature::Avx512Bw, &["avx512bw"]),
        (IsaFeature::Avx512Dq, &["avx512dq"]),
        (IsaFeature::Avx512Cd, &["avx512cd"]),
        (IsaFeature::Avx512Vnni, &["avx512_vnni", "avx512vnni"]),
        (IsaFeature::Avx512Vbmi, &["avx512vbmi", "avx512_vbmi"]),
        (IsaFeature::Avx512Vbmi2, &["avx512_vbmi2", "avx512vbmi2"]),
        (IsaFeature::Avx512Bitalg, &["avx512_bitalg", "avx512bitalg"]),
        (
            IsaFeature::Avx512Vpopcntdq,
            &["avx512_vpopcntdq", "avx512vpopcntdq"],
        ),
        (IsaFeature::Avx512Ifma, &["avx512ifma", "avx512_ifma"]),
        (IsaFeature::Avx512Bf16, &["avx512_bf16", "avx512bf16"]),
        (IsaFeature::Avx512Fp16, &["avx512_fp16", "avx512fp16"]),
    ];

    let mut probed = BTreeSet::new();
    for &(feat, names) in table {
        probed.insert(feat);
        if has(names) {
            supported.insert(feat);
        }
    }

    Some(ParsedCpuInfo {
        model_name,
        supported,
        probed,
    })
}

/// Parses AArch64 Linux `/proc/cpuinfo` text and intersects `Features` across all CPUs.
pub fn parse_linux_cpuinfo_aarch64(raw: &str) -> Option<ParsedCpuInfo> {
    let mut model_name = None;
    let mut common_flags: Option<BTreeSet<String>> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_trim = key.trim();
        let val_trim = val.trim();
        if model_name.is_none()
            && matches!(key_trim, "model name" | "Model" | "Hardware")
            && !val_trim.is_empty()
        {
            model_name = Some(val_trim.to_string());
        } else if key_trim == "Features" {
            let set: BTreeSet<String> = val_trim
                .split_whitespace()
                .map(str::to_ascii_lowercase)
                .collect();
            common_flags = Some(match common_flags {
                None => set,
                Some(prev) => prev.intersection(&set).cloned().collect(),
            });
        }
    }

    let flags = common_flags?;
    let mut supported = BTreeSet::new();
    let table: &[(IsaFeature, &[&str])] = &[
        (IsaFeature::ArmCrc32, &["crc32"]),
        (IsaFeature::ArmLse, &["atomics"]),
        (IsaFeature::ArmRdm, &["asimdrdm"]),
        (IsaFeature::ArmAes, &["aes"]),
        (IsaFeature::ArmPmull, &["pmull"]),
        (IsaFeature::ArmSha2, &["sha2"]),
        (IsaFeature::ArmSha3, &["sha3"]),
        (IsaFeature::ArmDotprod, &["asimddp"]),
        (IsaFeature::ArmRcpc, &["lrcpc"]),
        (IsaFeature::ArmPauth, &["paca"]),
        (IsaFeature::ArmBti, &["bti"]),
        (IsaFeature::ArmBf16, &["bf16"]),
        (IsaFeature::ArmI8mm, &["i8mm"]),
        (IsaFeature::ArmSve, &["sve"]),
        (IsaFeature::ArmSve2, &["sve2"]),
    ];
    let mut probed = BTreeSet::new();
    for &(feat, names) in table {
        probed.insert(feat);
        if names.iter().any(|n| flags.contains(*n)) {
            supported.insert(feat);
        }
    }
    probed.insert(IsaFeature::ArmFp16);
    if flags.contains("fphp") && flags.contains("asimdhp") {
        supported.insert(IsaFeature::ArmFp16);
    }

    Some(ParsedCpuInfo {
        model_name,
        supported,
        probed,
    })
}

/// Parses RISC-V 64 Linux `/proc/cpuinfo` text and intersects `isa` extensions across all harts.
pub fn parse_linux_cpuinfo_riscv64(raw: &str) -> Option<ParsedCpuInfo> {
    let mut model_name = None;
    let mut common_exts: Option<BTreeSet<String>> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key_trim = key.trim();
        let val_trim = val.trim();
        if model_name.is_none()
            && matches!(key_trim, "uarch" | "model name" | "isa-model")
            && !val_trim.is_empty()
        {
            model_name = Some(val_trim.to_string());
        } else if key_trim == "isa" {
            let exts = parse_riscv_isa_string(val_trim);
            common_exts = Some(match common_exts {
                None => exts,
                Some(prev) => prev.intersection(&exts).cloned().collect(),
            });
        }
    }

    let exts = common_exts?;
    let mut supported = BTreeSet::new();
    let table: &[(IsaFeature, &[&str])] = &[
        (IsaFeature::RiscvZba, &["zba"]),
        (IsaFeature::RiscvZbb, &["zbb"]),
        (IsaFeature::RiscvZbc, &["zbc"]),
        (IsaFeature::RiscvZbs, &["zbs"]),
        (IsaFeature::RiscvZfh, &["zfh", "zfhmin"]),
        (IsaFeature::RiscvV, &["v"]),
        (IsaFeature::RiscvZknd, &["zknd"]),
        (IsaFeature::RiscvZkne, &["zkne"]),
        (IsaFeature::RiscvZknh, &["zknh"]),
        (IsaFeature::RiscvZicond, &["zicond"]),
        (IsaFeature::RiscvZcb, &["zcb"]),
    ];
    let mut probed = BTreeSet::new();
    for &(feat, names) in table {
        probed.insert(feat);
        if names.iter().any(|n| exts.contains(*n)) {
            supported.insert(feat);
        }
    }

    Some(ParsedCpuInfo {
        model_name,
        supported,
        probed,
    })
}

fn parse_riscv_isa_string(raw: &str) -> BTreeSet<String> {
    let mut exts = BTreeSet::new();
    let lower = raw.trim().to_ascii_lowercase();
    let mut parts = lower.split('_');
    if let Some(first) = parts.next() {
        let letters = first.strip_prefix("rv64").unwrap_or(first);
        for ch in letters.chars() {
            if ch.is_ascii_alphabetic() {
                exts.insert(ch.to_string());
            }
        }
    }
    for ext in parts {
        let trimmed = ext.trim();
        if !trimmed.is_empty() {
            exts.insert(trimmed.to_string());
        }
    }
    exts
}

#[allow(unused_variables)]
fn probe_std_features(
    arch: TargetArch,
    supported: &mut BTreeSet<IsaFeature>,
    probed: &mut BTreeSet<IsaFeature>,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if arch == TargetArch::X86_64 {
        macro_rules! check_x86 {
            ($name:tt => $feat:expr) => {{
                probed.insert($feat);
                if std::is_x86_feature_detected!($name) {
                    supported.insert($feat);
                }
            }};
        }
        // Core x86-64 feature flags stable in Rust <= 1.75 (covers x86-64-v1 through x86-64-v3).
        check_x86!("sse3" => IsaFeature::Sse3);
        check_x86!("ssse3" => IsaFeature::Ssse3);
        check_x86!("sse4.1" => IsaFeature::Sse41);
        check_x86!("sse4.2" => IsaFeature::Sse42);
        check_x86!("popcnt" => IsaFeature::Popcnt);
        check_x86!("cmpxchg16b" => IsaFeature::Cmpxchg16b);
        check_x86!("pclmulqdq" => IsaFeature::Pclmulqdq);
        check_x86!("aes" => IsaFeature::Aes);
        check_x86!("movbe" => IsaFeature::Movbe);
        check_x86!("lzcnt" => IsaFeature::Lzcnt);
        check_x86!("bmi1" => IsaFeature::Bmi1);
        check_x86!("bmi2" => IsaFeature::Bmi2);
        check_x86!("adx" => IsaFeature::Adx);
        check_x86!("sha" => IsaFeature::Sha);
        check_x86!("rdrand" => IsaFeature::Rdrand);
        check_x86!("rdseed" => IsaFeature::Rdseed);
        check_x86!("f16c" => IsaFeature::F16c);
        check_x86!("avx" => IsaFeature::Avx);
        check_x86!("avx2" => IsaFeature::Avx2);
        check_x86!("fma" => IsaFeature::Fma3);

        #[cfg(isa_audit_x86_avx512)]
        {
            check_x86!("vaes" => IsaFeature::Vaes);
            check_x86!("vpclmulqdq" => IsaFeature::Vpclmulqdq);
            check_x86!("gfni" => IsaFeature::Gfni);
            check_x86!("avxvnni" => IsaFeature::AvxVnni);
            check_x86!("avx512f" => IsaFeature::Avx512F);
            check_x86!("avx512vl" => IsaFeature::Avx512Vl);
            check_x86!("avx512bw" => IsaFeature::Avx512Bw);
            check_x86!("avx512dq" => IsaFeature::Avx512Dq);
            check_x86!("avx512cd" => IsaFeature::Avx512Cd);
            check_x86!("avx512vnni" => IsaFeature::Avx512Vnni);
            check_x86!("avx512vbmi" => IsaFeature::Avx512Vbmi);
            check_x86!("avx512vbmi2" => IsaFeature::Avx512Vbmi2);
            check_x86!("avx512bitalg" => IsaFeature::Avx512Bitalg);
            check_x86!("avx512vpopcntdq" => IsaFeature::Avx512Vpopcntdq);
            check_x86!("avx512ifma" => IsaFeature::Avx512Ifma);
            check_x86!("avx512bf16" => IsaFeature::Avx512Bf16);
            check_x86!("avx512fp16" => IsaFeature::Avx512Fp16);
        }

        #[cfg(isa_audit_x86_ext)]
        {
            check_x86!("sha512" => IsaFeature::Sha512);
            check_x86!("avxvnniint8" => IsaFeature::AvxVnniInt8);
            check_x86!("avxifma" => IsaFeature::AvxIfma);
            check_x86!("avxneconvert" => IsaFeature::AvxNeConvert);
        }

        return true;
    }

    #[cfg(target_arch = "aarch64")]
    if arch == TargetArch::AArch64 {
        macro_rules! check_arm {
            ($name:tt => $feat:expr) => {{
                probed.insert($feat);
                if std::arch::is_aarch64_feature_detected!($name) {
                    supported.insert($feat);
                }
            }};
        }
        check_arm!("crc" => IsaFeature::ArmCrc32);
        check_arm!("lse" => IsaFeature::ArmLse);
        check_arm!("rdm" => IsaFeature::ArmRdm);
        check_arm!("aes" => IsaFeature::ArmAes);
        check_arm!("pmull" => IsaFeature::ArmPmull);
        check_arm!("sha2" => IsaFeature::ArmSha2);
        check_arm!("sha3" => IsaFeature::ArmSha3);
        check_arm!("fp16" => IsaFeature::ArmFp16);
        check_arm!("dotprod" => IsaFeature::ArmDotprod);
        check_arm!("rcpc" => IsaFeature::ArmRcpc);
        check_arm!("paca" => IsaFeature::ArmPauth);
        check_arm!("bti" => IsaFeature::ArmBti);
        check_arm!("bf16" => IsaFeature::ArmBf16);
        check_arm!("i8mm" => IsaFeature::ArmI8mm);
        check_arm!("sve" => IsaFeature::ArmSve);
        check_arm!("sve2" => IsaFeature::ArmSve2);
        return true;
    }

    false
}

/// Renders [`HostCapabilities`] as concise plain text.
pub fn render_host_text(host: &HostCapabilities) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Host architecture : {}", host.arch.as_str());
    let _ = writeln!(out, "Operating system  : {}", host.os);
    if let Some(ref model) = host.model_name {
        let _ = writeln!(out, "CPU model         : {model}");
    }
    let _ = writeln!(out, "Detection source  : {}", host.source);
    let _ = writeln!(out, "Highest profile   : {}", host.highest_profile.id());

    let supported_ids: Vec<&str> = host
        .supported
        .iter()
        .filter(|f| !f.is_baseline())
        .map(|f| f.id())
        .collect();
    let supported_label = format!("Supported ({})", supported_ids.len());
    let _ = writeln!(
        out,
        "{supported_label:<18}: {}",
        if supported_ids.is_empty() {
            "(baseline only)".to_string()
        } else {
            supported_ids.join(", ")
        }
    );

    let extra = host.extra_features();
    if !extra.is_empty() {
        let extra_ids: Vec<&str> = extra.iter().map(|f| f.id()).collect();
        let _ = writeln!(out, "Extra above tier  : {}", extra_ids.join(", "));
    }

    if !host.unprobed.is_empty() {
        let unprobed_ids: Vec<&str> = host.unprobed.iter().map(|f| f.id()).collect();
        let unprobed_label = format!("Unprobed ({})", unprobed_ids.len());
        let _ = writeln!(
            out,
            "{unprobed_label:<18}: {} (treated as forbidden by --target host)",
            unprobed_ids.join(", ")
        );
    }
    out
}

/// Renders [`HostCapabilities`] as strict RFC 8259 JSON.
pub fn render_host_json(host: &HostCapabilities) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"arch\": {},", json_escape(host.arch.as_str()));
    let _ = writeln!(out, "  \"os\": {},", json_escape(&host.os));
    match host.model_name {
        Some(ref model) => {
            let _ = writeln!(out, "  \"model_name\": {},", json_escape(model));
        }
        None => {
            out.push_str("  \"model_name\": null,\n");
        }
    }
    let _ = writeln!(out, "  \"source\": {},", json_escape(&host.source));
    let _ = writeln!(
        out,
        "  \"highest_profile\": {},",
        json_escape(host.highest_profile.id())
    );
    let supported_ids: Vec<&str> = host
        .supported
        .iter()
        .filter(|f| !f.is_baseline())
        .map(|f| f.id())
        .collect();
    let extra = host.extra_features();
    let extra_ids: Vec<&str> = extra.iter().map(|f| f.id()).collect();
    let unprobed_ids: Vec<&str> = host.unprobed.iter().map(|f| f.id()).collect();
    let forbidden = host.forbidden_features();
    let forbidden_ids: Vec<&str> = forbidden.iter().map(|f| f.id()).collect();

    write_json_str_array(&mut out, "supported_features", &supported_ids, true);
    write_json_str_array(&mut out, "extra_features", &extra_ids, true);
    write_json_str_array(&mut out, "unprobed_features", &unprobed_ids, true);
    write_json_str_array(&mut out, "forbidden_features", &forbidden_ids, false);
    out.push_str("}\n");
    out
}

/// Renders [`HostCapabilities`] as Markdown.
pub fn render_host_markdown(host: &HostCapabilities) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Host CPU ISA Capabilities\n");
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(out, "| Architecture | `{}` |", host.arch.as_str());
    let _ = writeln!(out, "| OS | `{}` |", host.os);
    if let Some(ref model) = host.model_name {
        let escaped = model.replace('|', "\\|");
        let _ = writeln!(out, "| CPU Model | {escaped} |");
    }
    let _ = writeln!(out, "| Source | `{}` |", host.source);
    let _ = writeln!(out, "| Highest Profile | `{}` |", host.highest_profile.id());

    let supported_ids: Vec<String> = host
        .supported
        .iter()
        .filter(|f| !f.is_baseline())
        .map(|f| format!("`{}`", f.id()))
        .collect();
    let _ = writeln!(
        out,
        "| Supported ({}) | {} |",
        supported_ids.len(),
        if supported_ids.is_empty() {
            "*(baseline only)*".to_string()
        } else {
            supported_ids.join(", ")
        }
    );

    if !host.unprobed.is_empty() {
        let unprobed_ids: Vec<String> = host
            .unprobed
            .iter()
            .map(|f| format!("`{}`", f.id()))
            .collect();
        let _ = writeln!(
            out,
            "| Unprobed ({}) | {} |",
            unprobed_ids.len(),
            unprobed_ids.join(", ")
        );
    }
    out
}

/// Renders [`HostCapabilities`] as a ready-to-use `isa-audit.toml` policy file defining
/// `[profiles.<profile_name>]` extending `host.highest_profile` with any extra supported
/// features, so CI on another machine can audit binaries against this captured host CPU.
pub fn render_host_toml(host: &HostCapabilities, profile_name: &str) -> Result<String, String> {
    let norm = validate_host_profile_name(profile_name)?;
    let mut out = String::new();
    let _ = writeln!(out, "# Captured by `isa-audit host --format toml`");
    let _ = writeln!(
        out,
        "# Architecture: {} ({}), source: {}",
        host.arch.as_str(),
        sanitize_toml_comment(&host.os),
        sanitize_toml_comment(&host.source)
    );
    if let Some(ref model) = host.model_name {
        let _ = writeln!(out, "# CPU model: {}", sanitize_toml_comment(model));
    }
    if !host.unprobed.is_empty() {
        let unprobed_ids: Vec<&str> = host.unprobed.iter().map(|f| f.id()).collect();
        let _ = writeln!(
            out,
            "# Unprobed features (excluded / treated as forbidden): {}",
            unprobed_ids.join(", ")
        );
    }
    let _ = writeln!(out, "target = {}", toml_basic_string(&norm));
    let _ = writeln!(out);
    let _ = writeln!(out, "[profiles.{norm}]");
    let _ = writeln!(
        out,
        "extends = {}",
        toml_basic_string(host.highest_profile.id())
    );
    let extra = host.extra_features();
    if !extra.is_empty() {
        let items: Vec<String> = extra.iter().map(|f| toml_basic_string(f.id())).collect();
        let _ = writeln!(out, "allow = [{}]", items.join(", "));
    }
    let desc = match host.model_name {
        Some(ref model) => format!(
            "Captured {} host profile ({})",
            host.arch.as_str(),
            sanitize_toml_comment(model)
        ),
        None => format!(
            "Captured {} host profile ({})",
            host.arch.as_str(),
            sanitize_toml_comment(&host.os)
        ),
    };
    let _ = writeln!(out, "description = {}", toml_basic_string(&desc));
    Ok(out)
}

fn validate_host_profile_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid --profile-name '{raw}' (use ASCII letters, digits, '-' or '_', not starting with '-')"
        ));
    }
    let norm = trimmed.to_ascii_lowercase();
    if is_host_target_name(&norm) {
        return Err(format!(
            "invalid --profile-name '{raw}' ('host' and 'native' are reserved for dynamic runtime detection)"
        ));
    }
    if let Ok(builtin) = TargetProfile::from_str(&norm) {
        return Err(format!(
            "invalid --profile-name '{raw}' (collides with built-in target profile '{}')",
            builtin.id()
        ));
    }
    Ok(norm)
}

fn sanitize_toml_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\r' | '\n' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn toml_basic_string(raw: &str) -> String {
    json_escape(raw)
}

fn write_json_str_array(out: &mut String, key: &str, items: &[&str], trailing_comma: bool) {
    let _ = write!(out, "  {}: [", json_escape(key));
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}", json_escape(item));
    }
    if trailing_comma {
        out.push_str("],\n");
    } else {
        out.push_str("]\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_host_target_aliases() {
        assert!(is_host_target_name("host"));
        assert!(is_host_target_name("HOST"));
        assert!(is_host_target_name(" native "));
        assert!(!is_host_target_name("x86-64-v3"));
    }

    #[test]
    fn parses_and_intersects_heterogeneous_x86_cpuinfo() {
        let raw = "\
processor\t: 0
model name\t: Hybrid Test CPU
flags\t\t: fpu pni ssse3 sse4_1 sse4_2 popcnt cx16 pclmulqdq aes avx avx2 fma bmi1 bmi2 f16c abm movbe avx512f

processor\t: 1
model name\t: Hybrid Test CPU
flags\t\t: fpu pni ssse3 sse4_1 sse4_2 popcnt cx16 pclmulqdq aes avx avx2 fma bmi1 bmi2 f16c abm movbe avx_vnni
";
        let parsed = parse_linux_cpuinfo_x86(raw).expect("valid cpuinfo");
        assert_eq!(parsed.model_name.as_deref(), Some("Hybrid Test CPU"));
        // avx512f is only on CPU 0 and avx_vnni is only on CPU 1 -> neither in intersection.
        assert!(!parsed.supported.contains(&IsaFeature::Avx512F));
        assert!(!parsed.supported.contains(&IsaFeature::AvxVnni));
        let caps = HostCapabilities::from_sets(
            TargetArch::X86_64,
            "linux",
            parsed.model_name,
            "procfs",
            parsed.supported,
            parsed.probed,
        );
        assert_eq!(caps.highest_profile, TargetProfile::X86_64V3);
        assert!(caps.unprobed.is_empty());
        assert!(caps.forbidden_features().contains(&IsaFeature::Avx512F));
    }

    #[test]
    fn parses_aarch64_and_riscv64_cpuinfo() {
        let arm_raw = "\
Model\t\t: AWS Graviton3
Features\t: fp asimd crc32 atomics asimdrdm aes pmull sha2 sha3 fphp asimdhp asimddp lrcpc paca bf16 i8mm sve
";
        let arm = parse_linux_cpuinfo_aarch64(arm_raw).expect("arm cpuinfo");
        let arm_caps = HostCapabilities::from_sets(
            TargetArch::AArch64,
            "linux",
            arm.model_name,
            "procfs",
            arm.supported,
            arm.probed,
        );
        assert_eq!(arm_caps.highest_profile, TargetProfile::NeoverseV1);
        assert!(arm_caps.unprobed.is_empty());

        let rv_raw = "\
hart\t\t: 0
isa\t\t: rv64imafdc_zba_zbb_zbs_zfh_v_zicond_zcb
uarch\t\t: spacemit,x60
";
        let rv = parse_linux_cpuinfo_riscv64(rv_raw).expect("rv cpuinfo");
        let rv_caps = HostCapabilities::from_sets(
            TargetArch::RiscV64,
            "linux",
            rv.model_name,
            "procfs",
            rv.supported,
            rv.probed,
        );
        assert_eq!(rv_caps.highest_profile, TargetProfile::Rva23U64);
        assert!(rv_caps.unprobed.is_empty());
    }
}
