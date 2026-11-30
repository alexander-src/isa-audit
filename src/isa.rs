use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// x86-64 CPU ISA extensions tracked by `isa-audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsaFeature {
    Baseline,
    Sse3,
    Ssse3,
    Sse41,
    Sse42,
    Popcnt,
    Pclmulqdq,
    Aes,
    Vaes,
    Vpclmulqdq,
    Movbe,
    Lzcnt,
    Bmi1,
    Bmi2,
    Adx,
    Sha,
    Rdrand,
    Rdseed,
    Rdpid,
    F16c,
    Avx,
    Avx2,
    Fma3,
    AvxVnni,
    Avx512F,
    Avx512Vl,
    Avx512Bw,
    Avx512Dq,
}

impl IsaFeature {
    /// All ISA features including `Baseline`, in canonical index order.
    pub const ALL: &'static [IsaFeature] = &[
        IsaFeature::Baseline,
        IsaFeature::Sse3,
        IsaFeature::Ssse3,
        IsaFeature::Sse41,
        IsaFeature::Sse42,
        IsaFeature::Popcnt,
        IsaFeature::Pclmulqdq,
        IsaFeature::Aes,
        IsaFeature::Vaes,
        IsaFeature::Vpclmulqdq,
        IsaFeature::Movbe,
        IsaFeature::Lzcnt,
        IsaFeature::Bmi1,
        IsaFeature::Bmi2,
        IsaFeature::Adx,
        IsaFeature::Sha,
        IsaFeature::Rdrand,
        IsaFeature::Rdseed,
        IsaFeature::Rdpid,
        IsaFeature::F16c,
        IsaFeature::Avx,
        IsaFeature::Avx2,
        IsaFeature::Fma3,
        IsaFeature::AvxVnni,
        IsaFeature::Avx512F,
        IsaFeature::Avx512Vl,
        IsaFeature::Avx512Bw,
        IsaFeature::Avx512Dq,
    ];

    /// Total number of `IsaFeature` variants (including `Baseline`).
    pub const COUNT: usize = Self::ALL.len();

    /// All non-baseline features in canonical display order.
    pub const ALL_EXTENSIONS: &'static [IsaFeature] = &[
        IsaFeature::Sse3,
        IsaFeature::Ssse3,
        IsaFeature::Sse41,
        IsaFeature::Sse42,
        IsaFeature::Popcnt,
        IsaFeature::Pclmulqdq,
        IsaFeature::Aes,
        IsaFeature::Vaes,
        IsaFeature::Vpclmulqdq,
        IsaFeature::Movbe,
        IsaFeature::Lzcnt,
        IsaFeature::Bmi1,
        IsaFeature::Bmi2,
        IsaFeature::Adx,
        IsaFeature::Sha,
        IsaFeature::Rdrand,
        IsaFeature::Rdseed,
        IsaFeature::Rdpid,
        IsaFeature::F16c,
        IsaFeature::Avx,
        IsaFeature::Avx2,
        IsaFeature::Fma3,
        IsaFeature::AvxVnni,
        IsaFeature::Avx512F,
        IsaFeature::Avx512Vl,
        IsaFeature::Avx512Bw,
        IsaFeature::Avx512Dq,
    ];

    /// Bijective index in `0..Self::COUNT` for dense array counting and `u64` bitmasks.
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            IsaFeature::Baseline => 0,
            IsaFeature::Sse3 => 1,
            IsaFeature::Ssse3 => 2,
            IsaFeature::Sse41 => 3,
            IsaFeature::Sse42 => 4,
            IsaFeature::Popcnt => 5,
            IsaFeature::Pclmulqdq => 6,
            IsaFeature::Aes => 7,
            IsaFeature::Vaes => 8,
            IsaFeature::Vpclmulqdq => 9,
            IsaFeature::Movbe => 10,
            IsaFeature::Lzcnt => 11,
            IsaFeature::Bmi1 => 12,
            IsaFeature::Bmi2 => 13,
            IsaFeature::Adx => 14,
            IsaFeature::Sha => 15,
            IsaFeature::Rdrand => 16,
            IsaFeature::Rdseed => 17,
            IsaFeature::Rdpid => 18,
            IsaFeature::F16c => 19,
            IsaFeature::Avx => 20,
            IsaFeature::Avx2 => 21,
            IsaFeature::Fma3 => 22,
            IsaFeature::AvxVnni => 23,
            IsaFeature::Avx512F => 24,
            IsaFeature::Avx512Vl => 25,
            IsaFeature::Avx512Bw => 26,
            IsaFeature::Avx512Dq => 27,
        }
    }

    /// Canonical lowercase CLI/JSON identifier.
    pub const fn id(self) -> &'static str {
        match self {
            IsaFeature::Baseline => "baseline",
            IsaFeature::Sse3 => "sse3",
            IsaFeature::Ssse3 => "ssse3",
            IsaFeature::Sse41 => "sse4.1",
            IsaFeature::Sse42 => "sse4.2",
            IsaFeature::Popcnt => "popcnt",
            IsaFeature::Pclmulqdq => "pclmulqdq",
            IsaFeature::Aes => "aes",
            IsaFeature::Vaes => "vaes",
            IsaFeature::Vpclmulqdq => "vpclmulqdq",
            IsaFeature::Movbe => "movbe",
            IsaFeature::Lzcnt => "lzcnt",
            IsaFeature::Bmi1 => "bmi1",
            IsaFeature::Bmi2 => "bmi2",
            IsaFeature::Adx => "adx",
            IsaFeature::Sha => "sha",
            IsaFeature::Rdrand => "rdrand",
            IsaFeature::Rdseed => "rdseed",
            IsaFeature::Rdpid => "rdpid",
            IsaFeature::F16c => "f16c",
            IsaFeature::Avx => "avx",
            IsaFeature::Avx2 => "avx2",
            IsaFeature::Fma3 => "fma3",
            IsaFeature::AvxVnni => "avxvnni",
            IsaFeature::Avx512F => "avx512f",
            IsaFeature::Avx512Vl => "avx512vl",
            IsaFeature::Avx512Bw => "avx512bw",
            IsaFeature::Avx512Dq => "avx512dq",
        }
    }

    /// Human-readable display label.
    pub const fn label(self) -> &'static str {
        match self {
            IsaFeature::Baseline => "x86-64 (SSE/SSE2)",
            IsaFeature::Sse3 => "SSE3",
            IsaFeature::Ssse3 => "SSSE3",
            IsaFeature::Sse41 => "SSE4.1",
            IsaFeature::Sse42 => "SSE4.2",
            IsaFeature::Popcnt => "POPCNT",
            IsaFeature::Pclmulqdq => "PCLMULQDQ",
            IsaFeature::Aes => "AES-NI",
            IsaFeature::Vaes => "VAES",
            IsaFeature::Vpclmulqdq => "VPCLMULQDQ",
            IsaFeature::Movbe => "MOVBE",
            IsaFeature::Lzcnt => "LZCNT",
            IsaFeature::Bmi1 => "BMI1",
            IsaFeature::Bmi2 => "BMI2",
            IsaFeature::Adx => "ADX",
            IsaFeature::Sha => "SHA",
            IsaFeature::Rdrand => "RDRAND",
            IsaFeature::Rdseed => "RDSEED",
            IsaFeature::Rdpid => "RDPID",
            IsaFeature::F16c => "F16C",
            IsaFeature::Avx => "AVX",
            IsaFeature::Avx2 => "AVX2",
            IsaFeature::Fma3 => "FMA3",
            IsaFeature::AvxVnni => "AVX-VNNI",
            IsaFeature::Avx512F => "AVX-512F",
            IsaFeature::Avx512Vl => "AVX-512VL",
            IsaFeature::Avx512Bw => "AVX-512BW",
            IsaFeature::Avx512Dq => "AVX-512DQ",
        }
    }

    /// Returns true if this feature is part of the AVX-512 family.
    pub const fn is_avx512(self) -> bool {
        matches!(
            self,
            IsaFeature::Avx512F
                | IsaFeature::Avx512Vl
                | IsaFeature::Avx512Bw
                | IsaFeature::Avx512Dq
        )
    }
}

impl fmt::Display for IsaFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for IsaFeature {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "baseline" | "sse2" => Ok(IsaFeature::Baseline),
            "sse3" => Ok(IsaFeature::Sse3),
            "ssse3" => Ok(IsaFeature::Ssse3),
            "sse4.1" | "sse41" | "sse4_1" => Ok(IsaFeature::Sse41),
            "sse4.2" | "sse42" | "sse4_2" => Ok(IsaFeature::Sse42),
            "popcnt" => Ok(IsaFeature::Popcnt),
            "pclmulqdq" | "pclmul" => Ok(IsaFeature::Pclmulqdq),
            "aes" | "aesni" | "aes-ni" => Ok(IsaFeature::Aes),
            "vaes" => Ok(IsaFeature::Vaes),
            "vpclmulqdq" | "vpclmul" => Ok(IsaFeature::Vpclmulqdq),
            "movbe" => Ok(IsaFeature::Movbe),
            "lzcnt" | "abm" => Ok(IsaFeature::Lzcnt),
            "bmi1" | "bmi" => Ok(IsaFeature::Bmi1),
            "bmi2" => Ok(IsaFeature::Bmi2),
            "adx" => Ok(IsaFeature::Adx),
            "sha" => Ok(IsaFeature::Sha),
            "rdrand" | "rdrnd" => Ok(IsaFeature::Rdrand),
            "rdseed" => Ok(IsaFeature::Rdseed),
            "rdpid" => Ok(IsaFeature::Rdpid),
            "f16c" => Ok(IsaFeature::F16c),
            "avx" => Ok(IsaFeature::Avx),
            "avx2" => Ok(IsaFeature::Avx2),
            "fma" | "fma3" => Ok(IsaFeature::Fma3),
            "avxvnni" | "avx-vnni" | "avx_vnni" => Ok(IsaFeature::AvxVnni),
            "avx512f" | "avx-512f" => Ok(IsaFeature::Avx512F),
            "avx512vl" | "avx-512vl" => Ok(IsaFeature::Avx512Vl),
            "avx512bw" | "avx-512bw" => Ok(IsaFeature::Avx512Bw),
            "avx512dq" | "avx-512dq" => Ok(IsaFeature::Avx512Dq),
            other => Err(format!("unknown ISA feature '{other}'")),
        }
    }
}

/// Parses a comma-separated list of features, expanding group aliases like `avx512`.
pub fn parse_feature_list(spec: &str) -> Result<BTreeSet<IsaFeature>, String> {
    let mut set = BTreeSet::new();
    for raw in spec.split(',') {
        let token = raw.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        match token.as_str() {
            "avx512" | "avx-512" => {
                set.insert(IsaFeature::Avx512F);
                set.insert(IsaFeature::Avx512Vl);
                set.insert(IsaFeature::Avx512Bw);
                set.insert(IsaFeature::Avx512Dq);
            }
            "bmi" => {
                set.insert(IsaFeature::Bmi1);
                set.insert(IsaFeature::Bmi2);
            }
            _ => {
                set.insert(IsaFeature::from_str(&token)?);
            }
        }
    }
    Ok(set)
}

/// Standard x86-64 microarchitecture compatibility profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProfile {
    X86_64V1,
    X86_64V2,
    AvxNoFma,
    X86_64V3,
    X86_64V4,
}

impl TargetProfile {
    /// All built-in target profiles in ascending capability order.
    pub const ALL: &'static [TargetProfile] = &[
        TargetProfile::X86_64V1,
        TargetProfile::X86_64V2,
        TargetProfile::AvxNoFma,
        TargetProfile::X86_64V3,
        TargetProfile::X86_64V4,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            TargetProfile::X86_64V1 => "x86-64-v1",
            TargetProfile::X86_64V2 => "x86-64-v2",
            TargetProfile::AvxNoFma => "avx-no-fma",
            TargetProfile::X86_64V3 => "x86-64-v3",
            TargetProfile::X86_64V4 => "x86-64-v4",
        }
    }

    /// Accepted CLI aliases for this profile (in addition to `id()`).
    pub const fn aliases(self) -> &'static [&'static str] {
        match self {
            TargetProfile::X86_64V1 => &["x86-64", "v1", "baseline"],
            TargetProfile::X86_64V2 => &["v2"],
            TargetProfile::AvxNoFma => &["avx", "sandybridge"],
            TargetProfile::X86_64V3 => &["v3"],
            TargetProfile::X86_64V4 => &["v4"],
        }
    }

    /// Concise human-readable description of this profile.
    pub const fn description(self) -> &'static str {
        match self {
            TargetProfile::X86_64V1 => "Baseline x86-64 (SSE/SSE2)",
            TargetProfile::X86_64V2 => "v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT",
            TargetProfile::AvxNoFma => "v2 + AVX, AES-NI, PCLMULQDQ (forbids FMA3/AVX2/AVX-512)",
            TargetProfile::X86_64V3 => "v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE",
            TargetProfile::X86_64V4 => "v3 + AVX-512F/VL/BW/DQ",
        }
    }

    /// Returns the set of features permitted under this microarchitecture profile.
    pub fn allowed_features(self) -> BTreeSet<IsaFeature> {
        let mut s = BTreeSet::new();
        s.insert(IsaFeature::Baseline);

        if matches!(
            self,
            TargetProfile::X86_64V2
                | TargetProfile::AvxNoFma
                | TargetProfile::X86_64V3
                | TargetProfile::X86_64V4
        ) {
            s.extend([
                IsaFeature::Sse3,
                IsaFeature::Ssse3,
                IsaFeature::Sse41,
                IsaFeature::Sse42,
                IsaFeature::Popcnt,
            ]);
        }

        if matches!(self, TargetProfile::AvxNoFma) {
            s.extend([IsaFeature::Avx, IsaFeature::Aes, IsaFeature::Pclmulqdq]);
        }

        if matches!(self, TargetProfile::X86_64V3 | TargetProfile::X86_64V4) {
            s.extend([
                IsaFeature::Avx,
                IsaFeature::Avx2,
                IsaFeature::Fma3,
                IsaFeature::Bmi1,
                IsaFeature::Bmi2,
                IsaFeature::F16c,
                IsaFeature::Lzcnt,
                IsaFeature::Movbe,
                IsaFeature::Aes,
                IsaFeature::Pclmulqdq,
            ]);
        }

        if matches!(self, TargetProfile::X86_64V4) {
            s.extend([
                IsaFeature::Avx512F,
                IsaFeature::Avx512Vl,
                IsaFeature::Avx512Bw,
                IsaFeature::Avx512Dq,
            ]);
        }

        s
    }

    /// Returns all features forbidden under this target profile.
    pub fn forbidden_features(self) -> BTreeSet<IsaFeature> {
        let allowed = self.allowed_features();
        IsaFeature::ALL_EXTENSIONS
            .iter()
            .copied()
            .filter(|f| !allowed.contains(f))
            .collect()
    }
}

impl FromStr for TargetProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86-64-v1" | "x86-64" | "v1" | "baseline" => Ok(TargetProfile::X86_64V1),
            "x86-64-v2" | "v2" => Ok(TargetProfile::X86_64V2),
            "avx-no-fma" | "avx" | "sandybridge" => Ok(TargetProfile::AvxNoFma),
            "x86-64-v3" | "v3" => Ok(TargetProfile::X86_64V3),
            "x86-64-v4" | "v4" => Ok(TargetProfile::X86_64V4),
            other => Err(format!(
                "unknown target profile '{other}' (expected: x86-64-v1, x86-64-v2, avx-no-fma, x86-64-v3, x86-64-v4)"
            )),
        }
    }
}

/// Infers the lowest standard microarchitecture level that supports every observed feature.
pub fn infer_min_profile(observed: &BTreeSet<IsaFeature>) -> &'static str {
    let profiles = [
        TargetProfile::X86_64V1,
        TargetProfile::X86_64V2,
        TargetProfile::AvxNoFma,
        TargetProfile::X86_64V3,
        TargetProfile::X86_64V4,
    ];
    for profile in profiles {
        let allowed = profile.allowed_features();
        if observed.iter().all(|f| allowed.contains(f)) {
            return profile.id();
        }
    }
    "custom"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_ordering_and_feature_membership() {
        let profiles = TargetProfile::ALL;
        assert_eq!(profiles.len(), 5);
        assert_eq!(
            profiles.iter().map(|p| p.id()).collect::<Vec<_>>(),
            vec![
                "x86-64-v1",
                "x86-64-v2",
                "avx-no-fma",
                "x86-64-v3",
                "x86-64-v4",
            ]
        );

        // Each standard profile is a strict superset of the previous one.
        for pair in profiles.windows(2) {
            let prev = pair[0].allowed_features();
            let next = pair[1].allowed_features();
            assert!(
                prev.is_subset(&next) && prev.len() < next.len(),
                "{} should be a strict subset of {}",
                pair[0].id(),
                pair[1].id()
            );
        }

        // Allowed and forbidden sets cleanly partition ALL_EXTENSIONS.
        let all_ext: BTreeSet<IsaFeature> = IsaFeature::ALL_EXTENSIONS.iter().copied().collect();
        for &p in profiles {
            let allowed = p.allowed_features();
            let forbidden = p.forbidden_features();
            assert!(allowed.contains(&IsaFeature::Baseline));
            assert!(!forbidden.contains(&IsaFeature::Baseline));
            assert!(allowed.is_disjoint(&forbidden));
            let covered: BTreeSet<IsaFeature> = allowed.union(&forbidden).copied().collect();
            assert!(all_ext.is_subset(&covered));
        }

        // Standalone extensions stay outside x86-64-v4 per x86-64 psABI.
        let v4_forbidden = TargetProfile::X86_64V4.forbidden_features();
        for ext in [
            IsaFeature::Sha,
            IsaFeature::Adx,
            IsaFeature::Vaes,
            IsaFeature::Vpclmulqdq,
            IsaFeature::Rdrand,
            IsaFeature::Rdseed,
            IsaFeature::Rdpid,
            IsaFeature::AvxVnni,
        ] {
            assert!(v4_forbidden.contains(&ext), "{ext} should not be in v4");
        }

        // is_avx512 matches only the four AVX-512 features.
        for &feat in IsaFeature::ALL_EXTENSIONS {
            let expect = matches!(
                feat,
                IsaFeature::Avx512F
                    | IsaFeature::Avx512Vl
                    | IsaFeature::Avx512Bw
                    | IsaFeature::Avx512Dq
            );
            assert_eq!(feat.is_avx512(), expect);
        }
    }

    #[test]
    fn parse_feature_list_and_aliases_round_trip() {
        for &feat in IsaFeature::ALL_EXTENSIONS {
            assert_eq!(IsaFeature::from_str(feat.id()).unwrap(), feat);
            assert_eq!(feat.to_string(), feat.id());
        }
        assert_eq!(
            IsaFeature::from_str("baseline").unwrap(),
            IsaFeature::Baseline
        );
        assert_eq!(IsaFeature::from_str("sse2").unwrap(), IsaFeature::Baseline);

        for &profile in TargetProfile::ALL {
            assert_eq!(TargetProfile::from_str(profile.id()).unwrap(), profile);
            for &alias in profile.aliases() {
                assert_eq!(TargetProfile::from_str(alias).unwrap(), profile);
            }
        }

        let expanded = parse_feature_list(" avx512 , , bmi , AVX-VNNI , rdrnd , sse4_1 , aes-ni ")
            .expect("parse alias list");
        for feat in [
            IsaFeature::Avx512F,
            IsaFeature::Avx512Vl,
            IsaFeature::Avx512Bw,
            IsaFeature::Avx512Dq,
            IsaFeature::Bmi1,
            IsaFeature::Bmi2,
            IsaFeature::AvxVnni,
            IsaFeature::Rdrand,
            IsaFeature::Sse41,
            IsaFeature::Aes,
        ] {
            assert!(expanded.contains(&feat), "missing expanded feature {feat}");
        }
        assert_eq!(expanded.len(), 10);
    }

    #[test]
    fn infer_min_profile_maps_tiers_and_custom() {
        assert_eq!(infer_min_profile(&BTreeSet::new()), "x86-64-v1");
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Baseline])),
            "x86-64-v1"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Sse42, IsaFeature::Popcnt])),
            "x86-64-v2"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx, IsaFeature::Aes])),
            "avx-no-fma"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx, IsaFeature::Fma3])),
            "x86-64-v3"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx512F, IsaFeature::Avx512Bw])),
            "x86-64-v4"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx2, IsaFeature::AvxVnni])),
            "custom"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Sha])),
            "custom"
        );
    }

    #[test]
    fn rejects_invalid_feature_and_profile_names() {
        assert!(IsaFeature::from_str("neon").is_err());
        assert!(IsaFeature::from_str("").is_err());
        assert!(parse_feature_list("avx2,not_an_isa").is_err());
        assert!(TargetProfile::from_str("x86-64-v9").is_err());
        assert!(TargetProfile::from_str("").is_err());
    }

    #[test]
    fn feature_count_all_and_index_are_bijective_within_u64() {
        const _: () = assert!(IsaFeature::COUNT <= 64);
        assert_eq!(IsaFeature::ALL.len(), IsaFeature::COUNT);
        assert_eq!(IsaFeature::ALL_EXTENSIONS.len() + 1, IsaFeature::COUNT);
        assert_eq!(IsaFeature::Baseline.index(), 0);
        assert_eq!(IsaFeature::ALL[0], IsaFeature::Baseline);

        let mut seen = [false; IsaFeature::COUNT];
        for (pos, &feat) in IsaFeature::ALL.iter().enumerate() {
            let idx = feat.index();
            assert_eq!(idx, pos, "ALL[{pos}] has mismatched index {idx}");
            assert_eq!(IsaFeature::ALL[idx], feat);
            assert!(!seen[idx], "duplicate index {idx} for {feat}");
            seen[idx] = true;
        }
        assert!(seen.iter().all(|&s| s));

        for &ext in IsaFeature::ALL_EXTENSIONS {
            assert_ne!(ext.index(), 0);
            assert_eq!(IsaFeature::ALL[ext.index()], ext);
        }
    }
}
