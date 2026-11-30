use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// Supported 64-bit target architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetArch {
    X86_64,
    AArch64,
    RiscV64,
}

impl TargetArch {
    /// Canonical lowercase architecture name (`"x86-64"`, `"aarch64"`, or `"riscv64"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86-64",
            TargetArch::AArch64 => "aarch64",
            TargetArch::RiscV64 => "riscv64",
        }
    }

    /// Short slice identifier used when labeling Universal/Fat binary slices (`"x86_64"`, `"arm64"`, or `"riscv64"`).
    pub const fn slice_label(self) -> &'static str {
        match self {
            TargetArch::X86_64 => "x86_64",
            TargetArch::AArch64 => "arm64",
            TargetArch::RiscV64 => "riscv64",
        }
    }

    /// Returns the baseline ISA feature for this architecture.
    pub const fn baseline_feature(self) -> IsaFeature {
        match self {
            TargetArch::X86_64 => IsaFeature::Baseline,
            TargetArch::AArch64 => IsaFeature::Armv8Base,
            TargetArch::RiscV64 => IsaFeature::RiscvBase,
        }
    }
}

impl FromStr for TargetArch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86-64" | "x86_64" | "amd64" | "x64" => Ok(TargetArch::X86_64),
            "aarch64" | "arm64" => Ok(TargetArch::AArch64),
            "riscv64" | "rv64" | "riscv" => Ok(TargetArch::RiscV64),
            other => Err(format!(
                "unsupported architecture '{other}' (expected x86-64, aarch64, or riscv64)"
            )),
        }
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// CPU ISA extensions tracked by `isa-audit` across x86-64, AArch64, and RISC-V 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsaFeature {
    Baseline,
    Sse3,
    Ssse3,
    Sse41,
    Sse42,
    Popcnt,
    Cmpxchg16b,
    Pclmulqdq,
    Aes,
    Vaes,
    Vpclmulqdq,
    Gfni,
    Movbe,
    Lzcnt,
    Bmi1,
    Bmi2,
    Adx,
    Fsgsbase,
    Sha,
    Sha512,
    Rdrand,
    Rdseed,
    Rdpid,
    F16c,
    Avx,
    Avx2,
    Fma3,
    AvxVnni,
    AvxVnniInt8,
    AvxIfma,
    AvxNeConvert,
    Avx512F,
    Avx512Vl,
    Avx512Bw,
    Avx512Dq,
    Avx512Cd,
    Avx512Vnni,
    Avx512Vbmi,
    Avx512Vbmi2,
    Avx512Bitalg,
    Avx512Vpopcntdq,
    Avx512Ifma,
    Avx512Bf16,
    Avx512Fp16,
    Armv8Base,
    ArmCrc32,
    ArmLse,
    ArmRdm,
    ArmAes,
    ArmPmull,
    ArmSha2,
    ArmSha3,
    ArmFp16,
    ArmDotprod,
    ArmRcpc,
    ArmPauth,
    ArmBti,
    ArmBf16,
    ArmI8mm,
    ArmSve,
    ArmSve2,
    RiscvBase,
    RiscvZba,
    RiscvZbb,
    RiscvZbc,
    RiscvZbs,
    RiscvZfh,
    RiscvV,
    RiscvZknd,
    RiscvZkne,
    RiscvZknh,
    RiscvZicond,
    RiscvZcb,
}

impl IsaFeature {
    /// All ISA features including baseline variants, in canonical index order.
    pub const ALL: &'static [IsaFeature] = &[
        IsaFeature::Baseline,
        IsaFeature::Sse3,
        IsaFeature::Ssse3,
        IsaFeature::Sse41,
        IsaFeature::Sse42,
        IsaFeature::Popcnt,
        IsaFeature::Cmpxchg16b,
        IsaFeature::Pclmulqdq,
        IsaFeature::Aes,
        IsaFeature::Vaes,
        IsaFeature::Vpclmulqdq,
        IsaFeature::Gfni,
        IsaFeature::Movbe,
        IsaFeature::Lzcnt,
        IsaFeature::Bmi1,
        IsaFeature::Bmi2,
        IsaFeature::Adx,
        IsaFeature::Fsgsbase,
        IsaFeature::Sha,
        IsaFeature::Sha512,
        IsaFeature::Rdrand,
        IsaFeature::Rdseed,
        IsaFeature::Rdpid,
        IsaFeature::F16c,
        IsaFeature::Avx,
        IsaFeature::Avx2,
        IsaFeature::Fma3,
        IsaFeature::AvxVnni,
        IsaFeature::AvxVnniInt8,
        IsaFeature::AvxIfma,
        IsaFeature::AvxNeConvert,
        IsaFeature::Avx512F,
        IsaFeature::Avx512Vl,
        IsaFeature::Avx512Bw,
        IsaFeature::Avx512Dq,
        IsaFeature::Avx512Cd,
        IsaFeature::Avx512Vnni,
        IsaFeature::Avx512Vbmi,
        IsaFeature::Avx512Vbmi2,
        IsaFeature::Avx512Bitalg,
        IsaFeature::Avx512Vpopcntdq,
        IsaFeature::Avx512Ifma,
        IsaFeature::Avx512Bf16,
        IsaFeature::Avx512Fp16,
        IsaFeature::Armv8Base,
        IsaFeature::ArmCrc32,
        IsaFeature::ArmLse,
        IsaFeature::ArmRdm,
        IsaFeature::ArmAes,
        IsaFeature::ArmPmull,
        IsaFeature::ArmSha2,
        IsaFeature::ArmSha3,
        IsaFeature::ArmFp16,
        IsaFeature::ArmDotprod,
        IsaFeature::ArmRcpc,
        IsaFeature::ArmPauth,
        IsaFeature::ArmBti,
        IsaFeature::ArmBf16,
        IsaFeature::ArmI8mm,
        IsaFeature::ArmSve,
        IsaFeature::ArmSve2,
        IsaFeature::RiscvBase,
        IsaFeature::RiscvZba,
        IsaFeature::RiscvZbb,
        IsaFeature::RiscvZbc,
        IsaFeature::RiscvZbs,
        IsaFeature::RiscvZfh,
        IsaFeature::RiscvV,
        IsaFeature::RiscvZknd,
        IsaFeature::RiscvZkne,
        IsaFeature::RiscvZknh,
        IsaFeature::RiscvZicond,
        IsaFeature::RiscvZcb,
    ];

    /// Total number of `IsaFeature` variants (including baselines).
    pub const COUNT: usize = Self::ALL.len();

    /// All non-baseline features across x86-64, AArch64, and RISC-V 64 in canonical display order.
    pub const ALL_EXTENSIONS: &'static [IsaFeature] = &[
        IsaFeature::Sse3,
        IsaFeature::Ssse3,
        IsaFeature::Sse41,
        IsaFeature::Sse42,
        IsaFeature::Popcnt,
        IsaFeature::Cmpxchg16b,
        IsaFeature::Pclmulqdq,
        IsaFeature::Aes,
        IsaFeature::Vaes,
        IsaFeature::Vpclmulqdq,
        IsaFeature::Gfni,
        IsaFeature::Movbe,
        IsaFeature::Lzcnt,
        IsaFeature::Bmi1,
        IsaFeature::Bmi2,
        IsaFeature::Adx,
        IsaFeature::Fsgsbase,
        IsaFeature::Sha,
        IsaFeature::Sha512,
        IsaFeature::Rdrand,
        IsaFeature::Rdseed,
        IsaFeature::Rdpid,
        IsaFeature::F16c,
        IsaFeature::Avx,
        IsaFeature::Avx2,
        IsaFeature::Fma3,
        IsaFeature::AvxVnni,
        IsaFeature::AvxVnniInt8,
        IsaFeature::AvxIfma,
        IsaFeature::AvxNeConvert,
        IsaFeature::Avx512F,
        IsaFeature::Avx512Vl,
        IsaFeature::Avx512Bw,
        IsaFeature::Avx512Dq,
        IsaFeature::Avx512Cd,
        IsaFeature::Avx512Vnni,
        IsaFeature::Avx512Vbmi,
        IsaFeature::Avx512Vbmi2,
        IsaFeature::Avx512Bitalg,
        IsaFeature::Avx512Vpopcntdq,
        IsaFeature::Avx512Ifma,
        IsaFeature::Avx512Bf16,
        IsaFeature::Avx512Fp16,
        IsaFeature::ArmCrc32,
        IsaFeature::ArmLse,
        IsaFeature::ArmRdm,
        IsaFeature::ArmAes,
        IsaFeature::ArmPmull,
        IsaFeature::ArmSha2,
        IsaFeature::ArmSha3,
        IsaFeature::ArmFp16,
        IsaFeature::ArmDotprod,
        IsaFeature::ArmRcpc,
        IsaFeature::ArmPauth,
        IsaFeature::ArmBti,
        IsaFeature::ArmBf16,
        IsaFeature::ArmI8mm,
        IsaFeature::ArmSve,
        IsaFeature::ArmSve2,
        IsaFeature::RiscvZba,
        IsaFeature::RiscvZbb,
        IsaFeature::RiscvZbc,
        IsaFeature::RiscvZbs,
        IsaFeature::RiscvZfh,
        IsaFeature::RiscvV,
        IsaFeature::RiscvZknd,
        IsaFeature::RiscvZkne,
        IsaFeature::RiscvZknh,
        IsaFeature::RiscvZicond,
        IsaFeature::RiscvZcb,
    ];

    /// Target architecture that defines this ISA feature.
    #[inline]
    pub const fn arch(self) -> TargetArch {
        match self {
            IsaFeature::Armv8Base
            | IsaFeature::ArmCrc32
            | IsaFeature::ArmLse
            | IsaFeature::ArmRdm
            | IsaFeature::ArmAes
            | IsaFeature::ArmPmull
            | IsaFeature::ArmSha2
            | IsaFeature::ArmSha3
            | IsaFeature::ArmFp16
            | IsaFeature::ArmDotprod
            | IsaFeature::ArmRcpc
            | IsaFeature::ArmPauth
            | IsaFeature::ArmBti
            | IsaFeature::ArmBf16
            | IsaFeature::ArmI8mm
            | IsaFeature::ArmSve
            | IsaFeature::ArmSve2 => TargetArch::AArch64,
            IsaFeature::RiscvBase
            | IsaFeature::RiscvZba
            | IsaFeature::RiscvZbb
            | IsaFeature::RiscvZbc
            | IsaFeature::RiscvZbs
            | IsaFeature::RiscvZfh
            | IsaFeature::RiscvV
            | IsaFeature::RiscvZknd
            | IsaFeature::RiscvZkne
            | IsaFeature::RiscvZknh
            | IsaFeature::RiscvZicond
            | IsaFeature::RiscvZcb => TargetArch::RiscV64,
            _ => TargetArch::X86_64,
        }
    }

    /// Returns true if this feature represents an architecture baseline (`Baseline`, `Armv8Base`, or `RiscvBase`).
    #[inline]
    pub const fn is_baseline(self) -> bool {
        matches!(
            self,
            IsaFeature::Baseline | IsaFeature::Armv8Base | IsaFeature::RiscvBase
        )
    }

    /// Bijective index in `0..Self::COUNT` for dense array counting and `u128` bitmasks.
    #[inline]
    pub const fn index(self) -> usize {
        match self {
            IsaFeature::Baseline => 0,
            IsaFeature::Sse3 => 1,
            IsaFeature::Ssse3 => 2,
            IsaFeature::Sse41 => 3,
            IsaFeature::Sse42 => 4,
            IsaFeature::Popcnt => 5,
            IsaFeature::Cmpxchg16b => 6,
            IsaFeature::Pclmulqdq => 7,
            IsaFeature::Aes => 8,
            IsaFeature::Vaes => 9,
            IsaFeature::Vpclmulqdq => 10,
            IsaFeature::Gfni => 11,
            IsaFeature::Movbe => 12,
            IsaFeature::Lzcnt => 13,
            IsaFeature::Bmi1 => 14,
            IsaFeature::Bmi2 => 15,
            IsaFeature::Adx => 16,
            IsaFeature::Fsgsbase => 17,
            IsaFeature::Sha => 18,
            IsaFeature::Sha512 => 19,
            IsaFeature::Rdrand => 20,
            IsaFeature::Rdseed => 21,
            IsaFeature::Rdpid => 22,
            IsaFeature::F16c => 23,
            IsaFeature::Avx => 24,
            IsaFeature::Avx2 => 25,
            IsaFeature::Fma3 => 26,
            IsaFeature::AvxVnni => 27,
            IsaFeature::AvxVnniInt8 => 28,
            IsaFeature::AvxIfma => 29,
            IsaFeature::AvxNeConvert => 30,
            IsaFeature::Avx512F => 31,
            IsaFeature::Avx512Vl => 32,
            IsaFeature::Avx512Bw => 33,
            IsaFeature::Avx512Dq => 34,
            IsaFeature::Avx512Cd => 35,
            IsaFeature::Avx512Vnni => 36,
            IsaFeature::Avx512Vbmi => 37,
            IsaFeature::Avx512Vbmi2 => 38,
            IsaFeature::Avx512Bitalg => 39,
            IsaFeature::Avx512Vpopcntdq => 40,
            IsaFeature::Avx512Ifma => 41,
            IsaFeature::Avx512Bf16 => 42,
            IsaFeature::Avx512Fp16 => 43,
            IsaFeature::Armv8Base => 44,
            IsaFeature::ArmCrc32 => 45,
            IsaFeature::ArmLse => 46,
            IsaFeature::ArmRdm => 47,
            IsaFeature::ArmAes => 48,
            IsaFeature::ArmPmull => 49,
            IsaFeature::ArmSha2 => 50,
            IsaFeature::ArmSha3 => 51,
            IsaFeature::ArmFp16 => 52,
            IsaFeature::ArmDotprod => 53,
            IsaFeature::ArmRcpc => 54,
            IsaFeature::ArmPauth => 55,
            IsaFeature::ArmBti => 56,
            IsaFeature::ArmBf16 => 57,
            IsaFeature::ArmI8mm => 58,
            IsaFeature::ArmSve => 59,
            IsaFeature::ArmSve2 => 60,
            IsaFeature::RiscvBase => 61,
            IsaFeature::RiscvZba => 62,
            IsaFeature::RiscvZbb => 63,
            IsaFeature::RiscvZbc => 64,
            IsaFeature::RiscvZbs => 65,
            IsaFeature::RiscvZfh => 66,
            IsaFeature::RiscvV => 67,
            IsaFeature::RiscvZknd => 68,
            IsaFeature::RiscvZkne => 69,
            IsaFeature::RiscvZknh => 70,
            IsaFeature::RiscvZicond => 71,
            IsaFeature::RiscvZcb => 72,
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
            IsaFeature::Cmpxchg16b => "cmpxchg16b",
            IsaFeature::Pclmulqdq => "pclmulqdq",
            IsaFeature::Aes => "aes",
            IsaFeature::Vaes => "vaes",
            IsaFeature::Vpclmulqdq => "vpclmulqdq",
            IsaFeature::Gfni => "gfni",
            IsaFeature::Movbe => "movbe",
            IsaFeature::Lzcnt => "lzcnt",
            IsaFeature::Bmi1 => "bmi1",
            IsaFeature::Bmi2 => "bmi2",
            IsaFeature::Adx => "adx",
            IsaFeature::Fsgsbase => "fsgsbase",
            IsaFeature::Sha => "sha",
            IsaFeature::Sha512 => "sha512",
            IsaFeature::Rdrand => "rdrand",
            IsaFeature::Rdseed => "rdseed",
            IsaFeature::Rdpid => "rdpid",
            IsaFeature::F16c => "f16c",
            IsaFeature::Avx => "avx",
            IsaFeature::Avx2 => "avx2",
            IsaFeature::Fma3 => "fma3",
            IsaFeature::AvxVnni => "avxvnni",
            IsaFeature::AvxVnniInt8 => "avxvnniint8",
            IsaFeature::AvxIfma => "avxifma",
            IsaFeature::AvxNeConvert => "avxneconvert",
            IsaFeature::Avx512F => "avx512f",
            IsaFeature::Avx512Vl => "avx512vl",
            IsaFeature::Avx512Bw => "avx512bw",
            IsaFeature::Avx512Dq => "avx512dq",
            IsaFeature::Avx512Cd => "avx512cd",
            IsaFeature::Avx512Vnni => "avx512vnni",
            IsaFeature::Avx512Vbmi => "avx512vbmi",
            IsaFeature::Avx512Vbmi2 => "avx512vbmi2",
            IsaFeature::Avx512Bitalg => "avx512bitalg",
            IsaFeature::Avx512Vpopcntdq => "avx512vpopcntdq",
            IsaFeature::Avx512Ifma => "avx512ifma",
            IsaFeature::Avx512Bf16 => "avx512bf16",
            IsaFeature::Avx512Fp16 => "avx512fp16",
            IsaFeature::Armv8Base => "armv8-base",
            IsaFeature::ArmCrc32 => "arm-crc32",
            IsaFeature::ArmLse => "arm-lse",
            IsaFeature::ArmRdm => "arm-rdm",
            IsaFeature::ArmAes => "arm-aes",
            IsaFeature::ArmPmull => "arm-pmull",
            IsaFeature::ArmSha2 => "arm-sha2",
            IsaFeature::ArmSha3 => "arm-sha3",
            IsaFeature::ArmFp16 => "arm-fp16",
            IsaFeature::ArmDotprod => "arm-dotprod",
            IsaFeature::ArmRcpc => "arm-rcpc",
            IsaFeature::ArmPauth => "arm-pauth",
            IsaFeature::ArmBti => "arm-bti",
            IsaFeature::ArmBf16 => "arm-bf16",
            IsaFeature::ArmI8mm => "arm-i8mm",
            IsaFeature::ArmSve => "arm-sve",
            IsaFeature::ArmSve2 => "arm-sve2",
            IsaFeature::RiscvBase => "rv64-base",
            IsaFeature::RiscvZba => "rv-zba",
            IsaFeature::RiscvZbb => "rv-zbb",
            IsaFeature::RiscvZbc => "rv-zbc",
            IsaFeature::RiscvZbs => "rv-zbs",
            IsaFeature::RiscvZfh => "rv-zfh",
            IsaFeature::RiscvV => "rv-v",
            IsaFeature::RiscvZknd => "rv-zknd",
            IsaFeature::RiscvZkne => "rv-zkne",
            IsaFeature::RiscvZknh => "rv-zknh",
            IsaFeature::RiscvZicond => "rv-zicond",
            IsaFeature::RiscvZcb => "rv-zcb",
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
            IsaFeature::Cmpxchg16b => "CMPXCHG16B",
            IsaFeature::Pclmulqdq => "PCLMULQDQ",
            IsaFeature::Aes => "AES-NI",
            IsaFeature::Vaes => "VAES",
            IsaFeature::Vpclmulqdq => "VPCLMULQDQ",
            IsaFeature::Gfni => "GFNI",
            IsaFeature::Movbe => "MOVBE",
            IsaFeature::Lzcnt => "LZCNT",
            IsaFeature::Bmi1 => "BMI1",
            IsaFeature::Bmi2 => "BMI2",
            IsaFeature::Adx => "ADX",
            IsaFeature::Fsgsbase => "FSGSBASE",
            IsaFeature::Sha => "SHA",
            IsaFeature::Sha512 => "SHA512",
            IsaFeature::Rdrand => "RDRAND",
            IsaFeature::Rdseed => "RDSEED",
            IsaFeature::Rdpid => "RDPID",
            IsaFeature::F16c => "F16C",
            IsaFeature::Avx => "AVX",
            IsaFeature::Avx2 => "AVX2",
            IsaFeature::Fma3 => "FMA3",
            IsaFeature::AvxVnni => "AVX-VNNI",
            IsaFeature::AvxVnniInt8 => "AVX-VNNI-INT8",
            IsaFeature::AvxIfma => "AVX-IFMA",
            IsaFeature::AvxNeConvert => "AVX-NE-CONVERT",
            IsaFeature::Avx512F => "AVX-512F",
            IsaFeature::Avx512Vl => "AVX-512VL",
            IsaFeature::Avx512Bw => "AVX-512BW",
            IsaFeature::Avx512Dq => "AVX-512DQ",
            IsaFeature::Avx512Cd => "AVX-512CD",
            IsaFeature::Avx512Vnni => "AVX-512VNNI",
            IsaFeature::Avx512Vbmi => "AVX-512VBMI",
            IsaFeature::Avx512Vbmi2 => "AVX-512VBMI2",
            IsaFeature::Avx512Bitalg => "AVX-512BITALG",
            IsaFeature::Avx512Vpopcntdq => "AVX-512VPOPCNTDQ",
            IsaFeature::Avx512Ifma => "AVX-512IFMA",
            IsaFeature::Avx512Bf16 => "AVX-512BF16",
            IsaFeature::Avx512Fp16 => "AVX-512FP16",
            IsaFeature::Armv8Base => "ARMv8.0-A (Base/NEON)",
            IsaFeature::ArmCrc32 => "ARM-CRC32",
            IsaFeature::ArmLse => "ARM-LSE",
            IsaFeature::ArmRdm => "ARM-RDM",
            IsaFeature::ArmAes => "ARM-AES",
            IsaFeature::ArmPmull => "ARM-PMULL",
            IsaFeature::ArmSha2 => "ARM-SHA2",
            IsaFeature::ArmSha3 => "ARM-SHA3",
            IsaFeature::ArmFp16 => "ARM-FP16",
            IsaFeature::ArmDotprod => "ARM-DOTPROD",
            IsaFeature::ArmRcpc => "ARM-RCPC",
            IsaFeature::ArmPauth => "ARM-PAUTH",
            IsaFeature::ArmBti => "ARM-BTI",
            IsaFeature::ArmBf16 => "ARM-BF16",
            IsaFeature::ArmI8mm => "ARM-I8MM",
            IsaFeature::ArmSve => "ARM-SVE",
            IsaFeature::ArmSve2 => "ARM-SVE2",
            IsaFeature::RiscvBase => "RV64GC (Base)",
            IsaFeature::RiscvZba => "RV-Zba",
            IsaFeature::RiscvZbb => "RV-Zbb",
            IsaFeature::RiscvZbc => "RV-Zbc",
            IsaFeature::RiscvZbs => "RV-Zbs",
            IsaFeature::RiscvZfh => "RV-Zfh",
            IsaFeature::RiscvV => "RV-V",
            IsaFeature::RiscvZknd => "RV-Zknd",
            IsaFeature::RiscvZkne => "RV-Zkne",
            IsaFeature::RiscvZknh => "RV-Zknh",
            IsaFeature::RiscvZicond => "RV-Zicond",
            IsaFeature::RiscvZcb => "RV-Zcb",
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
                | IsaFeature::Avx512Cd
                | IsaFeature::Avx512Vnni
                | IsaFeature::Avx512Vbmi
                | IsaFeature::Avx512Vbmi2
                | IsaFeature::Avx512Bitalg
                | IsaFeature::Avx512Vpopcntdq
                | IsaFeature::Avx512Ifma
                | IsaFeature::Avx512Bf16
                | IsaFeature::Avx512Fp16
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
            "cmpxchg16b" | "cx16" => Ok(IsaFeature::Cmpxchg16b),
            "pclmulqdq" | "pclmul" => Ok(IsaFeature::Pclmulqdq),
            "aes" | "aesni" | "aes-ni" => Ok(IsaFeature::Aes),
            "vaes" => Ok(IsaFeature::Vaes),
            "vpclmulqdq" | "vpclmul" => Ok(IsaFeature::Vpclmulqdq),
            "gfni" => Ok(IsaFeature::Gfni),
            "movbe" => Ok(IsaFeature::Movbe),
            "lzcnt" | "abm" => Ok(IsaFeature::Lzcnt),
            "bmi1" | "bmi" => Ok(IsaFeature::Bmi1),
            "bmi2" => Ok(IsaFeature::Bmi2),
            "adx" => Ok(IsaFeature::Adx),
            "fsgsbase" => Ok(IsaFeature::Fsgsbase),
            "sha" => Ok(IsaFeature::Sha),
            "sha512" | "sha-512" | "sha_512" => Ok(IsaFeature::Sha512),
            "rdrand" | "rdrnd" => Ok(IsaFeature::Rdrand),
            "rdseed" => Ok(IsaFeature::Rdseed),
            "rdpid" => Ok(IsaFeature::Rdpid),
            "f16c" => Ok(IsaFeature::F16c),
            "avx" => Ok(IsaFeature::Avx),
            "avx2" => Ok(IsaFeature::Avx2),
            "fma" | "fma3" => Ok(IsaFeature::Fma3),
            "avxvnni" | "avx-vnni" | "avx_vnni" => Ok(IsaFeature::AvxVnni),
            "avxvnniint8" | "avx-vnni-int8" | "avx_vnni_int8" => Ok(IsaFeature::AvxVnniInt8),
            "avxifma" | "avx-ifma" | "avx_ifma" => Ok(IsaFeature::AvxIfma),
            "avxneconvert" | "avx-ne-convert" | "avx_ne_convert" => Ok(IsaFeature::AvxNeConvert),
            "avx512f" | "avx-512f" => Ok(IsaFeature::Avx512F),
            "avx512vl" | "avx-512vl" => Ok(IsaFeature::Avx512Vl),
            "avx512bw" | "avx-512bw" => Ok(IsaFeature::Avx512Bw),
            "avx512dq" | "avx-512dq" => Ok(IsaFeature::Avx512Dq),
            "avx512cd" | "avx-512cd" | "avx512-cd" | "avx512_cd" => Ok(IsaFeature::Avx512Cd),
            "avx512vnni" | "avx-512vnni" | "avx512-vnni" | "avx512_vnni" => {
                Ok(IsaFeature::Avx512Vnni)
            }
            "avx512vbmi" | "avx-512vbmi" | "avx512-vbmi" | "avx512_vbmi" => {
                Ok(IsaFeature::Avx512Vbmi)
            }
            "avx512vbmi2" | "avx-512vbmi2" | "avx512-vbmi2" | "avx512_vbmi2" => {
                Ok(IsaFeature::Avx512Vbmi2)
            }
            "avx512bitalg" | "avx-512bitalg" | "avx512-bitalg" | "avx512_bitalg" => {
                Ok(IsaFeature::Avx512Bitalg)
            }
            "avx512vpopcntdq" | "avx-512vpopcntdq" | "avx512-vpopcntdq" | "avx512_vpopcntdq" => {
                Ok(IsaFeature::Avx512Vpopcntdq)
            }
            "avx512ifma" | "avx-512ifma" | "avx512-ifma" | "avx512_ifma" => {
                Ok(IsaFeature::Avx512Ifma)
            }
            "avx512bf16" | "avx-512bf16" | "avx512-bf16" | "avx512_bf16" => {
                Ok(IsaFeature::Avx512Bf16)
            }
            "avx512fp16" | "avx-512fp16" | "avx512-fp16" | "avx512_fp16" => {
                Ok(IsaFeature::Avx512Fp16)
            }
            "armv8-base" | "armv8_base" | "armv8-a-base" => Ok(IsaFeature::Armv8Base),
            "arm-crc32" | "arm_crc32" | "crc32" => Ok(IsaFeature::ArmCrc32),
            "arm-lse" | "arm_lse" | "lse" => Ok(IsaFeature::ArmLse),
            "arm-rdm" | "arm_rdm" | "rdm" => Ok(IsaFeature::ArmRdm),
            "arm-aes" | "arm_aes" => Ok(IsaFeature::ArmAes),
            "arm-pmull" | "arm_pmull" | "pmull" => Ok(IsaFeature::ArmPmull),
            "arm-sha2" | "arm_sha2" | "sha2" => Ok(IsaFeature::ArmSha2),
            "arm-sha3" | "arm_sha3" | "sha3" => Ok(IsaFeature::ArmSha3),
            "arm-fp16" | "arm_fp16" | "fp16" => Ok(IsaFeature::ArmFp16),
            "arm-dotprod" | "arm_dotprod" | "dotprod" => Ok(IsaFeature::ArmDotprod),
            "arm-rcpc" | "arm_rcpc" | "rcpc" => Ok(IsaFeature::ArmRcpc),
            "arm-pauth" | "arm_pauth" | "pauth" => Ok(IsaFeature::ArmPauth),
            "arm-bti" | "arm_bti" | "bti" => Ok(IsaFeature::ArmBti),
            "arm-bf16" | "arm_bf16" | "bf16" => Ok(IsaFeature::ArmBf16),
            "arm-i8mm" | "arm_i8mm" | "i8mm" => Ok(IsaFeature::ArmI8mm),
            "arm-sve" | "arm_sve" | "sve" => Ok(IsaFeature::ArmSve),
            "arm-sve2" | "arm_sve2" | "sve2" => Ok(IsaFeature::ArmSve2),
            "rv64-base" | "rv64_base" | "riscv64-base" => Ok(IsaFeature::RiscvBase),
            "rv-zba" | "rv_zba" | "zba" => Ok(IsaFeature::RiscvZba),
            "rv-zbb" | "rv_zbb" | "zbb" => Ok(IsaFeature::RiscvZbb),
            "rv-zbc" | "rv_zbc" | "zbc" => Ok(IsaFeature::RiscvZbc),
            "rv-zbs" | "rv_zbs" | "zbs" => Ok(IsaFeature::RiscvZbs),
            "rv-zfh" | "rv_zfh" | "zfh" | "zfhmin" => Ok(IsaFeature::RiscvZfh),
            "rv-v" | "rv_v" | "rvv" | "riscv-v" => Ok(IsaFeature::RiscvV),
            "rv-zknd" | "rv_zknd" | "zknd" => Ok(IsaFeature::RiscvZknd),
            "rv-zkne" | "rv_zkne" | "zkne" => Ok(IsaFeature::RiscvZkne),
            "rv-zknh" | "rv_zknh" | "zknh" => Ok(IsaFeature::RiscvZknh),
            "rv-zicond" | "rv_zicond" | "zicond" => Ok(IsaFeature::RiscvZicond),
            "rv-zcb" | "rv_zcb" | "zcb" => Ok(IsaFeature::RiscvZcb),
            other => Err(format!("unknown ISA feature '{other}'")),
        }
    }
}

/// Parses a comma-separated list of features, expanding group aliases like `avx512` and `avx512-v4`.
pub fn parse_feature_list(spec: &str) -> Result<BTreeSet<IsaFeature>, String> {
    let mut set = BTreeSet::new();
    for raw in spec.split(',') {
        let token = raw.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        match token.as_str() {
            "avx512" | "avx-512" => {
                for &feat in IsaFeature::ALL_EXTENSIONS {
                    if feat.is_avx512() {
                        set.insert(feat);
                    }
                }
            }
            "avx512-v4" | "avx-512-v4" | "avx512_v4" => {
                set.insert(IsaFeature::Avx512F);
                set.insert(IsaFeature::Avx512Vl);
                set.insert(IsaFeature::Avx512Bw);
                set.insert(IsaFeature::Avx512Dq);
                set.insert(IsaFeature::Avx512Cd);
            }
            "bmi" => {
                set.insert(IsaFeature::Bmi1);
                set.insert(IsaFeature::Bmi2);
            }
            "rv-b" | "rv_b" | "bitmanip" => {
                set.insert(IsaFeature::RiscvZba);
                set.insert(IsaFeature::RiscvZbb);
                set.insert(IsaFeature::RiscvZbs);
            }
            "rv-zkn" | "rv_zkn" | "zkn" => {
                set.insert(IsaFeature::RiscvZknd);
                set.insert(IsaFeature::RiscvZkne);
                set.insert(IsaFeature::RiscvZknh);
            }
            _ => {
                set.insert(IsaFeature::from_str(&token)?);
            }
        }
    }
    Ok(set)
}

/// Standard x86-64, AArch64, and RISC-V 64 microarchitecture compatibility profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProfile {
    X86_64V1,
    X86_64V2,
    AvxNoFma,
    X86_64V3,
    X86_64V4,
    Icelake,
    Zen4,
    Zen5,
    SapphireRapids,
    Armv80A,
    Armv81A,
    Armv82A,
    Armv84A,
    NeoverseV1,
    NeoverseV2,
    Rv64Gc,
    Rva20U64,
    Rva22U64,
    Rva23U64,
}

impl TargetProfile {
    /// All built-in x86-64 target profiles in ascending capability order.
    pub const X86_64_ALL: &'static [TargetProfile] = &[
        TargetProfile::X86_64V1,
        TargetProfile::X86_64V2,
        TargetProfile::AvxNoFma,
        TargetProfile::X86_64V3,
        TargetProfile::X86_64V4,
        TargetProfile::Icelake,
        TargetProfile::Zen4,
        TargetProfile::Zen5,
        TargetProfile::SapphireRapids,
    ];

    /// All built-in AArch64 target profiles in ascending capability order.
    pub const AARCH64_ALL: &'static [TargetProfile] = &[
        TargetProfile::Armv80A,
        TargetProfile::Armv81A,
        TargetProfile::Armv82A,
        TargetProfile::Armv84A,
        TargetProfile::NeoverseV1,
        TargetProfile::NeoverseV2,
    ];

    /// All built-in RISC-V 64 target profiles in ascending capability order.
    pub const RISCV64_ALL: &'static [TargetProfile] = &[
        TargetProfile::Rv64Gc,
        TargetProfile::Rva20U64,
        TargetProfile::Rva22U64,
        TargetProfile::Rva23U64,
    ];

    /// All built-in target profiles (x86-64, AArch64, and RISC-V 64).
    pub const ALL: &'static [TargetProfile] = &[
        TargetProfile::X86_64V1,
        TargetProfile::X86_64V2,
        TargetProfile::AvxNoFma,
        TargetProfile::X86_64V3,
        TargetProfile::X86_64V4,
        TargetProfile::Icelake,
        TargetProfile::Zen4,
        TargetProfile::Zen5,
        TargetProfile::SapphireRapids,
        TargetProfile::Armv80A,
        TargetProfile::Armv81A,
        TargetProfile::Armv82A,
        TargetProfile::Armv84A,
        TargetProfile::NeoverseV1,
        TargetProfile::NeoverseV2,
        TargetProfile::Rv64Gc,
        TargetProfile::Rva20U64,
        TargetProfile::Rva22U64,
        TargetProfile::Rva23U64,
    ];

    /// Returns the ascending profile list for `arch`.
    pub const fn for_arch(arch: TargetArch) -> &'static [TargetProfile] {
        match arch {
            TargetArch::X86_64 => Self::X86_64_ALL,
            TargetArch::AArch64 => Self::AARCH64_ALL,
            TargetArch::RiscV64 => Self::RISCV64_ALL,
        }
    }

    /// Target architecture of this profile.
    pub const fn arch(self) -> TargetArch {
        match self {
            TargetProfile::Armv80A
            | TargetProfile::Armv81A
            | TargetProfile::Armv82A
            | TargetProfile::Armv84A
            | TargetProfile::NeoverseV1
            | TargetProfile::NeoverseV2 => TargetArch::AArch64,
            TargetProfile::Rv64Gc
            | TargetProfile::Rva20U64
            | TargetProfile::Rva22U64
            | TargetProfile::Rva23U64 => TargetArch::RiscV64,
            _ => TargetArch::X86_64,
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            TargetProfile::X86_64V1 => "x86-64-v1",
            TargetProfile::X86_64V2 => "x86-64-v2",
            TargetProfile::AvxNoFma => "avx-no-fma",
            TargetProfile::X86_64V3 => "x86-64-v3",
            TargetProfile::X86_64V4 => "x86-64-v4",
            TargetProfile::Icelake => "icelake",
            TargetProfile::Zen4 => "zen4",
            TargetProfile::Zen5 => "zen5",
            TargetProfile::SapphireRapids => "sapphirerapids",
            TargetProfile::Armv80A => "armv8.0-a",
            TargetProfile::Armv81A => "armv8.1-a",
            TargetProfile::Armv82A => "armv8.2-a",
            TargetProfile::Armv84A => "armv8.4-a",
            TargetProfile::NeoverseV1 => "neoverse-v1",
            TargetProfile::NeoverseV2 => "neoverse-v2",
            TargetProfile::Rv64Gc => "rv64gc",
            TargetProfile::Rva20U64 => "rva20u64",
            TargetProfile::Rva22U64 => "rva22u64",
            TargetProfile::Rva23U64 => "rva23u64",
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
            TargetProfile::Icelake => &["icelake-server"],
            TargetProfile::Zen4 => &["genoa"],
            TargetProfile::Zen5 => &["turin"],
            TargetProfile::SapphireRapids => &["emeraldrapids"],
            TargetProfile::Armv80A => &["armv8-a", "cortex-a53"],
            TargetProfile::Armv81A => &[],
            TargetProfile::Armv82A => &["neoverse-n1", "graviton2"],
            TargetProfile::Armv84A => &[],
            TargetProfile::NeoverseV1 => &["graviton3"],
            TargetProfile::NeoverseV2 => &["graviton4"],
            TargetProfile::Rv64Gc => &["rv64imafdc"],
            TargetProfile::Rva20U64 => &["rva20"],
            TargetProfile::Rva22U64 => &["rva22"],
            TargetProfile::Rva23U64 => &["rva23"],
        }
    }

    /// Concise human-readable description of this profile.
    pub const fn description(self) -> &'static str {
        match self {
            TargetProfile::X86_64V1 => "Baseline x86-64 (SSE/SSE2)",
            TargetProfile::X86_64V2 => "v1 + SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B",
            TargetProfile::AvxNoFma => "v2 + AVX, AES-NI, PCLMULQDQ (forbids FMA3/AVX2/AVX-512)",
            TargetProfile::X86_64V3 => "v2 + AVX, AVX2, FMA3, BMI1, BMI2, F16C, LZCNT, MOVBE",
            TargetProfile::X86_64V4 => "v3 + AVX-512F/VL/BW/DQ/CD",
            TargetProfile::Icelake => {
                "v4 + VAES, VPCLMULQDQ, SHA, RDPID, RDRAND, RDSEED, ADX, FSGSBASE, GFNI, AVX-512 VNNI/VBMI/VBMI2/BITALG/VPOPCNTDQ/IFMA"
            }
            TargetProfile::Zen4 => "icelake + AVX-512BF16",
            TargetProfile::Zen5 => "zen4 + AVX-VNNI",
            TargetProfile::SapphireRapids => "zen5 + AVX-512FP16",
            TargetProfile::Armv80A => "Baseline ARMv8.0-A (NEON/FP)",
            TargetProfile::Armv81A => "armv8.0-a + CRC32, LSE, RDM",
            TargetProfile::Armv82A => "armv8.1-a + AES, PMULL, SHA2, FP16, DOTPROD, RCPC",
            TargetProfile::Armv84A => "armv8.2-a + SHA3, PAUTH",
            TargetProfile::NeoverseV1 => "armv8.4-a + BF16, I8MM, SVE",
            TargetProfile::NeoverseV2 => "neoverse-v1 + BTI, SVE2",
            TargetProfile::Rv64Gc => "Baseline RV64GC (I+M+A+F+D+C)",
            TargetProfile::Rva20U64 => "RVA20U64 user-mode profile (RV64GC baseline)",
            TargetProfile::Rva22U64 => "rva20u64 + Zba, Zbb, Zbs, Zfh/Zfhmin",
            TargetProfile::Rva23U64 => "rva22u64 + V (RVV 1.0), Zicond, Zcb",
        }
    }

    /// Returns the set of features permitted under this microarchitecture profile.
    pub fn allowed_features(self) -> BTreeSet<IsaFeature> {
        let mut s = BTreeSet::new();
        if self.arch() == TargetArch::RiscV64 {
            s.insert(IsaFeature::RiscvBase);
            if matches!(self, TargetProfile::Rva22U64 | TargetProfile::Rva23U64) {
                s.extend([
                    IsaFeature::RiscvZba,
                    IsaFeature::RiscvZbb,
                    IsaFeature::RiscvZbs,
                    IsaFeature::RiscvZfh,
                ]);
            }
            if matches!(self, TargetProfile::Rva23U64) {
                s.extend([
                    IsaFeature::RiscvV,
                    IsaFeature::RiscvZicond,
                    IsaFeature::RiscvZcb,
                ]);
            }
            return s;
        }
        if self.arch() == TargetArch::AArch64 {
            s.insert(IsaFeature::Armv8Base);
            if matches!(
                self,
                TargetProfile::Armv81A
                    | TargetProfile::Armv82A
                    | TargetProfile::Armv84A
                    | TargetProfile::NeoverseV1
                    | TargetProfile::NeoverseV2
            ) {
                s.extend([IsaFeature::ArmCrc32, IsaFeature::ArmLse, IsaFeature::ArmRdm]);
            }
            if matches!(
                self,
                TargetProfile::Armv82A
                    | TargetProfile::Armv84A
                    | TargetProfile::NeoverseV1
                    | TargetProfile::NeoverseV2
            ) {
                s.extend([
                    IsaFeature::ArmAes,
                    IsaFeature::ArmPmull,
                    IsaFeature::ArmSha2,
                    IsaFeature::ArmFp16,
                    IsaFeature::ArmDotprod,
                    IsaFeature::ArmRcpc,
                ]);
            }
            if matches!(
                self,
                TargetProfile::Armv84A | TargetProfile::NeoverseV1 | TargetProfile::NeoverseV2
            ) {
                s.extend([IsaFeature::ArmSha3, IsaFeature::ArmPauth]);
            }
            if matches!(self, TargetProfile::NeoverseV1 | TargetProfile::NeoverseV2) {
                s.extend([IsaFeature::ArmBf16, IsaFeature::ArmI8mm, IsaFeature::ArmSve]);
            }
            if matches!(self, TargetProfile::NeoverseV2) {
                s.extend([IsaFeature::ArmBti, IsaFeature::ArmSve2]);
            }
            return s;
        }

        s.insert(IsaFeature::Baseline);

        if matches!(
            self,
            TargetProfile::X86_64V2
                | TargetProfile::AvxNoFma
                | TargetProfile::X86_64V3
                | TargetProfile::X86_64V4
                | TargetProfile::Icelake
                | TargetProfile::Zen4
                | TargetProfile::Zen5
                | TargetProfile::SapphireRapids
        ) {
            s.extend([
                IsaFeature::Sse3,
                IsaFeature::Ssse3,
                IsaFeature::Sse41,
                IsaFeature::Sse42,
                IsaFeature::Popcnt,
                IsaFeature::Cmpxchg16b,
            ]);
        }

        if matches!(self, TargetProfile::AvxNoFma) {
            s.extend([IsaFeature::Avx, IsaFeature::Aes, IsaFeature::Pclmulqdq]);
        }

        if matches!(
            self,
            TargetProfile::X86_64V3
                | TargetProfile::X86_64V4
                | TargetProfile::Icelake
                | TargetProfile::Zen4
                | TargetProfile::Zen5
                | TargetProfile::SapphireRapids
        ) {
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

        if matches!(
            self,
            TargetProfile::X86_64V4
                | TargetProfile::Icelake
                | TargetProfile::Zen4
                | TargetProfile::Zen5
                | TargetProfile::SapphireRapids
        ) {
            s.extend([
                IsaFeature::Avx512F,
                IsaFeature::Avx512Vl,
                IsaFeature::Avx512Bw,
                IsaFeature::Avx512Dq,
                IsaFeature::Avx512Cd,
            ]);
        }

        if matches!(
            self,
            TargetProfile::Icelake
                | TargetProfile::Zen4
                | TargetProfile::Zen5
                | TargetProfile::SapphireRapids
        ) {
            s.extend([
                IsaFeature::Vaes,
                IsaFeature::Vpclmulqdq,
                IsaFeature::Sha,
                IsaFeature::Rdpid,
                IsaFeature::Rdrand,
                IsaFeature::Rdseed,
                IsaFeature::Adx,
                IsaFeature::Fsgsbase,
                IsaFeature::Gfni,
                IsaFeature::Avx512Vnni,
                IsaFeature::Avx512Vbmi,
                IsaFeature::Avx512Vbmi2,
                IsaFeature::Avx512Bitalg,
                IsaFeature::Avx512Vpopcntdq,
                IsaFeature::Avx512Ifma,
            ]);
        }

        if matches!(
            self,
            TargetProfile::Zen4 | TargetProfile::Zen5 | TargetProfile::SapphireRapids
        ) {
            s.insert(IsaFeature::Avx512Bf16);
        }

        if matches!(self, TargetProfile::Zen5 | TargetProfile::SapphireRapids) {
            s.insert(IsaFeature::AvxVnni);
        }

        if matches!(self, TargetProfile::SapphireRapids) {
            s.insert(IsaFeature::Avx512Fp16);
        }

        s
    }

    /// Returns all same-architecture extensions forbidden under this target profile.
    pub fn forbidden_features(self) -> BTreeSet<IsaFeature> {
        let allowed = self.allowed_features();
        let arch = self.arch();
        IsaFeature::ALL_EXTENSIONS
            .iter()
            .copied()
            .filter(|f| f.arch() == arch && !allowed.contains(f))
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
            "icelake" | "icelake-server" => Ok(TargetProfile::Icelake),
            "zen4" | "genoa" => Ok(TargetProfile::Zen4),
            "zen5" | "turin" => Ok(TargetProfile::Zen5),
            "sapphirerapids" | "sapphire-rapids" | "emeraldrapids" | "emerald-rapids" => {
                Ok(TargetProfile::SapphireRapids)
            }
            "armv8.0-a" | "armv8-a" | "armv8a" | "cortex-a53" => Ok(TargetProfile::Armv80A),
            "armv8.1-a" | "armv81a" => Ok(TargetProfile::Armv81A),
            "armv8.2-a" | "armv82a" | "neoverse-n1" | "graviton2" => Ok(TargetProfile::Armv82A),
            "armv8.4-a" | "armv84a" => Ok(TargetProfile::Armv84A),
            "neoverse-v1" | "graviton3" => Ok(TargetProfile::NeoverseV1),
            "neoverse-v2" | "graviton4" => Ok(TargetProfile::NeoverseV2),
            "rv64gc" | "rv64imafdc" => Ok(TargetProfile::Rv64Gc),
            "rva20u64" | "rva20" => Ok(TargetProfile::Rva20U64),
            "rva22u64" | "rva22" => Ok(TargetProfile::Rva22U64),
            "rva23u64" | "rva23" => Ok(TargetProfile::Rva23U64),
            other => Err(format!(
                "unknown target profile '{other}' (expected x86-64: x86-64-v1..v4, avx-no-fma, icelake, zen4, zen5, sapphirerapids; aarch64: armv8.0-a, armv8.1-a, armv8.2-a, armv8.4-a, neoverse-v1, neoverse-v2; or riscv64: rv64gc, rva20u64, rva22u64, rva23u64)"
            )),
        }
    }
}

/// Infers the lowest built-in microarchitecture profile for `arch` supporting every observed feature.
pub fn infer_min_profile_for_arch(
    arch: TargetArch,
    observed: &BTreeSet<IsaFeature>,
) -> &'static str {
    for &profile in TargetProfile::for_arch(arch) {
        let allowed = profile.allowed_features();
        if observed.iter().all(|f| allowed.contains(f)) {
            return profile.id();
        }
    }
    "custom"
}

/// Infers the lowest built-in x86-64 microarchitecture profile supporting every observed feature.
pub fn infer_min_profile(observed: &BTreeSet<IsaFeature>) -> &'static str {
    infer_min_profile_for_arch(TargetArch::X86_64, observed)
}

/// Ascending rank for profile tier sorting within an architecture (`custom`/`mixed` highest).
pub(crate) fn profile_rank(profile: &str) -> u8 {
    match profile {
        "x86-64-v1" | "armv8.0-a" | "rv64gc" => 0,
        "x86-64-v2" | "armv8.1-a" | "rva20u64" => 1,
        "avx-no-fma" | "armv8.2-a" | "rva22u64" => 2,
        "x86-64-v3" | "armv8.4-a" | "rva23u64" => 3,
        "x86-64-v4" | "neoverse-v1" => 4,
        "icelake" | "neoverse-v2" => 5,
        "zen4" => 6,
        "zen5" => 7,
        "sapphirerapids" => 8,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_ordering_and_feature_membership() {
        let x86_profiles = TargetProfile::X86_64_ALL;
        assert_eq!(x86_profiles.len(), 9);
        assert_eq!(
            x86_profiles.iter().map(|p| p.id()).collect::<Vec<_>>(),
            vec![
                "x86-64-v1",
                "x86-64-v2",
                "avx-no-fma",
                "x86-64-v3",
                "x86-64-v4",
                "icelake",
                "zen4",
                "zen5",
                "sapphirerapids",
            ]
        );

        let arm_profiles = TargetProfile::AARCH64_ALL;
        assert_eq!(arm_profiles.len(), 6);
        assert_eq!(
            arm_profiles.iter().map(|p| p.id()).collect::<Vec<_>>(),
            vec![
                "armv8.0-a",
                "armv8.1-a",
                "armv8.2-a",
                "armv8.4-a",
                "neoverse-v1",
                "neoverse-v2",
            ]
        );
        let rv_profiles = TargetProfile::RISCV64_ALL;
        assert_eq!(rv_profiles.len(), 4);
        assert_eq!(
            rv_profiles.iter().map(|p| p.id()).collect::<Vec<_>>(),
            vec!["rv64gc", "rva20u64", "rva22u64", "rva23u64"]
        );
        assert_eq!(TargetProfile::ALL.len(), 19);

        // Each profile list is ascending within its architecture.
        for group in [x86_profiles, arm_profiles] {
            for pair in group.windows(2) {
                let prev = pair[0].allowed_features();
                let next = pair[1].allowed_features();
                assert!(
                    prev.is_subset(&next) && prev.len() < next.len(),
                    "{} should be a strict subset of {}",
                    pair[0].id(),
                    pair[1].id()
                );
            }
        }
        // RVA20U64 shares the RV64GC computational opcode set; RVA22U64 and RVA23U64 strictly expand it.
        for pair in rv_profiles.windows(2) {
            let prev = pair[0].allowed_features();
            let next = pair[1].allowed_features();
            assert!(
                prev.is_subset(&next),
                "{} should be a subset of {}",
                pair[0].id(),
                pair[1].id()
            );
        }
        assert!(
            TargetProfile::Rva20U64.allowed_features().len()
                < TargetProfile::Rva22U64.allowed_features().len()
        );
        assert!(
            TargetProfile::Rva22U64.allowed_features().len()
                < TargetProfile::Rva23U64.allowed_features().len()
        );

        // Allowed and forbidden sets cleanly partition same-architecture extensions.
        for &p in TargetProfile::ALL {
            let arch = p.arch();
            let base = arch.baseline_feature();
            let allowed = p.allowed_features();
            let forbidden = p.forbidden_features();
            assert!(allowed.contains(&base));
            assert!(!forbidden.contains(&base));
            assert!(allowed.iter().all(|f| f.arch() == arch));
            assert!(forbidden.iter().all(|f| f.arch() == arch));
            assert!(allowed.is_disjoint(&forbidden));
            let arch_ext: BTreeSet<IsaFeature> = IsaFeature::ALL_EXTENSIONS
                .iter()
                .copied()
                .filter(|f| f.arch() == arch)
                .collect();
            let covered: BTreeSet<IsaFeature> = allowed.union(&forbidden).copied().collect();
            assert!(arch_ext.is_subset(&covered));
        }
        assert!(TargetProfile::NeoverseV2.forbidden_features().is_empty());

        // psABI requirements: CMPXCHG16B in v2+, AVX-512CD in v4+.
        assert!(!TargetProfile::X86_64V1
            .allowed_features()
            .contains(&IsaFeature::Cmpxchg16b));
        assert!(TargetProfile::X86_64V2
            .allowed_features()
            .contains(&IsaFeature::Cmpxchg16b));
        assert!(!TargetProfile::X86_64V3
            .allowed_features()
            .contains(&IsaFeature::Avx512Cd));
        assert!(TargetProfile::X86_64V4
            .allowed_features()
            .contains(&IsaFeature::Avx512Cd));

        // Post-Skylake-X and standalone extensions stay strictly outside x86-64-v4 per psABI.
        let v4_forbidden = TargetProfile::X86_64V4.forbidden_features();
        for ext in [
            IsaFeature::Sha,
            IsaFeature::Sha512,
            IsaFeature::Adx,
            IsaFeature::Fsgsbase,
            IsaFeature::Vaes,
            IsaFeature::Vpclmulqdq,
            IsaFeature::Gfni,
            IsaFeature::Rdrand,
            IsaFeature::Rdseed,
            IsaFeature::Rdpid,
            IsaFeature::AvxVnni,
            IsaFeature::AvxVnniInt8,
            IsaFeature::AvxIfma,
            IsaFeature::AvxNeConvert,
            IsaFeature::Avx512Vnni,
            IsaFeature::Avx512Vbmi,
            IsaFeature::Avx512Vbmi2,
            IsaFeature::Avx512Bitalg,
            IsaFeature::Avx512Vpopcntdq,
            IsaFeature::Avx512Ifma,
            IsaFeature::Avx512Bf16,
            IsaFeature::Avx512Fp16,
        ] {
            assert!(v4_forbidden.contains(&ext), "{ext} should not be in v4");
        }

        // Server profile boundaries:
        // Icelake forbids BF16, AVX-VNNI, FP16, and post-SPR VEX extensions;
        // Zen4 adds BF16; Zen5 adds AVX-VNNI (omitting FP16); SapphireRapids adds FP16.
        let post_spr = BTreeSet::from([
            IsaFeature::Sha512,
            IsaFeature::AvxVnniInt8,
            IsaFeature::AvxIfma,
            IsaFeature::AvxNeConvert,
        ]);
        let mut expected_zen5_forbid = post_spr.clone();
        expected_zen5_forbid.insert(IsaFeature::Avx512Fp16);
        let mut expected_zen4_forbid = expected_zen5_forbid.clone();
        expected_zen4_forbid.insert(IsaFeature::AvxVnni);
        let mut expected_icl_forbid = expected_zen4_forbid.clone();
        expected_icl_forbid.insert(IsaFeature::Avx512Bf16);

        assert_eq!(
            TargetProfile::Icelake.forbidden_features(),
            expected_icl_forbid
        );
        assert_eq!(
            TargetProfile::Zen4.forbidden_features(),
            expected_zen4_forbid
        );
        assert_eq!(
            TargetProfile::Zen5.forbidden_features(),
            expected_zen5_forbid
        );
        assert_eq!(TargetProfile::SapphireRapids.forbidden_features(), post_spr);

        // is_avx512 matches all 13 AVX-512 family variants and excludes VEX/legacy features.
        let mut avx512_count = 0usize;
        for &feat in IsaFeature::ALL_EXTENSIONS {
            let expect = matches!(
                feat,
                IsaFeature::Avx512F
                    | IsaFeature::Avx512Vl
                    | IsaFeature::Avx512Bw
                    | IsaFeature::Avx512Dq
                    | IsaFeature::Avx512Cd
                    | IsaFeature::Avx512Vnni
                    | IsaFeature::Avx512Vbmi
                    | IsaFeature::Avx512Vbmi2
                    | IsaFeature::Avx512Bitalg
                    | IsaFeature::Avx512Vpopcntdq
                    | IsaFeature::Avx512Ifma
                    | IsaFeature::Avx512Bf16
                    | IsaFeature::Avx512Fp16
            );
            assert_eq!(feat.is_avx512(), expect);
            if expect {
                avx512_count += 1;
            }
        }
        assert_eq!(avx512_count, 13);
        assert!(!IsaFeature::Gfni.is_avx512());
        assert!(!IsaFeature::AvxIfma.is_avx512());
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
        assert_eq!(
            IsaFeature::from_str("cx16").unwrap(),
            IsaFeature::Cmpxchg16b
        );
        assert_eq!(
            IsaFeature::from_str("avx-vnni-int8").unwrap(),
            IsaFeature::AvxVnniInt8
        );
        assert_eq!(
            IsaFeature::from_str("avx-ifma").unwrap(),
            IsaFeature::AvxIfma
        );
        assert_eq!(
            IsaFeature::from_str("avx-ne-convert").unwrap(),
            IsaFeature::AvxNeConvert
        );
        assert_eq!(IsaFeature::from_str("sha-512").unwrap(), IsaFeature::Sha512);

        for &profile in TargetProfile::ALL {
            assert_eq!(TargetProfile::from_str(profile.id()).unwrap(), profile);
            for &alias in profile.aliases() {
                assert_eq!(TargetProfile::from_str(alias).unwrap(), profile);
            }
        }
        assert_eq!(
            TargetProfile::from_str("turin").unwrap(),
            TargetProfile::Zen5
        );
        assert_eq!(
            TargetProfile::from_str("sapphire-rapids").unwrap(),
            TargetProfile::SapphireRapids
        );
        assert_eq!(
            TargetProfile::from_str("emerald-rapids").unwrap(),
            TargetProfile::SapphireRapids
        );

        let expanded =
            parse_feature_list(" avx512 , , bmi , AVX-VNNI , gfni , rdrnd , sse4_1 , aes-ni ")
                .expect("parse alias list");
        for feat in [
            IsaFeature::Avx512F,
            IsaFeature::Avx512Vl,
            IsaFeature::Avx512Bw,
            IsaFeature::Avx512Dq,
            IsaFeature::Avx512Cd,
            IsaFeature::Avx512Vnni,
            IsaFeature::Avx512Vbmi,
            IsaFeature::Avx512Vbmi2,
            IsaFeature::Avx512Bitalg,
            IsaFeature::Avx512Vpopcntdq,
            IsaFeature::Avx512Ifma,
            IsaFeature::Avx512Bf16,
            IsaFeature::Avx512Fp16,
            IsaFeature::Bmi1,
            IsaFeature::Bmi2,
            IsaFeature::AvxVnni,
            IsaFeature::Gfni,
            IsaFeature::Rdrand,
            IsaFeature::Sse41,
            IsaFeature::Aes,
        ] {
            assert!(expanded.contains(&feat), "missing expanded feature {feat}");
        }
        assert_eq!(expanded.len(), 20);

        let v4_only = parse_feature_list("avx512-v4").expect("parse avx512-v4 alias");
        assert_eq!(
            v4_only,
            BTreeSet::from([
                IsaFeature::Avx512F,
                IsaFeature::Avx512Vl,
                IsaFeature::Avx512Bw,
                IsaFeature::Avx512Dq,
                IsaFeature::Avx512Cd,
            ])
        );
        assert_eq!(parse_feature_list("avx-512-v4,avx512_v4").unwrap(), v4_only);
    }

    #[test]
    fn infer_min_profile_maps_tiers_and_server_profiles() {
        assert_eq!(infer_min_profile(&BTreeSet::new()), "x86-64-v1");
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Baseline])),
            "x86-64-v1"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([
                IsaFeature::Sse42,
                IsaFeature::Popcnt,
                IsaFeature::Cmpxchg16b,
            ])),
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
            infer_min_profile(&BTreeSet::from([
                IsaFeature::Avx512F,
                IsaFeature::Avx512Bw,
                IsaFeature::Avx512Cd,
            ])),
            "x86-64-v4"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([
                IsaFeature::Sha,
                IsaFeature::Fsgsbase,
                IsaFeature::Avx512Vbmi2,
            ])),
            "icelake"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Gfni, IsaFeature::Avx512Vnni])),
            "icelake"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx512Bf16])),
            "zen4"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx2, IsaFeature::AvxVnni])),
            "zen5"
        );
        assert_eq!(
            infer_min_profile(&BTreeSet::from([IsaFeature::Avx512Fp16])),
            "sapphirerapids"
        );
        for custom_ext in [
            IsaFeature::AvxIfma,
            IsaFeature::AvxVnniInt8,
            IsaFeature::AvxNeConvert,
            IsaFeature::Sha512,
        ] {
            assert_eq!(
                infer_min_profile(&BTreeSet::from([custom_ext])),
                "custom",
                "{custom_ext} should infer custom"
            );
        }

        // AArch64 profile inference
        assert_eq!(
            infer_min_profile_for_arch(TargetArch::AArch64, &BTreeSet::new()),
            "armv8.0-a"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::Armv8Base])
            ),
            "armv8.0-a"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::ArmLse, IsaFeature::ArmCrc32])
            ),
            "armv8.1-a"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::ArmDotprod, IsaFeature::ArmFp16])
            ),
            "armv8.2-a"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::ArmSha3, IsaFeature::ArmPauth])
            ),
            "armv8.4-a"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::ArmSve, IsaFeature::ArmBf16, IsaFeature::ArmI8mm])
            ),
            "neoverse-v1"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::AArch64,
                &BTreeSet::from([IsaFeature::ArmBti, IsaFeature::ArmSve2])
            ),
            "neoverse-v2"
        );

        // RISC-V 64 profile inference
        assert_eq!(
            infer_min_profile_for_arch(TargetArch::RiscV64, &BTreeSet::new()),
            "rv64gc"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::RiscV64,
                &BTreeSet::from([IsaFeature::RiscvBase])
            ),
            "rv64gc"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::RiscV64,
                &BTreeSet::from([
                    IsaFeature::RiscvZba,
                    IsaFeature::RiscvZbb,
                    IsaFeature::RiscvZbs,
                    IsaFeature::RiscvZfh,
                ])
            ),
            "rva22u64"
        );
        assert_eq!(
            infer_min_profile_for_arch(
                TargetArch::RiscV64,
                &BTreeSet::from([
                    IsaFeature::RiscvV,
                    IsaFeature::RiscvZicond,
                    IsaFeature::RiscvZcb,
                ])
            ),
            "rva23u64"
        );
        for custom_rv in [
            IsaFeature::RiscvZbc,
            IsaFeature::RiscvZknd,
            IsaFeature::RiscvZkne,
            IsaFeature::RiscvZknh,
        ] {
            assert_eq!(
                infer_min_profile_for_arch(TargetArch::RiscV64, &BTreeSet::from([custom_rv])),
                "custom"
            );
        }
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
    fn feature_count_all_and_index_are_bijective_within_u128() {
        const _: () = assert!(IsaFeature::COUNT <= 128);
        assert_eq!(IsaFeature::ALL.len(), IsaFeature::COUNT);
        assert_eq!(IsaFeature::ALL_EXTENSIONS.len() + 3, IsaFeature::COUNT);
        assert_eq!(IsaFeature::Baseline.index(), 0);
        assert_eq!(IsaFeature::ALL[0], IsaFeature::Baseline);
        assert!(IsaFeature::Baseline.is_baseline());
        assert!(IsaFeature::Armv8Base.is_baseline());
        assert!(IsaFeature::RiscvBase.is_baseline());
        assert_eq!(IsaFeature::Baseline.arch(), TargetArch::X86_64);
        assert_eq!(IsaFeature::Armv8Base.arch(), TargetArch::AArch64);
        assert_eq!(IsaFeature::RiscvBase.arch(), TargetArch::RiscV64);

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
            assert!(!ext.is_baseline());
            assert_eq!(IsaFeature::ALL[ext.index()], ext);
        }
    }
}
