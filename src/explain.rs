use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::str::FromStr;

use crate::config::CustomProfile;
use crate::isa::{infer_min_profile_for_arch, IsaFeature, TargetArch, TargetProfile};
use crate::matrix::csv_escape;
use crate::report::{json_escape, md_code_span};

/// Target resolved by `isa-audit explain <NAME>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExplainTarget {
    Feature(IsaFeature),
    Profile(TargetProfile),
}

/// Technical reference entry for a single tracked ISA feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureReference {
    pub feature: IsaFeature,
    pub arch: TargetArch,
    pub min_profile: &'static str,
    pub cpu_examples: &'static str,
    pub gcc_clang_enable: &'static str,
    pub gcc_clang_disable: &'static str,
    pub rustc_enable: &'static str,
    pub rustc_disable: &'static str,
    pub instructions: &'static str,
    pub summary: &'static str,
}

/// Technical reference entry for a built-in microarchitecture target profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileReference {
    pub profile: TargetProfile,
    pub arch: TargetArch,
    pub cpu_examples: &'static str,
    pub gcc_clang_flag: &'static str,
    pub rustc_flag: &'static str,
    pub summary: &'static str,
}

/// Resolves a CLI query string to either a built-in target profile or a tracked ISA feature.
///
/// Exact canonical IDs take priority over aliases so `avx` resolves to the AVX feature while
/// `avx-no-fma` or `sandybridge` resolves to the `avx-no-fma` profile, and `baseline` resolves
/// to the baseline x86-64 feature while `x86-64-v1` or `v1` resolves to the `x86-64-v1` profile.
pub fn resolve_explain_target(query: &str) -> Result<ExplainTarget, String> {
    let norm = query.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return Err(
            "empty query for 'explain' (run 'isa-audit explain --list' to see supported names)"
                .to_string(),
        );
    }

    if let Some(&profile) = TargetProfile::ALL.iter().find(|p| p.id() == norm) {
        return Ok(ExplainTarget::Profile(profile));
    }
    if let Some(&feature) = IsaFeature::ALL.iter().find(|f| f.id() == norm) {
        return Ok(ExplainTarget::Feature(feature));
    }
    if let Ok(feature) = IsaFeature::from_str(&norm) {
        return Ok(ExplainTarget::Feature(feature));
    }
    if let Ok(profile) = TargetProfile::from_str(&norm) {
        return Ok(ExplainTarget::Profile(profile));
    }

    Err(format!(
        "unknown ISA feature or target profile '{query}' (run 'isa-audit explain --list' to see all supported names)"
    ))
}

/// Returns the complete systems reference entry for `feature`.
pub fn feature_reference(feature: IsaFeature) -> FeatureReference {
    let arch = feature.arch();
    let min_profile = infer_min_profile_for_arch(arch, &BTreeSet::from([feature]));

    let (
        cpu_examples,
        gcc_clang_enable,
        gcc_clang_disable,
        rustc_enable,
        rustc_disable,
        instructions,
        summary,
    ) = match feature {
        IsaFeature::Baseline => (
            "All x86-64 CPUs (AMD Opteron/K8, Intel Prescott/Core 2+, all Zen/Core generations)",
            "-march=x86-64",
            "n/a (mandatory in x86-64 psABI)",
            "-C target-cpu=x86-64",
            "n/a (mandatory in x86-64 ABI)",
            "ADDSS/ADDSD, MOVAPS, PADDQ, CMOVcc, SYSCALL",
            "Mandatory x86-64 psABI baseline covering 64-bit integer, CMOV, x87, SSE, and 128-bit SSE2 instructions.",
        ),
        IsaFeature::Sse3 => (
            "Intel Prescott / Core 2 / Nehalem+, AMD Athlon 64 rev E / Zen 1+",
            "-msse3",
            "-mno-sse3",
            "-C target-feature=+sse3",
            "-C target-feature=-sse3",
            "HADDPD, HADDPS, LDDQU, MOVSLDUP, MOVSHDUP, FISTTP",
            "Horizontal floating-point add/sub, unaligned 128-bit loads, and complex arithmetic helpers.",
        ),
        IsaFeature::Ssse3 => (
            "Intel Core 2 / Nehalem+, AMD Bobcat / Bulldozer / Zen 1+",
            "-mssse3",
            "-mno-ssse3",
            "-C target-feature=+ssse3",
            "-C target-feature=-ssse3",
            "PSHUFB, PALIGNR, PHADDW, PMADDUBSW, PABSD",
            "In-register byte shuffle (PSHUFB), aligned byte shifts, and packed integer ops used in parsers and codecs.",
        ),
        IsaFeature::Sse41 => (
            "Intel Penryn / Nehalem+, AMD Bulldozer / Zen 1+",
            "-msse4.1",
            "-mno-sse4.1",
            "-C target-feature=+sse4.1",
            "-C target-feature=-sse4.1",
            "PBLENDVB, PMULLD, PTEST, ROUNDPS/PD, PMOVSX/ZX, DPPS",
            "Vectorized 32-bit integer multiply, variable blends, rounding, dot product, and integer sign/zero extension.",
        ),
        IsaFeature::Sse42 => (
            "Intel Nehalem+, AMD Bulldozer / Zen 1+",
            "-msse4.2",
            "-mno-sse4.2",
            "-C target-feature=+sse4.2",
            "-C target-feature=-sse4.2",
            "CRC32, PCMPESTRI, PCMPISTRI, PCMPGTQ",
            "Hardware Castagnoli CRC32C checksum acceleration and 128-bit SIMD string/text comparison instructions.",
        ),
        IsaFeature::Popcnt => (
            "Intel Nehalem+, AMD Barcelona (K10) / Zen 1+",
            "-mpopcnt",
            "-mno-popcnt",
            "-C target-feature=+popcnt",
            "-C target-feature=-popcnt",
            "POPCNT",
            "Single-instruction Hamming weight (set-bit count) on 16/32/64-bit integers for bitsets and bloom filters.",
        ),
        IsaFeature::Cmpxchg16b => (
            "Intel Core 2 (E0+) / Nehalem+, AMD Phenom / Barcelona / Zen 1+",
            "-mcx16",
            "-mno-cx16",
            "-C target-feature=+cmpxchg16b",
            "-C target-feature=-cmpxchg16b",
            "LOCK CMPXCHG16B",
            "Lock-free 128-bit atomic compare-and-swap required for double-word lock-free structures and AtomicU128.",
        ),
        IsaFeature::Pclmulqdq => (
            "Intel Westmere / Sandy Bridge+, AMD Bulldozer / Zen 1+",
            "-mpclmul",
            "-mno-pclmul",
            "-C target-feature=+pclmulqdq",
            "-C target-feature=-pclmulqdq",
            "PCLMULQDQ",
            "Carry-less 64x64 to 128-bit polynomial multiplication powering AES-GCM (GHASH) and folded CRC32.",
        ),
        IsaFeature::Aes => (
            "Intel Westmere / Sandy Bridge+, AMD Bulldozer / Zen 1+",
            "-maes",
            "-mno-aes",
            "-C target-feature=+aes",
            "-C target-feature=-aes",
            "AESENC, AESENCLAST, AESDEC, AESDECLAST, AESKEYGENASSIST",
            "Constant-time hardware AES-128/192/256 encryption, decryption, and key expansion rounds.",
        ),
        IsaFeature::Vaes => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mvaes",
            "-mno-vaes",
            "-C target-feature=+vaes",
            "-C target-feature=-vaes",
            "VAESENC, VAESENCLAST, VAESDEC, VAESDECLAST (256/512-bit)",
            "Wide 256-bit and 512-bit multi-block AES rounds accelerating parallel AES-CTR, AES-GCM, and XTS.",
        ),
        IsaFeature::Vpclmulqdq => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mvpclmulqdq",
            "-mno-vpclmulqdq",
            "-C target-feature=+vpclmulqdq",
            "-C target-feature=-vpclmulqdq",
            "VPCLMULQDQ (256/512-bit YMM/ZMM)",
            "Vectorized 256-bit and 512-bit carry-less multiplication paired with VAES for high-throughput TLS/QUIC GHASH.",
        ),
        IsaFeature::Gfni => (
            "Intel Ice Lake / Alder Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mgfni",
            "-mno-gfni",
            "-C target-feature=+gfni",
            "-C target-feature=-gfni",
            "GF2P8AFFINEQB, GF2P8AFFINEINVQB, GF2P8MULB",
            "Galois Field GF(2^8) affine transforms and multiplication for bit-matrix transposes, erasure coding, and ciphers.",
        ),
        IsaFeature::Movbe => (
            "Intel Haswell+ / Atom, AMD Jaguar / Excavator / Zen 1+",
            "-mmovbe",
            "-mno-movbe",
            "-C target-feature=+movbe",
            "-C target-feature=-movbe",
            "MOVBE",
            "Fused memory load/store with endian byte swap for network packet headers and big-endian binary formats.",
        ),
        IsaFeature::Lzcnt => (
            "Intel Haswell+, AMD Barcelona (ABM) / Zen 1+",
            "-mlzcnt",
            "-mno-lzcnt",
            "-C target-feature=+lzcnt",
            "-C target-feature=-lzcnt",
            "LZCNT",
            "Leading-zero bit count; note its F3 0F BD encoding silently executes as BSR on pre-Haswell Intel CPUs.",
        ),
        IsaFeature::Bmi1 => (
            "Intel Haswell+, AMD Piledriver / Zen 1+",
            "-mbmi",
            "-mno-bmi",
            "-C target-feature=+bmi1",
            "-C target-feature=-bmi1",
            "ANDN, BEXTR, BLSI, BLSMSK, BLSR, TZCNT",
            "Scalar bit manipulation including trailing-zero count (TZCNT), bit-field extraction, and lowest-set-bit ops.",
        ),
        IsaFeature::Bmi2 => (
            "Intel Haswell+, AMD Excavator / Zen 1+ (fast PEXT/PDEP on Zen 3+)",
            "-mbmi2",
            "-mno-bmi2",
            "-C target-feature=+bmi2",
            "-C target-feature=-bmi2",
            "BZHI, MULX, PDEP, PEXT, RORX, SARX, SHLX, SHRX",
            "Flag-preserving shifts/rotates, widening multiply (MULX), and parallel bit deposit/extract (PDEP/PEXT).",
        ),
        IsaFeature::Adx => (
            "Intel Broadwell / Skylake / Ice Lake+, AMD Zen 1+",
            "-madx",
            "-mno-adx",
            "-C target-feature=+adx",
            "-C target-feature=-adx",
            "ADCX, ADOX",
            "Dual independent carry chains (CF and OF) enabling pipelined multi-precision big-integer arithmetic in RSA/ECC.",
        ),
        IsaFeature::Fsgsbase => (
            "Intel Ivy Bridge+, AMD Zen 1+ (requires OS CR4.FSGSBASE enablement)",
            "-mfsgsbase",
            "-mno-fsgsbase",
            "-C target-feature=+fsgsbase",
            "-C target-feature=-fsgsbase",
            "RDFSBASE, RDGSBASE, WRFSBASE, WRGSBASE",
            "User-space read/write of FS and GS segment base registers for fast fiber/green-thread context switching.",
        ),
        IsaFeature::Sha => (
            "Intel Goldmont / Ice Lake / Rocket Lake+, AMD Zen 1+",
            "-msha",
            "-mno-sha",
            "-C target-feature=+sha",
            "-C target-feature=-sha",
            "SHA1RNDS4, SHA1NEXTE, SHA256RNDS2, SHA256MSG1/2",
            "Hardware SHA-1 and SHA-256 hash compression rounds accelerating TLS, git, and content-addressed storage.",
        ),
        IsaFeature::Sha512 => (
            "Intel Arrow Lake / Lunar Lake / Clearwater Forest",
            "-msha512",
            "-mno-sha512",
            "-C target-feature=+sha512",
            "-C target-feature=-sha512",
            "VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2",
            "256-bit VEX hardware acceleration for SHA-512 message scheduling and compression rounds.",
        ),
        IsaFeature::Rdrand => (
            "Intel Ivy Bridge+, AMD Excavator / Zen 1+",
            "-mrdrnd",
            "-mno-rdrnd",
            "-C target-feature=+rdrand",
            "-C target-feature=-rdrand",
            "RDRAND",
            "Hardware DRBG random number generation instruction backed by on-die entropy.",
        ),
        IsaFeature::Rdseed => (
            "Intel Broadwell+, AMD Zen 1+",
            "-mrdseed",
            "-mno-rdseed",
            "-C target-feature=+rdseed",
            "-C target-feature=-rdseed",
            "RDSEED",
            "Conditioned hardware entropy seed generation for seeding cryptographic CSPRNGs.",
        ),
        IsaFeature::Rdpid => (
            "Intel Goldmont Plus / Ice Lake / Sapphire Rapids, AMD Zen 2+",
            "-mrdpid",
            "-mno-rdpid",
            "-C target-feature=+rdpid",
            "-C target-feature=-rdpid",
            "RDPID",
            "Low-latency unserialized read of IA32_TSC_AUX processor ID for per-CPU allocators and sharded locks.",
        ),
        IsaFeature::F16c => (
            "Intel Ivy Bridge / Haswell+, AMD Piledriver / Zen 1+",
            "-mf16c",
            "-mno-f16c",
            "-C target-feature=+f16c",
            "-C target-feature=-f16c",
            "VCVTPH2PS, VCVTPS2PH",
            "Vectorized IEEE 754 half-precision (FP16) to/from single-precision (FP32) conversion for ML and graphics.",
        ),
        IsaFeature::Avx => (
            "Intel Sandy Bridge / Ivy Bridge+, AMD Bulldozer / Zen 1+",
            "-mavx",
            "-mno-avx",
            "-C target-feature=+avx",
            "-C target-feature=-avx",
            "VADDPS, VMULPD, VBROADCASTSS, VPERM2F128",
            "Non-destructive 3-operand VEX encoding and 256-bit YMM floating-point SIMD registers.",
        ),
        IsaFeature::Avx2 => (
            "Intel Haswell / Broadwell / Skylake+, AMD Excavator / Zen 1+",
            "-mavx2",
            "-mno-avx2",
            "-C target-feature=+avx2",
            "-C target-feature=-avx2",
            "VPADDD, VPSHUFB (YMM), VPERMD, VPGATHERDD",
            "Full 256-bit integer SIMD, cross-lane permutes, variable shifts, and gather loads for auto-vectorization.",
        ),
        IsaFeature::Fma3 => (
            "Intel Haswell+, AMD Piledriver / Zen 1+",
            "-mfma",
            "-mno-fma",
            "-C target-feature=+fma",
            "-C target-feature=-fma",
            "VFMADD132/213/231PS/PD, VFMSUB, VFNMADD",
            "Single-rounding 3-operand fused multiply-add (a*b + c) doubling peak FLOPS and accuracy in BLAS and DSP.",
        ),
        IsaFeature::AvxVnni => (
            "Intel Alder Lake / Raptor Lake / Sapphire Rapids, AMD Zen 5",
            "-mavxvnni",
            "-mno-avxvnni",
            "-C target-feature=+avxvnni",
            "-C target-feature=-avxvnni",
            "VPDPBUSD, VPDPWSSD (VEX 128/256-bit)",
            "VEX-encoded INT8/INT16 dot-product accumulate instructions for quantized ML inference without AVX-512.",
        ),
        IsaFeature::AvxVnniInt8 => (
            "Intel Sierra Forest / Arrow Lake / Lunar Lake",
            "-mavxvnniint8",
            "-mno-avxvnniint8",
            "-C target-feature=+avxvnniint8",
            "-C target-feature=-avxvnniint8",
            "VPDPBSSD, VPDPBUUD, VPDPBSUD",
            "Signed-signed and unsigned-unsigned INT8 dot-product accumulate extending AVX-VNNI for quantized ML.",
        ),
        IsaFeature::AvxIfma => (
            "Intel Sierra Forest / Arrow Lake / Lunar Lake",
            "-mavxifma",
            "-mno-avxifma",
            "-C target-feature=+avxifma",
            "-C target-feature=-avxifma",
            "VPMADD52LUQ, VPMADD52HUQ (VEX 128/256-bit)",
            "VEX-encoded 52-bit integer fused multiply-add for big-integer cryptography without EVEX/AVX-512.",
        ),
        IsaFeature::AvxNeConvert => (
            "Intel Sierra Forest / Arrow Lake / Lunar Lake",
            "-mavxneconvert",
            "-mno-avxneconvert",
            "-C target-feature=+avxneconvert",
            "-C target-feature=-avxneconvert",
            "VBCSTNEBF162PS, VCVTNEEBF162PS, VCVTNEPS2BF16 (VEX)",
            "VEX-encoded BF16/FP16 to FP32 conversion and broadcast instructions for ML inference without AVX-512.",
        ),
        IsaFeature::Avx512F => (
            "Intel Skylake-X / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512f",
            "-mno-avx512f",
            "-C target-feature=+avx512f",
            "-C target-feature=-avx512f",
            "VADDPS (ZMM), VFMADD213PS (ZMM), KMOVW, VPERM",
            "AVX-512 Foundation: 32 512-bit ZMM registers, opmask registers k0-k7, embedded broadcast, and 32/64-bit ops.",
        ),
        IsaFeature::Avx512Vl => (
            "Intel Skylake-X / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512vl",
            "-mno-avx512vl",
            "-C target-feature=+avx512vl",
            "-C target-feature=-avx512vl",
            "EVEX 128/256-bit masked instructions on XMM16-31 and YMM16-31",
            "Vector Length extensions applying EVEX masking, broadcast, and 32 registers to 128-bit and 256-bit vectors.",
        ),
        IsaFeature::Avx512Bw => (
            "Intel Skylake-X / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512bw",
            "-mno-avx512bw",
            "-C target-feature=+avx512bw",
            "-C target-feature=-avx512bw",
            "VPADDB/W (ZMM), VPSHUFB (ZMM), KMOVQ",
            "8-bit byte and 16-bit word operations across 512-bit ZMM registers plus 32/64-bit opmask manipulation.",
        ),
        IsaFeature::Avx512Dq => (
            "Intel Skylake-X / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512dq",
            "-mno-avx512dq",
            "-C target-feature=+avx512dq",
            "-C target-feature=-avx512dq",
            "VPMULLQ, VFPCLASSPS/PD, VCVTQQ2PD, VRANGEPS",
            "Additional 32/64-bit integer and floating-point ops including 64-bit vector multiply and FP classification.",
        ),
        IsaFeature::Avx512Cd => (
            "Intel Skylake-X / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512cd",
            "-mno-avx512cd",
            "-C target-feature=+avx512cd",
            "-C target-feature=-avx512cd",
            "VPCONFLICTD/Q, VPLZCNTD/Q",
            "Conflict detection for vectorizing scatter/histogram loops with duplicate indices plus vector leading-zero counts.",
        ),
        IsaFeature::Avx512Vnni => (
            "Intel Cascade Lake / Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512vnni",
            "-mno-avx512vnni",
            "-C target-feature=+avx512vnni",
            "-C target-feature=-avx512vnni",
            "VPDPBUSD, VPDPWSSD (EVEX 128/256/512-bit)",
            "EVEX-encoded INT8/INT16 dot-product accumulate accelerating quantized neural network inference and search.",
        ),
        IsaFeature::Avx512Vbmi => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512vbmi",
            "-mno-avx512vbmi",
            "-C target-feature=+avx512vbmi",
            "-C target-feature=-avx512vbmi",
            "VPERMB, VPERMI2B, VPMULTISHIFTQB",
            "Full cross-lane byte permutation (VPERMB) across 512-bit vectors for base64, UTF-8 validation, and parsers.",
        ),
        IsaFeature::Avx512Vbmi2 => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512vbmi2",
            "-mno-avx512vbmi2",
            "-C target-feature=+avx512vbmi2",
            "-C target-feature=-avx512vbmi2",
            "VPCOMPRESSB/W, VPEXPANDB/W, VPSHLDV, VPSHRDV",
            "Masked byte/word compress and expand plus double-width funnel shifts for SIMD filtering and compression.",
        ),
        IsaFeature::Avx512Bitalg => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512bitalg",
            "-mno-avx512bitalg",
            "-C target-feature=+avx512bitalg",
            "-C target-feature=-avx512bitalg",
            "VPOPCNTB/W, VPSHUFBITQMB",
            "Byte/word SIMD population counts and arbitrary bit-to-mask gather for bitmap indices and bioinformatics.",
        ),
        IsaFeature::Avx512Vpopcntdq => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512vpopcntdq",
            "-mno-avx512vpopcntdq",
            "-C target-feature=+avx512vpopcntdq",
            "-C target-feature=-avx512vpopcntdq",
            "VPOPCNTD, VPOPCNTQ",
            "32-bit and 64-bit SIMD lane population counts for roaring bitmaps and binary vector Hamming distance.",
        ),
        IsaFeature::Avx512Ifma => (
            "Intel Ice Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512ifma",
            "-mno-avx512ifma",
            "-C target-feature=+avx512ifma",
            "-C target-feature=-avx512ifma",
            "VPMADD52LUQ, VPMADD52HUQ (EVEX)",
            "52-bit integer fused multiply-add in 64-bit SIMD lanes for multi-buffer RSA, ECC, and lattice cryptography.",
        ),
        IsaFeature::Avx512Bf16 => (
            "Intel Cooper Lake / Sapphire Rapids, AMD Zen 4 / Zen 5",
            "-mavx512bf16",
            "-mno-avx512bf16",
            "-C target-feature=+avx512bf16",
            "-C target-feature=-avx512bf16",
            "VDPBF16PS, VCVTNE2PS2BF16, VCVTNEPS2BF16",
            "BFloat16 dot-product accumulate and FP32-to-BF16 round-to-nearest-even conversion for ML workloads.",
        ),
        IsaFeature::Avx512Fp16 => (
            "Intel Sapphire Rapids / Emerald Rapids / Granite Rapids",
            "-mavx512fp16",
            "-mno-avx512fp16",
            "-C target-feature=+avx512fp16",
            "-C target-feature=-avx512fp16",
            "VADDPH, VFMADD213PH, VFMULCPH, VRNDSCALESH",
            "Native scalar and vector IEEE 754 FP16 arithmetic and complex multiply-add without promoting to FP32.",
        ),
        IsaFeature::Armv8Base => (
            "All AArch64 CPUs (Cortex-A53/A72, Raspberry Pi 3/4, AWS Graviton 1+, Apple M-series)",
            "-march=armv8-a",
            "n/a (mandatory in AArch64 ABI)",
            "-C target-cpu=generic",
            "n/a (mandatory in AArch64 ABI)",
            "ADD, LDR/STR, FADD, Advanced SIMD (NEON)",
            "Mandatory ARMv8.0-A baseline including 64-bit A64 integer, scalar FP, and 128-bit Advanced SIMD (NEON).",
        ),
        IsaFeature::ArmCrc32 => (
            "ARM Cortex-A53/A55/A76, AWS Graviton 1/2/3/4, Apple M-series",
            "-march=armv8-a+crc",
            "-march=armv8-a+nocrc",
            "-C target-feature=+crc",
            "-C target-feature=-crc",
            "CRC32B/H/W/X, CRC32CB/H/W/X",
            "Hardware IEEE CRC32 and Castagnoli CRC32C checksum instructions (optional in ARMv8.0-A, mandatory in v8.1-A).",
        ),
        IsaFeature::ArmLse => (
            "AWS Graviton 2/3/4, Neoverse N1/V1/V2, Apple M-series, Cortex-A55/A76+",
            "-march=armv8-a+lse",
            "-march=armv8-a+nolse",
            "-C target-feature=+lse",
            "-C target-feature=-lse",
            "CAS, CASP, LDADD, SWP, LDCLR, LDSET",
            "Large System Extension single-instruction atomics replacing LL/SC loops for high-core-count scalability.",
        ),
        IsaFeature::ArmRdm => (
            "AWS Graviton 2/3/4, Neoverse N1/V1/V2, Apple M-series, Cortex-A55/A76+",
            "-march=armv8-a+rdma",
            "-march=armv8-a+nordma",
            "-C target-feature=+rdm",
            "-C target-feature=-rdm",
            "SQRDMLAH, SQRDMLSH",
            "Rounding Doubling Multiply Accumulate/Subtract for fixed-point audio, video, and DSP filters.",
        ),
        IsaFeature::ArmAes => (
            "AWS Graviton 1/2/3/4, Neoverse N1/V1/V2, Apple M-series (absent on Raspberry Pi 3/4)",
            "-march=armv8-a+aes",
            "-march=armv8-a+noaes",
            "-C target-feature=+aes",
            "-C target-feature=-aes",
            "AESE, AESD, AESMC, AESIMC",
            "Constant-time hardware AES encryption/decryption and MixColumns rounds for TLS and disk encryption.",
        ),
        IsaFeature::ArmPmull => (
            "AWS Graviton 1/2/3/4, Neoverse N1/V1/V2, Apple M-series",
            "-march=armv8-a+aes",
            "-march=armv8-a+noaes",
            "-C target-feature=+aes",
            "-C target-feature=-aes",
            "PMULL, PMULL2",
            "64x64 to 128-bit polynomial carry-less multiplication accelerating AES-GCM (GHASH) and folded CRC.",
        ),
        IsaFeature::ArmSha2 => (
            "AWS Graviton 1/2/3/4, Neoverse N1/V1/V2, Apple M-series",
            "-march=armv8-a+sha2",
            "-march=armv8-a+nosha2",
            "-C target-feature=+sha2",
            "-C target-feature=-sha2",
            "SHA1C/P/M/H, SHA256H/H2/SU0/SU1",
            "Hardware SHA-1 and SHA-256 hash compression instructions.",
        ),
        IsaFeature::ArmSha3 => (
            "Apple M1/M2/M3/M4, AWS Graviton 3/4, Neoverse V1/V2",
            "-march=armv8.2-a+sha3",
            "-march=armv8.2-a+nosha3",
            "-C target-feature=+sha3",
            "-C target-feature=-sha3",
            "EOR3, RAX1, XAR, BCAX, SHA512H/H2/SU0/SU1",
            "Hardware SHA-3 (Keccak) 3-way bitwise primitives and SHA-512 hash compression instructions.",
        ),
        IsaFeature::ArmFp16 => (
            "AWS Graviton 2/3/4, Neoverse N1/V1/V2, Apple M-series, Cortex-A55/A75+",
            "-march=armv8.2-a+fp16",
            "-march=armv8.2-a+nofp16",
            "-C target-feature=+fp16",
            "-C target-feature=-fp16",
            "FADD (H-reg), FMUL/FMLA (4H/8H)",
            "Native scalar and NEON IEEE 754 half-precision (FP16) arithmetic for ML inference and image pipelines.",
        ),
        IsaFeature::ArmDotprod => (
            "AWS Graviton 2/3/4, Neoverse N1/V1/V2, Apple M-series, Cortex-A76+",
            "-march=armv8.2-a+dotprod",
            "-march=armv8.2-a+nodotprod",
            "-C target-feature=+dotprod",
            "-C target-feature=-dotprod",
            "SDOT, UDOT",
            "4-way INT8-to-INT32 dot-product accumulate in NEON lanes for quantized ML inference and DSP.",
        ),
        IsaFeature::ArmRcpc => (
            "AWS Graviton 2/3/4, Neoverse N1/V1/V2, Apple M-series, Cortex-A76+",
            "-march=armv8.2-a+rcpc",
            "-march=armv8.2-a+norcpc",
            "-C target-feature=+rcpc",
            "-C target-feature=-rcpc",
            "LDAPR, LDAPRB, LDAPRH",
            "Release-Consistent Processor-Consistent acquire loads lowering C11/C++11/Rust Acquire atomic overhead.",
        ),
        IsaFeature::ArmPauth => (
            "Apple M-series (arm64e), AWS Graviton 3/4, Neoverse V1/V2",
            "-march=armv8.3-a+pauth -mbranch-protection=pac-ret",
            "-mbranch-protection=none",
            "-C target-feature=+paca,+pacg",
            "-C target-feature=-paca,-pacg",
            "PACIA/AUTIA, RETAA, BRAA, LDRAA, XPACI",
            "Pointer Authentication signing return addresses and pointers to mitigate ROP and JOP attacks.",
        ),
        IsaFeature::ArmBti => (
            "AWS Graviton 4, Neoverse N2/V2, Cortex-X1/A710+, Apple M2+",
            "-march=armv8.5-a+bti -mbranch-protection=bti",
            "-mbranch-protection=none",
            "-C target-feature=+bti",
            "-C target-feature=-bti",
            "BTI c, BTI j, BTI jc",
            "Branch Target Identification landing pads restricting indirect jump targets (executes as NOP on older CPUs).",
        ),
        IsaFeature::ArmBf16 => (
            "AWS Graviton 3/4, Neoverse V1/V2, Apple M2+, Cortex-A710+",
            "-march=armv8.2-a+bf16",
            "-march=armv8.2-a+nobf16",
            "-C target-feature=+bf16",
            "-C target-feature=-bf16",
            "BFDOT, BFMMLA, BFMLALB/T, BFCVT",
            "BFloat16 dot product and 2x4x2 matrix multiply-accumulate accelerating ML training and inference.",
        ),
        IsaFeature::ArmI8mm => (
            "AWS Graviton 3/4, Neoverse V1/V2, Apple M2+, Cortex-A710+",
            "-march=armv8.2-a+i8mm",
            "-march=armv8.2-a+noi8mm",
            "-C target-feature=+i8mm",
            "-C target-feature=-i8mm",
            "SMMLA, UMMLA, USMMLA, SUDOT, USDOT",
            "8-bit integer 2x8 by 8x2 matrix multiply-accumulate accelerating quantized GEMM kernels.",
        ),
        IsaFeature::ArmSve => (
            "AWS Graviton 3/4, Neoverse V1/V2, Fujitsu A64FX",
            "-march=armv8.2-a+sve",
            "-march=armv8.2-a+nosve",
            "-C target-feature=+sve",
            "-C target-feature=-sve",
            "Z0-Z31, P0-P15, WHILELO, LD1W, predicated FADD",
            "Scalable Vector Extension providing vector-length-agnostic predicated SIMD (128 to 2048 bits).",
        ),
        IsaFeature::ArmSve2 => (
            "AWS Graviton 4, Neoverse N2/V2, ARMv9-A cores (Cortex-X2/A710/A510+)",
            "-march=armv8.5-a+sve2",
            "-march=armv8.5-a+nosve2",
            "-C target-feature=+sve2",
            "-C target-feature=-sve2",
            "SVE2 widening/narrowing integer, MATCH, HISTCNT",
            "ARMv9 Scalable Vector Extension 2 adding NEON-parity integer/DSP ops, histograms, and string matching.",
        ),
        IsaFeature::RiscvBase => (
            "All RV64GC CPUs (SiFive U74/P550, StarFive JH7110, SpacemiT X60, T-Head C910)",
            "-march=rv64gc",
            "n/a (mandatory in Linux RV64GC psABI)",
            "-C target-cpu=generic-rv64",
            "n/a (mandatory in riscv64gc ABI)",
            "ADD, LD/SD, MUL/DIV, LR/SC, AMO*, FLD/FSD, FADD.D, C.ADDI/C.LD",
            "Mandatory Linux RV64GC baseline combining RV64I integer, M multiply/divide, A atomics, F/D floating-point, and C compressed instructions.",
        ),
        IsaFeature::RiscvZba => (
            "SiFive P550/P670, StarFive JH7110, SpacemiT X60, Tenstorrent Ascalon (RVA22+)",
            "-march=rv64gc_zba",
            "-march=rv64gc",
            "-C target-feature=+zba",
            "-C target-feature=-zba",
            "SH1ADD, SH2ADD, SH3ADD, ADD.UW, SH1ADD.UW, SH2ADD.UW, SH3ADD.UW, SLLI.UW",
            "Address generation bitmanip instructions combining shifted array indexing and 32-bit unsigned zero-extension.",
        ),
        IsaFeature::RiscvZbb => (
            "SiFive P550/P670, StarFive JH7110, SpacemiT X60, Tenstorrent Ascalon (RVA22+)",
            "-march=rv64gc_zbb",
            "-march=rv64gc",
            "-C target-feature=+zbb",
            "-C target-feature=-zbb",
            "ANDN, ORN, XNOR, CLZ, CTZ, CPOP, MAX/MIN, SEXT.B/H, ZEXT.H, ROL/ROR, ORC.B, REV8",
            "Basic bit-manipulation instructions including bit counts, min/max, sign/zero extensions, rotates, and byte-swap (REV8).",
        ),
        IsaFeature::RiscvZbc => (
            "SiFive P670, SpacemiT X60, Tenstorrent Ascalon, scalar crypto cores",
            "-march=rv64gc_zbc",
            "-march=rv64gc",
            "-C target-feature=+zbc",
            "-C target-feature=-zbc",
            "CLMUL, CLMULH, CLMULR",
            "Carry-less 64-bit polynomial multiplication accelerating CRC32, AES-GCM (GHASH), and Reed-Solomon coding.",
        ),
        IsaFeature::RiscvZbs => (
            "SiFive P550/P670, StarFive JH7110, SpacemiT X60, Tenstorrent Ascalon (RVA22+)",
            "-march=rv64gc_zbs",
            "-march=rv64gc",
            "-C target-feature=+zbs",
            "-C target-feature=-zbs",
            "BCLR/BCLRI, BEXT/BEXTI, BINV/BINVI, BSET/BSETI",
            "Single-bit clear, extract, invert, and set instructions on 64-bit registers for bitmaps and bitfields.",
        ),
        IsaFeature::RiscvZfh => (
            "SpacemiT X60, SiFive P670/X280, T-Head C910/C920, RVA22/RVA23 cores",
            "-march=rv64gc_zfh (or _zfhmin for convert/load/store)",
            "-march=rv64gc",
            "-C target-feature=+zfh",
            "-C target-feature=-zfh",
            "FLH, FSH, FADD.H, FMUL.H, FMADD.H, FCVT.S.H, FCVT.H.S, FMV.X.H",
            "IEEE 754 scalar half-precision (FP16) load/store, conversion (Zfhmin), and arithmetic instructions (Zfh).",
        ),
        IsaFeature::RiscvV => (
            "SpacemiT X60 (Banana Pi F3), SiFive P670/X280, Sophgo SG2380, Tenstorrent Ascalon (RVA23)",
            "-march=rv64gcv",
            "-march=rv64gc",
            "-C target-feature=+v",
            "-C target-feature=-v",
            "VSETVLI, VLE32.V, VSE32.V, VADD.VV, VFMACC.VV, VSLIDEUP",
            "RISC-V Vector 1.0 (RVV) vector-length-agnostic SIMD with configurable VLEN, LMUL register grouping, and predication.",
        ),
        IsaFeature::RiscvZknd => (
            "SiFive P670, SpacemiT X60, Tenstorrent Ascalon, scalar crypto cores",
            "-march=rv64gc_zknd",
            "-march=rv64gc",
            "-C target-feature=+zknd",
            "-C target-feature=-zknd",
            "AES64DS, AES64DSM, AES64IM",
            "Scalar 64-bit NIST AES decryption rounds and Inverse MixColumns for constant-time hardware AES decryption.",
        ),
        IsaFeature::RiscvZkne => (
            "SiFive P670, SpacemiT X60, Tenstorrent Ascalon, scalar crypto cores",
            "-march=rv64gc_zkne",
            "-march=rv64gc",
            "-C target-feature=+zkne",
            "-C target-feature=-zkne",
            "AES64ES, AES64ESM, AES64KS1I, AES64KS2",
            "Scalar 64-bit NIST AES encryption rounds and key schedule expansion instructions for TLS and disk encryption.",
        ),
        IsaFeature::RiscvZknh => (
            "SiFive P670, SpacemiT X60, Tenstorrent Ascalon, scalar crypto cores",
            "-march=rv64gc_zknh",
            "-march=rv64gc",
            "-C target-feature=+zknh",
            "-C target-feature=-zknh",
            "SHA256SIG0/1, SHA256SUM0/1, SHA512SIG0/1, SHA512SUM0/1",
            "Scalar NIST SHA-256 and SHA-512 sigma and sum round primitives accelerating cryptographic hashing.",
        ),
        IsaFeature::RiscvZicond => (
            "RVA23U64 cores (SiFive P870, Tenstorrent Ascalon, Ventana Veyron V2)",
            "-march=rv64gc_zicond",
            "-march=rv64gc",
            "-C target-feature=+zicond",
            "-C target-feature=-zicond",
            "CZERO.EQZ, CZERO.NEZ",
            "Branchless conditional zeroing instructions eliminating mispredicted short branches in select and clamp code.",
        ),
        IsaFeature::RiscvZcb => (
            "RVA23U64 cores (SiFive P670/P870, SpacemiT X60, Tenstorrent Ascalon)",
            "-march=rv64gc_zcb",
            "-march=rv64gc",
            "-C target-feature=+zcb",
            "-C target-feature=-zcb",
            "C.LBU, C.LH, C.LHU, C.SB, C.SH, C.ZEXT.B/H/W, C.SEXT.B/H, C.NOT, C.MUL",
            "Additional 16-bit compressed byte/halfword memory, sign/zero extend, bitwise NOT, and multiply ops for code density.",
        ),
    };

    FeatureReference {
        feature,
        arch,
        min_profile,
        cpu_examples,
        gcc_clang_enable,
        gcc_clang_disable,
        rustc_enable,
        rustc_disable,
        instructions,
        summary,
    }
}

/// Returns the complete systems reference entry for `profile`.
pub fn profile_reference(profile: TargetProfile) -> ProfileReference {
    let arch = profile.arch();
    let (cpu_examples, gcc_clang_flag, rustc_flag, summary) = match profile {
        TargetProfile::X86_64V1 => (
            "All x86-64 CPUs (2003+: AMD Opteron/K8, Intel Prescott+, all modern x86-64)",
            "-march=x86-64",
            "-C target-cpu=x86-64",
            "Universal portable x86-64 psABI level 1 baseline; safe on every 64-bit x86 CPU and VM.",
        ),
        TargetProfile::X86_64V2 => (
            "Intel Nehalem (2008)+, AMD Bulldozer / Jaguar / Zen 1+ (RHEL 9 / Ubuntu 24.04 floor)",
            "-march=x86-64-v2",
            "-C target-cpu=x86-64-v2",
            "x86-64 psABI level 2 adding SSE3 through SSE4.2, POPCNT, and 128-bit atomic CMPXCHG16B.",
        ),
        TargetProfile::AvxNoFma => (
            "Intel Sandy Bridge (2011) / Ivy Bridge (2012) Xeon and Core processors",
            "-march=sandybridge (or -march=x86-64-v2 -mavx -maes -mpclmul -mno-fma)",
            "-C target-cpu=sandybridge (or -C target-cpu=x86-64-v2 -C target-feature=+avx,+aes,+pclmulqdq,-fma)",
            "Targets Sandy Bridge / Ivy Bridge fleets with 256-bit AVX and AES-NI while strictly forbidding FMA3, AVX2, and AVX-512.",
        ),
        TargetProfile::X86_64V3 => (
            "Intel Haswell (2013)+, AMD Excavator / Zen 1+ (standard modern cloud x86-64 tier)",
            "-march=x86-64-v3",
            "-C target-cpu=x86-64-v3",
            "x86-64 psABI level 3 enabling AVX2, FMA3, BMI1/2, F16C, LZCNT, and MOVBE across modern server fleets.",
        ),
        TargetProfile::X86_64V4 => (
            "Intel Skylake-X (2017) / Cascade Lake / Ice Lake+, AMD Zen 4 / Zen 5",
            "-march=x86-64-v4",
            "-C target-cpu=x86-64-v4",
            "x86-64 psABI level 4 adding core 512-bit AVX-512 foundation (F, VL, BW, DQ, CD).",
        ),
        TargetProfile::Icelake => (
            "Intel Ice Lake Xeon (3rd Gen Scalable), AWS c6i/m6i, AMD Zen 4 / Zen 5",
            "-march=icelake-server",
            "-C target-cpu=icelake-server",
            "Server AVX-512 profile extending v4 with VAES, VPCLMULQDQ, SHA, GFNI, ADX, RDPID, and AVX-512 VNNI/VBMI/VBMI2/BITALG/VPOPCNTDQ/IFMA.",
        ),
        TargetProfile::Zen4 => (
            "AMD EPYC 9004 (Genoa / Bergamo), Ryzen 7000, AWS c7a/m7a, Intel Sapphire Rapids+",
            "-march=znver4",
            "-C target-cpu=znver4",
            "Extends the Ice Lake feature set with AVX-512BF16 for BFloat16 ML dot-product workloads.",
        ),
        TargetProfile::Zen5 => (
            "AMD EPYC 9005 (Turin), Ryzen 9000, Intel Sapphire Rapids / Emerald Rapids",
            "-march=znver5",
            "-C target-cpu=znver5",
            "Extends Zen 4 with VEX-encoded AVX-VNNI while omitting Sapphire Rapids-only AVX-512FP16.",
        ),
        TargetProfile::SapphireRapids => (
            "Intel Xeon 4th/5th Gen (Sapphire Rapids / Emerald Rapids), AWS c7i/m7i",
            "-march=sapphirerapids",
            "-C target-cpu=sapphirerapids",
            "Full modern Intel server profile extending Zen 5 with native IEEE 754 AVX-512FP16 arithmetic.",
        ),
        TargetProfile::Armv80A => (
            "ARM Cortex-A53/A57/A72, Raspberry Pi 3/4, AWS Graviton 1, all AArch64 CPUs",
            "-march=armv8-a (or -mcpu=cortex-a53)",
            "-C target-cpu=generic (or -C target-cpu=cortex-a53)",
            "Universal portable AArch64 baseline with 64-bit integer, scalar FP, and 128-bit NEON.",
        ),
        TargetProfile::Armv81A => (
            "AWS Graviton 2+, Neoverse N1/V1/V2, Apple M-series, Cortex-A55/A76+",
            "-march=armv8.1-a",
            "-C target-feature=+v8.1a",
            "Adds mandatory CRC32, single-instruction LSE atomics, and RDM rounding multiply-accumulate.",
        ),
        TargetProfile::Armv82A => (
            "AWS Graviton 2 (Neoverse N1), Ampere Altra, Apple M1+, Cortex-A76+",
            "-mcpu=neoverse-n1 (or -march=armv8.2-a+crypto+fp16+dotprod+rcpc)",
            "-C target-cpu=neoverse-n1",
            "Mainstream cloud AArch64 baseline adding AES/PMULL/SHA2 crypto, FP16, INT8 dotprod, and RCPC acquire loads.",
        ),
        TargetProfile::Armv84A => (
            "Apple M1/M2/M3/M4, AWS Graviton 3/4, Neoverse V1/V2",
            "-march=armv8.4-a+crypto+sha3+fp16+dotprod",
            "-C target-feature=+v8.4a,+aes,+sha2,+sha3,+fp16,+dotprod,+paca,+pacg",
            "Extends armv8.2-a server features with hardware SHA-3/SHA-512 and Pointer Authentication (PAUTH).",
        ),
        TargetProfile::NeoverseV1 => (
            "AWS Graviton 3 (c7g/m7g/r7g), ARM Neoverse V1 (256-bit SVE)",
            "-mcpu=neoverse-v1",
            "-C target-cpu=neoverse-v1",
            "Extends armv8.4-a with BF16, INT8 matrix multiply (I8MM), and Scalable Vector Extension (SVE).",
        ),
        TargetProfile::NeoverseV2 => (
            "AWS Graviton 4 (c8g/m8g/r8g), NVIDIA Grace, ARM Neoverse V2 (ARMv9-A)",
            "-mcpu=neoverse-v2",
            "-C target-cpu=neoverse-v2",
            "ARMv9 cloud server profile extending Neoverse V1 with Branch Target Identification (BTI) and SVE2.",
        ),
        TargetProfile::Rv64Gc => (
            "All Linux RV64GC boards and servers (SiFive HiFive Unmatched / U74, StarFive VisionFive 2, T-Head C910)",
            "-march=rv64gc",
            "-C target-cpu=generic-rv64",
            "Universal Linux RV64GC (IMAFDC) baseline safe on all standard 64-bit RISC-V Linux systems.",
        ),
        TargetProfile::Rva20U64 => (
            "SiFive U74, StarFive JH7110, T-Head C910, all RVA20U64 Linux SBCs",
            "-march=rva20u64 (or -march=rv64gc)",
            "-C target-cpu=generic-rv64",
            "RISC-V RVA20U64 application profile matching RV64GC (IMAFDC + Zicsr + Zicntr + Zihpm) as the Debian/Fedora RV64 floor.",
        ),
        TargetProfile::Rva22U64 => (
            "SiFive P550/P670, StarFive JH7110 (Zba/Zbb), SpacemiT X60",
            "-march=rva22u64 (or -march=rv64gc_zba_zbb_zbs_zfhmin)",
            "-C target-feature=+zba,+zbb,+zbs,+zfhmin",
            "RISC-V RVA22U64 profile adding mandatory B bitmanip (Zba, Zbb, Zbs) and Zfhmin FP16 conversions.",
        ),
        TargetProfile::Rva23U64 => (
            "SiFive P670/P870, Tenstorrent Ascalon, RVA23U64 Linux distros (Ubuntu 25.10+)",
            "-march=rva23u64 (or -march=rv64gcv_zba_zbb_zbs_zfhmin_zicond_zcb)",
            "-C target-feature=+rva23u64",
            "RISC-V RVA23U64 profile mandating RVV 1.0 vectors, Zicond conditional ops, and Zcb compressed ops on top of RVA22U64.",
        ),
    };

    ProfileReference {
        profile,
        arch,
        cpu_examples,
        gcc_clang_flag,
        rustc_flag,
        summary,
    }
}

fn profile_incremental_features(profile: TargetProfile) -> Vec<IsaFeature> {
    let list = TargetProfile::for_arch(profile.arch());
    let allowed = profile.allowed_features();
    let idx = list.iter().position(|&p| p == profile).unwrap_or(0);
    if idx == 0 {
        return allowed.into_iter().collect();
    }
    let prev = list[idx - 1].allowed_features();
    allowed.difference(&prev).copied().collect()
}

/// Renders a human-readable terminal reference card for a single feature or profile.
pub fn render_explain_text(target: ExplainTarget) -> String {
    let mut out = String::new();
    match target {
        ExplainTarget::Feature(feat) => {
            let info = feature_reference(feat);
            let _ = writeln!(out, "ISA Feature: {} ({})", feat.label(), feat.id());
            let _ = writeln!(out, "  arch          : {}", info.arch);
            let _ = writeln!(out, "  min-profile   : {}", info.min_profile);
            let _ = writeln!(out, "  summary       : {}", info.summary);
            let _ = writeln!(out, "  instructions  : {}", info.instructions);
            let _ = writeln!(out, "  cpus          : {}", info.cpu_examples);
            let _ = writeln!(
                out,
                "  gcc / clang   : {}  (disable: {})",
                info.gcc_clang_enable, info.gcc_clang_disable
            );
            let _ = writeln!(
                out,
                "  rustc         : {}  (disable: {})",
                info.rustc_enable, info.rustc_disable
            );
        }
        ExplainTarget::Profile(profile) => {
            let info = profile_reference(profile);
            let aliases = profile.aliases();
            let allowed = profile.allowed_features();
            let added = profile_incremental_features(profile);
            let allowed_ids: Vec<&str> = allowed.iter().map(|f| f.id()).collect();
            let added_ids: Vec<&str> = added.iter().map(|f| f.id()).collect();

            let _ = writeln!(out, "Target Profile: {}", profile.id());
            let _ = writeln!(out, "  arch          : {}", info.arch);
            if !aliases.is_empty() {
                let _ = writeln!(out, "  aliases       : {}", aliases.join(", "));
            }
            let _ = writeln!(out, "  description   : {}", profile.description());
            let _ = writeln!(out, "  summary       : {}", info.summary);
            let _ = writeln!(out, "  cpus          : {}", info.cpu_examples);
            let _ = writeln!(out, "  gcc / clang   : {}", info.gcc_clang_flag);
            let _ = writeln!(out, "  rustc         : {}", info.rustc_flag);
            if added_ids.is_empty() {
                let _ = writeln!(out, "  adds          : (none beyond previous profile)");
            } else {
                let _ = writeln!(out, "  adds          : {}", added_ids.join(", "));
            }
            let _ = writeln!(
                out,
                "  features ({:2}) : {}",
                allowed_ids.len(),
                allowed_ids.join(", ")
            );
        }
    }
    out
}

/// Renders a strict RFC 8259 JSON reference record for a single feature or profile.
pub fn render_explain_json(target: ExplainTarget) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"explain\",");
    match target {
        ExplainTarget::Feature(feat) => {
            let info = feature_reference(feat);
            let _ = writeln!(out, "  \"kind\": \"feature\",");
            let _ = writeln!(out, "  \"id\": {},", json_escape(feat.id()));
            let _ = writeln!(out, "  \"label\": {},", json_escape(feat.label()));
            let _ = writeln!(out, "  \"arch\": {},", json_escape(info.arch.as_str()));
            let _ = writeln!(out, "  \"min_profile\": {},", json_escape(info.min_profile));
            let _ = writeln!(out, "  \"summary\": {},", json_escape(info.summary));
            let _ = writeln!(
                out,
                "  \"instructions\": {},",
                json_escape(info.instructions)
            );
            let _ = writeln!(
                out,
                "  \"cpu_examples\": {},",
                json_escape(info.cpu_examples)
            );
            let _ = writeln!(
                out,
                "  \"gcc_clang\": {{\"enable\": {}, \"disable\": {}}},",
                json_escape(info.gcc_clang_enable),
                json_escape(info.gcc_clang_disable)
            );
            let _ = writeln!(
                out,
                "  \"rustc\": {{\"enable\": {}, \"disable\": {}}}",
                json_escape(info.rustc_enable),
                json_escape(info.rustc_disable)
            );
        }
        ExplainTarget::Profile(profile) => {
            let info = profile_reference(profile);
            let allowed = profile.allowed_features();
            let added = profile_incremental_features(profile);
            let _ = writeln!(out, "  \"kind\": \"profile\",");
            let _ = writeln!(out, "  \"id\": {},", json_escape(profile.id()));
            let _ = writeln!(out, "  \"arch\": {},", json_escape(info.arch.as_str()));
            out.push_str("  \"aliases\": [");
            for (idx, alias) in profile.aliases().iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(alias));
            }
            out.push_str("],\n");
            let _ = writeln!(
                out,
                "  \"description\": {},",
                json_escape(profile.description())
            );
            let _ = writeln!(out, "  \"summary\": {},", json_escape(info.summary));
            let _ = writeln!(
                out,
                "  \"cpu_examples\": {},",
                json_escape(info.cpu_examples)
            );
            let _ = writeln!(
                out,
                "  \"gcc_clang\": {},",
                json_escape(info.gcc_clang_flag)
            );
            let _ = writeln!(out, "  \"rustc\": {},", json_escape(info.rustc_flag));
            out.push_str("  \"added_features\": [");
            for (idx, feat) in added.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(feat.id()));
            }
            out.push_str("],\n");
            out.push_str("  \"features\": [");
            for (idx, feat) in allowed.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_escape(feat.id()));
            }
            out.push_str("]\n");
        }
    }
    out.push_str("}\n");
    out
}

/// Renders a human-readable terminal reference card for a custom profile from `isa-audit.toml`.
pub fn render_explain_custom_profile_text(profile: &CustomProfile) -> String {
    let mut out = String::new();
    let allowed_ids: Vec<&str> = profile.allowed_features.iter().map(|f| f.id()).collect();
    let allow_ids: Vec<&str> = profile.allow.iter().map(|f| f.id()).collect();
    let forbid_ids: Vec<&str> = profile.forbid.iter().map(|f| f.id()).collect();

    let _ = writeln!(out, "Target Profile: {} (custom)", profile.name);
    let _ = writeln!(out, "  arch          : {}", profile.arch);
    let _ = writeln!(
        out,
        "  extends       : {}",
        profile.extends.as_deref().unwrap_or("(none)")
    );
    let _ = writeln!(out, "  description   : {}", profile.description);
    let _ = writeln!(
        out,
        "  allow         : {}",
        if allow_ids.is_empty() {
            "(none)".to_string()
        } else {
            allow_ids.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "  forbid        : {}",
        if forbid_ids.is_empty() {
            "(none)".to_string()
        } else {
            forbid_ids.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "  features ({:2}) : {}",
        allowed_ids.len(),
        allowed_ids.join(", ")
    );
    out
}

/// Renders a strict RFC 8259 JSON reference record for a custom profile from `isa-audit.toml`.
pub fn render_explain_custom_profile_json(profile: &CustomProfile) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"explain\",");
    let _ = writeln!(out, "  \"kind\": \"custom-profile\",");
    let _ = writeln!(out, "  \"id\": {},", json_escape(&profile.name));
    let _ = writeln!(out, "  \"arch\": {},", json_escape(profile.arch.as_str()));
    let extends_json = match &profile.extends {
        Some(parent) => json_escape(parent),
        None => "null".to_string(),
    };
    let _ = writeln!(out, "  \"extends\": {extends_json},");
    let _ = writeln!(
        out,
        "  \"description\": {},",
        json_escape(&profile.description)
    );
    out.push_str("  \"allow\": [");
    for (idx, feat) in profile.allow.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("],\n");
    out.push_str("  \"forbid\": [");
    for (idx, feat) in profile.forbid.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("],\n");
    out.push_str("  \"features\": [");
    for (idx, feat) in profile.allowed_features.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_escape(feat.id()));
    }
    out.push_str("]\n}\n");
    out
}

/// Renders a human-readable directory of all documented profiles and ISA features.
pub fn render_explain_list_text() -> String {
    render_explain_list_text_with_custom(&[])
}

/// Renders a human-readable directory of built-in profiles, custom profiles, and ISA features.
pub fn render_explain_list_text_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::new();
    if custom.is_empty() {
        let _ = writeln!(
            out,
            "isa-audit explain reference ({} profiles, {} features):\n",
            TargetProfile::ALL.len(),
            IsaFeature::ALL.len()
        );
    } else {
        let _ = writeln!(
            out,
            "isa-audit explain reference ({} built-in + {} custom profiles, {} features):\n",
            TargetProfile::ALL.len(),
            custom.len(),
            IsaFeature::ALL.len()
        );
    }

    let _ = writeln!(out, "Target Profiles:");
    let _ = writeln!(out, "  {:<16} {:<9}   DESCRIPTION", "ID", "ARCH");
    let _ = writeln!(out, "  {}", "-".repeat(74));
    for &p in TargetProfile::ALL {
        let _ = writeln!(
            out,
            "  {:<16} {:<9}   {}",
            p.id(),
            p.arch().as_str(),
            p.description()
        );
    }

    if !custom.is_empty() {
        let _ = writeln!(out, "\nCustom Profiles (from config):");
        let _ = writeln!(
            out,
            "  {:<16} {:<9} {:<14}   DESCRIPTION",
            "ID", "ARCH", "EXTENDS"
        );
        let _ = writeln!(out, "  {}", "-".repeat(78));
        for p in custom {
            let _ = writeln!(
                out,
                "  {:<16} {:<9} {:<14}   {}",
                p.name,
                p.arch.as_str(),
                p.extends.as_deref().unwrap_or("-"),
                p.description
            );
        }
    }

    let _ = writeln!(out, "\nISA Features:");
    let _ = writeln!(
        out,
        "  {:<18} {:<9} {:<15}   SUMMARY",
        "ID", "ARCH", "MIN-PROFILE"
    );
    let _ = writeln!(out, "  {}", "-".repeat(78));
    for &f in IsaFeature::ALL {
        let info = feature_reference(f);
        let _ = writeln!(
            out,
            "  {:<18} {:<9} {:<15}   {}",
            f.id(),
            info.arch.as_str(),
            info.min_profile,
            info.summary
        );
    }

    let _ = writeln!(
        out,
        "\nRun 'isa-audit explain <name>' for compiler flags, CPU generations, and instructions."
    );
    out
}

/// Renders all documented profiles and ISA features as strict RFC 8259 JSON.
pub fn render_explain_list_json() -> String {
    render_explain_list_json_with_custom(&[])
}

/// Renders all built-in profiles, optional custom profiles, and ISA features as strict RFC 8259 JSON.
pub fn render_explain_list_json_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::with_capacity(24 * 1024);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"isa-audit\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  \"mode\": \"explain-list\",");

    out.push_str("  \"profiles\": [\n");
    for (idx, &p) in TargetProfile::ALL.iter().enumerate() {
        let comma = if idx + 1 < TargetProfile::ALL.len() {
            ","
        } else {
            ""
        };
        let info = profile_reference(p);
        let _ = writeln!(
            out,
            "    {{\"id\": {}, \"arch\": {}, \"description\": {}, \"cpu_examples\": {}, \"gcc_clang\": {}, \"rustc\": {}}}{comma}",
            json_escape(p.id()),
            json_escape(info.arch.as_str()),
            json_escape(p.description()),
            json_escape(info.cpu_examples),
            json_escape(info.gcc_clang_flag),
            json_escape(info.rustc_flag),
        );
    }
    out.push_str("  ],\n");

    if !custom.is_empty() {
        out.push_str("  \"custom_profiles\": [\n");
        for (idx, p) in custom.iter().enumerate() {
            let comma = if idx + 1 < custom.len() { "," } else { "" };
            let extends_json = match &p.extends {
                Some(parent) => json_escape(parent),
                None => "null".to_string(),
            };
            let mut feats = String::new();
            for (f_idx, f) in p.allowed_features.iter().enumerate() {
                if f_idx > 0 {
                    feats.push_str(", ");
                }
                feats.push_str(&json_escape(f.id()));
            }
            let _ = writeln!(
                out,
                "    {{\"id\": {}, \"arch\": {}, \"extends\": {}, \"description\": {}, \"features\": [{feats}]}}{comma}",
                json_escape(&p.name),
                json_escape(p.arch.as_str()),
                extends_json,
                json_escape(&p.description),
            );
        }
        out.push_str("  ],\n");
    }

    out.push_str("  \"features\": [\n");
    for (idx, &f) in IsaFeature::ALL.iter().enumerate() {
        let comma = if idx + 1 < IsaFeature::ALL.len() {
            ","
        } else {
            ""
        };
        let info = feature_reference(f);
        let _ = writeln!(
            out,
            "    {{\"id\": {}, \"label\": {}, \"arch\": {}, \"min_profile\": {}, \"cpu_examples\": {}, \"gcc_clang_enable\": {}, \"gcc_clang_disable\": {}, \"rustc_enable\": {}, \"rustc_disable\": {}, \"instructions\": {}, \"summary\": {}}}{comma}",
            json_escape(f.id()),
            json_escape(f.label()),
            json_escape(info.arch.as_str()),
            json_escape(info.min_profile),
            json_escape(info.cpu_examples),
            json_escape(info.gcc_clang_enable),
            json_escape(info.gcc_clang_disable),
            json_escape(info.rustc_enable),
            json_escape(info.rustc_disable),
            json_escape(info.instructions),
            json_escape(info.summary),
        );
    }
    out.push_str("  ]\n}\n");
    out
}

fn md_cell_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

const EXPLAIN_CSV_HEADER: &str = "kind,id,label,arch,min_profile_or_extends,aliases_or_instructions,cpu_examples,gcc_clang,rustc,features,description_or_summary\n";

fn write_explain_csv_row(out: &mut String, cols: [&str; 11]) {
    for (idx, col) in cols.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(col));
    }
    out.push('\n');
}

fn append_feature_csv_row(out: &mut String, feat: IsaFeature) {
    let info = feature_reference(feat);
    let gcc_clang = format!(
        "enable: {}; disable: {}",
        info.gcc_clang_enable, info.gcc_clang_disable
    );
    let rustc = format!(
        "enable: {}; disable: {}",
        info.rustc_enable, info.rustc_disable
    );
    write_explain_csv_row(
        out,
        [
            "feature",
            feat.id(),
            feat.label(),
            info.arch.as_str(),
            info.min_profile,
            info.instructions,
            info.cpu_examples,
            &gcc_clang,
            &rustc,
            "",
            info.summary,
        ],
    );
}

fn append_profile_csv_row(out: &mut String, profile: TargetProfile) {
    let info = profile_reference(profile);
    let aliases = profile.aliases().join(";");
    let allowed = profile.allowed_features();
    let features: Vec<&str> = allowed.iter().map(|f| f.id()).collect();
    write_explain_csv_row(
        out,
        [
            "profile",
            profile.id(),
            profile.id(),
            info.arch.as_str(),
            "",
            &aliases,
            info.cpu_examples,
            info.gcc_clang_flag,
            info.rustc_flag,
            &features.join(";"),
            profile.description(),
        ],
    );
}

fn append_custom_profile_csv_row(out: &mut String, profile: &CustomProfile) {
    let features: Vec<&str> = profile.allowed_features.iter().map(|f| f.id()).collect();
    write_explain_csv_row(
        out,
        [
            "custom-profile",
            &profile.name,
            &profile.name,
            profile.arch.as_str(),
            profile.extends.as_deref().unwrap_or(""),
            "",
            "",
            "",
            "",
            &features.join(";"),
            &profile.description,
        ],
    );
}

/// Renders a Markdown reference card for a single built-in feature or profile.
pub fn render_explain_markdown(target: ExplainTarget) -> String {
    let mut out = String::new();
    match target {
        ExplainTarget::Feature(feat) => {
            let info = feature_reference(feat);
            let _ = writeln!(
                out,
                "### ISA Feature: {} ({})\n",
                feat.label(),
                md_code_span(feat.id())
            );
            let _ = writeln!(out, "| Field | Value |");
            let _ = writeln!(out, "| --- | --- |");
            let _ = writeln!(out, "| Arch | `{}` |", info.arch.as_str());
            let _ = writeln!(out, "| Min Profile | {} |", md_code_span(info.min_profile));
            let _ = writeln!(out, "| Summary | {} |", md_cell_text(info.summary));
            let _ = writeln!(
                out,
                "| Instructions | {} |",
                md_code_span(info.instructions)
            );
            let _ = writeln!(out, "| CPUs | {} |", md_cell_text(info.cpu_examples));
            let _ = writeln!(
                out,
                "| GCC / Clang | {} (disable: {}) |",
                md_code_span(info.gcc_clang_enable),
                md_code_span(info.gcc_clang_disable)
            );
            let _ = writeln!(
                out,
                "| rustc | {} (disable: {}) |",
                md_code_span(info.rustc_enable),
                md_code_span(info.rustc_disable)
            );
        }
        ExplainTarget::Profile(profile) => {
            let info = profile_reference(profile);
            let aliases = profile.aliases();
            let allowed = profile.allowed_features();
            let added = profile_incremental_features(profile);
            let alias_cell = if aliases.is_empty() {
                "-".to_string()
            } else {
                aliases
                    .iter()
                    .map(|a| md_code_span(a))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let added_cell = if added.is_empty() {
                "none beyond previous profile".to_string()
            } else {
                added
                    .iter()
                    .map(|f| md_code_span(f.id()))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let feat_cell = allowed
                .iter()
                .map(|f| md_code_span(f.id()))
                .collect::<Vec<_>>()
                .join(", ");

            let _ = writeln!(out, "### Target Profile: {}\n", md_code_span(profile.id()));
            let _ = writeln!(out, "| Field | Value |");
            let _ = writeln!(out, "| --- | --- |");
            let _ = writeln!(out, "| Arch | `{}` |", info.arch.as_str());
            let _ = writeln!(out, "| Aliases | {alias_cell} |");
            let _ = writeln!(
                out,
                "| Description | {} |",
                md_cell_text(profile.description())
            );
            let _ = writeln!(out, "| Summary | {} |", md_cell_text(info.summary));
            let _ = writeln!(out, "| CPUs | {} |", md_cell_text(info.cpu_examples));
            let _ = writeln!(
                out,
                "| GCC / Clang | {} |",
                md_code_span(info.gcc_clang_flag)
            );
            let _ = writeln!(out, "| rustc | {} |", md_code_span(info.rustc_flag));
            let _ = writeln!(out, "| Adds | {added_cell} |");
            let _ = writeln!(out, "| Features ({}) | {feat_cell} |", allowed.len());
        }
    }
    out
}

/// Renders a Markdown reference card for a custom profile from `isa-audit.toml`.
pub fn render_explain_custom_profile_markdown(profile: &CustomProfile) -> String {
    let mut out = String::new();
    let allow_cell = if profile.allow.is_empty() {
        "-".to_string()
    } else {
        profile
            .allow
            .iter()
            .map(|f| md_code_span(f.id()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let forbid_cell = if profile.forbid.is_empty() {
        "-".to_string()
    } else {
        profile
            .forbid
            .iter()
            .map(|f| md_code_span(f.id()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let feat_cell = if profile.allowed_features.is_empty() {
        "-".to_string()
    } else {
        profile
            .allowed_features
            .iter()
            .map(|f| md_code_span(f.id()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let ext_cell = profile
        .extends
        .as_deref()
        .map(md_code_span)
        .unwrap_or_else(|| "-".to_string());

    let _ = writeln!(
        out,
        "### Custom Target Profile: {}\n",
        md_code_span(&profile.name)
    );
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(out, "| Arch | `{}` |", profile.arch.as_str());
    let _ = writeln!(out, "| Extends | {ext_cell} |");
    let _ = writeln!(
        out,
        "| Description | {} |",
        md_cell_text(&profile.description)
    );
    let _ = writeln!(out, "| Allow | {allow_cell} |");
    let _ = writeln!(out, "| Forbid | {forbid_cell} |");
    let _ = writeln!(
        out,
        "| Features ({}) | {feat_cell} |",
        profile.allowed_features.len()
    );
    out
}

/// Renders all built-in profiles and ISA features as Markdown tables.
pub fn render_explain_list_markdown() -> String {
    render_explain_list_markdown_with_custom(&[])
}

/// Renders built-in profiles, custom profiles, and ISA features as Markdown tables.
pub fn render_explain_list_markdown_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::with_capacity(16 * 1024);
    let _ = writeln!(out, "### isa-audit Explain Reference");

    let _ = writeln!(
        out,
        "\n#### Target Profiles ({})\n",
        TargetProfile::ALL.len()
    );
    let _ = writeln!(out, "| ID | Arch | GCC / Clang | rustc | Description |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for &p in TargetProfile::ALL {
        let info = profile_reference(p);
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} | {} |",
            md_code_span(p.id()),
            info.arch.as_str(),
            md_code_span(info.gcc_clang_flag),
            md_code_span(info.rustc_flag),
            md_cell_text(p.description())
        );
    }

    if !custom.is_empty() {
        let _ = writeln!(out, "\n#### Custom Profiles ({})\n", custom.len());
        let _ = writeln!(out, "| ID | Arch | Extends | Description |");
        let _ = writeln!(out, "| --- | --- | --- | --- |");
        for p in custom {
            let ext_cell = p
                .extends
                .as_deref()
                .map(md_code_span)
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} |",
                md_code_span(&p.name),
                p.arch.as_str(),
                ext_cell,
                md_cell_text(&p.description)
            );
        }
    }

    let _ = writeln!(out, "\n#### ISA Features ({})\n", IsaFeature::ALL.len());
    let _ = writeln!(
        out,
        "| ID | Arch | Min Profile | GCC / Clang | rustc | Summary |"
    );
    let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
    for &f in IsaFeature::ALL {
        let info = feature_reference(f);
        let _ = writeln!(
            out,
            "| {} | `{}` | {} | {} | {} | {} |",
            md_code_span(f.id()),
            info.arch.as_str(),
            md_code_span(info.min_profile),
            md_code_span(info.gcc_clang_enable),
            md_code_span(info.rustc_enable),
            md_cell_text(info.summary)
        );
    }
    out
}

/// Renders a single built-in feature or profile as strict RFC 4180 CSV.
pub fn render_explain_csv(target: ExplainTarget) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(EXPLAIN_CSV_HEADER);
    match target {
        ExplainTarget::Feature(feat) => append_feature_csv_row(&mut out, feat),
        ExplainTarget::Profile(profile) => append_profile_csv_row(&mut out, profile),
    }
    out
}

/// Renders a custom profile from `isa-audit.toml` as strict RFC 4180 CSV.
pub fn render_explain_custom_profile_csv(profile: &CustomProfile) -> String {
    let mut out = String::with_capacity(512);
    out.push_str(EXPLAIN_CSV_HEADER);
    append_custom_profile_csv_row(&mut out, profile);
    out
}

/// Renders all built-in profiles and ISA features as strict RFC 4180 CSV.
pub fn render_explain_list_csv() -> String {
    render_explain_list_csv_with_custom(&[])
}

/// Renders all built-in profiles, custom profiles, and ISA features as strict RFC 4180 CSV.
pub fn render_explain_list_csv_with_custom(custom: &[CustomProfile]) -> String {
    let mut out = String::with_capacity(16 * 1024);
    out.push_str(EXPLAIN_CSV_HEADER);
    for &p in TargetProfile::ALL {
        append_profile_csv_row(&mut out, p);
    }
    for p in custom {
        append_custom_profile_csv_row(&mut out, p);
    }
    for &f in IsaFeature::ALL {
        append_feature_csv_row(&mut out, f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_and_documents_every_feature_and_profile() {
        assert_eq!(IsaFeature::ALL.len(), 73);
        assert_eq!(TargetProfile::ALL.len(), 19);

        for &feat in IsaFeature::ALL {
            assert_eq!(
                resolve_explain_target(feat.id()).unwrap(),
                ExplainTarget::Feature(feat),
                "feature id '{}' must resolve to Feature",
                feat.id()
            );
            let info = feature_reference(feat);
            assert_eq!(info.arch, feat.arch());
            assert!(!info.cpu_examples.is_empty());
            assert!(!info.gcc_clang_enable.is_empty());
            assert!(!info.gcc_clang_disable.is_empty());
            assert!(!info.rustc_enable.is_empty());
            assert!(!info.rustc_disable.is_empty());
            assert!(!info.instructions.is_empty());
            assert!(!info.summary.is_empty());

            let txt = render_explain_text(ExplainTarget::Feature(feat));
            assert!(txt.contains(feat.id()));
            assert!(txt.contains(info.min_profile));
            assert!(!txt.contains('\u{2014}'));
            assert!(!txt.contains('\u{2013}'));

            let js = render_explain_json(ExplainTarget::Feature(feat));
            assert!(js.contains("\"kind\": \"feature\""));
            assert!(js.contains(&format!("\"id\": \"{}\"", feat.id())));
        }

        for &prof in TargetProfile::ALL {
            assert_eq!(
                resolve_explain_target(prof.id()).unwrap(),
                ExplainTarget::Profile(prof),
                "profile id '{}' must resolve to Profile",
                prof.id()
            );
            let info = profile_reference(prof);
            assert_eq!(info.arch, prof.arch());
            assert!(!info.cpu_examples.is_empty());
            assert!(!info.gcc_clang_flag.is_empty());
            assert!(!info.rustc_flag.is_empty());
            assert!(!info.summary.is_empty());

            let txt = render_explain_text(ExplainTarget::Profile(prof));
            assert!(txt.contains(prof.id()));
            assert!(!txt.contains('\u{2014}'));
            assert!(!txt.contains('\u{2013}'));

            let js = render_explain_json(ExplainTarget::Profile(prof));
            assert!(js.contains("\"kind\": \"profile\""));
            assert!(js.contains(&format!("\"id\": \"{}\"", prof.id())));
        }

        // Alias resolution and ambiguity handling:
        assert_eq!(
            resolve_explain_target("avx").unwrap(),
            ExplainTarget::Feature(IsaFeature::Avx)
        );
        assert_eq!(
            resolve_explain_target("sandybridge").unwrap(),
            ExplainTarget::Profile(TargetProfile::AvxNoFma)
        );
        assert_eq!(
            resolve_explain_target("graviton3").unwrap(),
            ExplainTarget::Profile(TargetProfile::NeoverseV1)
        );
        assert_eq!(
            resolve_explain_target("fma").unwrap(),
            ExplainTarget::Feature(IsaFeature::Fma3)
        );
        assert_eq!(
            resolve_explain_target("lse").unwrap(),
            ExplainTarget::Feature(IsaFeature::ArmLse)
        );
        assert_eq!(
            resolve_explain_target("rva22").unwrap(),
            ExplainTarget::Profile(TargetProfile::Rva22U64)
        );
        assert_eq!(
            resolve_explain_target("rva23").unwrap(),
            ExplainTarget::Profile(TargetProfile::Rva23U64)
        );
        assert_eq!(
            resolve_explain_target("zba").unwrap(),
            ExplainTarget::Feature(IsaFeature::RiscvZba)
        );
        assert_eq!(
            resolve_explain_target("rvv").unwrap(),
            ExplainTarget::Feature(IsaFeature::RiscvV)
        );
        assert_eq!(
            resolve_explain_target("zicond").unwrap(),
            ExplainTarget::Feature(IsaFeature::RiscvZicond)
        );
        assert_eq!(
            resolve_explain_target("zcb").unwrap(),
            ExplainTarget::Feature(IsaFeature::RiscvZcb)
        );
        assert!(resolve_explain_target("not_a_real_isa").is_err());
        assert!(resolve_explain_target("   ").is_err());

        let list_txt = render_explain_list_text();
        assert!(list_txt.contains("19 profiles, 73 features"));
        assert!(!list_txt.contains('\u{2014}'));
        assert!(!list_txt.contains('\u{2013}'));

        let list_json = render_explain_list_json();
        assert!(list_json.contains("\"mode\": \"explain-list\""));
        assert!(list_json.contains("\"id\": \"avx512fp16\""));
        assert!(list_json.contains("\"id\": \"neoverse-v2\""));
        assert!(list_json.contains("\"id\": \"rv-v\""));
        assert!(list_json.contains("\"id\": \"rva23u64\""));
    }

    #[test]
    fn renders_markdown_and_csv_for_features_profiles_custom_and_list() {
        let feat_md = render_explain_markdown(ExplainTarget::Feature(IsaFeature::Avx2));
        assert!(feat_md.contains("### ISA Feature: AVX2 (`avx2`)"));
        assert!(feat_md.contains("| GCC / Clang | `-mavx2` (disable: `-mno-avx2`) |"));
        assert!(!feat_md.contains('\u{2014}'));
        assert!(!feat_md.contains('\u{2013}'));

        let prof_md = render_explain_markdown(ExplainTarget::Profile(TargetProfile::X86_64V3));
        assert!(prof_md.contains("### Target Profile: `x86-64-v3`"));
        assert!(prof_md.contains("| Aliases | `v3`"));

        let custom = CustomProfile {
            name: "prod|edge".to_string(),
            arch: TargetArch::X86_64,
            extends: Some("x86-64-v2".to_string()),
            allow: BTreeSet::from([IsaFeature::Aes]),
            forbid: BTreeSet::new(),
            allowed_features: BTreeSet::from([IsaFeature::Baseline, IsaFeature::Aes]),
            description: "custom | edge\nprofile".to_string(),
        };
        let custom_md = render_explain_custom_profile_markdown(&custom);
        assert!(custom_md.contains("### Custom Target Profile: `prod\\|edge`"));
        assert!(custom_md.contains("| Description | custom \\| edge profile |"));

        let list_md = render_explain_list_markdown_with_custom(std::slice::from_ref(&custom));
        assert!(list_md.contains("#### Target Profiles (19)"));
        assert!(list_md.contains("#### Custom Profiles (1)"));
        assert!(list_md.contains("#### ISA Features (73)"));

        let feat_csv = render_explain_csv(ExplainTarget::Feature(IsaFeature::Avx2));
        assert!(feat_csv.starts_with(EXPLAIN_CSV_HEADER));
        assert!(feat_csv.contains("feature,avx2,AVX2,x86-64,x86-64-v3,"));

        let custom_csv = render_explain_custom_profile_csv(&custom);
        assert!(custom_csv
            .contains("custom-profile,prod|edge,prod|edge,x86-64,x86-64-v2,,,,,baseline;aes,"));
        assert!(custom_csv.contains("\"custom | edge\nprofile\""));

        let list_csv = render_explain_list_csv_with_custom(std::slice::from_ref(&custom));
        assert!(list_csv.contains("\"custom | edge\nprofile\""));
        assert_eq!(render_explain_list_csv().lines().count(), 1 + 19 + 73);
    }
}
