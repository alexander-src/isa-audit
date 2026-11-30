#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use isa_audit::analyzer::{audit_binary, diff_reports, AuditOptions};
use isa_audit::elf::ElfBinary;
use isa_audit::isa::{IsaFeature, TargetProfile};
use isa_audit::report::{render_json, render_sarif};

fn has_gxx() -> bool {
    Command::new("g++")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn compile_kernel(tag: &str, cpp_src: &str, flags: &[&str]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("isa_audit_gt_{}_{}", std::process::id(), tag));
    let _ = fs::create_dir_all(&dir);
    let src_path = dir.join("kernel.cpp");
    let obj_path = dir.join("kernel.o");
    fs::write(&src_path, cpp_src).expect("write test C++ source");

    let output = Command::new("g++")
        .arg("-c")
        .arg("-O2")
        .args(flags)
        .arg(&src_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("invoke g++");

    assert!(
        output.status.success(),
        "g++ failed for {tag}:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    obj_path
}

#[test]
fn gcc_ground_truth_verifies_avx_fma3_avx2_bmi_aes_and_popcnt() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth: g++ not available on PATH");
        return;
    }

    // 1. Baseline x86-64 (no AVX, no FMA)
    let baseline_src = r#"
extern "C" void baseline_add(const float* __restrict a, const float* __restrict b, float* __restrict c, int n) {
    for (int i = 0; i < n; ++i) c[i] = a[i] * b[i] + 1.0f;
}
"#;
    let obj = compile_kernel(
        "baseline",
        baseline_src,
        &["-mno-sse3", "-mno-avx", "-mno-fma", "-mno-bmi", "-mno-bmi2"],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "baseline.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V1.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert!(
        rep.passed(),
        "baseline binary should pass x86-64-v1, got findings: {:?}",
        rep.findings
    );

    // 2. AVX without FMA (--to-avx / Sandy Bridge verification target!)
    let avx_src = r#"
#include <immintrin.h>
extern "C" void avx_mul_add(const float* a, const float* b, const float* c, float* out) {
    __m256 va = _mm256_loadu_ps(a);
    __m256 vb = _mm256_loadu_ps(b);
    __m256 vc = _mm256_loadu_ps(c);
    __m256 prod = _mm256_mul_ps(va, vb);
    _mm256_storeu_ps(out, _mm256_add_ps(prod, vc));
}
"#;
    let obj = compile_kernel("avx_nofma", avx_src, &["-mavx", "-mno-avx2", "-mno-fma"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx_nofma.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::AvxNoFma.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Avx)
            .copied()
            .unwrap_or(0)
            > 0,
        "expected AVX instructions in avx_nofma.o"
    );
    assert_eq!(
        rep.feature_counts
            .get(&IsaFeature::Fma3)
            .copied()
            .unwrap_or(0),
        0,
        "avx_nofma.o must contain zero FMA3 instructions"
    );
    assert!(
        rep.passed(),
        "avx_nofma.o must pass avx-no-fma policy, got findings: {:?}",
        rep.findings
    );

    // 3. FMA3 kernel MUST fail avx-no-fma policy and attribute to `fma3_kernel`
    let fma_src = r#"
#include <immintrin.h>
extern "C" void fma3_kernel(const float* a, const float* b, const float* c, float* out) {
    __m256 va = _mm256_loadu_ps(a);
    __m256 vb = _mm256_loadu_ps(b);
    __m256 vc = _mm256_loadu_ps(c);
    _mm256_storeu_ps(out, _mm256_fmadd_ps(va, vb, vc));
}
"#;
    let obj = compile_kernel("fma3", fma_src, &["-mavx", "-mfma", "-mno-avx2"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "fma3.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::AvxNoFma.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed(), "fma3.o must FAIL avx-no-fma policy");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.feature == IsaFeature::Fma3 && f.symbol.as_deref() == Some("fma3_kernel")),
        "expected FMA3 finding attributed to fma3_kernel, got: {:?}",
        rep.findings
    );

    // Verify JSON & SARIF rendering include finding metadata cleanly
    let json = render_json(&rep);
    assert!(json.contains("\"fma3\"") && json.contains("\"fma3_kernel\""));
    let sarif = render_sarif(&rep);
    assert!(sarif.contains("\"version\": \"2.1.0\"") && sarif.contains("isa-audit/forbidden-fma3"));

    // 4. AVX2 integer kernel
    let avx2_src = r#"
#include <immintrin.h>
extern "C" void avx2_int_kernel(const int* a, const int* b, int* out) {
    __m256i va = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(a));
    __m256i vb = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out), _mm256_add_epi32(va, vb));
}
"#;
    let obj = compile_kernel("avx2", avx2_src, &["-mavx2", "-mno-fma"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let mut forbid = BTreeSet::new();
    forbid.insert(IsaFeature::Avx2);
    let rep = audit_binary(
        "avx2.o",
        &elf,
        &AuditOptions {
            forbidden: forbid,
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed(), "avx2.o must trigger forbidden AVX2");
    assert!(rep
        .findings
        .iter()
        .any(|f| f.feature == IsaFeature::Avx2 && f.symbol.as_deref() == Some("avx2_int_kernel")));

    // 5. BMI1 + BMI2
    let bmi_src = r#"
#include <x86intrin.h>
#include <cstdint>
extern "C" uint64_t bmi_kernel(uint64_t x, uint64_t y) {
    uint64_t a = _andn_u64(x, y);
    uint64_t b = _pext_u64(a, y);
    return b;
}
"#;
    let obj = compile_kernel("bmi", bmi_src, &["-mbmi", "-mbmi2", "-mno-avx"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary("bmi.o", &elf, &AuditOptions::default());
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Bmi1)
            .copied()
            .unwrap_or(0)
            > 0
    );
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Bmi2)
            .copied()
            .unwrap_or(0)
            > 0
    );

    // 6. AES-NI + POPCNT
    let crypto_src = r#"
#include <wmmintrin.h>
#include <nmmintrin.h>
#include <cstdint>
extern "C" uint64_t aes_popcnt_kernel(const __m128i* a, const __m128i* k, __m128i* out, uint64_t v) {
    *out = _mm_aesenc_si128(*a, *k);
    return static_cast<uint64_t>(_mm_popcnt_u64(v));
}
"#;
    let obj = compile_kernel("aes_popcnt", crypto_src, &["-maes", "-mpopcnt", "-mno-avx"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary("aes_popcnt.o", &elf, &AuditOptions::default());
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Aes)
            .copied()
            .unwrap_or(0)
            > 0
    );
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Popcnt)
            .copied()
            .unwrap_or(0)
            > 0
    );
}

#[test]
fn gcc_ground_truth_diff_tracks_fma3_lowering_and_regression() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth diff: g++ not available on PATH");
        return;
    }

    let kernel = r#"
extern "C" void saxpy(const float* __restrict a, const float* __restrict b, float* __restrict out, int n) {
    for (int i = 0; i < n; ++i) out[i] = a[i] * b[i] + out[i];
}
"#;
    let obj_avx = compile_kernel("diff_avx", kernel, &["-mavx", "-mno-avx2", "-mno-fma"]);
    let obj_fma = compile_kernel("diff_fma", kernel, &["-mavx", "-mfma", "-mno-avx2"]);

    let raw_avx = fs::read(&obj_avx).unwrap();
    let raw_fma = fs::read(&obj_fma).unwrap();
    let elf_avx = ElfBinary::parse(&raw_avx).unwrap();
    let elf_fma = ElfBinary::parse(&raw_fma).unwrap();

    let rep_avx = audit_binary("saxpy_avx.o", &elf_avx, &AuditOptions::default());
    let rep_fma = audit_binary("saxpy_fma.o", &elf_fma, &AuditOptions::default());

    let reg = diff_reports(&rep_avx, &rep_fma);
    assert!(reg.has_regression());
    assert!(reg.added_features.contains(&IsaFeature::Fma3));

    let lowered = diff_reports(&rep_fma, &rep_avx);
    assert!(!lowered.has_regression());
    assert!(lowered.removed_features.contains(&IsaFeature::Fma3));
}

#[test]
fn gcc_ground_truth_verifies_sha_ni_vaes_and_vpclmulqdq() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth crypto extensions: g++ not available on PATH");
        return;
    }

    let sha_src = r#"
#include <immintrin.h>
extern "C" void sha_kernel(const __m128i* a, const __m128i* b, const __m128i* c, __m128i* out) {
    __m128i r = _mm_sha256rnds2_epu32(*a, *b, *c);
    r = _mm_sha256msg1_epu32(r, *b);
    *out = _mm_sha1rnds4_epu32(r, *c, 0);
}
"#;
    let obj = compile_kernel("sha", sha_src, &["-msha", "-mno-avx"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "sha.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V3.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed(), "sha.o must fail x86-64-v3 policy");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Sha)
            .copied()
            .unwrap_or(0)
            >= 3,
        "expected >= 3 SHA-NI instructions, got {:?}",
        rep.feature_counts
    );
    assert!(rep
        .findings
        .iter()
        .any(|f| f.feature == IsaFeature::Sha && f.symbol.as_deref() == Some("sha_kernel")));

    let vaes_src = r#"
#include <immintrin.h>
extern "C" void vaes_vpclmul_kernel(const __m256i* a, const __m256i* b, __m256i* out) {
    __m256i x = _mm256_aesenc_epi128(*a, *b);
    *out = _mm256_clmulepi64_epi128(x, *b, 0x00);
}
"#;
    let obj = compile_kernel(
        "vaes_vpclmul",
        vaes_src,
        &["-mavx2", "-mvaes", "-mvpclmulqdq"],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "vaes_vpclmul.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V3.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed(), "vaes_vpclmul.o must fail x86-64-v3 policy");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Vaes)
            .copied()
            .unwrap_or(0)
            > 0,
        "expected VAES instructions, got {:?}",
        rep.feature_counts
    );
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Vpclmulqdq)
            .copied()
            .unwrap_or(0)
            > 0,
        "expected VPCLMULQDQ instructions, got {:?}",
        rep.feature_counts
    );
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::Vaes && f.symbol.as_deref() == Some("vaes_vpclmul_kernel")
    }));
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::Vpclmulqdq && f.symbol.as_deref() == Some("vaes_vpclmul_kernel")
    }));
}

#[test]
fn gcc_ground_truth_verifies_avx2_shuffles_blendvb_opmask_and_evex_scalar_bw() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth avx2/avx512: g++ not available on PATH");
        return;
    }

    // 1. 256-bit vpshufhw, vpshuflw, and vpblendvb must all classify as AVX2
    let avx2_shuf_src = r#"
#include <immintrin.h>
extern "C" void shufhw_256(const __m256i* a, __m256i* out) {
    *out = _mm256_shufflehi_epi16(*a, 0x1b);
}
extern "C" void shuflw_256(const __m256i* a, __m256i* out) {
    *out = _mm256_shufflelo_epi16(*a, 0x1b);
}
extern "C" void blendvb_256(const __m256i* a, const __m256i* b, const __m256i* m, __m256i* out) {
    __m256i va = _mm256_loadu_si256(a);
    __m256i vb = _mm256_loadu_si256(b);
    __m256i vm = _mm256_loadu_si256(m);
    _mm256_storeu_si256(out, _mm256_blendv_epi8(va, vb, vm));
}
"#;
    let obj = compile_kernel("avx2_shuf_blend", avx2_shuf_src, &["-mavx2", "-mno-fma"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx2_shuf_blend.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::AvxNoFma.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(
        !rep.passed(),
        "avx2_shuf_blend.o must fail avx-no-fma policy"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.feature == IsaFeature::Avx2
                && f.mnemonic == "vpshufhw"
                && f.symbol.as_deref() == Some("shufhw_256")
        }),
        "expected vpshufhw AVX2 finding in shufhw_256, got: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.feature == IsaFeature::Avx2
                && f.mnemonic == "vpshuflw"
                && f.symbol.as_deref() == Some("shuflw_256")
        }),
        "expected vpshuflw AVX2 finding in shuflw_256, got: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.feature == IsaFeature::Avx2
                && f.mnemonic == "vpblendvb"
                && f.symbol.as_deref() == Some("blendvb_256")
        }),
        "expected vpblendvb AVX2 finding in blendvb_256, got: {:?}",
        rep.findings
    );

    // 2. AVX-512F opmask + EVEX scalar FP must classify as Avx512F (zero Avx512Vl/Bw/Dq)
    let avx512f_scalar_src = r#"
#include <immintrin.h>
extern "C" void avx512f_scalar_and_mask(const float* a, const float* b, float* out, __mmask16 m1, __mmask16 m2) {
    __mmask16 m = _mm512_kand(m1, m2);
    __m128 va = _mm_load_ss(a);
    __m128 vb = _mm_load_ss(b);
    __m128 vr = _mm_mask_add_ss(va, static_cast<__mmask8>(m), va, vb);
    _mm_store_ss(out, vr);
}
"#;
    let obj = compile_kernel(
        "avx512f_scalar",
        avx512f_scalar_src,
        &[
            "-mavx512f",
            "-mno-avx512vl",
            "-mno-avx512bw",
            "-mno-avx512dq",
        ],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx512f_scalar.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V3.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "avx512f_scalar.o must fail x86-64-v3 policy");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Avx512F)
            .copied()
            .unwrap_or(0)
            >= 4,
        "expected kmovw/kandw + EVEX vaddss counted as Avx512F, got {:?}",
        rep.feature_counts
    );
    assert_eq!(
        rep.feature_counts
            .get(&IsaFeature::Avx512Vl)
            .copied()
            .unwrap_or(0),
        0,
        "scalar EVEX vaddss must not be misclassified as Avx512Vl: {:?}",
        rep.findings
    );
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::Avx512F
            && f.mnemonic == "avx512f-scalar"
            && f.symbol.as_deref() == Some("avx512f_scalar_and_mask")
    }));

    // 3. 512-bit AVX-512BW (kmovq/kandq + vmovdqu8/vpaddb/vpsubw/vpcmpeqb) -> Avx512Bw (zero Avx512Vl/Dq)
    let avx512bw_src = r#"
#include <immintrin.h>
extern "C" __mmask64 avx512bw_kernel(const void* a, const void* b, void* out, __mmask64 m1, __mmask64 m2) {
    __mmask64 m = _kand_mask64(m1, m2);
    __m512i va = _mm512_maskz_loadu_epi8(m, a);
    __m512i vb = _mm512_loadu_si512(b);
    __m512i s = _mm512_add_epi8(va, vb);
    __m512i d = _mm512_sub_epi16(s, vb);
    _mm512_mask_storeu_epi8(out, m, d);
    return _mm512_cmpeq_epi8_mask(d, vb);
}
"#;
    let obj = compile_kernel(
        "avx512bw",
        avx512bw_src,
        &["-mavx512f", "-mavx512bw", "-mno-avx512vl", "-mno-avx512dq"],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx512bw.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V3.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "avx512bw.o must fail x86-64-v3 policy");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Avx512Bw)
            .copied()
            .unwrap_or(0)
            >= 8,
        "expected >= 8 Avx512Bw ops (kmovq/kandq + byte/word EVEX), got {:?}",
        rep.feature_counts
    );
    assert_eq!(
        rep.feature_counts
            .get(&IsaFeature::Avx512Dq)
            .copied()
            .unwrap_or(0),
        0,
        "512-bit BW kernel must not report false Avx512Dq: {:?}",
        rep.findings
    );
    assert_eq!(
        rep.feature_counts
            .get(&IsaFeature::Avx512Vl)
            .copied()
            .unwrap_or(0),
        0,
        "512-bit BW kernel must not report false Avx512Vl: {:?}",
        rep.findings
    );

    // 4. AVX-512DQ VEX opmask-only kernel (kmovb/kandb/kshiftlb/kaddb) -> Avx512Dq (zero plain Avx)
    let avx512dq_mask_src = r#"
#include <immintrin.h>
extern "C" __mmask8 avx512dq_mask_kernel(__mmask8 m1, __mmask8 m2) {
    __mmask8 a = _kand_mask8(m1, m2);
    __mmask8 b = _kshiftli_mask8(a, 1);
    return _kadd_mask8(a, b);
}
"#;
    let obj = compile_kernel(
        "avx512dq_mask",
        avx512dq_mask_src,
        &["-mavx512f", "-mavx512dq", "-mno-avx512vl", "-mno-avx512bw"],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx512dq_mask.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V3.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "avx512dq_mask.o must fail x86-64-v3 policy");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::Avx512Dq)
            .copied()
            .unwrap_or(0)
            >= 5,
        "expected kmovb/kandb/kshiftlb/kaddb counted as Avx512Dq, got {:?}",
        rep.feature_counts
    );
    assert_eq!(
        rep.feature_counts
            .get(&IsaFeature::Avx)
            .copied()
            .unwrap_or(0),
        0,
        "opmask-only kernel must not misclassify opmask ops as plain Avx: {:?}",
        rep.feature_counts
    );
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::Avx512Dq
            && f.mnemonic == "kshiftlb"
            && f.symbol.as_deref() == Some("avx512dq_mask_kernel")
    }));

    // 5. MOVBE load compiled with -mmovbe still classifies cleanly under tightened prefix/ModRM check
    let movbe_src = r#"
#include <cstdint>
extern "C" uint32_t movbe_load_kernel(const uint32_t* p) {
    return __builtin_bswap32(*p);
}
"#;
    let obj = compile_kernel("movbe", movbe_src, &["-mmovbe", "-mno-avx"]);
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "movbe.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V2.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "movbe.o must fail x86-64-v2 policy");
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::Movbe && f.symbol.as_deref() == Some("movbe_load_kernel")
    }));
}

#[test]
fn gcc_ground_truth_verifies_rdrand_rdseed_rdpid_and_avx_vnni() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth rdrand/rdseed/rdpid/avx-vnni: g++ not available");
        return;
    }

    // 1. RDRAND + RDSEED + RDPID compiled via real g++ intrinsics
    let rng_pid_src = r#"
#include <immintrin.h>
#include <cstdint>
extern "C" uint64_t rng_and_pid_kernel(unsigned long long* out_rand, unsigned long long* out_seed) {
    unsigned long long a = 0, b = 0;
    _rdrand64_step(&a);
    _rdseed64_step(&b);
    *out_rand = a;
    *out_seed = b;
    return _rdpid_u32();
}
"#;
    let obj = compile_kernel(
        "rng_pid",
        rng_pid_src,
        &["-mrdrnd", "-mrdseed", "-mrdpid", "-mno-avx"],
    );
    let data = fs::read(&obj).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "rng_pid.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V4.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "rng_pid.o must fail x86-64-v4 policy");
    assert_eq!(rep.min_profile, "icelake");
    for (feat, mn) in [
        (IsaFeature::Rdrand, "rdrand"),
        (IsaFeature::Rdseed, "rdseed"),
        (IsaFeature::Rdpid, "rdpid"),
    ] {
        assert!(
            rep.findings.iter().any(|f| {
                f.feature == feat
                    && f.mnemonic == mn
                    && f.symbol.as_deref() == Some("rng_and_pid_kernel")
            }),
            "expected {feat} ({mn}) finding in rng_and_pid_kernel, got: {:?}",
            rep.findings
        );
    }

    // 2. AVX-VNNI via g++ -mavxvnni (or as --64 fallback on older compilers)
    let dir = std::env::temp_dir().join(format!("isa_audit_gt_{}_avx_vnni", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let vnni_src = r#"
#include <immintrin.h>
extern "C" void avx_vnni_kernel(const __m256i* acc, const __m256i* a, const __m256i* b, __m256i* out) {
    __m256i r = _mm256_dpbusd_avx_epi32(*acc, *a, *b);
    r = _mm256_dpwssd_avx_epi32(r, *a, *b);
    *out = r;
}
"#;
    let cpp_path = dir.join("kernel.cpp");
    let obj_path = dir.join("kernel.o");
    fs::write(&cpp_path, vnni_src).expect("write avx_vnni C++ source");

    let gxx_out = Command::new("g++")
        .args(["-c", "-O2", "-mavx2", "-mavxvnni", "-mno-avx512f"])
        .arg(&cpp_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("invoke g++ for avx_vnni");

    if !gxx_out.status.success() {
        let asm_path = dir.join("kernel.s");
        let asm_src = r#"
.text
.globl avx_vnni_kernel
.type avx_vnni_kernel, @function
avx_vnni_kernel:
    {vex} vpdpbusd %ymm2, %ymm1, %ymm0
    {vex} vpdpwssd %ymm2, %ymm1, %ymm0
    ret
.size avx_vnni_kernel, .-avx_vnni_kernel
"#;
        fs::write(&asm_path, asm_src).expect("write avx_vnni asm fallback");
        let as_out = Command::new("as")
            .args(["--64"])
            .arg(&asm_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .expect("invoke as for avx_vnni");
        assert!(
            as_out.status.success(),
            "neither g++ -mavxvnni nor as --64 succeeded:\n{}\n{}",
            String::from_utf8_lossy(&gxx_out.stderr),
            String::from_utf8_lossy(&as_out.stderr)
        );
    }

    let data = fs::read(&obj_path).unwrap();
    let elf = ElfBinary::parse(&data).unwrap();
    let rep = audit_binary(
        "avx_vnni.o",
        &elf,
        &AuditOptions {
            forbidden: TargetProfile::X86_64V4.forbidden_features(),
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0, "expected zero invalid decode steps");
    assert!(!rep.passed(), "avx_vnni.o must fail x86-64-v4 policy");
    assert_eq!(rep.min_profile, "zen5");
    assert!(
        rep.feature_counts
            .get(&IsaFeature::AvxVnni)
            .copied()
            .unwrap_or(0)
            >= 2,
        "expected >= 2 AVX-VNNI instructions, got {:?}",
        rep.feature_counts
    );
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::AvxVnni
            && f.mnemonic == "vpdpbusd"
            && f.symbol.as_deref() == Some("avx_vnni_kernel")
    }));
    assert!(rep.findings.iter().any(|f| {
        f.feature == IsaFeature::AvxVnni
            && f.mnemonic == "vpdpwssd"
            && f.symbol.as_deref() == Some("avx_vnni_kernel")
    }));
}

fn try_compile_kernel(tag: &str, cpp_src: &str, flags: &[&str]) -> Option<PathBuf> {
    let dir = std::env::temp_dir().join(format!("isa_audit_gt_{}_{}", std::process::id(), tag));
    let _ = fs::create_dir_all(&dir);
    let src_path = dir.join("kernel.cpp");
    let obj_path = dir.join("kernel.o");
    fs::write(&src_path, cpp_src).expect("write test C++ source");

    let output = Command::new("g++")
        .arg("-c")
        .arg("-O2")
        .args(flags)
        .arg(&src_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .expect("invoke g++");

    if output.status.success() {
        Some(obj_path)
    } else {
        eprintln!(
            "skipping {tag}: g++ did not accept {:?}: {}",
            flags,
            String::from_utf8_lossy(&output.stderr)
        );
        None
    }
}

#[test]
fn gcc_ground_truth_verifies_post_v4_avx512_gfni_and_server_profiles() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth post-v4: g++ not available on PATH");
        return;
    }

    // 1. AVX-512VNNI: fails x86-64-v4, passes icelake
    let vnni_src = r#"
#include <immintrin.h>
extern "C" void avx512_vnni_kernel(const __m512i* acc, const __m512i* a, const __m512i* b, __m512i* out) {
    __m512i r = _mm512_dpbusd_epi32(*acc, *a, *b);
    r = _mm512_dpwssd_epi32(r, *a, *b);
    *out = r;
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_vnni", vnni_src, &["-mavx512f", "-mavx512vnni"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_vnni.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_vnni.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Vnni)
                .copied()
                .unwrap_or(0)
                >= 2
        );
        let rep_icl = audit_binary(
            "avx512_vnni.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_vnni.o must pass icelake");
    }

    // 2. AVX-512VBMI: fails x86-64-v4, passes icelake
    let vbmi_src = r#"
#include <immintrin.h>
extern "C" void avx512_vbmi_kernel(const __m512i* a, const __m512i* b, const __m512i* c, __m512i* out) {
    __m512i p = _mm512_permutexvar_epi8(*a, *b);
    __m512i q = _mm512_permutex2var_epi8(p, *a, *c);
    *out = _mm512_multishift_epi64_epi8(q, *b);
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_vbmi", vbmi_src, &["-mavx512f", "-mavx512vbmi"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_vbmi.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_vbmi.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Vbmi)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_icl = audit_binary(
            "avx512_vbmi.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_vbmi.o must pass icelake");
    }

    // 3. AVX-512BITALG: fails x86-64-v4, passes icelake
    let bitalg_src = r#"
#include <immintrin.h>
extern "C" __mmask64 avx512_bitalg_kernel(const __m512i* a, const __m512i* b, __m512i* out) {
    __m512i p = _mm512_popcnt_epi8(*a);
    p = _mm512_popcnt_epi16(p);
    *out = p;
    return _mm512_bitshuffle_epi64_mask(p, *b);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx512_bitalg",
        bitalg_src,
        &["-mavx512f", "-mavx512bw", "-mavx512bitalg"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_bitalg.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_bitalg.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Bitalg)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_icl = audit_binary(
            "avx512_bitalg.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_bitalg.o must pass icelake");
    }

    // 4. AVX-512VPOPCNTDQ: fails x86-64-v4, passes icelake
    let vpopcnt_src = r#"
#include <immintrin.h>
extern "C" void avx512_vpopcntdq_kernel(const __m512i* a, __m512i* out1, __m512i* out2) {
    *out1 = _mm512_popcnt_epi32(*a);
    *out2 = _mm512_popcnt_epi64(*a);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx512_vpopcntdq",
        vpopcnt_src,
        &["-mavx512f", "-mavx512vpopcntdq"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_vpopcntdq.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_vpopcntdq.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Vpopcntdq)
                .copied()
                .unwrap_or(0)
                >= 2
        );
        let rep_icl = audit_binary(
            "avx512_vpopcntdq.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_vpopcntdq.o must pass icelake");
    }

    // 5. AVX-512IFMA: fails x86-64-v4, passes icelake
    let ifma_src = r#"
#include <immintrin.h>
extern "C" void avx512_ifma_kernel(const __m512i* acc, const __m512i* a, const __m512i* b, __m512i* out) {
    __m512i r = _mm512_madd52lo_epu64(*acc, *a, *b);
    *out = _mm512_madd52hi_epu64(r, *a, *b);
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_ifma", ifma_src, &["-mavx512f", "-mavx512ifma"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_ifma.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_ifma.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Ifma)
                .copied()
                .unwrap_or(0)
                >= 2
        );
        let rep_icl = audit_binary(
            "avx512_ifma.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_ifma.o must pass icelake");
    }

    // 6. GFNI (legacy SSE, VEX, and EVEX): fails x86-64-v4, passes icelake
    let gfni_sse_src = r#"
#include <immintrin.h>
extern "C" void gfni_sse_kernel(const __m128i* a, const __m128i* b, __m128i* out) {
    __m128i r = _mm_gf2p8mul_epi8(*a, *b);
    r = _mm_gf2p8affine_epi64_epi8(r, *b, 1);
    *out = _mm_gf2p8affineinv_epi64_epi8(r, *b, 1);
}
"#;
    if let Some(obj) = try_compile_kernel("gfni_sse", gfni_sse_src, &["-mgfni", "-mno-avx"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "gfni_sse.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "gfni_sse.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Gfni)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_icl = audit_binary(
            "gfni_sse.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "gfni_sse.o must pass icelake");
    }

    let gfni_vex_src = r#"
#include <immintrin.h>
extern "C" void gfni_vex_kernel(const __m256i* a, const __m256i* b, __m256i* out) {
    __m256i r = _mm256_gf2p8mul_epi8(*a, *b);
    r = _mm256_gf2p8affine_epi64_epi8(r, *b, 1);
    *out = _mm256_gf2p8affineinv_epi64_epi8(r, *b, 1);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "gfni_vex",
        gfni_vex_src,
        &["-mgfni", "-mavx", "-mno-avx512f"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "gfni_vex.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "gfni_vex.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Gfni)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_icl = audit_binary(
            "gfni_vex.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "gfni_vex.o must pass icelake");
    }

    let gfni_evex_src = r#"
#include <immintrin.h>
extern "C" void gfni_evex_kernel(const __m512i* a, const __m512i* b, __m512i* out) {
    __m512i r = _mm512_gf2p8mul_epi8(*a, *b);
    r = _mm512_gf2p8affine_epi64_epi8(r, *b, 1);
    *out = _mm512_gf2p8affineinv_epi64_epi8(r, *b, 1);
}
"#;
    if let Some(obj) = try_compile_kernel("gfni_evex", gfni_evex_src, &["-mgfni", "-mavx512f"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "gfni_evex.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "gfni_evex.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Gfni)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_icl = audit_binary(
            "gfni_evex.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "gfni_evex.o must pass icelake");
    }

    // 7. AVX-512BF16: fails x86-64-v4 and icelake, passes zen4
    let bf16_src = r#"
#include <immintrin.h>
extern "C" void avx512_bf16_kernel(const __m512* a, const __m512* b, __m512* acc, __m256bh* out_bh) {
    __m512bh packed = _mm512_cvtne2ps_pbh(*a, *b);
    *acc = _mm512_dpbf16_ps(*acc, packed, packed);
    *out_bh = _mm512_cvtneps_pbh(*acc);
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_bf16", bf16_src, &["-mavx512f", "-mavx512bf16"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_icl = audit_binary(
            "avx512_bf16.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_icl.invalid_steps, 0);
        assert!(!rep_icl.passed(), "avx512_bf16.o must fail icelake");
        assert_eq!(rep_icl.min_profile, "zen4");
        assert!(
            rep_icl
                .feature_counts
                .get(&IsaFeature::Avx512Bf16)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_zen4 = audit_binary(
            "avx512_bf16.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Zen4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_zen4.passed(), "avx512_bf16.o must pass zen4");
    }

    // 8. AVX-512FP16: fails x86-64-v4, icelake, and zen4; passes sapphirerapids
    let fp16_src = r#"
#include <immintrin.h>
extern "C" __mmask32 avx512_fp16_kernel(const __m512h* a, const __m512h* b, const __m512h* c, __m512h* out) {
    __m512h s = _mm512_add_ph(*a, *b);
    __m512h r = _mm512_fmadd_ph(s, *b, *c);
    *out = r;
    return _mm512_cmp_ph_mask(r, *c, _CMP_GT_OQ);
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_fp16", fp16_src, &["-mavx512f", "-mavx512fp16"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_zen4 = audit_binary(
            "avx512_fp16.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Zen4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_zen4.invalid_steps, 0);
        assert!(!rep_zen4.passed(), "avx512_fp16.o must fail zen4");
        assert_eq!(rep_zen4.min_profile, "sapphirerapids");
        assert!(
            rep_zen4
                .feature_counts
                .get(&IsaFeature::Avx512Fp16)
                .copied()
                .unwrap_or(0)
                >= 3
        );
        let rep_spr = audit_binary(
            "avx512_fp16.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_spr.passed(), "avx512_fp16.o must pass sapphirerapids");
    }
}

#[test]
fn gcc_ground_truth_verifies_cx16_fsgsbase_cd_vbmi2_scalar_fp16_and_modern_vex() {
    if !has_gxx() {
        eprintln!("skipping gcc_ground_truth modern x86: g++ not available on PATH");
        return;
    }

    // 1. CMPXCHG16B (-mcx16): fails x86-64-v1, passes x86-64-v2
    let cx16_src = r#"
extern "C" bool cas128_kernel(__int128* ptr, __int128 oldv, __int128 newv) {
    return __sync_bool_compare_and_swap(ptr, oldv, newv);
}
"#;
    if let Some(obj) = try_compile_kernel("cmpxchg16b", cx16_src, &["-mcx16", "-mno-avx"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v1 = audit_binary(
            "cmpxchg16b.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V1.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v1.invalid_steps, 0);
        assert!(!rep_v1.passed(), "cmpxchg16b.o must fail x86-64-v1");
        assert_eq!(rep_v1.min_profile, "x86-64-v2");
        assert!(
            rep_v1
                .feature_counts
                .get(&IsaFeature::Cmpxchg16b)
                .copied()
                .unwrap_or(0)
                >= 1
        );
        let rep_v2 = audit_binary(
            "cmpxchg16b.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V2.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_v2.passed(), "cmpxchg16b.o must pass x86-64-v2");
    }

    // 2. FSGSBASE (-mfsgsbase): fails x86-64-v4, passes icelake
    let fsgs_src = r#"
#include <immintrin.h>
#include <cstdint>
extern "C" uint64_t fsgsbase_kernel(uint64_t v) {
    uint64_t a = _readfsbase_u64();
    uint64_t b = _readgsbase_u64();
    _writefsbase_u64(v);
    _writegsbase_u64(a ^ b);
    return a + b;
}
"#;
    if let Some(obj) = try_compile_kernel("fsgsbase", fsgs_src, &["-mfsgsbase", "-mno-avx"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "fsgsbase.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "fsgsbase.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Fsgsbase)
                .copied()
                .unwrap_or(0)
                >= 4
        );
        let rep_icl = audit_binary(
            "fsgsbase.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "fsgsbase.o must pass icelake");
    }

    // 3. AVX-512CD (-mavx512cd): fails x86-64-v3, passes x86-64-v4
    let cd_src = r#"
#include <immintrin.h>
extern "C" void avx512_cd_kernel(const __m512i* a, __m512i* out1, __m512i* out2) {
    *out1 = _mm512_lzcnt_epi32(*a);
    *out2 = _mm512_conflict_epi64(*a);
}
"#;
    if let Some(obj) = try_compile_kernel("avx512_cd", cd_src, &["-mavx512f", "-mavx512cd"]) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v3 = audit_binary(
            "avx512_cd.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V3.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v3.invalid_steps, 0);
        assert!(!rep_v3.passed(), "avx512_cd.o must fail x86-64-v3");
        assert_eq!(rep_v3.min_profile, "x86-64-v4");
        assert!(
            rep_v3
                .feature_counts
                .get(&IsaFeature::Avx512Cd)
                .copied()
                .unwrap_or(0)
                >= 2
        );
        let rep_v4 = audit_binary(
            "avx512_cd.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_v4.passed(), "avx512_cd.o must pass x86-64-v4");
    }

    // 4. AVX-512VBMI2 (-mavx512vbmi2): fails x86-64-v4, passes icelake
    let vbmi2_src = r#"
#include <immintrin.h>
extern "C" void avx512_vbmi2_kernel(const __m512i* a, const __m512i* b, __m512i* out, __mmask64 m) {
    __m512i e = _mm512_maskz_expand_epi8(m, *a);
    __m512i c = _mm512_maskz_compress_epi8(m, e);
    __m512i s = _mm512_shldi_epi32(c, *b, 3);
    *out = _mm512_shrdv_epi64(s, *b, *a);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx512_vbmi2",
        vbmi2_src,
        &["-mavx512f", "-mavx512bw", "-mavx512vbmi2"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_v4 = audit_binary(
            "avx512_vbmi2.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::X86_64V4.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_v4.invalid_steps, 0);
        assert!(!rep_v4.passed(), "avx512_vbmi2.o must fail x86-64-v4");
        assert_eq!(rep_v4.min_profile, "icelake");
        assert!(
            rep_v4
                .feature_counts
                .get(&IsaFeature::Avx512Vbmi2)
                .copied()
                .unwrap_or(0)
                >= 4
        );
        let rep_icl = audit_binary(
            "avx512_vbmi2.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Icelake.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(rep_icl.passed(), "avx512_vbmi2.o must pass icelake");
    }

    // 5. Scalar AVX-512FP16 Map 3 ops: fails zen5, passes sapphirerapids, zero false Avx512Vl
    let scalar_fp16_src = r#"
#include <immintrin.h>
extern "C" __mmask8 scalar_fp16_map3_kernel(__m128h a, __m128h b, __m128h* out) {
    __m128h r = _mm_roundscale_sh(a, b, 0);
    r = _mm_getmant_sh(r, b, _MM_MANT_NORM_1_2, _MM_MANT_SIGN_src);
    r = _mm_reduce_sh(r, b, 0);
    *out = r;
    return _mm_fpclass_sh_mask(r, 1) ^ _mm_cmp_sh_mask(r, b, _CMP_EQ_OQ);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "scalar_fp16_map3",
        scalar_fp16_src,
        &["-mavx512f", "-mavx512fp16"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep_zen5 = audit_binary(
            "scalar_fp16_map3.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::Zen5.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep_zen5.invalid_steps, 0);
        assert!(!rep_zen5.passed(), "scalar_fp16_map3.o must fail zen5");
        assert_eq!(rep_zen5.min_profile, "sapphirerapids");
        assert!(
            rep_zen5
                .feature_counts
                .get(&IsaFeature::Avx512Fp16)
                .copied()
                .unwrap_or(0)
                >= 5
        );
        assert_eq!(
            rep_zen5
                .feature_counts
                .get(&IsaFeature::Avx512Vl)
                .copied()
                .unwrap_or(0),
            0,
            "scalar FP16 Map 3 ops must not fall through to Avx512Vl"
        );
        let rep_spr = audit_binary(
            "scalar_fp16_map3.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert!(
            rep_spr.passed(),
            "scalar_fp16_map3.o must pass sapphirerapids"
        );
    }

    // 6. AVX-IFMA (-mavxifma): fails sapphirerapids, infers custom
    let avx_ifma_src = r#"
#include <immintrin.h>
extern "C" void avx_ifma_kernel(const __m256i* acc, const __m256i* a, const __m256i* b, __m256i* out) {
    __m256i r = _mm256_madd52lo_avx_epu64(*acc, *a, *b);
    *out = _mm256_madd52hi_avx_epu64(r, *a, *b);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx_ifma",
        avx_ifma_src,
        &["-mavx2", "-mavxifma", "-mno-avx512f"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep = audit_binary(
            "avx_ifma.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.invalid_steps, 0);
        assert!(!rep.passed(), "avx_ifma.o must fail sapphirerapids");
        assert_eq!(rep.min_profile, "custom");
        assert!(
            rep.feature_counts
                .get(&IsaFeature::AvxIfma)
                .copied()
                .unwrap_or(0)
                >= 2
        );
    }

    // 7. AVX-VNNI-INT8 (-mavxvnniint8): fails sapphirerapids, infers custom
    let vnni8_src = r#"
#include <immintrin.h>
extern "C" void avx_vnni_int8_kernel(const __m256i* acc, const __m256i* a, const __m256i* b, __m256i* out) {
    __m256i r = _mm256_dpbssd_epi32(*acc, *a, *b);
    r = _mm256_dpbsud_epi32(r, *a, *b);
    *out = _mm256_dpbuud_epi32(r, *a, *b);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx_vnni_int8",
        vnni8_src,
        &["-mavx2", "-mavxvnniint8", "-mno-avx512f"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep = audit_binary(
            "avx_vnni_int8.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.invalid_steps, 0);
        assert!(!rep.passed(), "avx_vnni_int8.o must fail sapphirerapids");
        assert_eq!(rep.min_profile, "custom");
        assert!(
            rep.feature_counts
                .get(&IsaFeature::AvxVnniInt8)
                .copied()
                .unwrap_or(0)
                >= 3
        );
    }

    // 8. AVX-NE-CONVERT (-mavxneconvert): fails sapphirerapids, infers custom
    let neconv_src = r#"
#include <immintrin.h>
extern "C" void avx_ne_convert_kernel(const void* p, const __m256i* v, __m256* out_f, __m128bh* out_bh) {
    __m256 a = _mm256_bcstnebf16_ps(p);
    __m256 b = _mm256_cvtneebf16_ps(reinterpret_cast<const __m256bh*>(v));
    __m256 c = _mm256_add_ps(a, b);
    *out_f = c;
    *out_bh = _mm256_cvtneps_avx_pbh(c);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "avx_ne_convert",
        neconv_src,
        &["-mavx2", "-mavxneconvert", "-mno-avx512f"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep = audit_binary(
            "avx_ne_convert.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.invalid_steps, 0);
        assert!(!rep.passed(), "avx_ne_convert.o must fail sapphirerapids");
        assert_eq!(rep.min_profile, "custom");
        assert!(
            rep.feature_counts
                .get(&IsaFeature::AvxNeConvert)
                .copied()
                .unwrap_or(0)
                >= 3
        );
    }

    // 9. SHA512 (-msha512): fails sapphirerapids, infers custom
    let sha512_src = r#"
#include <immintrin.h>
extern "C" void sha512_kernel(const __m256i* a, const __m256i* b, const __m128i* c, __m256i* out) {
    __m256i r = _mm256_sha512msg1_epi64(*a, *c);
    r = _mm256_sha512msg2_epi64(r, *b);
    *out = _mm256_sha512rnds2_epi64(r, *b, *c);
}
"#;
    if let Some(obj) = try_compile_kernel(
        "sha512",
        sha512_src,
        &["-mavx2", "-msha512", "-mno-avx512f"],
    ) {
        let data = fs::read(&obj).unwrap();
        let elf = ElfBinary::parse(&data).unwrap();
        let rep = audit_binary(
            "sha512.o",
            &elf,
            &AuditOptions {
                forbidden: TargetProfile::SapphireRapids.forbidden_features(),
                ..AuditOptions::default()
            },
        );
        assert_eq!(rep.invalid_steps, 0);
        assert!(!rep.passed(), "sha512.o must fail sapphirerapids");
        assert_eq!(rep.min_profile, "custom");
        assert!(
            rep.feature_counts
                .get(&IsaFeature::Sha512)
                .copied()
                .unwrap_or(0)
                >= 3
        );
    }
}
