use std::str::FromStr;
use std::time::Instant;

use crate::analyzer::{audit_input_multi, AuditOptions};
use crate::isa::TargetArch;
use crate::report::BenchReport;

/// Default synthetic executable `.text` payload size per architecture (512 KiB).
pub const SYNTHETIC_BENCH_BYTES: usize = 512 * 1024;

/// Target architecture selector for `isa-audit bench --arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BenchArchTarget {
    /// Benchmark a single architecture (`x86-64`, `aarch64`, or `riscv64`).
    Single(TargetArch),
    /// Benchmark all 3 supported architectures (`x86-64`, `aarch64`, and `riscv64`).
    All,
}

impl FromStr for BenchArchTarget {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        TargetArch::from_str(trimmed)
            .map(Self::Single)
            .map_err(|_| {
                format!(
                    "unsupported --arch '{trimmed}' (expected x86-64, aarch64, riscv64, or all)"
                )
            })
    }
}

/// Computes nanoseconds per decoded instruction safely without NaN/Inf.
pub fn compute_ns_per_insn(total_insns: u64, elapsed_secs: f64) -> f64 {
    if total_insns == 0 || elapsed_secs <= 0.0 {
        0.0
    } else {
        (elapsed_secs * 1_000_000_000.0) / total_insns as f64
    }
}

/// Builds a minimal valid ELF64 binary with a `.text` section for `e_machine`.
fn wrap_elf64_text(e_machine: u16, text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut buf = Vec::with_capacity(64 + text.len() + 32 + 3 * 64);
    buf.resize(64, 0u8);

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
                     sh_addr: u64,
                     sh_offset: u64,
                     sh_size: u64| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[16..24].copy_from_slice(&sh_addr.to_le_bytes());
        sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
        out.extend_from_slice(&sh);
    };

    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0);
    push_shdr(&mut buf, 1, 1, 0x6, text_vaddr, text_off, text.len() as u64);
    push_shdr(&mut buf, 7, 3, 0, 0, shstrtab_off, shstrtab.len() as u64);

    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn fill_pattern(pattern: &[u8], target_bytes: usize, pad_insn: &[u8]) -> Vec<u8> {
    let mut text = Vec::with_capacity(target_bytes);
    if !pattern.is_empty() {
        while text.len() + pattern.len() <= target_bytes {
            text.extend_from_slice(pattern);
        }
    }
    if !pad_insn.is_empty() {
        while text.len() + pad_insn.len() <= target_bytes {
            text.extend_from_slice(pad_insn);
        }
    }
    text
}

/// Builds a deterministic synthetic ELF64 binary with realistic baseline + extension
/// machine code for the requested architecture.
pub fn build_synthetic_bench_elf(arch: TargetArch, target_code_bytes: usize) -> Vec<u8> {
    match arch {
        TargetArch::X86_64 => {
            // Realistic mixed x86-64 stream: baseline prologue/ALU/epilogue + POPCNT, AVX, AVX2, FMA3, BMI2, AES-NI.
            const PATTERN: &[u8] = &[
                0x55, // push rbp (baseline)
                0x48, 0x89, 0xE5, // mov rbp, rsp (baseline)
                0x48, 0x01, 0xD0, // add rax, rdx (baseline)
                0x48, 0x83, 0xF8, 0x10, // cmp rax, 0x10 (baseline)
                0x31, 0xC0, // xor eax, eax (baseline)
                0x90, // nop (baseline)
                0xF3, 0x0F, 0xB8, 0xC1, // popcnt eax, ecx (POPCNT)
                0xC5, 0xF0, 0x58, 0xC2, // vaddps xmm0, xmm1, xmm2 (AVX)
                0xC5, 0xF5, 0xFE, 0xC2, // vpaddd ymm0, ymm1, ymm2 (AVX2)
                0xC4, 0xE2, 0x75, 0xA8, 0xC2, // vfmadd213ps ymm0, ymm1, ymm2 (FMA3)
                0xC4, 0xE2, 0xE3, 0xF6, 0xC1, // mulx rax, rbx, rcx (BMI2)
                0x66, 0x0F, 0x38, 0xDC, 0xC1, // aesenc xmm0, xmm1 (AES-NI)
                0x5D, // pop rbp (baseline)
                0xC3, // ret (baseline)
            ];
            let text = fill_pattern(PATTERN, target_code_bytes, &[0x90]);
            wrap_elf64_text(62, &text)
        }
        TargetArch::AArch64 => {
            // Realistic mixed A64 stream: baseline ALU/load/store/NEON + CRC32, LSE, AES, BF16, PAUTH, BTI, SVE.
            const WORDS: &[u32] = &[
                0x9100_0400, // add x0, x0, #1 (baseline)
                0xCB02_0021, // sub x1, x1, x2 (baseline)
                0xF940_07E0, // ldr x0, [sp, #8] (baseline)
                0xF900_07E0, // str x0, [sp, #8] (baseline)
                0xAA01_03E0, // mov x0, x1 (baseline)
                0xD503_201F, // nop (baseline)
                0x4E22_D420, // fadd v0.4s, v1.4s, v2.4s (baseline NEON)
                0x1AC2_4020, // crc32b w0, w1, w2 (ARM-CRC32)
                0xC8A0_7C41, // cas x0, x1, [x2] (ARM-LSE)
                0x4E28_4820, // aese v0.16b, v1.16b (ARM-AES)
                0x6E42_FC20, // bfdot v0.4s, v1.8h, v2.8h (ARM-BF16)
                0xD503_245F, // bti c (ARM-BTI)
                0x04A2_0020, // add z0.s, z1.s, z2.s (ARM-SVE)
                0xD65F_0BFF, // retaa (ARM-PAUTH)
                0xD65F_03C0, // ret (baseline)
            ];
            let mut pattern = Vec::with_capacity(WORDS.len() * 4);
            for &w in WORDS {
                pattern.extend_from_slice(&w.to_le_bytes());
            }
            let nop = 0xD503_201Fu32.to_le_bytes();
            let text = fill_pattern(&pattern, target_code_bytes, &nop);
            wrap_elf64_text(183, &text)
        }
        TargetArch::RiscV64 => {
            // Realistic mixed RISC-V 64 stream: 16-bit RVC + 32-bit RV64GC + Zcb, Zba, Zbb, Zicond, V.
            let mut pattern = Vec::with_capacity(64);
            // 16-bit RVC baseline instructions
            for hw in [0x0505u16, 0x852E, 0x6188, 0x8082] {
                pattern.extend_from_slice(&hw.to_le_bytes());
            }
            // 16-bit Zcb (c.zext.b a0)
            pattern.extend_from_slice(&0x9C61u16.to_le_bytes());
            // 32-bit RV64GC baseline + Zba, Zbb, Zicond, RVV 1.0
            for w in [
                0x0015_0513u32, // addi a0, a0, 1 (baseline)
                0x00C5_8533,    // add a0, a1, a2 (baseline)
                0x0001_3503,    // ld a0, 0(sp) (baseline)
                0x00A1_3023,    // sd a0, 0(sp) (baseline)
                0x02C5_8533,    // mul a0, a1, a2 (baseline RV64M)
                0x20C5_C533,    // sh2add a0, a1, a2 (RV-Zba)
                0x6005_9513,    // clz a0, a1 (RV-Zbb)
                0x0EC5_D533,    // czero.eqz a0, a1, a2 (RV-Zicond)
                0x0220_8057,    // vadd.vv v0, v1, v2 (RV-V)
            ] {
                pattern.extend_from_slice(&w.to_le_bytes());
            }
            // Pad remaining 2-byte slots with c.nop (0x0001)
            let c_nop = 0x0001u16.to_le_bytes();
            let text = fill_pattern(&pattern, target_code_bytes, &c_nop);
            wrap_elf64_text(243, &text)
        }
    }
}

/// Benchmarks decoding throughput for a single architecture on a deterministic synthetic stream.
pub fn run_synthetic_bench_single(
    arch: TargetArch,
    iterations: usize,
    section_filter: Option<String>,
) -> Result<BenchReport, String> {
    let raw = build_synthetic_bench_elf(arch, SYNTHETIC_BENCH_BYTES);
    let label = format!("synthetic:{}", arch.as_str());
    let opts = AuditOptions {
        section_filter: section_filter.clone(),
        arch_filter: Some(arch),
        ..AuditOptions::default()
    };

    let run_pass = || -> Result<(usize, u64), String> {
        let reports = audit_input_multi(&label, &raw, &opts)?;
        let bytes: usize = reports.iter().map(|r| r.total_bytes_scanned).sum();
        let insns: u64 = reports.iter().map(|r| r.total_instructions).sum();
        Ok((bytes, insns))
    };

    // Warmup pass
    let (warmup_bytes, warmup_insns) = run_pass()?;

    let start = Instant::now();
    let mut total_insns = 0u64;
    let mut total_bytes = 0usize;
    for _ in 0..iterations {
        let (b, n) = run_pass()?;
        total_bytes += b;
        total_insns += n;
    }
    let elapsed_secs = start.elapsed().as_secs_f64().max(1e-9);
    let mib_per_sec = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs;
    let m_insns_per_sec = (total_insns as f64 / 1_000_000.0) / elapsed_secs;
    let ns_per_insn = compute_ns_per_insn(total_insns, elapsed_secs);

    Ok(BenchReport {
        path: label,
        arch: Some(arch.as_str().to_string()),
        section_filter,
        executable_bytes: warmup_bytes,
        instructions_per_pass: warmup_insns,
        iterations,
        elapsed_secs,
        mib_per_sec,
        m_insns_per_sec,
        ns_per_insn,
    })
}

/// Benchmarks all 3 zero-dependency decoders (`x86-64`, `aarch64`, and `riscv64`)
/// on deterministic synthetic code streams.
pub fn run_synthetic_bench_all(
    iterations: usize,
    section_filter: Option<String>,
) -> Result<Vec<BenchReport>, String> {
    let mut results = Vec::with_capacity(3);
    for arch in [TargetArch::X86_64, TargetArch::AArch64, TargetArch::RiscV64] {
        results.push(run_synthetic_bench_single(
            arch,
            iterations,
            section_filter.clone(),
        )?);
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isa::IsaFeature;

    #[test]
    fn bench_arch_target_parses_single_arches_aliases_and_all() {
        assert_eq!(
            BenchArchTarget::from_str("x86-64").unwrap(),
            BenchArchTarget::Single(TargetArch::X86_64)
        );
        assert_eq!(
            BenchArchTarget::from_str("amd64").unwrap(),
            BenchArchTarget::Single(TargetArch::X86_64)
        );
        assert_eq!(
            BenchArchTarget::from_str("aarch64").unwrap(),
            BenchArchTarget::Single(TargetArch::AArch64)
        );
        assert_eq!(
            BenchArchTarget::from_str("arm64").unwrap(),
            BenchArchTarget::Single(TargetArch::AArch64)
        );
        assert_eq!(
            BenchArchTarget::from_str("riscv64").unwrap(),
            BenchArchTarget::Single(TargetArch::RiscV64)
        );
        assert_eq!(
            BenchArchTarget::from_str("rv64").unwrap(),
            BenchArchTarget::Single(TargetArch::RiscV64)
        );
        assert_eq!(
            BenchArchTarget::from_str("ALL").unwrap(),
            BenchArchTarget::All
        );
        assert!(BenchArchTarget::from_str("mips64").is_err());
    }

    #[test]
    fn synthetic_bench_elfs_decode_cleanly_with_expected_extensions() {
        let cases: &[(TargetArch, &[IsaFeature])] = &[
            (
                TargetArch::X86_64,
                &[
                    IsaFeature::Popcnt,
                    IsaFeature::Avx,
                    IsaFeature::Avx2,
                    IsaFeature::Fma3,
                    IsaFeature::Bmi2,
                    IsaFeature::Aes,
                ],
            ),
            (
                TargetArch::AArch64,
                &[
                    IsaFeature::ArmCrc32,
                    IsaFeature::ArmLse,
                    IsaFeature::ArmAes,
                    IsaFeature::ArmBf16,
                    IsaFeature::ArmBti,
                    IsaFeature::ArmSve,
                    IsaFeature::ArmPauth,
                ],
            ),
            (
                TargetArch::RiscV64,
                &[
                    IsaFeature::RiscvZcb,
                    IsaFeature::RiscvZba,
                    IsaFeature::RiscvZbb,
                    IsaFeature::RiscvZicond,
                    IsaFeature::RiscvV,
                ],
            ),
        ];

        for &(arch, expected_feats) in cases {
            let raw = build_synthetic_bench_elf(arch, 4096);
            let reports = audit_input_multi("synthetic", &raw, &AuditOptions::default())
                .expect("audit synthetic ELF");
            assert_eq!(reports.len(), 1);
            let r = &reports[0];
            assert_eq!(r.arch, arch);
            assert_eq!(
                r.invalid_steps, 0,
                "synthetic {arch} ELF must decode with zero recovery steps"
            );
            assert!(r.total_instructions > 0);
            for &feat in expected_feats {
                assert!(
                    r.feature_counts.get(&feat).copied().unwrap_or(0) > 0,
                    "synthetic {arch} ELF missing expected feature {}",
                    feat.id()
                );
            }
        }
    }

    #[test]
    fn run_synthetic_bench_all_returns_positive_metrics_for_all_three_arches() {
        let results = run_synthetic_bench_all(2, None).expect("run synthetic bench all");
        assert_eq!(results.len(), 3);
        let arches: Vec<&str> = results
            .iter()
            .map(|r| r.arch.as_deref().unwrap_or(""))
            .collect();
        assert_eq!(arches, vec!["x86-64", "aarch64", "riscv64"]);
        for r in &results {
            assert_eq!(r.iterations, 2);
            assert!(r.executable_bytes >= SYNTHETIC_BENCH_BYTES - 4);
            assert!(r.instructions_per_pass > 0);
            assert!(r.mib_per_sec > 0.0);
            assert!(r.m_insns_per_sec > 0.0);
            assert!(r.ns_per_insn > 0.0);
        }
    }
}
