use std::collections::BTreeSet;

use isa_audit::analyzer::{audit_input, audit_input_multi, AuditOptions};
use isa_audit::archive::{Archive, ThinArchive, ARCHIVE_MAGIC, THIN_ARCHIVE_MAGIC};
use isa_audit::config::PolicyConfig;
use isa_audit::decoder::decode_one;
use isa_audit::decoder_aarch64::decode_one_aarch64;
use isa_audit::decoder_riscv64::decode_one_riscv64;
use isa_audit::elf::ElfBinary;
use isa_audit::isa::{IsaFeature, TargetArch};
use isa_audit::macho::{
    parse_macho64, FatBinary, CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, FAT_MAGIC_64, MH_MAGIC_64,
};
use isa_audit::pe::{
    is_coff64_object, is_pe32plus_header, parse_coff64_object, parse_pe32plus, DOS_MAGIC,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, PE32_PLUS_MAGIC, PE_SIGNATURE,
};
use isa_audit::snapshot::{looks_like_json_bytes, parse_json_snapshot};

/// Deterministic zero-dependency Xorshift64 PRNG for repeatable fuzz corpora.
struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 16) as u32
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *b = self.next_u8();
        }
    }
}

#[test]
fn fuzz_x86_64_decoder_60k_random_and_structured_slices() {
    // Empty input contract
    let eof = decode_one(&[]);
    assert_eq!(eof.len, 0);
    assert!(eof.invalid);
    assert_eq!(eof.feature.arch(), TargetArch::X86_64);

    let mut rng = Xorshift64::new(0x5A17_C0DE_8664_0001);
    let mut seen_extensions = BTreeSet::new();
    let mut buf = [0u8; 24];

    const LEGACY_PREFIXES: &[u8] = &[0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x3E, 0x64, 0x65];

    // 60,000 deterministic x86-64 slices across 4 strata:
    //   0..20_000: pure uniform random bytes (len 1..=24)
    //   20_000..35_000: legacy prefix + REX + 0F/0F38/0F3A biased encodings
    //   35_000..50_000: VEX2 (0xC5) and VEX3 (0xC4) biased encodings
    //   50_000..60_000: EVEX (0x62) biased encodings (maps 1/2/3/5/6 and invalid bits)
    for case in 0..60_000usize {
        let len = 1 + rng.next_usize(24);
        let slice = &mut buf[..len];
        rng.fill_bytes(slice);

        if (20_000..35_000).contains(&case) {
            let mut pos = 0usize;
            let npref = rng.next_usize(4);
            for _ in 0..npref {
                if pos < len {
                    slice[pos] = LEGACY_PREFIXES[rng.next_usize(LEGACY_PREFIXES.len())];
                    pos += 1;
                }
            }
            if pos < len && (rng.next_u8() & 1) == 0 {
                slice[pos] = 0x40 | (rng.next_u8() & 0x0F); // REX
                pos += 1;
            }
            if pos < len {
                slice[pos] = 0x0F;
                pos += 1;
            }
            if pos < len {
                let pick = rng.next_u8() % 4;
                if pick == 0 {
                    slice[pos] = 0x38;
                } else if pick == 1 {
                    slice[pos] = 0x3A;
                }
            }
        } else if (35_000..50_000).contains(&case) {
            if (case & 1) == 0 {
                slice[0] = 0xC5; // VEX2
            } else {
                slice[0] = 0xC4; // VEX3
                if len > 1 {
                    let map = 1 + (rng.next_u8() % 3); // map 1, 2, 3
                    slice[1] = (rng.next_u8() & 0xE0) | map;
                }
            }
        } else if case >= 50_000 {
            slice[0] = 0x62; // EVEX
            if len > 1 {
                // Exercise valid maps (1, 2, 3, 5, 6) and invalid maps (0, 4, 7)
                let map = rng.next_u8() & 0x07;
                let p0_high = if (rng.next_u8() % 5) != 0 {
                    rng.next_u8() & 0xF0
                } else {
                    rng.next_u8() & 0xF8
                };
                slice[1] = p0_high | map;
            }
            if len > 2 && (rng.next_u8() % 5) != 0 {
                // Force required P1 bit 2 = 1 on most EVEX cases so decoder enters classification
                slice[2] |= 0x04;
            }
        }

        let decoded = decode_one(slice);
        assert!(
            decoded.len >= 1 && (decoded.len as usize) <= slice.len(),
            "x86-64 case {case}: invalid len {} for slice len {}",
            decoded.len,
            slice.len()
        );
        assert!(
            decoded.len <= 15,
            "x86-64 case {case}: len {} exceeded x86-64 15-byte architectural limit",
            decoded.len
        );
        assert_eq!(
            decoded.feature.arch(),
            TargetArch::X86_64,
            "x86-64 case {case}: decoded non-x86 feature {:?}",
            decoded.feature
        );
        if !decoded.feature.is_baseline() {
            seen_extensions.insert(decoded.feature);
        }
    }

    assert!(
        seen_extensions.len() >= 18,
        "expected structured x86-64 fuzz corpus to hit at least 18 distinct extensions, hit {}",
        seen_extensions.len()
    );
}

#[test]
fn fuzz_aarch64_decoder_60k_random_boundary_words_and_short_tails() {
    let mut rng = Xorshift64::new(0xA640_FEED_F00D_0002);

    // 1. Short tails (0..=3 bytes) must never panic and always return Armv8Base + invalid=true
    for tail_len in 0..=3usize {
        for _ in 0..64 {
            let mut tail = [0u8; 3];
            rng.fill_bytes(&mut tail[..tail_len]);
            let d = decode_one_aarch64(&tail[..tail_len]);
            assert_eq!(d.len as usize, tail_len);
            assert!(d.invalid);
            assert_eq!(d.feature, IsaFeature::Armv8Base);
            assert_eq!(d.feature.arch(), TargetArch::AArch64);
        }
    }

    // Seed templates spanning every AArch64 ISA classification family in decoder_aarch64.rs
    const A64_SEEDS: &[u32] = &[
        0x0400_0000, // SVE top-level space
        0x4400_0000, // SVE2 encoding space
        0x4500_0000, // SVE2 crypto/permute/bitperm space
        0x6580_0000, // SVE FP/BF16 space
        0xD503_201F, // HINT space (BTI, PAUTH hints)
        0xD65F_0BFF, // RETAA
        0xD61F_081F, // BRAAZ
        0xD71F_0800, // BRAA
        0xDAC1_0000, // PAC/AUT/XPAC
        0x9AC0_3000, // PACGA
        0x1AC0_4000, // CRC32 / CRC32C
        0x08A0_7C00, // LSE CAS
        0x0820_7C00, // LSE CASP
        0x38BF_C000, // RCPC LDAPR
        0x3820_0000, // LSE LDADD..LDUMIN
        0x3820_8000, // LSE SWP
        0xF820_0400, // PAUTH LDRAA/LDRAB
        0x4E28_4800, // AES (AESE/AESD/AESMC/AESIMC)
        0x0EE0_E000, // PMULL
        0x5E00_0000, // SHA1/SHA256
        0xCE00_0000, // SHA3 / SHA512 / RAX1 / EOR3 / BCAX
        0x0E00_9400, // Dotprod / FP16 / RDM / I8MM / BF16 AdvSIMD
        0x2E00_B400, // RDM SQRDMLAH
        0x4E80_9400, // DOTPROD SDOT/UDOT
        0x6E40_EC00, // BF16 BFDOT
        0x4E80_A400, // I8MM SMMLA/UMMLA
        0x1EE0_0000, // Scalar FP16
        0x5E40_1400, // AdvSIMD FP16
    ];

    let mut seen_extensions = BTreeSet::new();
    let mut raw = [0u8; 8];

    // 60,000 32-bit AArch64 words: 25k uniform random + 35k boundary/mutated seeds
    for case in 0..60_000usize {
        let word = if case < 25_000 {
            rng.next_u32()
        } else if case < 45_000 {
            // Mutate low bits or random bit positions of known encoding seeds
            let base = A64_SEEDS[rng.next_usize(A64_SEEDS.len())];
            let mask_mode = rng.next_u8() % 3;
            match mask_mode {
                0 => base ^ (rng.next_u32() & 0x001F_FFFF),
                1 => base ^ (1u32 << (rng.next_u8() % 32)),
                _ => base | (rng.next_u32() & 0x000F_FFFF),
            }
        } else {
            // Boundary bit patterns: powers of two, high-byte sweeps, near-0 / near-u32::MAX
            match case % 4 {
                0 => 1u32 << (rng.next_u8() % 32),
                1 => !(1u32 << (rng.next_u8() % 32)),
                2 => (rng.next_u32() & 0xFF00_0000) | (rng.next_u32() & 0x0000_FFFF),
                _ => rng.next_u32().wrapping_mul(0x9E37_79B9),
            }
        };

        let le = word.to_le_bytes();
        raw[0..4].copy_from_slice(&le);
        raw[4..8].copy_from_slice(&rng.next_u32().to_le_bytes());
        let slice_len = 4 + rng.next_usize(5); // 4..=8 bytes

        let decoded = decode_one_aarch64(&raw[..slice_len]);
        assert_eq!(decoded.len, 4, "aarch64 case {case}: expected len 4");
        assert!(
            !decoded.invalid,
            "aarch64 case {case}: 4-byte word must never set invalid=true"
        );
        assert_eq!(
            decoded.feature.arch(),
            TargetArch::AArch64,
            "aarch64 case {case}: decoded non-AArch64 feature {:?}",
            decoded.feature
        );
        if !decoded.feature.is_baseline() {
            seen_extensions.insert(decoded.feature);
        }
    }

    assert!(
        seen_extensions.len() >= 12,
        "expected structured AArch64 fuzz corpus to hit at least 12 distinct extensions, hit {}",
        seen_extensions.len()
    );
}

fn build_seed_elf64(e_machine: u16, text: &[u8]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let phoff: u64 = 64;
    let mut buf = vec![0u8; 64 + 56]; // Ehdr + 1 PT_LOAD Phdr

    let text_off = buf.len() as u64;
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let strtab = b"\0entry_fn\0";
    buf.extend_from_slice(strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    // Null symbol + 1 STT_FUNC symbol
    buf.extend_from_slice(&[0u8; 24]);
    let mut sym = [0u8; 24];
    sym[0..4].copy_from_slice(&1u32.to_le_bytes()); // st_name = "entry_fn"
    sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
    sym[8..16].copy_from_slice(&text_vaddr.to_le_bytes());
    sym[16..24].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf.extend_from_slice(&sym);
    let symtab_size = 48u64;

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
                     sh_size: u64,
                     sh_link: u32,
                     sh_entsize: u64| {
        let mut sh = [0u8; 64];
        sh[0..4].copy_from_slice(&sh_name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[8..16].copy_from_slice(&sh_flags.to_le_bytes());
        sh[16..24].copy_from_slice(&sh_addr.to_le_bytes());
        sh[24..32].copy_from_slice(&sh_offset.to_le_bytes());
        sh[32..40].copy_from_slice(&sh_size.to_le_bytes());
        sh[40..44].copy_from_slice(&sh_link.to_le_bytes());
        sh[56..64].copy_from_slice(&sh_entsize.to_le_bytes());
        out.extend_from_slice(&sh);
    };

    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0);
    push_shdr(
        &mut buf,
        1,
        1,
        0x6,
        text_vaddr,
        text_off,
        text.len() as u64,
        0,
        0,
    );
    push_shdr(
        &mut buf,
        7,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
        0,
        0,
    );
    push_shdr(&mut buf, 17, 3, 0, 0, strtab_off, strtab.len() as u64, 0, 0);
    push_shdr(&mut buf, 25, 2, 0, 0, symtab_off, symtab_size, 3, 24);

    // Fill PT_LOAD Phdr at offset 64
    let mut ph = [0u8; 56];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    ph[8..16].copy_from_slice(&text_off.to_le_bytes());
    ph[16..24].copy_from_slice(&text_vaddr.to_le_bytes());
    ph[32..40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    ph[40..48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[64..120].copy_from_slice(&ph);

    // Fill ELF64 Ehdr
    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&phoff.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn push_ar_member(out: &mut Vec<u8>, raw_name: &str, payload: &[u8]) {
    let mut header = [b' '; 60];
    let nb = raw_name.as_bytes();
    header[..nb.len()].copy_from_slice(nb);
    header[16] = b'0';
    header[28] = b'0';
    header[34] = b'0';
    header[40..46].copy_from_slice(b"100644");
    let sz = payload.len().to_string();
    header[48..48 + sz.len()].copy_from_slice(sz.as_bytes());
    header[58..60].copy_from_slice(b"\x60\n");
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    if payload.len() % 2 == 1 {
        out.push(b'\n');
    }
}

fn build_seed_gnu_archive(member_a: &[u8], member_b: &[u8]) -> Vec<u8> {
    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut ar, "//", b"sub/long_member_name_kernel.o/\n");
    push_ar_member(&mut ar, "a.o/", member_a);
    push_ar_member(&mut ar, "/0", member_b);
    ar
}

fn build_seed_bsd_archive(member: &[u8]) -> Vec<u8> {
    let mut ar = Vec::from(*ARCHIVE_MAGIC);
    let mut payload = b"bsd_long_name_obj.o\0".to_vec();
    payload.extend_from_slice(member);
    push_ar_member(&mut ar, "#1/20", &payload);
    ar
}

fn build_seed_thin_archive() -> Vec<u8> {
    let mut ar = Vec::from(*THIN_ARCHIVE_MAGIC);
    push_ar_member(&mut ar, "//", b"nested/member.o/\n../escape.o/\n");
    let mut hdr = [b' '; 60];
    hdr[0..2].copy_from_slice(b"/0");
    hdr[48..51].copy_from_slice(b"128");
    hdr[58..60].copy_from_slice(b"\x60\n");
    ar.extend_from_slice(&hdr);
    ar
}

fn mutate_bytes(seed: &[u8], rng: &mut Xorshift64) -> Vec<u8> {
    let mut out = seed.to_vec();
    let ops = 1 + rng.next_usize(6);
    for _ in 0..ops {
        if out.is_empty() {
            break;
        }
        match rng.next_u8() % 6 {
            0 => {
                // Single byte flip
                let idx = rng.next_usize(out.len());
                out[idx] = rng.next_u8();
            }
            1 => {
                // Bit flip
                let idx = rng.next_usize(out.len());
                out[idx] ^= 1u8 << (rng.next_u8() % 8);
            }
            2 => {
                // Overwrite 2 or 8 bytes with extreme boundary values (0, 0xFFFF, u64::MAX, etc.)
                let idx = rng.next_usize(out.len());
                let extreme: u64 = match rng.next_u8() % 4 {
                    0 => 0,
                    1 => 0xFFFF,
                    2 => 0x7FFF_FFFF_FFFF_FFFF,
                    _ => u64::MAX,
                };
                let bytes = extreme.to_le_bytes();
                let take = bytes.len().min(out.len() - idx);
                out[idx..idx + take].copy_from_slice(&bytes[..take]);
            }
            3 => {
                // Truncate at random point
                let new_len = rng.next_usize(out.len());
                out.truncate(new_len);
            }
            4 => {
                // Append a few random bytes (bounded so tests remain fast)
                if out.len() < 2048 {
                    let extra = 1 + rng.next_usize(16);
                    for _ in 0..extra {
                        out.push(rng.next_u8());
                    }
                }
            }
            _ => {
                // Swap two bytes
                let a = rng.next_usize(out.len());
                let b = rng.next_usize(out.len());
                out.swap(a, b);
            }
        }
    }
    out
}

#[test]
fn fuzz_elf64_archive_and_toml_parsers_3600_mutated_inputs() {
    let mut rng = Xorshift64::new(0xE1FA_C0DE_7011_0003);

    // 1. 1,200 mutated ELF64 inputs (600 EM_X86_64 + 600 EM_AARCH64)
    let x86_seed = build_seed_elf64(
        62,
        &[
            0xC5, 0xF4, 0x58, 0xC2, // vaddps (AVX)
            0xC4, 0xE2, 0x71, 0xA8, 0xC2, // vfmadd213ps (FMA3)
            0xC3, // ret
        ],
    );
    let a64_seed = build_seed_elf64(
        183,
        &[
            0x1F, 0x20, 0x03, 0xD5, // nop
            0x1F, 0x24, 0x03, 0xD5, // bti c
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ],
    );

    let opts_plain = AuditOptions::default();
    let opts_sym = AuditOptions {
        by_symbol: true,
        ignore_ifunc: true,
        ..AuditOptions::default()
    };

    let mut elf_ok = 0usize;
    let mut elf_err = 0usize;
    for case in 0..1_200usize {
        let seed = if case < 600 { &x86_seed } else { &a64_seed };
        let mutated = if case % 10 == 0 {
            // Random garbage with valid ELF magic prefix
            let mut g = vec![0x7F, b'E', b'L', b'F'];
            let extra = rng.next_usize(128);
            g.resize(4 + extra, 0);
            rng.fill_bytes(&mut g[4..]);
            g
        } else {
            mutate_bytes(seed, &mut rng)
        };

        match ElfBinary::parse(&mutated) {
            Ok(_) => elf_ok += 1,
            Err(_) => elf_err += 1,
        }
        let opts = if (case & 1) == 0 {
            &opts_plain
        } else {
            &opts_sym
        };
        let _ = audit_input("fuzz.elf", &mutated, opts);
    }
    assert!(elf_ok > 0 && elf_err > 0, "ELF fuzz must hit Ok and Err");

    // 2. 1,200 mutated Unix .a archive inputs (GNU, BSD, thin, and random)
    let gnu_ar_seed = build_seed_gnu_archive(&x86_seed, &a64_seed);
    let bsd_ar_seed = build_seed_bsd_archive(&x86_seed);
    let thin_ar_seed = build_seed_thin_archive();

    let mut ar_ok = 0usize;
    let mut ar_err = 0usize;
    for case in 0..1_200usize {
        let mutated = match case % 4 {
            0 => mutate_bytes(&gnu_ar_seed, &mut rng),
            1 => mutate_bytes(&bsd_ar_seed, &mut rng),
            2 => mutate_bytes(&thin_ar_seed, &mut rng),
            _ => {
                let mut g = Vec::from(*ARCHIVE_MAGIC);
                let extra = rng.next_usize(160);
                g.resize(8 + extra, 0);
                rng.fill_bytes(&mut g[8..]);
                g
            }
        };

        match Archive::parse(&mutated) {
            Ok(_) => ar_ok += 1,
            Err(_) => ar_err += 1,
        }
        let _ = ThinArchive::parse(&mutated);
        let _ = audit_input("fuzz.a", &mutated, &opts_plain);
    }
    assert!(ar_ok > 0 && ar_err > 0, "Archive fuzz must hit Ok and Err");

    // 3. 1,200 mutated TOML policy config inputs (including multibyte UTF-8 and \uXXXX edges)
    let valid_toml = "\u{feff}# policy seed\n\
target = \"x86-64-v2\"\n\
allow = [\"aes\", 'pclmulqdq']\n\
forbid = [\"avx512f\"]\n\
section = \".text\"\n\
max_findings = 64\n\
exclude = [\"*.debug\", \"tests/*\"]\n\
ignore_ifunc = true\n\
\n\
[allow_symbols]\n\
\"*_avx2\" = [\"avx\", \"avx2\"]\n\
\"dispatch_*\" = \"*\"\n";

    // Explicit regression cases for multibyte UTF-8 right after \u escape
    for edge in [
        "section = \"\\u€a\"\n",
        "section = \"\\uab€\"\n",
        "section = \"\\u🦀\"\n",
        "section = \"\\u0041\"\n",
        "section = \"\\uD800\"\n",
        "section = \"\\u\"\n",
    ] {
        let _ = PolicyConfig::parse(edge);
    }

    const TOKENS: &[&str] = &[
        "target",
        "allow",
        "forbid",
        "section",
        "max_findings",
        "exclude",
        "ignore_ifunc",
        "[allow_symbols]",
        "=",
        "\"",
        "'",
        "[",
        "]",
        ",",
        "#",
        "\n",
        "\r\n",
        "true",
        "false",
        "x86-64-v3",
        "neoverse-v2",
        "avx2",
        "arm-sve",
        "\\u",
        "\\n",
        "\\",
        "€",
        "é",
        "🦀",
        "-42",
        "1_000",
        "99999999999999999999999999",
        "*",
    ];

    let seed_chars: Vec<char> = valid_toml.chars().collect();
    let mut toml_ok = 0usize;
    let mut toml_err = 0usize;
    for case in 0..1_200usize {
        let candidate = if case < 700 {
            // Mutate valid TOML at character boundaries
            let mut chars = seed_chars.clone();
            let edits = 1 + rng.next_usize(5);
            for _ in 0..edits {
                if chars.is_empty() {
                    break;
                }
                let pos = rng.next_usize(chars.len());
                match rng.next_u8() % 4 {
                    0 => {
                        chars.remove(pos);
                    }
                    1 => {
                        let tok = TOKENS[rng.next_usize(TOKENS.len())];
                        for (off, ch) in tok.chars().enumerate() {
                            chars.insert(pos + off, ch);
                        }
                    }
                    2 => {
                        let ch = match rng.next_u8() % 8 {
                            0 => '"',
                            1 => '\'',
                            2 => '\\',
                            3 => '[',
                            4 => ']',
                            5 => '=',
                            6 => '€',
                            _ => '\n',
                        };
                        chars[pos] = ch;
                    }
                    _ => {
                        let cut = rng.next_usize(chars.len());
                        chars.truncate(cut);
                    }
                }
            }
            chars.into_iter().collect::<String>()
        } else {
            // Random token soup
            let count = 1 + rng.next_usize(20);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(TOKENS[rng.next_usize(TOKENS.len())]);
                if (rng.next_u8() & 1) == 0 {
                    s.push(' ');
                }
            }
            s
        };

        match PolicyConfig::parse(&candidate) {
            Ok(_) => toml_ok += 1,
            Err(_) => toml_err += 1,
        }
    }
    assert!(
        toml_ok > 0 && toml_err > 0,
        "TOML fuzz must hit both Ok and Err"
    );
}

fn build_seed_macho64(cputype: u32, text: &[u8]) -> Vec<u8> {
    let vmaddr: u64 = 0x1_0000_1000;
    let seg_cmd_size: u32 = 72 + 80;
    let sym_cmd_size: u32 = 24;
    let sizeofcmds: u32 = seg_cmd_size + sym_cmd_size;
    let text_off: u32 = (32 + sizeofcmds + 15) & !15;

    let mut buf = vec![0u8; text_off as usize];
    buf.extend_from_slice(text);
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symoff = buf.len() as u32;
    let mut nlist = [0u8; 16];
    nlist[0..4].copy_from_slice(&1u32.to_le_bytes());
    nlist[4] = 0x0F; // N_SECT | N_EXT
    nlist[5] = 1;
    nlist[8..16].copy_from_slice(&vmaddr.to_le_bytes());
    buf.extend_from_slice(&nlist);
    let stroff = buf.len() as u32;
    let strtab = b"\0_entry\0";
    buf.extend_from_slice(strtab);

    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    let seg = 32;
    buf[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    buf[seg + 4..seg + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
    buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
    buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes());
    buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes());

    let sec = seg + 72;
    buf[sec..sec + 6].copy_from_slice(b"__text");
    buf[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
    buf[sec + 32..sec + 40].copy_from_slice(&vmaddr.to_le_bytes());
    buf[sec + 40..sec + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[sec + 48..sec + 52].copy_from_slice(&text_off.to_le_bytes());
    buf[sec + 64..sec + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

    let sym = seg + seg_cmd_size as usize;
    buf[sym..sym + 4].copy_from_slice(&0x02u32.to_le_bytes()); // LC_SYMTAB
    buf[sym + 4..sym + 8].copy_from_slice(&sym_cmd_size.to_le_bytes());
    buf[sym + 8..sym + 12].copy_from_slice(&symoff.to_le_bytes());
    buf[sym + 12..sym + 16].copy_from_slice(&1u32.to_le_bytes());
    buf[sym + 16..sym + 20].copy_from_slice(&stroff.to_le_bytes());
    buf[sym + 20..sym + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
    buf
}

fn build_seed_fat(x86: &[u8], arm: &[u8], fat64: bool) -> Vec<u8> {
    let entry_size = if fat64 { 32 } else { 20 };
    let mut out = vec![0u8; 8 + 2 * entry_size];
    let magic = if fat64 { FAT_MAGIC_64 } else { FAT_MAGIC };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&2u32.to_be_bytes());
    for (i, &(cpu, slice)) in [(CPU_TYPE_X86_64, x86), (CPU_TYPE_ARM64, arm)]
        .iter()
        .enumerate()
    {
        while out.len() % 16 != 0 {
            out.push(0);
        }
        let off = out.len() as u64;
        out.extend_from_slice(slice);
        let base = 8 + i * entry_size;
        out[base..base + 4].copy_from_slice(&cpu.to_be_bytes());
        if fat64 {
            out[base + 8..base + 16].copy_from_slice(&off.to_be_bytes());
            out[base + 16..base + 24].copy_from_slice(&(slice.len() as u64).to_be_bytes());
            out[base + 24..base + 28].copy_from_slice(&4u32.to_be_bytes());
        } else {
            out[base + 8..base + 12].copy_from_slice(&(off as u32).to_be_bytes());
            out[base + 12..base + 16].copy_from_slice(&(slice.len() as u32).to_be_bytes());
            out[base + 16..base + 20].copy_from_slice(&4u32.to_be_bytes());
        }
    }
    out
}

#[test]
fn fuzz_macho64_and_fat_parsers_2400_mutated_inputs() {
    let mut rng = Xorshift64::new(0xFEED_FACF_CAFE_BABE);
    let x86_seed = build_seed_macho64(
        CPU_TYPE_X86_64,
        &[0xC5, 0xF4, 0x58, 0xC2, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
    );
    let arm_seed = build_seed_macho64(
        CPU_TYPE_ARM64,
        &[
            0x1F, 0x24, 0x03, 0xD5, 0x20, 0x00, 0x20, 0x04, 0xC0, 0x03, 0x5F, 0xD6,
        ],
    );
    let fat32_seed = build_seed_fat(&x86_seed, &arm_seed, false);
    let fat64_seed = build_seed_fat(&x86_seed, &arm_seed, true);

    let opts = AuditOptions {
        by_symbol: true,
        ..AuditOptions::default()
    };

    let mut macho_ok = 0usize;
    let mut macho_err = 0usize;
    for case in 0..1_200usize {
        let mutated = if case % 10 == 0 {
            let mut g = MH_MAGIC_64.to_le_bytes().to_vec();
            let extra = rng.next_usize(160);
            g.resize(4 + extra, 0);
            rng.fill_bytes(&mut g[4..]);
            g
        } else {
            let seed = if case < 600 { &x86_seed } else { &arm_seed };
            mutate_bytes(seed, &mut rng)
        };
        match parse_macho64(&mutated) {
            Ok(_) => macho_ok += 1,
            Err(_) => macho_err += 1,
        }
        let _ = audit_input_multi("fuzz.macho", &mutated, &opts);
    }
    assert!(
        macho_ok > 0 && macho_err > 0,
        "Mach-O fuzz must hit both Ok and Err"
    );

    let mut fat_ok = 0usize;
    let mut fat_err = 0usize;
    for case in 0..1_200usize {
        let mutated = match case % 4 {
            0 => mutate_bytes(&fat32_seed, &mut rng),
            1 => mutate_bytes(&fat64_seed, &mut rng),
            2 => {
                // Mutated Java .class stub starting with 0xCAFEBABE
                let mut cls = vec![
                    0xCA,
                    0xFE,
                    0xBA,
                    0xBE,
                    0x00,
                    0x00,
                    0x00,
                    52 + (case as u8 % 16),
                ];
                let extra = rng.next_usize(180);
                cls.resize(8 + extra, 0);
                rng.fill_bytes(&mut cls[8..]);
                cls
            }
            _ => {
                let mut g = FAT_MAGIC.to_be_bytes().to_vec();
                let extra = rng.next_usize(180);
                g.resize(4 + extra, 0);
                rng.fill_bytes(&mut g[4..]);
                g
            }
        };
        match FatBinary::parse(&mutated) {
            Ok(_) => fat_ok += 1,
            Err(_) => fat_err += 1,
        }
        let _ = audit_input_multi("fuzz.fat", &mutated, &opts);
    }
    assert!(
        fat_ok > 0 && fat_err > 0,
        "Fat Mach-O fuzz must hit both Ok and Err"
    );
}

#[test]
fn fuzz_json_snapshot_parser_2400_mutated_inputs() {
    let mut rng = Xorshift64::new(0x15A0_54A9_7504_0004);

    let single_seed = r#"{
  "tool": "isa-audit",
  "version": "0.6.0",
  "path": "./build/app.elf",
  "arch": "x86-64",
  "passed": true,
  "min_profile": "x86-64-v3",
  "total_bytes_scanned": 64,
  "total_instructions": 12,
  "invalid_steps": 0,
  "members_scanned": ["a.o"],
  "sections_scanned": [{"name": ".text", "vaddr": "0x401000", "size": 64, "instructions": 12, "invalid_steps": 0}],
  "features": {"baseline": 9, "avx2": 2, "fma3": 1},
  "by_symbol": [
    {"member": null, "symbol": "hot_fn", "section": ".text", "min_profile": "x86-64-v3", "total_non_baseline": 3, "features": {"avx2": 2, "fma3": 1}}
  ]
}"#;

    let batch_seed = r#"{
  "tool": "isa-audit",
  "version": "0.6.0",
  "mode": "batch",
  "arch": "mixed",
  "reports": [
    {"path": "v1/x86.elf", "arch": "x86-64", "total_instructions": 4, "features": {"baseline": 3, "avx": 1}},
    {"path": "v1/arm.elf", "arch": "aarch64", "total_instructions": 3, "features": {"armv8-base": 2, "arm-lse": 1}, "by_symbol": [{"member": null, "symbol": "lock_fn", "section": ".text", "features": {"arm-lse": 1}}]}
  ]
}"#;

    // Targeted edge cases: deep nesting, UTF-16 surrogates, control chars, huge numbers, empty/BOM
    let edges = [
        "",
        "{}",
        "\u{feff}{}",
        &format!("{}{}", "{".repeat(120), "}".repeat(120)),
        &format!("{}{}", "[".repeat(120), "]".repeat(120)),
        "{\"path\":\"\\uD800\",\"arch\":\"x86-64\",\"features\":{}}",
        "{\"path\":\"\\uD83D\\uDE00\",\"arch\":\"x86-64\",\"features\":{\"avx2\":18446744073709551615}}",
        "{\"path\":\"a\",\"arch\":\"x86-64\",\"features\":{\"avx2\":18446744073709551616}}",
        "{\"path\":\"a\",\"arch\":\"x86-64\",\"features\":{\"avx2\":-1}}",
        "{\"path\":\"a\x01b\",\"arch\":\"x86-64\",\"features\":{}}",
        "{\"tool\":\"isa-audit\",\"mode\":\"diff\",\"arch\":\"x86-64\"}",
    ];
    for edge in &edges {
        let _ = looks_like_json_bytes(edge.as_bytes());
        let _ = parse_json_snapshot(edge);
    }

    const TOKENS: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ":",
        ",",
        "\"",
        "\\",
        "\\u",
        "\\u0041",
        "\\uD800",
        "\\uDC00",
        "true",
        "false",
        "null",
        "0",
        "-1",
        "1e999",
        "99999999999999999999999",
        "isa-audit",
        "batch",
        "diff",
        "x86-64",
        "aarch64",
        "avx2",
        "arm-sve",
        "features",
        "reports",
        "by_symbol",
        "path",
        "arch",
        "0x401000",
        "€",
        "🦀",
        "\n",
    ];

    let single_chars: Vec<char> = single_seed.chars().collect();
    let batch_chars: Vec<char> = batch_seed.chars().collect();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for case in 0..2_400usize {
        let candidate = if case == 0 {
            single_seed.to_string()
        } else if case == 1 {
            batch_seed.to_string()
        } else if case < 1_600 {
            let mut chars = if (case & 1) == 0 {
                single_chars.clone()
            } else {
                batch_chars.clone()
            };
            let edits = 1 + rng.next_usize(5);
            for _ in 0..edits {
                if chars.is_empty() {
                    break;
                }
                let pos = rng.next_usize(chars.len());
                match rng.next_u8() % 4 {
                    0 => {
                        chars.remove(pos);
                    }
                    1 => {
                        let tok = TOKENS[rng.next_usize(TOKENS.len())];
                        for (off, ch) in tok.chars().enumerate() {
                            chars.insert(pos + off, ch);
                        }
                    }
                    2 => {
                        let ch = match rng.next_u8() % 8 {
                            0 => '"',
                            1 => '{',
                            2 => '}',
                            3 => '[',
                            4 => ']',
                            5 => ':',
                            6 => '\\',
                            _ => ',',
                        };
                        chars[pos] = ch;
                    }
                    _ => {
                        let cut = rng.next_usize(chars.len());
                        chars.truncate(cut);
                    }
                }
            }
            chars.into_iter().collect::<String>()
        } else {
            let count = 1 + rng.next_usize(28);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(TOKENS[rng.next_usize(TOKENS.len())]);
                if (rng.next_u8() & 1) == 0 {
                    s.push(' ');
                }
            }
            s
        };

        let _ = looks_like_json_bytes(candidate.as_bytes());
        match parse_json_snapshot(&candidate) {
            Ok(snap) => {
                ok_count += 1;
                let _ = snap.into_reports(None);
            }
            Err(_) => err_count += 1,
        }
    }

    assert!(
        ok_count > 0 && err_count > 0,
        "JSON snapshot fuzz must hit both Ok and Err (ok={ok_count}, err={err_count})"
    );
}

fn build_seed_pe32plus(machine: u16, code: &[u8]) -> Vec<u8> {
    let image_base: u64 = 0x1_4000_0000;
    let text_rva: u32 = 0x1000;
    let edata_rva: u32 = 0x2000;
    let pe_off: u32 = 0x80;
    let opt_size: u16 = 240;
    let text_off: u32 = 0x200;
    let text_raw: u32 = 0x200;
    let edata_off: u32 = 0x400;
    let edata_raw: u32 = 0x200;

    let mut edata = vec![0u8; 40];
    edata[16..20].copy_from_slice(&1u32.to_le_bytes());
    edata[20..24].copy_from_slice(&1u32.to_le_bytes());
    edata[24..28].copy_from_slice(&1u32.to_le_bytes());
    edata[28..32].copy_from_slice(&(edata_rva + 40).to_le_bytes());
    edata[32..36].copy_from_slice(&(edata_rva + 44).to_le_bytes());
    edata[36..40].copy_from_slice(&(edata_rva + 48).to_le_bytes());
    edata.extend_from_slice(&text_rva.to_le_bytes());
    edata.extend_from_slice(&(edata_rva + 50).to_le_bytes());
    edata.extend_from_slice(&0u16.to_le_bytes());
    edata.extend_from_slice(b"entry_fn\0");

    let mut buf = vec![0u8; (edata_off + edata_raw) as usize];
    buf[0..2].copy_from_slice(DOS_MAGIC);
    buf[60..64].copy_from_slice(&pe_off.to_le_bytes());

    let p = pe_off as usize;
    buf[p..p + 4].copy_from_slice(PE_SIGNATURE);
    let coff = p + 4;
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());

    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&text_rva.to_le_bytes());
    buf[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    buf[opt + 112..opt + 116].copy_from_slice(&edata_rva.to_le_bytes());
    buf[opt + 116..opt + 120].copy_from_slice(&(edata.len() as u32).to_le_bytes());

    let sec1 = opt + opt_size as usize;
    buf[sec1..sec1 + 5].copy_from_slice(b".text");
    buf[sec1 + 8..sec1 + 12].copy_from_slice(&(code.len() as u32).to_le_bytes());
    buf[sec1 + 12..sec1 + 16].copy_from_slice(&text_rva.to_le_bytes());
    buf[sec1 + 16..sec1 + 20].copy_from_slice(&text_raw.to_le_bytes());
    buf[sec1 + 20..sec1 + 24].copy_from_slice(&text_off.to_le_bytes());
    buf[sec1 + 36..sec1 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let sec2 = sec1 + 40;
    buf[sec2..sec2 + 6].copy_from_slice(b".edata");
    buf[sec2 + 8..sec2 + 12].copy_from_slice(&(edata.len() as u32).to_le_bytes());
    buf[sec2 + 12..sec2 + 16].copy_from_slice(&edata_rva.to_le_bytes());
    buf[sec2 + 16..sec2 + 20].copy_from_slice(&edata_raw.to_le_bytes());
    buf[sec2 + 20..sec2 + 24].copy_from_slice(&edata_off.to_le_bytes());
    buf[sec2 + 36..sec2 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    buf[text_off as usize..text_off as usize + code.len()].copy_from_slice(code);
    buf[edata_off as usize..edata_off as usize + edata.len()].copy_from_slice(&edata);

    // Append 1 COFF symbol + string table to fuzz COFF symbol parsing too
    let sym_off = buf.len() as u32;
    let mut rec = [0u8; 18];
    rec[4..8].copy_from_slice(&4u32.to_le_bytes());
    rec[8..12].copy_from_slice(&0u32.to_le_bytes());
    rec[12..14].copy_from_slice(&1i16.to_le_bytes());
    rec[16] = 2;
    buf.extend_from_slice(&rec);
    let mut strtab = Vec::new();
    let name = b"coff_long_symbol_name\0";
    strtab.extend_from_slice(&((4 + name.len()) as u32).to_le_bytes());
    strtab.extend_from_slice(name);
    buf.extend_from_slice(&strtab);
    buf[coff + 8..coff + 12].copy_from_slice(&sym_off.to_le_bytes());
    buf[coff + 12..coff + 16].copy_from_slice(&1u32.to_le_bytes());
    buf
}

#[test]
fn fuzz_pe32plus_parser_2400_mutated_inputs() {
    let mut rng = Xorshift64::new(0x5A4D_5045_8664_AA64);
    let x86_seed = build_seed_pe32plus(
        IMAGE_FILE_MACHINE_AMD64,
        &[0xC5, 0xF4, 0x58, 0xC2, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
    );
    let arm_seed = build_seed_pe32plus(
        IMAGE_FILE_MACHINE_ARM64,
        &[
            0x20, 0x48, 0x28, 0x4E, 0x20, 0x00, 0xA2, 0x04, 0xC0, 0x03, 0x5F, 0xD6,
        ],
    );

    let opts = AuditOptions {
        by_symbol: true,
        ..AuditOptions::default()
    };

    let mut pe_ok = 0usize;
    let mut pe_err = 0usize;
    for case in 0..2_400usize {
        let mutated = if case == 0 {
            x86_seed.clone()
        } else if case == 1 {
            arm_seed.clone()
        } else if case % 10 == 0 {
            let mut g = vec![b'M', b'Z'];
            let extra = rng.next_usize(260);
            g.resize(2 + extra, 0);
            rng.fill_bytes(&mut g[2..]);
            g
        } else {
            let seed = if (case & 1) == 0 {
                &x86_seed
            } else {
                &arm_seed
            };
            mutate_bytes(seed, &mut rng)
        };

        let _ = is_pe32plus_header(&mutated);
        match parse_pe32plus(&mutated) {
            Ok(_) => pe_ok += 1,
            Err(_) => pe_err += 1,
        }
        let _ = audit_input_multi("fuzz.exe", &mutated, &opts);
    }

    assert!(
        pe_ok > 0 && pe_err > 0,
        "PE32+ fuzz must hit both Ok and Err (ok={pe_ok}, err={pe_err})"
    );
}

#[test]
fn fuzz_riscv64_decoder_60k_random_structured_and_tails() {
    let mut rng = Xorshift64::new(0x5256_3634_F00D_0007);

    // Empty and 1-byte tails always return invalid=true without panicking
    let eof = decode_one_riscv64(&[]);
    assert_eq!(eof.len, 0);
    assert!(eof.invalid);
    assert_eq!(eof.feature, IsaFeature::RiscvBase);

    for b in 0..=255u8 {
        let d = decode_one_riscv64(&[b]);
        assert_eq!(d.len, 1);
        assert!(d.invalid);
        assert_eq!(d.feature, IsaFeature::RiscvBase);
    }

    // 12 RISC-V extension major opcodes + 48/64/80-bit markers
    const RV32_EXT_OPS: &[u8] = &[
        0x07, 0x13, 0x1B, 0x27, 0x33, 0x3B, 0x43, 0x47, 0x4B, 0x4F, 0x53, 0x57,
    ];
    // Representative 32-bit extension templates for mutation
    const RV32_SEEDS: &[u32] = &[
        0x2031_20B3, // Zba sh1add
        0x0831_00BB, // Zba add.uw
        0x4031_70B3, // Zbb andn
        0x6B81_5093, // Zbb rev8
        0x0A31_10B3, // Zbc clmul
        0x2851_1093, // Zbs bseti
        0x0001_1087, // Zfh flh
        0x0431_70D3, // Zfh fadd.h
        0x4021_00D3, // Zfh fcvt.s.h
        0x0D01_70D7, // V vsetvli
        0x0201_6087, // V vle32.v
        0x3A31_00B3, // Zknd aes64ds
        0x3231_00B3, // Zkne aes64es
        0x1001_1093, // Zknh sha256sum0
        0x0E31_50B3, // Zicond czero.eqz
    ];
    // Representative 16-bit Zcb templates
    const RV16_SEEDS: &[u16] = &[0x8080, 0x8480, 0x84C0, 0x8880, 0x8C80, 0x9C45, 0x9C61];

    let mut seen_extensions = BTreeSet::new();
    let mut buf = [0u8; 10];

    // 60,000 slices across 4 strata:
    //   0..20_000: pure uniform random bytes (len 1..=10)
    //   20_000..35_000: biased toward the 12 RV32 extension opcodes
    //   35_000..50_000: mutated known 32-bit extension seeds
    //   50_000..60_000: 16-bit compressed / Zcb + 48/64/80-bit boundary encodings
    for case in 0..60_000usize {
        let len = 1 + rng.next_usize(10);
        let slice = &mut buf[..len];
        rng.fill_bytes(slice);

        if (20_000..35_000).contains(&case) {
            let op = RV32_EXT_OPS[rng.next_usize(RV32_EXT_OPS.len())];
            slice[0] = (slice[0] & 0x80) | op;
        } else if (35_000..50_000).contains(&case) && len >= 4 {
            let base = RV32_SEEDS[rng.next_usize(RV32_SEEDS.len())];
            let mutated = match rng.next_u8() % 3 {
                0 => base ^ (rng.next_u32() & 0x000F_F800),
                1 => base ^ (1u32 << (rng.next_u8() % 32)),
                _ => base,
            };
            slice[0..4].copy_from_slice(&mutated.to_le_bytes());
        } else if case >= 50_000 && len >= 2 {
            match case % 5 {
                0 | 1 => {
                    let seed = RV16_SEEDS[rng.next_usize(RV16_SEEDS.len())];
                    let hw = seed ^ (rng.next_u32() as u16 & 0x039C);
                    slice[0..2].copy_from_slice(&hw.to_le_bytes());
                }
                2 => slice[0] = (slice[0] & 0xC0) | 0x1F, // 48-bit
                3 => slice[0] = (slice[0] & 0x80) | 0x3F, // 64-bit
                _ => slice[0] |= 0x7F,                    // >=80-bit reserved
            }
        }

        let decoded = decode_one_riscv64(slice);
        assert!(
            decoded.len >= 1 && (decoded.len as usize) <= slice.len(),
            "riscv64 case {case}: invalid len {} for slice len {}",
            decoded.len,
            slice.len()
        );
        assert!(
            decoded.len <= 8,
            "riscv64 case {case}: len {} exceeded 8 bytes",
            decoded.len
        );
        assert_eq!(
            decoded.feature.arch(),
            TargetArch::RiscV64,
            "riscv64 case {case}: decoded non-RISC-V feature {:?}",
            decoded.feature
        );
        if !decoded.feature.is_baseline() {
            seen_extensions.insert(decoded.feature);
        }
    }

    assert_eq!(
        seen_extensions.len(),
        11,
        "expected structured RISC-V 64 fuzz corpus to hit all 11 non-baseline extensions, hit {:?}",
        seen_extensions
    );
}

#[test]
fn fuzz_riscv64_elf64_parser_2400_mutated_inputs() {
    let mut rng = Xorshift64::new(0x454C_4652_5636_3400);
    // Mixed 16-bit Zcb + 32-bit Zba/Zbb/V/Zicond/Zfh/Zknd/Zkne/Zknh stream
    let rv_code: &[u8] = &[
        0x11, 0x04, // c.addi
        0xb3, 0x40, 0x31, 0x20, // sh2add (Zba)
        0x93, 0x50, 0x81, 0x6b, // rev8 (Zbb)
        0xd7, 0x70, 0x01, 0x0d, // vsetvli (V)
        0xb3, 0x50, 0x31, 0x0e, // czero.eqz (Zicond)
        0x45, 0x9c, // c.mul (Zcb)
        0x82, 0x80, // ret
    ];
    let rv_seed = build_seed_elf64(243, rv_code);

    let opts = AuditOptions {
        by_symbol: true,
        ..AuditOptions::default()
    };

    let mut elf_ok = 0usize;
    let mut elf_err = 0usize;
    for case in 0..2_400usize {
        let mutated = if case == 0 {
            rv_seed.clone()
        } else {
            mutate_bytes(&rv_seed, &mut rng)
        };
        match ElfBinary::parse(&mutated) {
            Ok(_) => elf_ok += 1,
            Err(_) => elf_err += 1,
        }
        let _ = audit_input_multi("fuzz_rv64.elf", &mutated, &opts);
    }

    assert!(
        elf_ok > 0 && elf_err > 0,
        "RISC-V 64 ELF fuzz must hit both Ok and Err (ok={elf_ok}, err={elf_err})"
    );
}

#[test]
fn fuzz_custom_profile_toml_1200_mutated_inputs() {
    let mut rng = Xorshift64::new(0x7052_0F11_7011_0008);

    let seed_toml = "\
target = \"prod-fleet\"\n\
ignore_ifunc = true\n\
\n\
[profiles.base-fleet]\n\
extends = \"x86-64-v2\"\n\
allow = [\"aes\", \"pclmulqdq\"]\n\
description = \"Baseline x86 fleet\"\n\
\n\
[profiles.prod-fleet]\n\
extends = \"base-fleet\"\n\
allow = [\"avx\", \"avx2\"]\n\
forbid = [\"popcnt\"]\n\
description = \"Production fleet\"\n\
\n\
[profiles.rv-edge]\n\
arch = \"riscv64\"\n\
allow = [\"rv-b\", \"rv-zfh\"]\n\
description = \"RISC-V edge nodes\"\n";

    // Explicit edge inputs: self-cycle, 3-hop cycle, dotted sub-table, collisions, empty name
    for edge in [
        "[profiles.]\nextends = \"x86-64-v3\"\n",
        "[profiles.a.b]\nextends = \"x86-64-v3\"\n",
        "[profiles]\nextends = \"x86-64-v3\"\n",
        "[profiles.loop]\nextends = \"loop\"\n",
        "[profiles.a]\nextends = \"b\"\n[profiles.b]\nextends = \"c\"\n[profiles.c]\nextends = \"a\"\n",
        "[profiles.x86-64-v3]\nextends = \"x86-64-v2\"\n",
        "[profiles.graviton3]\nextends = \"armv8.2-a\"\n",
        "[profiles.bad-arch]\nextends = \"x86-64-v3\"\nallow = [\"arm-sve\"]\n",
        "[profiles.bad-forbid]\nextends = \"x86-64-v3\"\nforbid = [\"baseline\"]\n",
        "[profiles.dup]\nextends = \"x86-64-v2\"\n[profiles.dup]\nextends = \"x86-64-v3\"\n",
        "[profiles.only-desc]\ndescription = \"missing arch and extends\"\n",
        "[profiles.bad-key]\nextends = \"x86-64-v3\"\nextra = \"nope\"\n",
    ] {
        assert!(
            PolicyConfig::parse(edge).is_err(),
            "expected error for malformed custom profile config:\n{edge}"
        );
    }

    const TOKENS: &[&str] = &[
        "[profiles.a]",
        "[profiles.b]",
        "[profiles.c]",
        "[profiles.prod-fleet]",
        "[profiles.\"quoted-name\"]",
        "[profiles.x86-64-v3]",
        "[allow_symbols]",
        "target",
        "extends",
        "arch",
        "allow",
        "forbid",
        "description",
        "=",
        "\"",
        "'",
        "[",
        "]",
        ",",
        "\n",
        "x86-64",
        "aarch64",
        "riscv64",
        "x86-64-v2",
        "x86-64-v3",
        "rva22u64",
        "base-fleet",
        "prod-fleet",
        "a",
        "b",
        "c",
        "avx2",
        "bmi2",
        "arm-sve",
        "rv-v",
        "baseline",
        "€",
        "🦀",
    ];

    let seed_chars: Vec<char> = seed_toml.chars().collect();
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for case in 0..1_200usize {
        let candidate = if case == 0 {
            seed_toml.to_string()
        } else if case < 750 {
            let mut chars = seed_chars.clone();
            let edits = 1 + rng.next_usize(5);
            for _ in 0..edits {
                if chars.is_empty() {
                    break;
                }
                let pos = rng.next_usize(chars.len());
                match rng.next_u8() % 4 {
                    0 => {
                        chars.remove(pos);
                    }
                    1 => {
                        let tok = TOKENS[rng.next_usize(TOKENS.len())];
                        for (off, ch) in tok.chars().enumerate() {
                            chars.insert(pos + off, ch);
                        }
                    }
                    2 => {
                        let ch = match rng.next_u8() % 8 {
                            0 => '"',
                            1 => '[',
                            2 => ']',
                            3 => '=',
                            4 => '.',
                            5 => '-',
                            6 => '€',
                            _ => '\n',
                        };
                        chars[pos] = ch;
                    }
                    _ => {
                        let cut = rng.next_usize(chars.len());
                        chars.truncate(cut);
                    }
                }
            }
            chars.into_iter().collect::<String>()
        } else {
            let count = 1 + rng.next_usize(24);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(TOKENS[rng.next_usize(TOKENS.len())]);
                if (rng.next_u8() & 1) == 0 {
                    s.push(' ');
                }
            }
            s
        };

        match PolicyConfig::parse(&candidate) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }

    assert!(
        ok_count > 0 && err_count > 0,
        "custom profile TOML fuzz must hit both Ok and Err (ok={ok_count}, err={err_count})"
    );
}

fn build_seed_coff64_obj(machine: u16, code: &[u8]) -> Vec<u8> {
    let text_off: u32 = 20 + 40;
    let sym_off: u32 = text_off + code.len() as u32;
    let mut buf = vec![0u8; 20 + 40];
    buf[0..2].copy_from_slice(&machine.to_le_bytes());
    buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    buf[8..12].copy_from_slice(&sym_off.to_le_bytes());
    buf[12..16].copy_from_slice(&1u32.to_le_bytes());
    buf[16..18].copy_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader == 0

    buf[20..25].copy_from_slice(b".text");
    buf[20 + 16..20 + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
    buf[20 + 20..20 + 24].copy_from_slice(&text_off.to_le_bytes());
    buf[20 + 36..20 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    buf.extend_from_slice(code);
    let mut sym = [0u8; 18];
    sym[0..7].copy_from_slice(b"obj_fn\0");
    sym[12..14].copy_from_slice(&1i16.to_le_bytes());
    sym[16] = 2; // EXTERNAL
    buf.extend_from_slice(&sym);
    buf.extend_from_slice(&4u32.to_le_bytes()); // empty COFF string table
    buf
}

#[test]
fn fuzz_static_archives_and_coff64_objects_1500_mutated_inputs() {
    let mut rng = Xorshift64::new(0xA8C1_1E00_C0FF_0009);
    let rv_elf = build_seed_elf64(243, &[0xB3, 0x20, 0x31, 0x20, 0x82, 0x80]);
    let coff_x86 = build_seed_coff64_obj(
        IMAGE_FILE_MACHINE_AMD64,
        &[0xC5, 0xF4, 0x58, 0xC2, 0xC4, 0xE2, 0x71, 0xA8, 0xC2, 0xC3],
    );
    let coff_arm = build_seed_coff64_obj(
        IMAGE_FILE_MACHINE_ARM64,
        &[0x20, 0x48, 0x28, 0x4E, 0xC0, 0x03, 0x5F, 0xD6],
    );

    // Import descriptor short header (0x0000 0xFFFF) mixed with COFF .obj members in .lib
    let mut import_stub = vec![0u8; 20];
    import_stub[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes());

    let mut coff_lib = Vec::from(*ARCHIVE_MAGIC);
    push_ar_member(&mut coff_lib, "/", &[0, 0, 0, 0]);
    push_ar_member(&mut coff_lib, "//", b"subdir/windows_avx2_kernel.obj/\n");
    push_ar_member(&mut coff_lib, "import.dll/", &import_stub);
    push_ar_member(&mut coff_lib, "/0", &coff_x86);

    let mut rv_bsd = Vec::from(*ARCHIVE_MAGIC);
    let mut bsd_payload = b"riscv64_zba_member.o\0\0\0\0".to_vec();
    bsd_payload.extend_from_slice(&rv_elf);
    push_ar_member(&mut rv_bsd, "#1/24", &bsd_payload);

    let opts = AuditOptions {
        by_symbol: true,
        show_offsets: true,
        show_bytes: true,
        ..AuditOptions::default()
    };

    let mut ok_count = 0usize;
    let mut err_count = 0usize;
    for case in 0..1_500usize {
        let mutated = match case {
            0 => coff_lib.clone(),
            1 => rv_bsd.clone(),
            2 => coff_x86.clone(),
            3 => coff_arm.clone(),
            _ if case % 5 == 0 => mutate_bytes(&coff_x86, &mut rng),
            _ if case % 5 == 1 => mutate_bytes(&coff_arm, &mut rng),
            _ if case % 5 == 2 => mutate_bytes(&coff_lib, &mut rng),
            _ if case % 5 == 3 => mutate_bytes(&rv_bsd, &mut rng),
            _ => {
                let mut g = Vec::from(*ARCHIVE_MAGIC);
                let extra = rng.next_usize(200);
                g.resize(8 + extra, 0);
                rng.fill_bytes(&mut g[8..]);
                g
            }
        };

        let _ = is_coff64_object(&mutated);
        let _ = parse_coff64_object(&mutated);
        match audit_input_multi("fuzz.lib", &mutated, &opts) {
            Ok(_) => ok_count += 1,
            Err(_) => err_count += 1,
        }
    }

    assert!(
        ok_count > 0 && err_count > 0,
        "archive/COFF fuzz must hit both Ok and Err (ok={ok_count}, err={err_count})"
    );
}
