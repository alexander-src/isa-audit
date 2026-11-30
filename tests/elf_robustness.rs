use std::collections::BTreeSet;

use isa_audit::analyzer::{audit_binary, AuditOptions};
use isa_audit::elf::{ElfBinary, ElfError};
use isa_audit::isa::IsaFeature;

/// Builds a minimal valid x86-64 ELF64 binary with a `.text` section and optional `.symtab`.
fn build_synthetic_elf(text_bytes: &[u8], func_symbols: &[(&str, u64, u64)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let text_vaddr: u64 = 0x401000;

    // Reserve 64-byte ELF header (patched at end)
    buf.resize(64, 0);

    // Section 1: .text
    let text_off = buf.len() as u64;
    buf.extend_from_slice(text_bytes);

    // Section 2: .shstrtab
    let shstrtab_off = buf.len() as u64;
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let name_text = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let name_shstrtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let name_strtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let name_symtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    buf.extend_from_slice(&shstrtab);

    // Section 3: .strtab
    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut sym_name_offsets = Vec::new();
    for &(name, _, _) in func_symbols {
        sym_name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    // Align to 8 bytes for .symtab
    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    // Section 4: .symtab (null entry + function entries)
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (idx, &(_, rel_off, size)) in func_symbols.iter().enumerate() {
        let mut ent = [0u8; 24];
        ent[0..4].copy_from_slice(&sym_name_offsets[idx].to_le_bytes());
        ent[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        ent[6..8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        ent[8..16].copy_from_slice(&(text_vaddr + rel_off).to_le_bytes());
        ent[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&ent);
    }
    let symtab_size = (buf.len() as u64) - symtab_off;

    // Align to 8 bytes for Section Header Table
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

    // 0: SHT_NULL
    push_shdr(&mut buf, 0, 0, 0, 0, 0, 0, 0, 0);
    // 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
    push_shdr(
        &mut buf,
        name_text,
        1,
        0x6,
        text_vaddr,
        text_off,
        text_bytes.len() as u64,
        0,
        0,
    );
    // 2: .shstrtab (SHT_STRTAB=3)
    push_shdr(
        &mut buf,
        name_shstrtab,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
        0,
        0,
    );
    // 3: .strtab (SHT_STRTAB=3)
    push_shdr(
        &mut buf,
        name_strtab,
        3,
        0,
        0,
        strtab_off,
        strtab.len() as u64,
        0,
        0,
    );
    // 4: .symtab (SHT_SYMTAB=2, link=3)
    push_shdr(
        &mut buf,
        name_symtab,
        2,
        0,
        0,
        symtab_off,
        symtab_size,
        3,
        24,
    );

    // Patch ELF64 header
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx

    buf
}

#[test]
fn attributes_forbidden_fma_instruction_to_exact_symbol_and_offset() {
    // Function 1 @ +0x0 (size 5): vaddps ymm0, ymm1, ymm2; ret
    // Function 2 @ +0x5 (size 6): vfmadd213ps ymm0, ymm1, ymm2; ret
    let text = [
        0xc5, 0xf4, 0x58, 0xc2, 0xc3, // clean_avx_fn (5 bytes)
        0xc4, 0xe2, 0x75, 0xa8, 0xc2, 0xc3, // unlowered_fma_fn (6 bytes)
    ];
    let elf_bytes =
        build_synthetic_elf(&text, &[("clean_avx_fn", 0, 5), ("unlowered_fma_fn", 5, 6)]);
    let elf = ElfBinary::parse(&elf_bytes).expect("synthetic ELF must parse cleanly");

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let report = audit_binary(
        "synthetic.elf",
        &elf,
        &AuditOptions {
            forbidden,
            ..AuditOptions::default()
        },
    );

    assert!(!report.passed());
    assert_eq!(report.total_violations, 1);
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.feature, IsaFeature::Fma3);
    assert_eq!(f.symbol.as_deref(), Some("unlowered_fma_fn"));
    assert_eq!(f.symbol_offset, 0);
    assert_eq!(f.vaddr, 0x401005);
}

#[test]
fn rejects_corrupted_truncated_and_non_x86_64_inputs_gracefully() {
    assert!(matches!(
        ElfBinary::parse(&[0u8; 16]),
        Err(ElfError::TooSmall { .. })
    ));

    let mut bad_magic = [0u8; 64];
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert_eq!(
        ElfBinary::parse(&bad_magic).unwrap_err(),
        ElfError::BadMagic
    );

    // Valid synthetic ELF mutated with extreme section header offsets/sizes
    let valid = build_synthetic_elf(&[0x90, 0xc3], &[]);

    // 32-bit ELF rejected
    let mut elf32 = valid.clone();
    elf32[4] = 1;
    assert_eq!(
        ElfBinary::parse(&elf32).unwrap_err(),
        ElfError::UnsupportedClass(1)
    );

    // Big-endian rejected
    let mut big_endian = valid.clone();
    big_endian[5] = 2;
    assert_eq!(
        ElfBinary::parse(&big_endian).unwrap_err(),
        ElfError::UnsupportedEndianness(2)
    );

    // PowerPC64 (EM_PPC64 = 21) rejected; AArch64 (EM_AARCH64 = 183) and RISC-V (EM_RISCV = 243) accepted
    let mut ppc64 = valid.clone();
    ppc64[18..20].copy_from_slice(&21u16.to_le_bytes());
    assert_eq!(
        ElfBinary::parse(&ppc64).unwrap_err(),
        ElfError::UnsupportedMachine(21)
    );

    let mut arm64 = valid.clone();
    arm64[18..20].copy_from_slice(&183u16.to_le_bytes());
    let parsed_arm64 = ElfBinary::parse(&arm64).expect("AArch64 ELF64 must parse");
    assert_eq!(parsed_arm64.arch, isa_audit::isa::TargetArch::AArch64);

    let mut riscv64 = valid.clone();
    riscv64[18..20].copy_from_slice(&243u16.to_le_bytes());
    let parsed_rv64 = ElfBinary::parse(&riscv64).expect("RISC-V 64 ELF64 must parse");
    assert_eq!(parsed_rv64.arch, isa_audit::isa::TargetArch::RiscV64);

    // Integer overflow in e_shoff rejected cleanly
    let mut overflow_shoff = valid.clone();
    overflow_shoff[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(ElfBinary::parse(&overflow_shoff).is_err());

    // Truncating at every single byte boundary never panics
    for cut in 0..valid.len() {
        let _ = ElfBinary::parse(&valid[..cut]);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_entsize: u64,
) {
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
}

/// Builds a synthetic ELF64 using extended section numbering:
/// `e_shnum == 0` (real count in sh0.sh_size), `e_shstrndx == SHN_XINDEX` (real index in sh0.sh_link),
/// and `SHT_SYMTAB_SHNDX` resolving `st_shndx == SHN_XINDEX` for a `.text` section at index
/// `padding_sections + 1`.
fn build_extended_sections_elf(
    text_bytes: &[u8],
    func_symbols: &[(&str, u64, u64)],
    padding_sections: usize,
) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    let text_vaddr: u64 = 0x401000;

    let text_off = buf.len() as u64;
    buf.extend_from_slice(text_bytes);

    let shstrtab_off = buf.len() as u64;
    let mut shstrtab = vec![0u8];
    let name_text = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".text\0");
    let name_shstrtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let name_strtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let name_symtab = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let name_shndx = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab_shndx\0");
    buf.extend_from_slice(&shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut sym_name_offsets = Vec::new();
    for &(name, _, _) in func_symbols {
        sym_name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }

    let text_sec_idx = (1 + padding_sections) as u32;
    let shstrtab_sec_idx = text_sec_idx + 1;
    let strtab_sec_idx = text_sec_idx + 2;
    let symtab_sec_idx = text_sec_idx + 3;
    let total_sections = (text_sec_idx + 5) as u64;

    // .symtab with st_shndx = SHN_XINDEX (0xFFFF)
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (idx, &(_, rel_off, size)) in func_symbols.iter().enumerate() {
        let mut ent = [0u8; 24];
        ent[0..4].copy_from_slice(&sym_name_offsets[idx].to_le_bytes());
        ent[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        ent[6..8].copy_from_slice(&0xFFFFu16.to_le_bytes()); // SHN_XINDEX
        ent[8..16].copy_from_slice(&(text_vaddr + rel_off).to_le_bytes());
        ent[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&ent);
    }
    let symtab_size = (buf.len() as u64) - symtab_off;

    // .symtab_shndx (SHT_SYMTAB_SHNDX = 18): 4 bytes per symbol entry
    let shndx_off = buf.len() as u64;
    buf.extend_from_slice(&0u32.to_le_bytes()); // STN_UNDEF -> 0
    for _ in func_symbols {
        buf.extend_from_slice(&text_sec_idx.to_le_bytes());
    }
    let shndx_size = (buf.len() as u64) - shndx_off;

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let shoff = buf.len() as u64;

    // Section 0: SHT_NULL carrying extended e_shnum (sh_size) and e_shstrndx (sh_link)
    push_shdr(&mut buf, 0, 0, 0, 0, 0, total_sections, shstrtab_sec_idx, 0);
    // Optional dummy SHT_NULL padding sections to push .text index past u16::MAX
    buf.resize(buf.len() + padding_sections * 64, 0);
    // .text
    push_shdr(
        &mut buf,
        name_text,
        1,
        0x6,
        text_vaddr,
        text_off,
        text_bytes.len() as u64,
        0,
        0,
    );
    // .shstrtab
    push_shdr(
        &mut buf,
        name_shstrtab,
        3,
        0,
        0,
        shstrtab_off,
        shstrtab.len() as u64,
        0,
        0,
    );
    // .strtab
    push_shdr(
        &mut buf,
        name_strtab,
        3,
        0,
        0,
        strtab_off,
        strtab.len() as u64,
        0,
        0,
    );
    // .symtab (sh_link = strtab_sec_idx)
    push_shdr(
        &mut buf,
        name_symtab,
        2,
        0,
        0,
        symtab_off,
        symtab_size,
        strtab_sec_idx,
        24,
    );
    // .symtab_shndx (SHT_SYMTAB_SHNDX = 18, sh_link = symtab_sec_idx, sh_entsize = 4)
    push_shdr(
        &mut buf,
        name_shndx,
        18,
        0,
        0,
        shndx_off,
        shndx_size,
        symtab_sec_idx,
        4,
    );

    // Patch ELF64 header with e_shnum = 0 and e_shstrndx = SHN_XINDEX (0xFFFF)
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (extended)
    buf[62..64].copy_from_slice(&0xFFFFu16.to_le_bytes()); // e_shstrndx = SHN_XINDEX

    buf
}

#[test]
fn parses_extended_section_counts_shn_xindex_and_symtab_shndx() {
    let text = [
        0xc5, 0xf4, 0x58, 0xc2, 0xc3, // clean_fn (5 bytes)
        0xc4, 0xe2, 0x75, 0xa8, 0xc2, 0xc3, // extended_fma_fn (6 bytes)
    ];

    // 1. Compact extended-numbering fixture + exhaustive byte-by-byte truncation safety
    let compact =
        build_extended_sections_elf(&text, &[("clean_fn", 0, 5), ("extended_fma_fn", 5, 6)], 0);
    let elf = ElfBinary::parse(&compact).expect("compact extended-section ELF must parse");
    assert_eq!(elf.exec_sections.len(), 1);
    assert_eq!(elf.exec_sections[0].name, ".text");
    assert_eq!(elf.exec_sections[0].index, 1);

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let rep = audit_binary(
        "extended_compact.elf",
        &elf,
        &AuditOptions {
            forbidden: forbidden.clone(),
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed());
    assert_eq!(rep.total_violations, 1);
    assert_eq!(rep.findings[0].symbol.as_deref(), Some("extended_fma_fn"));

    for cut in 0..compact.len() {
        let _ = ElfBinary::parse(&compact[..cut]);
    }

    // 2. True >65,535 sections fixture proving u32 section indices avoid u16 truncation
    let huge = build_extended_sections_elf(
        &text,
        &[("clean_fn", 0, 5), ("high_idx_fma_fn", 5, 6)],
        65_540,
    );
    let elf_huge = ElfBinary::parse(&huge).expect("ELF with >65535 sections must parse");
    assert_eq!(elf_huge.exec_sections.len(), 1);
    assert_eq!(elf_huge.exec_sections[0].name, ".text");
    assert_eq!(elf_huge.exec_sections[0].index, 65_541);
    let rep_huge = audit_binary(
        "extended_huge.elf",
        &elf_huge,
        &AuditOptions {
            forbidden,
            ..AuditOptions::default()
        },
    );
    assert!(!rep_huge.passed());
    assert_eq!(rep_huge.total_violations, 1);
    assert_eq!(
        rep_huge.findings[0].symbol.as_deref(),
        Some("high_idx_fma_fn")
    );
}

#[test]
fn captures_stt_gnu_ifunc_and_skips_reserved_section_indices() {
    let text = [
        0xc4, 0xe2, 0x75, 0xa8, 0xc2, 0xc3, // ifunc_fma_resolver (6 bytes)
    ];
    let mut elf_bytes = build_synthetic_elf(
        &text,
        &[("abs_bogus_sym", 0, 6), ("ifunc_fma_resolver", 0, 6)],
    );

    // Locate .symtab offset via section header 4
    let shoff = u64::from_le_bytes(elf_bytes[40..48].try_into().unwrap()) as usize;
    let symtab_sh = shoff + 4 * 64;
    let symtab_off = u64::from_le_bytes(
        elf_bytes[symtab_sh + 24..symtab_sh + 32]
            .try_into()
            .unwrap(),
    ) as usize;

    // Entry 1 ("abs_bogus_sym"): set st_shndx = SHN_ABS (0xFFF1) -> must be skipped
    let ent1 = symtab_off + 24;
    elf_bytes[ent1 + 6..ent1 + 8].copy_from_slice(&0xFFF1u16.to_le_bytes());

    // Entry 2 ("ifunc_fma_resolver"): set st_info = STB_GLOBAL | STT_GNU_IFUNC (10)
    let ent2 = symtab_off + 48;
    elf_bytes[ent2 + 4] = (1 << 4) | 10;

    let elf = ElfBinary::parse(&elf_bytes).expect("IFUNC ELF must parse");
    assert_eq!(elf.symbols.len(), 1, "SHN_ABS symbol must be skipped");
    assert_eq!(elf.symbols[0].name, "ifunc_fma_resolver");
    assert!(
        elf.symbols[0].is_ifunc,
        "STT_GNU_IFUNC flag must be recorded"
    );

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let rep = audit_binary(
        "ifunc.elf",
        &elf,
        &AuditOptions {
            forbidden: forbidden.clone(),
            ..AuditOptions::default()
        },
    );
    assert!(!rep.passed());
    assert_eq!(rep.total_violations, 1);
    assert_eq!(rep.suppressed_violations, 0);
    assert_eq!(
        rep.findings[0].symbol.as_deref(),
        Some("ifunc_fma_resolver")
    );
    assert_eq!(rep.findings[0].symbol_offset, 0);

    let rep_ignored = audit_binary(
        "ifunc.elf",
        &elf,
        &AuditOptions {
            forbidden,
            ignore_ifunc: true,
            ..AuditOptions::default()
        },
    );
    assert!(rep_ignored.passed());
    assert_eq!(rep_ignored.total_violations, 0);
    assert_eq!(rep_ignored.suppressed_violations, 1);
    assert!(rep_ignored.findings.is_empty());

    for cut in 0..elf_bytes.len() {
        let _ = ElfBinary::parse(&elf_bytes[..cut]);
    }
}

/// Builds a section-header-stripped ELF64 (`e_shoff == 0`) with one non-executable `PT_LOAD`
/// data segment and one executable `PT_LOAD` (`PF_X`) code segment.
fn build_pt_load_only_elf(rodata_bytes: &[u8], code_bytes: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    let phoff: u64 = 64;
    let phnum: u16 = 2;
    buf.resize(64 + (phnum as usize) * 56, 0);

    let ro_off = buf.len() as u64;
    let ro_vaddr: u64 = 0x400200;
    buf.extend_from_slice(rodata_bytes);

    let code_off = buf.len() as u64;
    let code_vaddr: u64 = 0x401000;
    buf.extend_from_slice(code_bytes);

    let write_phdr = |out: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64| {
        let base = 64 + idx * 56;
        out[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&p_flags.to_le_bytes());
        out[base + 8..base + 16].copy_from_slice(&p_offset.to_le_bytes());
        out[base + 16..base + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 24..base + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        out[base + 32..base + 40].copy_from_slice(&p_filesz.to_le_bytes());
        out[base + 40..base + 48].copy_from_slice(&p_filesz.to_le_bytes());
        out[base + 48..base + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };

    // Phdr 0: PT_LOAD, PF_R (0x4) non-executable data segment (must NOT be scanned)
    write_phdr(
        &mut buf,
        0,
        1,
        0x4,
        ro_off,
        ro_vaddr,
        rodata_bytes.len() as u64,
    );
    // Phdr 1: PT_LOAD, PF_R | PF_X (0x5) executable code segment
    write_phdr(
        &mut buf,
        1,
        1,
        0x5,
        code_off,
        code_vaddr,
        code_bytes.len() as u64,
    );

    // Patch ELF64 header: e_shoff = 0, e_shnum = 0, valid e_phoff / e_phentsize / e_phnum
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&code_vaddr.to_le_bytes());
    buf[32..40].copy_from_slice(&phoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());

    buf
}

#[test]
fn falls_back_to_pt_load_exec_segments_when_section_headers_stripped() {
    // Place FMA bytes inside non-exec rodata to verify only PF_X PT_LOAD is scanned
    let rodata = [0xc4, 0xe2, 0x75, 0xa8, 0xc2];
    // Code: vaddps ymm0, ymm1, ymm2 (4 bytes) + vfmadd213ps ymm0, ymm1, ymm2 (5 bytes) + ret (1)
    let code = [0xc5, 0xf4, 0x58, 0xc2, 0xc4, 0xe2, 0x75, 0xa8, 0xc2, 0xc3];
    let stripped = build_pt_load_only_elf(&rodata, &code);

    let elf = ElfBinary::parse(&stripped).expect("section-stripped PT_LOAD ELF must parse");
    assert_eq!(elf.exec_sections.len(), 1);
    assert_eq!(elf.exec_sections[0].name, "<pt_load@0x401000>");
    assert_eq!(elf.exec_sections[0].vaddr, 0x401000);
    assert!(elf.symbols.is_empty());

    let mut forbidden = BTreeSet::new();
    forbidden.insert(IsaFeature::Fma3);
    let rep = audit_binary(
        "stripped.elf",
        &elf,
        &AuditOptions {
            forbidden,
            ..AuditOptions::default()
        },
    );
    assert_eq!(rep.invalid_steps, 0);
    assert!(!rep.passed());
    assert_eq!(rep.total_violations, 1);
    assert_eq!(rep.findings[0].feature, IsaFeature::Fma3);
    assert_eq!(rep.findings[0].section, "<pt_load@0x401000>");
    assert_eq!(rep.findings[0].vaddr, 0x401004);
    assert_eq!(rep.findings[0].symbol, None);

    // Stripped ELF with neither section headers nor program headers still fails cleanly
    let mut no_headers = stripped.clone();
    no_headers[32..40].copy_from_slice(&0u64.to_le_bytes()); // e_phoff = 0
    no_headers[56..58].copy_from_slice(&0u16.to_le_bytes()); // e_phnum = 0
    assert!(matches!(
        ElfBinary::parse(&no_headers),
        Err(ElfError::InvalidSectionTable(_))
    ));

    // Byte-by-byte truncation safety on section-stripped PT_LOAD ELF
    for cut in 0..stripped.len() {
        let _ = ElfBinary::parse(&stripped[..cut]);
    }
}
