use std::fs;
use std::path::Path;
use std::process::Command;

use isa_audit::analyzer::{audit_input_multi, AuditOptions};
use isa_audit::isa::{IsaFeature, TargetArch, TargetProfile};
use isa_audit::macho::{CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_MAGIC, MH_MAGIC_64};
use isa_audit::pe::{IMAGE_FILE_MACHINE_AMD64, PE32_PLUS_MAGIC, PE_SIGNATURE};

fn build_elf64_with_symbols(e_machine: u16, text: &[u8], symbols: &[(&str, u64, u64)]) -> Vec<u8> {
    let text_vaddr: u64 = 0x40_1000;
    let mut buf = vec![0u8; 64]; // ELF64 Ehdr placeholder

    let text_off = buf.len() as u64; // 0x40
    buf.extend_from_slice(text);

    let shstrtab_off = buf.len() as u64;
    let shstrtab = b"\0.text\0.shstrtab\0.strtab\0.symtab\0";
    buf.extend_from_slice(shstrtab);

    let strtab_off = buf.len() as u64;
    let mut strtab = vec![0u8];
    let mut name_offsets = Vec::new();
    for (name, _, _) in symbols {
        name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    buf.extend_from_slice(&strtab);

    while buf.len() % 8 != 0 {
        buf.push(0);
    }
    let symtab_off = buf.len() as u64;
    buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
    for (idx, (_, off, size)) in symbols.iter().enumerate() {
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&name_offsets[idx].to_le_bytes());
        sym[4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        sym[6..8].copy_from_slice(&1u16.to_le_bytes()); // .text
        sym[8..16].copy_from_slice(&(text_vaddr + *off).to_le_bytes());
        sym[16..24].copy_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(&sym);
    }
    let symtab_size = (buf.len() as u64) - symtab_off;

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

    buf[0..4].copy_from_slice(b"\x7FELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&5u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());
    buf
}

fn build_macho64(cputype: u32, text: &[u8], symbols: &[(&str, u64)]) -> Vec<u8> {
    let seg_cmd_size = 72usize + 80usize;
    let symtab_cmd_size = 24usize;
    let sizeofcmds = seg_cmd_size + symtab_cmd_size;
    let text_off = 32usize + sizeofcmds; // 208 (0xD0)
    let text_vaddr: u64 = 0x1_0000_1000;

    let mut strtab = vec![0u8];
    let mut name_offs = Vec::new();
    for (name, _) in symbols {
        name_offs.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }

    let symoff = text_off + text.len();
    let symoff_aligned = (symoff + 7) & !7;
    let stroff = symoff_aligned + symbols.len() * 16;

    let mut buf = vec![0u8; stroff + strtab.len()];
    // mach_header_64
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
    buf[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());

    // LC_SEGMENT_64 at offset 32
    let seg = 32usize;
    buf[seg..seg + 4].copy_from_slice(&0x19u32.to_le_bytes());
    buf[seg + 4..seg + 8].copy_from_slice(&(seg_cmd_size as u32).to_le_bytes());
    buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
    buf[seg + 24..seg + 32].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[seg + 32..seg + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[seg + 40..seg + 48].copy_from_slice(&(text_off as u64).to_le_bytes());
    buf[seg + 48..seg + 56].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[seg + 56..seg + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot
    buf[seg + 60..seg + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot R|X
    buf[seg + 64..seg + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

    // section_64 (__TEXT,__text)
    let sec = seg + 72;
    buf[sec..sec + 6].copy_from_slice(b"__text");
    buf[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
    buf[sec + 32..sec + 40].copy_from_slice(&text_vaddr.to_le_bytes());
    buf[sec + 40..sec + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
    buf[sec + 48..sec + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
    buf[sec + 64..sec + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

    // LC_SYMTAB
    let lc_sym = seg + seg_cmd_size;
    buf[lc_sym..lc_sym + 4].copy_from_slice(&0x02u32.to_le_bytes());
    buf[lc_sym + 4..lc_sym + 8].copy_from_slice(&(symtab_cmd_size as u32).to_le_bytes());
    buf[lc_sym + 8..lc_sym + 12].copy_from_slice(&(symoff_aligned as u32).to_le_bytes());
    buf[lc_sym + 12..lc_sym + 16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
    buf[lc_sym + 16..lc_sym + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
    buf[lc_sym + 20..lc_sym + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());

    buf[text_off..text_off + text.len()].copy_from_slice(text);
    for (idx, (_, rel_off)) in symbols.iter().enumerate() {
        let p = symoff_aligned + idx * 16;
        buf[p..p + 4].copy_from_slice(&name_offs[idx].to_le_bytes());
        buf[p + 4] = 0x0F; // N_SECT | N_EXT
        buf[p + 5] = 1; // n_sect = 1
        buf[p + 8..p + 16].copy_from_slice(&(text_vaddr + *rel_off).to_le_bytes());
    }
    buf[stroff..stroff + strtab.len()].copy_from_slice(&strtab);
    buf
}

fn build_fat32(slices: &[(u32, &[u8])]) -> Vec<u8> {
    let hdr_len = 8 + slices.len() * 20;
    let first_off = (hdr_len + 0xFFF) & !0xFFF; // 0x1000 aligned
    let mut offsets = Vec::new();
    let mut cur = first_off;
    for (_, data) in slices {
        offsets.push(cur);
        cur = (cur + data.len() + 0xFFF) & !0xFFF;
    }
    let mut buf = vec![0u8; cur];
    buf[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    buf[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());
    for (idx, ((cputype, data), &off)) in slices.iter().zip(offsets.iter()).enumerate() {
        let p = 8 + idx * 20;
        buf[p..p + 4].copy_from_slice(&cputype.to_be_bytes());
        buf[p + 4..p + 8].copy_from_slice(&0u32.to_be_bytes());
        buf[p + 8..p + 12].copy_from_slice(&(off as u32).to_be_bytes());
        buf[p + 12..p + 16].copy_from_slice(&(data.len() as u32).to_be_bytes());
        buf[p + 16..p + 20].copy_from_slice(&12u32.to_be_bytes());
        buf[off..off + data.len()].copy_from_slice(data);
    }
    buf
}

fn build_pe32plus(machine: u16, code: &[u8], exports: &[(&str, u32)]) -> Vec<u8> {
    let pe_off: u32 = 0x80;
    let opt_size: u16 = 240;
    let text_rva: u32 = 0x1000;
    let text_off: u32 = 0x200;
    let text_raw: u32 = ((code.len() as u32 + 0x1FF) & !0x1FF).max(0x200);
    let edata_rva: u32 = 0x2000;
    let edata_off: u32 = text_off + text_raw;

    let mut edata = vec![0u8; 40];
    let n = exports.len() as u32;
    let funcs_rva = edata_rva + 40;
    let names_rva = funcs_rva + n * 4;
    let ords_rva = names_rva + n * 4;
    let mut str_rva = ords_rva + n * 2;

    edata[16..20].copy_from_slice(&1u32.to_le_bytes()); // Base ordinal
    edata[20..24].copy_from_slice(&n.to_le_bytes());
    edata[24..28].copy_from_slice(&n.to_le_bytes());
    edata[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    edata[32..36].copy_from_slice(&names_rva.to_le_bytes());
    edata[36..40].copy_from_slice(&ords_rva.to_le_bytes());

    let mut name_rvas = Vec::new();
    let mut name_blob = Vec::new();
    for (name, rel_off) in exports {
        edata.extend_from_slice(&(text_rva + *rel_off).to_le_bytes());
        name_rvas.push(str_rva);
        name_blob.extend_from_slice(name.as_bytes());
        name_blob.push(0);
        str_rva += (name.len() + 1) as u32;
    }
    for rva in name_rvas {
        edata.extend_from_slice(&rva.to_le_bytes());
    }
    for ord in 0..exports.len() {
        edata.extend_from_slice(&(ord as u16).to_le_bytes());
    }
    edata.extend_from_slice(&name_blob);

    let edata_raw: u32 = ((edata.len() as u32 + 0x1FF) & !0x1FF).max(0x200);
    let mut buf = vec![0u8; (edata_off + edata_raw) as usize];
    buf[0..2].copy_from_slice(b"MZ");
    buf[60..64].copy_from_slice(&pe_off.to_le_bytes());

    let p = pe_off as usize;
    buf[p..p + 4].copy_from_slice(PE_SIGNATURE);
    let coff = p + 4;
    buf[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());

    let opt = coff + 20;
    let image_base: u64 = 0x1_8000_0000;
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
    buf
}

#[test]
fn show_offsets_and_show_bytes_across_x86_aarch64_riscv64_elf_macho_fat_and_pe() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("isa_audit_offsets_{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. x86-64 ELF64: nop(1) + 4x vpermq(6 each, AVX2) + vfmadd213ps(5, FMA3) + ret(1)
    let mut x86_text = vec![0x90u8]; // off 0
    for _ in 0..4 {
        x86_text.extend_from_slice(&[0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]); // vpermq (AVX2)
    }
    let fma_rel = x86_text.len() as u64; // 25 (0x19)
    x86_text.extend_from_slice(&[0xc4, 0xe2, 0x71, 0xa8, 0xc2]); // vfmadd213ps (FMA3)
    x86_text.push(0xc3); // ret
    let x86_elf = build_elf64_with_symbols(
        62,
        &x86_text,
        &[
            ("avx2_loop", 0, fma_rel),
            ("fma_tail", fma_rel, (x86_text.len() as u64) - fma_rel),
        ],
    );
    let x86_path = dir.join("x86_samples.elf");
    fs::write(&x86_path, &x86_elf).unwrap();

    // Library verification: default mode collects NO samples (zero-overhead path)
    let default_rep = audit_input_multi("x86.elf", &x86_elf, &AuditOptions::default())
        .unwrap()
        .pop()
        .unwrap();
    assert!(default_rep.feature_samples.is_none());
    assert!(!default_rep.show_bytes);

    // Library verification: show_offsets + max_samples=2 verifies exact file_offset bytes in raw ELF!
    let sample_opts = AuditOptions {
        show_offsets: true,
        show_bytes: true,
        max_samples: 2,
        ..AuditOptions::default()
    };
    let sample_rep = audit_input_multi("x86.elf", &x86_elf, &sample_opts)
        .unwrap()
        .pop()
        .unwrap();
    let map = sample_rep
        .feature_samples
        .as_ref()
        .expect("samples present");
    let avx2_samples = &map[&IsaFeature::Avx2];
    assert_eq!(avx2_samples.len(), 2, "must honor --max-samples=2 cap");
    assert_eq!(avx2_samples[0].section, ".text");
    assert_eq!(avx2_samples[0].vaddr, 0x40_1001);
    assert_eq!(avx2_samples[0].file_offset, 0x41);
    assert_eq!(avx2_samples[0].symbol.as_deref(), Some("avx2_loop"));
    assert_eq!(avx2_samples[0].symbol_offset, 1);
    assert_eq!(
        avx2_samples[0].bytes,
        vec![0xc4, 0xe3, 0xfd, 0x00, 0xc1, 0x1b]
    );
    assert_eq!(
        &x86_elf[avx2_samples[0].file_offset as usize
            ..avx2_samples[0].file_offset as usize + avx2_samples[0].bytes.len()],
        avx2_samples[0].bytes.as_slice()
    );
    let fma_samples = &map[&IsaFeature::Fma3];
    assert_eq!(fma_samples.len(), 1);
    assert_eq!(fma_samples[0].vaddr, 0x40_1000 + fma_rel);
    assert_eq!(fma_samples[0].file_offset, 0x40 + fma_rel);
    assert_eq!(fma_samples[0].symbol.as_deref(), Some("fma_tail"));
    assert_eq!(
        &x86_elf[fma_samples[0].file_offset as usize
            ..fma_samples[0].file_offset as usize + fma_samples[0].bytes.len()],
        fma_samples[0].bytes.as_slice()
    );

    // 2. AArch64 ELF64: nop + ldadd (LSE) + sve add (SVE) + ret
    let arm_code: Vec<u8> = [
        [0x1f, 0x20, 0x03, 0xd5], // nop
        [0x20, 0x00, 0x22, 0xf8], // ldadd x2, x0, [x1] (LSE)
        [0x20, 0x00, 0xa2, 0x04], // add z0.s, z1.s, z2.s (SVE)
        [0xc0, 0x03, 0x5f, 0xd6], // ret
    ]
    .concat();
    let arm_elf =
        build_elf64_with_symbols(183, &arm_code, &[("arm_kernel", 0, arm_code.len() as u64)]);
    let arm_rep = audit_input_multi("arm.elf", &arm_elf, &sample_opts)
        .unwrap()
        .pop()
        .unwrap();
    let arm_map = arm_rep.feature_samples.as_ref().unwrap();
    let lse_s = &arm_map[&IsaFeature::ArmLse][0];
    assert_eq!(lse_s.vaddr, 0x40_1004);
    assert_eq!(lse_s.file_offset, 0x44);
    assert_eq!(lse_s.symbol.as_deref(), Some("arm_kernel"));
    assert_eq!(
        &arm_elf[lse_s.file_offset as usize..lse_s.file_offset as usize + 4],
        lse_s.bytes.as_slice()
    );
    let sve_s = &arm_map[&IsaFeature::ArmSve][0];
    assert_eq!(sve_s.vaddr, 0x40_1008);
    assert_eq!(sve_s.file_offset, 0x48);
    assert_eq!(
        &arm_elf[sve_s.file_offset as usize..sve_s.file_offset as usize + 4],
        sve_s.bytes.as_slice()
    );

    // 3. AArch64 Mach-O 64-bit & Universal/Fat binary: exact Fat container file_offset!
    let macho_x86 = build_macho64(CPU_TYPE_X86_64, &x86_text, &[("_x86_hot", 0)]);
    let macho_arm = build_macho64(CPU_TYPE_ARM64, &arm_code, &[("_arm_hot", 0)]);
    let fat_bytes = build_fat32(&[(CPU_TYPE_X86_64, &macho_x86), (CPU_TYPE_ARM64, &macho_arm)]);
    let fat_reps = audit_input_multi("universal.bin", &fat_bytes, &sample_opts).unwrap();
    assert_eq!(fat_reps.len(), 2);
    for rep in &fat_reps {
        let samples = rep.feature_samples.as_ref().unwrap();
        assert!(!samples.is_empty());
        for list in samples.values() {
            for s in list {
                assert_eq!(s.section, "__TEXT,__text");
                assert!(s.symbol.is_some());
                let off = s.file_offset as usize;
                assert_eq!(
                    &fat_bytes[off..off + s.bytes.len()],
                    s.bytes.as_slice(),
                    "Fat file_offset 0x{:x} must index exact bytes in container for {}",
                    s.file_offset,
                    rep.path
                );
            }
        }
    }

    // 4. Windows PE32+ AMD64 DLL: exact file_offset & exported symbol!
    let pe_bytes = build_pe32plus(IMAGE_FILE_MACHINE_AMD64, &x86_text, &[("ExportedAvx2", 0)]);
    let pe_rep = audit_input_multi("native.dll", &pe_bytes, &sample_opts)
        .unwrap()
        .pop()
        .unwrap();
    let pe_samples = pe_rep.feature_samples.as_ref().unwrap();
    let pe_avx2 = &pe_samples[&IsaFeature::Avx2][0];
    assert_eq!(pe_avx2.section, ".text");
    assert_eq!(pe_avx2.vaddr, 0x1_8000_1001);
    assert_eq!(pe_avx2.file_offset, 0x201);
    assert_eq!(pe_avx2.symbol.as_deref(), Some("ExportedAvx2"));
    assert_eq!(
        &pe_bytes[pe_avx2.file_offset as usize..pe_avx2.file_offset as usize + pe_avx2.bytes.len()],
        pe_avx2.bytes.as_slice()
    );

    // 5. RISC-V 64 ELF64: c.addi(2) + sh2add(4, Zba) + vsetvli(4, V) + c.mul(2, Zcb) + ret(2)
    let mut rv_text = Vec::new();
    rv_text.extend_from_slice(&[0x11, 0x04]); // off 0: c.addi
    rv_text.extend_from_slice(&[0xb3, 0x40, 0x31, 0x20]); // off 2: sh2add (Zba)
    rv_text.extend_from_slice(&[0xd7, 0x70, 0x01, 0x0d]); // off 6: vsetvli (V)
    rv_text.extend_from_slice(&[0x45, 0x9c]); // off 10: c.mul (Zcb)
    rv_text.extend_from_slice(&[0x82, 0x80]); // off 12: ret
    let rv_elf = build_elf64_with_symbols(243, &rv_text, &[("rv_vec_fn", 0, rv_text.len() as u64)]);
    let rv_rep = audit_input_multi("rv.elf", &rv_elf, &sample_opts)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(rv_rep.arch, TargetArch::RiscV64);
    let rv_map = rv_rep.feature_samples.as_ref().unwrap();
    let zba_s = &rv_map[&IsaFeature::RiscvZba][0];
    assert_eq!(zba_s.vaddr, 0x40_1002);
    assert_eq!(zba_s.file_offset, 0x42);
    assert_eq!(zba_s.bytes, vec![0xb3, 0x40, 0x31, 0x20]);
    let zcb_s = &rv_map[&IsaFeature::RiscvZcb][0];
    assert_eq!(zcb_s.vaddr, 0x40_100a);
    assert_eq!(zcb_s.file_offset, 0x4a);
    assert_eq!(zcb_s.bytes, vec![0x45, 0x9c]);
    assert_eq!(
        &rv_elf[zcb_s.file_offset as usize..zcb_s.file_offset as usize + 2],
        zcb_s.bytes.as_slice()
    );

    // 6. CLI end-to-end across text, json, markdown, html, sarif (default vs --show-offsets vs --show-bytes)
    let def_json = Command::new(bin)
        .args(["scan", x86_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(def_json.status.code(), Some(0));
    let def_j = String::from_utf8_lossy(&def_json.stdout);
    assert!(
        !def_j.contains("\"samples\""),
        "default scan JSON must omit samples"
    );

    let off_json = Command::new(bin)
        .args([
            "scan",
            x86_path.to_str().unwrap(),
            "--show-offsets",
            "--max-samples",
            "2",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(off_json.status.code(), Some(0));
    let off_j = String::from_utf8_lossy(&off_json.stdout);
    assert!(off_j.contains("\"samples\": {"));
    assert!(off_j.contains("\"vaddr\": \"0x401001\""));
    assert!(off_j.contains("\"file_offset\": \"0x41\""));
    assert!(off_j.contains("\"symbol\": \"avx2_loop\""));
    assert!(off_j.contains("\"bytes\": \"c4e3fd00c11b\""));
    assert_eq!(off_j.matches("\"c4e3fd00c11b\"").count(), 2);

    // Saved --show-offsets JSON snapshot remains valid input for `isa-audit diff`
    let snap_path = dir.join("offsets_snap.json");
    fs::write(&snap_path, &off_json.stdout).unwrap();
    let diff_snap = Command::new(bin)
        .args([
            "diff",
            snap_path.to_str().unwrap(),
            x86_path.to_str().unwrap(),
            "--fail-on-regression",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_snap.status.code(), Some(0));

    // --show-offsets text omits raw hex bytes; --show-bytes implies --show-offsets and includes them
    let off_txt = Command::new(bin)
        .args(["scan", x86_path.to_str().unwrap(), "--show-offsets"])
        .output()
        .unwrap();
    assert_eq!(off_txt.status.code(), Some(0));
    let ot = String::from_utf8_lossy(&off_txt.stdout);
    assert!(ot.contains("ISA Extension Sample Sites:"));
    assert!(ot.contains("vaddr=0x401001"));
    assert!(ot.contains("file=0x41"));
    assert!(ot.contains("objdump -d --start-address=0x401001"));
    assert!(!ot.contains("[c4e3fd00c11b]"));

    let bytes_txt = Command::new(bin)
        .args([
            "scan",
            x86_path.to_str().unwrap(),
            "--show-bytes",
            "--max-samples=2",
        ])
        .output()
        .unwrap();
    assert_eq!(bytes_txt.status.code(), Some(0));
    let bt = String::from_utf8_lossy(&bytes_txt.stdout);
    assert!(bt.contains("[c4e3fd00c11b]"));

    let bytes_md = Command::new(bin)
        .args([
            "scan",
            x86_path.to_str().unwrap(),
            "--show-bytes",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert_eq!(bytes_md.status.code(), Some(0));
    let bm = String::from_utf8_lossy(&bytes_md.stdout);
    assert!(bm.contains("#### ISA Extension Sample Sites"));
    assert!(bm.contains("| Feature | Section | VAddr | File Offset | Symbol | Mnemonic | Bytes |"));
    assert!(bm.contains("`0x401001`"));
    assert!(bm.contains("`0x41`"));
    assert!(bm.contains("`c4e3fd00c11b`"));

    // SARIF on scan --show-offsets emits note results with byteOffset/byteLength region + objdump hint
    let scan_sarif = Command::new(bin)
        .args([
            "scan",
            x86_path.to_str().unwrap(),
            "--show-offsets",
            "--max-samples",
            "1",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(scan_sarif.status.code(), Some(0));
    let ss = String::from_utf8_lossy(&scan_sarif.stdout);
    assert!(ss.contains("\"ruleId\": \"isa-audit/sample-avx2\""));
    assert!(ss.contains("\"level\": \"note\""));
    assert!(ss.contains("\"region\": {\"byteOffset\": 65, \"byteLength\": 6}"));
    assert!(ss.contains("objdump -d --start-address=0x401001"));

    // SARIF on check --target x86-64-v2 --show-offsets emits error results with region + objdump hint
    let check_sarif = Command::new(bin)
        .args([
            "check",
            x86_path.to_str().unwrap(),
            "--target",
            "x86-64-v2",
            "--show-offsets",
            "--format",
            "sarif",
        ])
        .output()
        .unwrap();
    assert_eq!(check_sarif.status.code(), Some(1));
    let cs = String::from_utf8_lossy(&check_sarif.stdout);
    assert!(cs.contains("\"ruleId\": \"isa-audit/forbidden-avx2\""));
    assert!(cs.contains("\"level\": \"error\""));
    assert!(cs.contains("\"region\": {\"byteOffset\": 65, \"byteLength\": 6}"));
    assert!(cs.contains("objdump -d --start-address=0x401001"));

    // HTML XSS escaping on symbol name inside --show-bytes sample table (NTFS-safe filename!)
    let xss_elf = build_elf64_with_symbols(
        62,
        &x86_text,
        &[("<script>alert(\"xss\")</script>", 0, x86_text.len() as u64)],
    );
    let xss_path = dir.join("offsets_xss.elf");
    fs::write(&xss_path, &xss_elf).unwrap();
    let xss_html = Command::new(bin)
        .args([
            "scan",
            xss_path.to_str().unwrap(),
            "--show-bytes",
            "--format",
            "html",
        ])
        .output()
        .unwrap();
    assert_eq!(xss_html.status.code(), Some(0));
    let xh = String::from_utf8_lossy(&xss_html.stdout);
    assert!(xh.contains("ISA Extension Sample Sites"));
    assert!(xh.contains("c4e3fd00c11b"));
    assert!(!xh.contains("<script>"));
    assert!(xh.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

    // Invalid --max-samples 0 exits 2
    let bad_ms = Command::new(bin)
        .args([
            "scan",
            x86_path.to_str().unwrap(),
            "--show-offsets",
            "--max-samples",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ms.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_powershell_completions_and_all_four_shells() {
    let bin = env!("CARGO_BIN_EXE_isa-audit");
    let pid = std::process::id();
    let ps_out = std::env::temp_dir().join(format!("isa_audit_comp_{pid}.ps1"));

    let out = Command::new(bin)
        .args(["completions", "powershell"])
        .output()
        .expect("run completions powershell");
    assert_eq!(out.status.code(), Some(0));
    let script = String::from_utf8_lossy(&out.stdout);
    assert!(script.contains(
        "Register-ArgumentCompleter -Native -CommandName @('isa-audit', 'isa-audit.exe')"
    ));
    assert!(script.contains("[System.Management.Automation.CompletionResult]::new"));
    assert!(script.contains("'--show-offsets'"));
    assert!(script.contains("'--show-bytes'"));
    assert!(script.contains("'--max-samples'"));
    assert!(script.contains("'--profile'"));
    assert!(script.contains("'riscv64'"));
    assert!(script.contains("'powershell'"));
    assert!(!script.contains('\u{2014}'));
    assert!(!script.contains('\u{2013}'));

    for &prof in TargetProfile::ALL {
        assert!(
            script.contains(&format!("'{}'", prof.id())),
            "PowerShell completion missing profile {}",
            prof.id()
        );
    }
    for &feat in IsaFeature::ALL {
        assert!(
            script.contains(&format!("'{}'", feat.id())),
            "PowerShell completion missing feature {}",
            feat.id()
        );
    }

    // Alias `pwsh` with `--out` writes identical script
    let out_file = Command::new(bin)
        .args(["completions", "pwsh", "--out", ps_out.to_str().unwrap()])
        .output()
        .expect("run completions pwsh --out");
    assert_eq!(out_file.status.code(), Some(0));
    assert!(out_file.stdout.is_empty());
    let written = fs::read_to_string(&ps_out).unwrap();
    assert_eq!(written, script);
    let _ = fs::remove_file(&ps_out);
}

#[test]
fn action_yml_structure_checksum_verification_and_zero_injection_safety() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let action_path = manifest_dir.join("action.yml");
    let content = fs::read_to_string(&action_path).expect("read action.yml");

    assert!(!content.contains('\u{2014}'), "no em dashes in action.yml");
    assert!(!content.contains('\u{2013}'), "no en dashes in action.yml");
    assert!(content.contains("using: 'composite'"));
    assert!(content.contains("SHA256SUMS.txt"));
    assert!(content.contains("sha256sum"));
    assert!(content.contains("shasum -a 256"));
    assert!(!content.contains("eval "), "action.yml must never use eval");

    // Verify all 5 published release targets from .github/workflows/release.yml
    for target in [
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-pc-windows-msvc",
    ] {
        assert!(
            content.contains(target),
            "action.yml missing release target {target}"
        );
    }

    // Verify all required exported composite outputs
    for out_key in [
        "exit-code:",
        "status:",
        "sarif-file:",
        "html-file:",
        "json-file:",
    ] {
        assert!(
            content.contains(out_key),
            "action.yml missing output {out_key}"
        );
    }

    // Extract every `run: |` block and verify ZERO `${{ ... }}` expression interpolation
    // inside shell scripts (all inputs/expressions must pass exclusively through `env:`).
    let lines: Vec<&str> = content.lines().collect();
    let mut run_blocks: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("run:") {
            let run_indent = lines[i].len() - trimmed.len();
            let rest = trimmed.trim_start_matches("run:").trim();
            if rest == "|" || rest == "|-" || rest == ">" || rest == ">-" {
                let mut block = String::new();
                let mut block_indent: Option<usize> = None;
                i += 1;
                while i < lines.len() {
                    let l = lines[i];
                    if l.trim().is_empty() {
                        block.push('\n');
                        i += 1;
                        continue;
                    }
                    let indent = l.len() - l.trim_start().len();
                    if indent <= run_indent {
                        break;
                    }
                    let strip = *block_indent.get_or_insert(indent);
                    let content_part = if l.len() >= strip {
                        &l[strip..]
                    } else {
                        l.trim_start()
                    };
                    block.push_str(content_part);
                    block.push('\n');
                    i += 1;
                }
                assert!(
                    !block.contains("${{"),
                    "UNSAFE expression interpolation '${{{{' found inside action.yml run: block:\n{block}"
                );
                run_blocks.push(block);
                continue;
            } else {
                assert!(
                    !rest.contains("${{"),
                    "UNSAFE expression interpolation '${{{{' found in inline run: line: {}",
                    lines[i]
                );
                run_blocks.push(rest.to_string());
            }
        }
        i += 1;
    }

    assert!(
        run_blocks.len() >= 2,
        "expected at least 2 run: blocks in action.yml (install + audit), found {}",
        run_blocks.len()
    );

    // Syntax-check every bash run: block with `bash -n` on Unix
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::process::Stdio;
        let has_bash = Command::new("bash")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if has_bash {
            for (idx, block) in run_blocks.iter().enumerate() {
                let mut child = Command::new("bash")
                    .arg("-n")
                    .stdin(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn bash -n");
                child
                    .stdin
                    .as_mut()
                    .unwrap()
                    .write_all(block.as_bytes())
                    .unwrap();
                let res = child.wait_with_output().unwrap();
                assert!(
                    res.status.success(),
                    "action.yml run block #{idx} failed bash -n:\n{}",
                    String::from_utf8_lossy(&res.stderr)
                );
            }
        }
    }
}
